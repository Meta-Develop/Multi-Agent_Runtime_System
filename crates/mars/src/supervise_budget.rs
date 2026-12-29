//! Atomically synchronized budget accounting for one supervise run.
//!
//! Reservations are admitted before dispatch and reconciled after provider usage is available.
//! The ledger deliberately treats missing prices and unreliable usage as unknown accounting, not
//! as zero cost. This module is kept private to `supervise` so the run lifecycle remains the single
//! owner of both usage accounting and enforcement.

use crate::{
    artifacts::state_auth::random_identifier,
    budget_ledger::{
        current_rolling_binding, provider_error_is_rate_limited, unix_now,
        BudgetJournalCapacityError, CompletedPoolConsumption, DurableBudgetReconciliation,
        DurableBudgetReservation, RollingBudgetQuota, RollingBudgetUsage, WorkspaceBudgetLedger,
    },
    llm::ProviderError,
    optimizer::quota_pools::{ConsumptionLedger, PoolKey, QuotaConfig},
    supervise::{AgentRole, ChargePricing, ChargePricingBasis, PricingContractProvenance},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use thiserror::Error;

#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
/// Soft ceilings are advisory degradation thresholds: reaching one does not by itself stop new
/// dispatch. Hard ceilings are admission gates, and reaching one exhausts further dispatch.
pub struct RunBudgetLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_cost_usd: Option<f64>,
}

impl RunBudgetLimits {
    pub(super) fn validate(self) -> Result<Self> {
        validate_token_limit(self.soft_tokens, "soft token")?;
        validate_token_limit(self.hard_tokens, "hard token")?;
        validate_cost_limit(self.soft_cost_usd, "soft cost")?;
        validate_cost_limit(self.hard_cost_usd, "hard cost")?;
        if matches!(
            (self.soft_tokens, self.hard_tokens),
            (Some(soft), Some(hard)) if soft > hard
        ) {
            return Err(BudgetError::InvalidLimitOrder { resource: "token" });
        }
        if matches!(
            (self.soft_cost_usd, self.hard_cost_usd),
            (Some(soft), Some(hard)) if cost_exceeds(soft, hard)
        ) {
            return Err(BudgetError::InvalidLimitOrder { resource: "cost" });
        }
        Ok(self)
    }

    pub(crate) fn strictest(self, other: Self) -> Result<Self> {
        fn min_optional<T: Ord + Copy>(left: Option<T>, right: Option<T>) -> Option<T> {
            match (left, right) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (left, right) => left.or(right),
            }
        }
        fn min_cost(left: Option<f64>, right: Option<f64>) -> Option<f64> {
            match (left, right) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (left, right) => left.or(right),
            }
        }
        self.validate()?;
        other.validate()?;
        let hard_tokens = min_optional(self.hard_tokens, other.hard_tokens);
        let hard_cost_usd = min_cost(self.hard_cost_usd, other.hard_cost_usd);
        let soft_tokens = min_optional(
            min_optional(self.soft_tokens, other.soft_tokens),
            hard_tokens,
        );
        let soft_cost_usd = min_cost(
            min_cost(self.soft_cost_usd, other.soft_cost_usd),
            hard_cost_usd,
        );
        Self {
            soft_tokens,
            hard_tokens,
            soft_cost_usd,
            hard_cost_usd,
        }
        .validate()
    }

    pub(super) fn has_cost_ceiling(self) -> bool {
        self.soft_cost_usd.is_some() || self.hard_cost_usd.is_some()
    }

    pub(super) fn has_any_ceiling(self) -> bool {
        self.soft_tokens.is_some()
            || self.hard_tokens.is_some()
            || self.soft_cost_usd.is_some()
            || self.hard_cost_usd.is_some()
    }

    pub(super) fn is_unconfigured(&self) -> bool {
        !self.has_any_ceiling()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(transparent)]
pub(super) struct BudgetReservationId(u64);

impl BudgetReservationId {
    pub(super) fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BudgetReservationRequest {
    pub(super) role: AgentRole,
    pub(super) tokens: usize,
    /// `None` means the selected model has no trustworthy pricing entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cost_usd: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BudgetReservation {
    pub(super) id: BudgetReservationId,
    pub(super) role: AgentRole,
    pub(super) tokens: usize,
    /// `None` is preserved as unavailable pricing and never converted to public zero cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetAmount {
    pub tokens: usize,
    /// `None` means cost accounting is unavailable or unreliable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetRemaining {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_cost_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_seconds: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetReason {
    SoftTokenCeilingReached,
    HardTokenCeilingReached,
    LiveTokenGrantExhausted,
    SoftCostCeilingReached,
    HardCostCeilingReached,
    MaxDurationReached,
    MissingPricing,
    EstimatedProviderUsage,
    MissingProviderUsage,
    MissingActualCost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetAction {
    Continue,
    Degrade,
    OwnerEscalation,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBudgetReport {
    pub role: AgentRole,
    pub consumed: BudgetAmount,
    pub reserved: BudgetAmount,
    pub active_reservations: usize,
    pub usage_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunBudgetSource {
    pub limits: RunBudgetLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunBudgetSources {
    pub plan: RunBudgetSource,
    pub cli: RunBudgetSource,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunBudgetReport {
    /// Trusted lowering allocation and reservation membership, authenticated by
    /// the same checkpoint as the ordinary charges and dispatch bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth_budget: Option<DepthRuntimeBudget>,
    /// None explicitly identifies execution without an operator pricing contract.
    #[serde(default)]
    pub pricing_contract: Option<PricingContractProvenance>,
    #[serde(default)]
    pub charges: Vec<BudgetChargeReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispatch_bindings: Vec<BudgetDispatchBinding>,
    /// Separate from token completeness: an unpriced charge makes this false.
    #[serde(default)]
    pub cost_complete: bool,
    pub limits: RunBudgetLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_seconds: Option<u64>,
    /// Original plan and CLI ceilings before strictest-wins composition.
    /// Present only when a CLI flag actually set a token, cost, or duration bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<RunBudgetSources>,
    pub consumed: BudgetAmount,
    pub reserved: BudgetAmount,
    pub committed: BudgetAmount,
    pub remaining: BudgetRemaining,
    #[serde(default)]
    pub elapsed_seconds: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<RoleBudgetReport>,
    pub active_reservations: usize,
    pub usage_complete: bool,
    pub action: BudgetAction,
    pub new_dispatch_allowed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<BudgetReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DepthRuntimeBudget {
    pub split: crate::optimizer::depth_decision::DepthBudgetSplit,
    pub scopes: Vec<DepthBudgetScope>,
    /// Membership survives settlement, including dispatches without live grants.
    pub reservations: BTreeMap<u64, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DepthBudgetScope {
    pub level: u8,
    pub role: AgentRole,
    pub task_ids: Vec<String>,
    pub parent_id: Option<String>,
    pub tokens: usize,
}

impl RunBudgetReport {
    /// Terminal recovery only: never creates an executable ledger or fabricates
    /// observed usage. Use the same missing-usage floor as ordinary settlement.
    pub(super) fn reconcile_interrupted_dispatches(
        &self,
        reservations: &BTreeMap<u64, BudgetReservation>,
    ) -> Result<Self> {
        self.reconcile_interrupted_dispatches_matching(reservations, None)
    }

    pub(super) fn reconcile_interrupted_dispatches_matching(
        &self,
        reservations: &BTreeMap<u64, BudgetReservation>,
        only: Option<u64>,
    ) -> Result<Self> {
        let mut recovered = self.clone();
        for binding in self.dispatch_bindings.iter().filter(|binding| {
            binding.state == BudgetDispatchState::Admitted
                && only.is_none_or(|id| id == binding.reservation_id)
        }) {
            let reservation = reservations
                .get(&binding.reservation_id)
                .cloned()
                .unwrap_or(BudgetReservation {
                    id: BudgetReservationId(binding.reservation_id),
                    role: AgentRole::Worker,
                    tokens: binding.estimate_tokens,
                    cost_usd: None,
                });
            if reservation.role != AgentRole::Worker
                || reservation.tokens != binding.estimate_tokens
                || recovered
                    .charges
                    .iter()
                    .any(|charge| charge.reservation_id == binding.reservation_id)
            {
                return Err(BudgetError::InconsistentState);
            }
            recovered.recover_interrupted_reservation(
                &reservation,
                usize::try_from(binding.grant_tokens).map_err(|_| BudgetError::TokenOverflow)?,
                Some(&binding.invocation.runtime),
            )?;
        }
        recovered.finish_interrupted_recovery()?;
        Ok(recovered)
    }

    /// Accounting-only depth recovery. These reservations never authorize a
    /// provider replay and may overlap the existing Codex Worker receipts.
    pub(super) fn reconcile_interrupted_depth_dispatches(
        &self,
        reservations: &[(BudgetReservation, usize, String)],
    ) -> Result<Self> {
        let mut recovered = self.clone();
        for (reservation, held, runtime) in reservations {
            if !recovered
                .depth_budget
                .as_ref()
                .is_some_and(|depth| depth.reservations.contains_key(&reservation.id.get()))
            {
                return Err(BudgetError::InconsistentState);
            }
            if recovered
                .charges
                .iter()
                .any(|charge| charge.reservation_id == reservation.id.get())
                || recovered.dispatch_bindings.iter().any(|binding| {
                    binding.reservation_id == reservation.id.get()
                        && binding.state == BudgetDispatchState::NotStarted
                })
            {
                continue;
            }
            recovered.recover_interrupted_reservation(reservation, *held, Some(runtime))?;
        }
        if recovered == *self {
            return Ok(recovered);
        }
        recovered.finish_interrupted_recovery()?;
        Ok(recovered)
    }

    fn recover_interrupted_reservation(
        &mut self,
        reservation: &BudgetReservation,
        held: usize,
        runtime: Option<&str>,
    ) -> Result<()> {
        if held < reservation.tokens {
            return Err(BudgetError::InconsistentState);
        }
        let charge = reconciliation_charge(reservation, &UsageMeasurement::Missing)?;
        self.reserved.tokens = self
            .reserved
            .tokens
            .checked_sub(held)
            .ok_or(BudgetError::InconsistentState)?;
        self.active_reservations = self
            .active_reservations
            .checked_sub(1)
            .ok_or(BudgetError::InconsistentState)?;
        self.consumed.tokens = self
            .consumed
            .tokens
            .checked_add(charge.tokens)
            .ok_or(BudgetError::TokenOverflow)?;
        self.consumed.cost_usd = None;
        self.reserved.cost_usd = remaining_reserved_cost(
            self.reserved.cost_usd,
            reservation.cost_usd,
            self.active_reservations,
        )?;
        let role = self
            .roles
            .iter_mut()
            .find(|role| role.role == reservation.role)
            .ok_or(BudgetError::InconsistentState)?;
        role.reserved.tokens = role
            .reserved
            .tokens
            .checked_sub(held)
            .ok_or(BudgetError::InconsistentState)?;
        role.active_reservations = role
            .active_reservations
            .checked_sub(1)
            .ok_or(BudgetError::InconsistentState)?;
        role.consumed.tokens = role
            .consumed
            .tokens
            .checked_add(charge.tokens)
            .ok_or(BudgetError::TokenOverflow)?;
        role.consumed.cost_usd = None;
        role.reserved.cost_usd = remaining_reserved_cost(
            role.reserved.cost_usd,
            reservation.cost_usd,
            role.active_reservations,
        )?;
        role.usage_complete = false;
        self.charges.push(BudgetChargeReport {
            reservation_id: reservation.id.get(),
            role: reservation.role,
            tokens: charge.tokens,
            cost_usd: None,
            usage_complete: false,
            pricing: ChargePricing {
                basis: if reservation.cost_usd.is_some() {
                    ChargePricingBasis::ConservativeReservation
                } else {
                    ChargePricingBasis::Unpriced
                },
                contract: self.pricing_contract.clone(),
                runtime: runtime.map(str::to_owned),
                model: None,
            },
        });
        if let Some(binding) = self
            .dispatch_bindings
            .iter_mut()
            .find(|binding| binding.reservation_id == reservation.id.get())
        {
            binding.state = BudgetDispatchState::Settled;
            binding.charged_tokens = Some(charge.tokens);
            binding.usage_complete = Some(false);
        }
        self.usage_complete = false;
        self.cost_complete = false;
        self.new_dispatch_allowed = false;
        self.action = BudgetAction::OwnerEscalation;
        if !self.reasons.contains(&BudgetReason::MissingProviderUsage) {
            self.reasons.push(BudgetReason::MissingProviderUsage);
        }
        Ok(())
    }

    fn finish_interrupted_recovery(&mut self) -> Result<()> {
        let recovered = self;
        recovered.committed.tokens = recovered
            .consumed
            .tokens
            .checked_add(recovered.reserved.tokens)
            .ok_or(BudgetError::TokenOverflow)?;
        if !recovered.cost_complete {
            recovered.committed.cost_usd = None;
            recovered.remaining.soft_cost_usd = None;
            recovered.remaining.hard_cost_usd = None;
        }
        recovered.remaining.soft_tokens = recovered
            .limits
            .soft_tokens
            .map(|limit| limit.saturating_sub(recovered.committed.tokens));
        recovered.remaining.hard_tokens = recovered
            .limits
            .hard_tokens
            .map(|limit| limit.saturating_sub(recovered.committed.tokens));
        recovered.reasons.retain(|reason| {
            !matches!(
                reason,
                BudgetReason::SoftTokenCeilingReached | BudgetReason::HardTokenCeilingReached
            )
        });
        if recovered
            .limits
            .soft_tokens
            .is_some_and(|limit| recovered.committed.tokens >= limit)
        {
            recovered
                .reasons
                .push(BudgetReason::SoftTokenCeilingReached);
        }
        if recovered
            .limits
            .hard_tokens
            .is_some_and(|limit| recovered.committed.tokens >= limit)
        {
            recovered
                .reasons
                .push(BudgetReason::HardTokenCeilingReached);
        }
        recovered.reasons.sort();
        Ok(())
    }
}

fn remaining_reserved_cost(
    total: Option<f64>,
    released: Option<f64>,
    active: usize,
) -> Result<Option<f64>> {
    if active == 0 {
        return Ok(Some(0.0));
    }
    match (total, released) {
        (Some(total), Some(released)) if total >= released => Ok(Some(total - released)),
        (Some(_), Some(_)) => Err(BudgetError::InconsistentState),
        _ => Ok(None),
    }
}

/// Non-secret account selection frozen for the admitted invocation. Local auth
/// explicitly carries no authenticated account/principal claim.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BudgetAccountIdentity {
    Selected {
        authority_id: String,
        provider_id: String,
        account_id: String,
        account_incarnation: String,
        selection_revision: u64,
    },
    LocalAuth,
    Unspecified,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetDispatchInvocation {
    pub run_id: String,
    pub assignment_id: String,
    pub parent_id: Option<String>,
    pub attempt: usize,
    pub runtime: String,
    pub account: BudgetAccountIdentity,
    pub command_sha256: String,
}

/// Authenticated by the run checkpoint before release; settlement never replaces
/// the admission identity. Thread/turn IDs are allocated by the provider later.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetDispatchBinding {
    pub version: u32,
    pub reservation_id: u64,
    pub grant_id: String,
    pub grant_tokens: u64,
    pub estimate_tokens: usize,
    pub invocation: BudgetDispatchInvocation,
    pub consumed_before: usize,
    pub reserved_at_admission: usize,
    pub active_at_admission: usize,
    pub hard_tokens: usize,
    pub state: BudgetDispatchState,
    pub thread_id: Option<String>,
    pub turn_id: Option<String>,
    pub invocation_verified: bool,
    pub charged_tokens: Option<usize>,
    pub usage_complete: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetDispatchState {
    Admitted,
    Settled,
    NotStarted,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetChargeReport {
    pub reservation_id: u64,
    pub role: AgentRole,
    pub tokens: usize,
    pub cost_usd: Option<f64>,
    pub usage_complete: bool,
    pub pricing: ChargePricing,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "reason", rename_all = "snake_case")]
pub(super) enum BudgetAdmissionRefusal {
    NewDispatchStopped,
    MissingCostEstimate,
    HardTokenCeiling {
        limit: usize,
        committed: usize,
        requested: usize,
    },
    DepthTokenCeiling {
        limit: usize,
        committed: usize,
        requested: usize,
    },
    HardCostCeiling {
        limit_usd: f64,
        committed_usd: f64,
        requested_usd: f64,
    },
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "status", rename_all = "snake_case")]
pub(super) enum BudgetAdmission {
    Admitted {
        reservation: BudgetReservation,
        report: RunBudgetReport,
    },
    Refused {
        refusal: BudgetAdmissionRefusal,
        report: RunBudgetReport,
    },
}

#[cfg(test)]
impl BudgetAdmission {
    pub(super) fn reservation(&self) -> Option<&BudgetReservation> {
        match self {
            Self::Admitted { reservation, .. } => Some(reservation),
            Self::Refused { .. } => None,
        }
    }

    pub(super) fn report(&self) -> &RunBudgetReport {
        match self {
            Self::Admitted { report, .. } | Self::Refused { report, .. } => report,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, tag = "reliability", rename_all = "snake_case")]
pub(super) enum UsageMeasurement {
    Reliable {
        tokens: usize,
        /// `None` records that provider usage was available but pricing was not.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
    },
    Estimated {
        tokens: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cost_usd: Option<f64>,
    },
    /// A held transient rejection settles exact exported counters when available.
    /// Otherwise the reservation is only an accounting floor and uncertainty
    /// blocks further dispatch under token or cost ceilings. USD stays unknown.
    ProviderCapacityRejected {
        reported_tokens: Option<usize>,
    },
    Missing,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BudgetReconciliation {
    pub(super) reservation: BudgetReservation,
    /// Conservative charge applied to enforcement. Cost remains hidden when it is not trustworthy.
    pub(super) charged: BudgetAmount,
    pub(super) report: RunBudgetReport,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BudgetRelease {
    pub(super) reservation: BudgetReservation,
    pub(super) report: RunBudgetReport,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub(super) enum BudgetError {
    #[error("{name} ceiling must be greater than zero")]
    ZeroLimit { name: &'static str },
    #[error("{name} ceiling must be finite and greater than zero")]
    InvalidCostLimit { name: &'static str },
    #[error("soft {resource} ceiling cannot exceed its hard ceiling")]
    InvalidLimitOrder { resource: &'static str },
    #[error("a budget reservation must reserve at least one token")]
    EmptyReservation,
    #[error("budget reservation cost must be finite and non-negative")]
    InvalidReservationCost,
    #[error("provider usage cost must be finite and non-negative")]
    InvalidUsageCost,
    #[error("budget reservation id space is exhausted")]
    ReservationIdExhausted,
    #[error("budget reservation is not active: {0}")]
    UnknownReservation(u64),
    #[error("token accounting overflowed")]
    TokenOverflow,
    #[error("cost accounting overflowed")]
    CostOverflow,
    #[error("budget ledger state is inconsistent")]
    InconsistentState,
    #[error("live-grant budget admission wait expired")]
    AdmissionWaitExpired,
    #[error("live-grant budget admission was cancelled")]
    AdmissionCancelled,
    #[error("budget ledger lock is poisoned")]
    Poisoned,
    #[error("workspace rolling budget ledger is unavailable or corrupt: {0}")]
    RollingLedgerUnavailable(String),
    #[error("operator quota config is invalid: {0}")]
    QuotaConfigInvalid(String),
    #[error("operator quota pool is unavailable for runtime '{0}'")]
    QuotaPoolUnavailable(String),
    #[error(
        "operator quota config has several pools for runtime '{0}'; the launch account is ambiguous"
    )]
    QuotaPoolAmbiguous(String),
    #[error("failed to create a unique run-budget ledger session: {0}")]
    SessionIdentityUnavailable(String),
    #[error("shared-account quota configuration or authority is unavailable: {0}")]
    SharedAccountUnavailable(crate::peer_quota::PeerQuotaError),
}

pub(super) type Result<T> = std::result::Result<T, BudgetError>;

#[derive(Debug, Clone)]
pub(super) struct RunBudgetLedger {
    pub(crate) shared_account: crate::supervise::account_quota::SharedAccountDispatch,
    pub(super) operator_pricing: Option<crate::supervise::operator_pricing::RunPricing>,
    limits: RunBudgetLimits,
    max_duration_seconds: Option<u64>,
    sources: Option<RunBudgetSources>,
    prior_elapsed_seconds: u64,
    started_at: Instant,
    session_id: String,
    inner: Arc<Mutex<LedgerState>>,
    changed: Arc<std::sync::Condvar>,
    rolling: Option<Arc<Mutex<AttachedRollingBudget>>>,
}

/// Parent-owned stop signal for an active dispatch.
#[derive(Debug, Clone)]
pub(crate) struct LiveBudgetStopHandle {
    ledger: RunBudgetLedger,
    reservation: BudgetReservationId,
}

impl PartialEq for LiveBudgetStopHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.ledger.inner, &other.ledger.inner)
            && self.reservation == other.reservation
    }
}
impl Eq for LiveBudgetStopHandle {}

impl LiveBudgetStopHandle {
    pub(crate) fn stopped(&self) -> bool {
        self.ledger.reservation_stopped(self.reservation)
    }

    pub(crate) fn record_observed(&self, observed_tokens: u64) {
        if let Ok(mut state) = self.ledger.lock_state() {
            if !state.active.contains_key(&self.reservation) {
                return;
            }
            let previous = state.record_live_observed(self.reservation, observed_tokens);
            self.ledger.persist_live_observation(
                &mut state,
                self.reservation,
                previous,
                LiveObservationScope::Pointwise,
            );
        }
    }
}

/// Parent-owned live grant. It cannot be supplied by a plan or child artifact.
#[derive(Debug, Clone)]
pub(crate) struct LiveTokenGrant {
    ledger: RunBudgetLedger,
    reservation: BudgetReservationId,
    tokens: u64,
}

impl PartialEq for LiveTokenGrant {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.ledger.inner, &other.ledger.inner)
            && self.reservation == other.reservation
            && self.tokens == other.tokens
    }
}
impl Eq for LiveTokenGrant {}

impl LiveTokenGrant {
    pub(crate) fn tokens(&self) -> u64 {
        self.tokens
    }
    pub(crate) fn id(&self) -> String {
        format!(
            "{}/grant/{}",
            self.ledger.session_id,
            self.reservation.get()
        )
    }

    pub(crate) fn stopped(&self) -> bool {
        self.ledger.reservation_stopped(self.reservation)
    }

    pub(crate) fn locally_exhausted(&self) -> bool {
        self.ledger.lock_state().is_ok_and(|state| {
            !state.force_stop && state.exhausted_grants.contains(&self.reservation)
        })
    }

    pub(crate) fn stop_handle(&self) -> LiveBudgetStopHandle {
        LiveBudgetStopHandle {
            ledger: self.ledger.clone(),
            reservation: self.reservation,
        }
    }

    pub(crate) fn record_observed(&self, observed_tokens: u64) {
        self.stop_handle().record_observed(observed_tokens);
    }

    #[cfg(test)]
    pub(crate) fn exhaust(&self) {
        self.mark_exhausted(None);
    }

    pub(crate) fn exhaust_with_observed(&self, observed_tokens: u64) {
        self.mark_exhausted(Some(observed_tokens));
    }

    fn mark_exhausted(&self, observed_tokens: Option<u64>) {
        if let Ok(mut state) = self.ledger.lock_state() {
            if !state.active.contains_key(&self.reservation) {
                return;
            }
            let (observation, simulated_tokens) = if let Some(tokens) = observed_tokens {
                let previous = state.record_live_observed(self.reservation, tokens);
                let first_exhaustion = state.observed_exhausted_grants.insert(self.reservation);
                (Some((previous, first_exhaustion)), 0)
            } else {
                // Test-only exhaustion simulates reaching the grant for the stop decision.
                let observed = state
                    .live_observed_tokens
                    .get(&self.reservation)
                    .copied()
                    .unwrap_or(0);
                let simulated = state
                    .held_tokens(&self.reservation)
                    .saturating_sub(observed);
                (None, simulated)
            };
            let projected_consumed = state
                .projected_consumed_tokens()
                .saturating_add(simulated_tokens);
            let hard_ceiling_reached = self
                .ledger
                .limits
                .hard_tokens
                .is_some_and(|hard| projected_consumed >= hard);
            let can_stop_locally = state.can_stop_grant_locally(
                self.ledger.limits,
                self.reservation,
                simulated_tokens,
            );
            if let Some((previous, first_exhaustion)) = observation {
                let scope = if !can_stop_locally {
                    LiveObservationScope::RunExhaustion
                } else if first_exhaustion {
                    LiveObservationScope::LocalExhaustion
                } else {
                    LiveObservationScope::Pointwise
                };
                self.ledger
                    .persist_live_observation(&mut state, self.reservation, previous, scope);
                if !state.active.contains_key(&self.reservation) {
                    return;
                }
            }
            let reason = if can_stop_locally {
                state.exhausted_grants.insert(self.reservation);
                BudgetReason::LiveTokenGrantExhausted
            } else {
                state.force_stop = true;
                if hard_ceiling_reached || !state.live_limits.contains_key(&self.reservation) {
                    BudgetReason::HardTokenCeilingReached
                } else {
                    BudgetReason::LiveTokenGrantExhausted
                }
            };
            state.persistent_reasons.insert(reason);
            self.ledger.changed.notify_all();
        }
    }
}

#[derive(Clone, Copy)]
enum LiveObservationScope {
    Pointwise,
    LocalExhaustion,
    RunExhaustion,
}

#[derive(Debug)]
struct AttachedRollingBudget {
    ledger: WorkspaceBudgetLedger,
    uncertain_stop_floor: Option<(BudgetReservationId, usize)>,
    uncertain_settlements: BTreeMap<BudgetReservationId, UncertainRollingSettlement>,
    quota: Option<RollingBudgetQuota>,
    repo: PathBuf,
    run_id: String,
    /// Configured pools per runtime. A runtime with more than one pool (two
    /// accounts) is ambiguous and never resolved by guessing.
    quota_pools: BTreeMap<String, Vec<PoolKey>>,
    /// Operator quota config the pools came from (capacity for ceilings).
    quota_config: Option<QuotaConfig>,
    /// Registered account incarnation of every pool, frozen at attachment.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    frozen_bindings: crate::account_usage_sink::FrozenPoolBindings,
    /// Application data directory of the durable usage and limits documents;
    /// `None` resolves the platform default. Only tests point it elsewhere.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    usage_data_dir: Option<PathBuf>,
}

impl AttachedRollingBudget {
    /// The single pool configured for `runtime`; zero or several fail closed.
    fn pool_for_runtime(&self, runtime: &str) -> Result<PoolKey> {
        match self.quota_pools.get(runtime).map(Vec::as_slice) {
            Some([pool]) => Ok(pool.clone()),
            Some([]) | None => Err(BudgetError::QuotaPoolUnavailable(runtime.to_string())),
            Some(_) => Err(BudgetError::QuotaPoolAmbiguous(runtime.to_string())),
        }
    }

    /// The pool an admitted dispatch settles into when no pool was frozen in
    /// memory (a restored run, or a dispatch that never reached admission). The
    /// pool durably bound to the reservation wins, and only while its account
    /// incarnation is still the frozen one. Otherwise the runtime's unique pool
    /// applies, unless it is bound to a registered account: its launch account was
    /// never verified, so the settlement fails closed.
    fn pool_for_unfrozen_dispatch(
        &self,
        runtime: &str,
        durable_reservation_id: &str,
    ) -> Result<PoolKey> {
        if let Some((pool, incarnation)) =
            self.ledger.pending_reservation_pool(durable_reservation_id)
        {
            if self.frozen_incarnation(&pool) != incarnation {
                return Err(BudgetError::QuotaConfigInvalid(format!(
                    "the account bound to the quota pool of runtime '{runtime}' changed since \
                     this dispatch was admitted"
                )));
            }
            return Ok(pool);
        }
        let pool = self.pool_for_runtime(runtime)?;
        if self.frozen_incarnation(&pool).is_some() {
            return Err(BudgetError::QuotaConfigInvalid(format!(
                "the quota pool configured for runtime '{runtime}' is bound to a registered \
                 account but this dispatch never verified the account it launches under"
            )));
        }
        Ok(pool)
    }

    /// The configured pool of `runtime` that the launch's own account is bound
    /// to. A pool frozen to a registered account must be launched under exactly
    /// that account (provider, id and incarnation); any other account, or a
    /// launch that is not bound to a registered account, fails closed instead of
    /// charging the pool of an account the dispatch does not use.
    fn pool_for_invocation(
        &self,
        runtime: &str,
        account: &BudgetAccountIdentity,
    ) -> Result<PoolKey> {
        let candidates = self
            .quota_pools
            .get(runtime)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let bound: Vec<&PoolKey> = candidates
            .iter()
            .filter(|pool| self.frozen_incarnation(pool).is_some())
            .collect();
        if bound.is_empty() {
            // No pool of this runtime is bound to a registered account: there is
            // no account to compare, so the unique configured pool applies.
            return self.pool_for_runtime(runtime);
        }
        let mismatch = || {
            BudgetError::QuotaConfigInvalid(format!(
                "the quota pool configured for runtime '{runtime}' is bound to a different \
                 account than the one this dispatch launches under"
            ))
        };
        let BudgetAccountIdentity::Selected {
            provider_id,
            account_id,
            account_incarnation,
            ..
        } = account
        else {
            return Err(mismatch());
        };
        let mut matching = bound.into_iter().filter(|pool| {
            self.frozen_binding_matches(pool, provider_id, account_id, account_incarnation)
        });
        match (matching.next(), matching.next()) {
            (Some(pool), None) => Ok(pool.clone()),
            (None, _) => Err(mismatch()),
            (Some(_), Some(_)) => Err(BudgetError::QuotaPoolAmbiguous(runtime.to_string())),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn frozen_binding_matches(
        &self,
        pool: &PoolKey,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
    ) -> bool {
        self.frozen_bindings.get(pool).is_some_and(|binding| {
            binding.provider_id == provider_id
                && binding.account_id == account_id
                && binding.account_incarnation == account_incarnation
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn frozen_binding_matches(
        &self,
        _pool: &PoolKey,
        _provider_id: &str,
        _account_id: &str,
        _account_incarnation: &str,
    ) -> bool {
        false
    }

    /// Registered account incarnation frozen for `pool` when the run attached
    /// its quota configuration; `None` when the pool binds to no registered
    /// account. Every journal entry of the pool is stamped with it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn frozen_incarnation(&self, pool: &PoolKey) -> Option<String> {
        self.frozen_bindings
            .get(pool)
            .map(|binding| binding.account_incarnation.clone())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn frozen_incarnation(&self, _pool: &PoolKey) -> Option<String> {
        None
    }

    /// Hold `tokens` against `pool`'s durable account ceiling under the usage
    /// ledger lock. A refusal or an unverifiable limit blocks the dispatch.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn hold_pool_tokens(
        &self,
        pool: &PoolKey,
        durable_id: &str,
        tokens: usize,
        now: u64,
    ) -> Result<()> {
        let Some(quota_config) = self.quota_config.as_ref() else {
            return Ok(());
        };
        let tokens = u64::try_from(tokens).unwrap_or(u64::MAX);
        let held = match &self.usage_data_dir {
            Some(data_dir) => crate::account_usage_sink::reserve_pool_tokens_in(
                data_dir,
                quota_config,
                &self.frozen_bindings,
                pool,
                &pool_hold_id(durable_id),
                tokens,
                now,
            ),
            None => crate::account_usage_sink::reserve_pool_tokens(
                quota_config,
                &self.frozen_bindings,
                pool,
                &pool_hold_id(durable_id),
                tokens,
                now,
            ),
        };
        match held {
            Ok(crate::account_usage_sink::PoolHoldOutcome::Admitted) => Ok(()),
            Ok(crate::account_usage_sink::PoolHoldOutcome::CeilingReached { .. }) => {
                Err(BudgetError::QuotaConfigInvalid(
                    "the operator account limit would be exceeded by this dispatch".to_string(),
                ))
            }
            Err(error) => Err(BudgetError::QuotaConfigInvalid(format!(
                "the operator account limit cannot be verified: {error}"
            ))),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn hold_pool_tokens(
        &self,
        _pool: &PoolKey,
        _durable_id: &str,
        _tokens: usize,
        _now: u64,
    ) -> Result<()> {
        Ok(())
    }
}

/// The parent-held identity of a settled terminal Worker dispatch that has no
/// live budget binding, for example a Vibe Worker (#1058).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct UnboundWorkerSettlement {
    pub(super) reservation_id: u64,
    pub(super) assignment_id: String,
    pub(super) parent_id: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct PlannedBudgetDispatch {
    pub(super) owner: String,
    pub(super) task_id: String,
    pub(super) role: AgentRole,
    pub(super) estimate_tokens: usize,
}

impl PlannedBudgetDispatch {
    fn is_direct_worker(&self) -> bool {
        self.role == AgentRole::Worker && self.owner == self.task_id
    }

    fn matches(&self, role: AgentRole, task_id: &str, parent: Option<&str>) -> bool {
        self.role == role
            && self.task_id == task_id
            && (role == AgentRole::ChildOrchestrator
                || (role == AgentRole::Researcher && self.owner == task_id)
                || self.is_direct_worker()
                || parent == Some(self.owner.as_str()))
    }
}

#[derive(Debug, Clone)]
struct LedgerState {
    depth_budget: Option<DepthRuntimeBudget>,
    charges: Vec<BudgetChargeReport>,
    dispatch_bindings: BTreeMap<BudgetReservationId, BudgetDispatchBinding>,
    /// The exact configured quota pool each dispatch was admitted against,
    /// frozen at admission/launch binding. Settlement charges this pool, never
    /// one re-derived from the runtime name alone. Not persisted: a resumed
    /// run falls back to the (fail-closed) unique pool of the runtime.
    dispatch_pools: BTreeMap<BudgetReservationId, PoolKey>,
    durable_dispatches: BTreeSet<BudgetReservationId>,
    unbound_worker_settlements: BTreeSet<UnboundWorkerSettlement>,
    next_reservation_id: u64,
    active: BTreeMap<BudgetReservationId, BudgetReservation>,
    planned_dispatches: Vec<PlannedBudgetDispatch>,
    active_planned_dispatches: BTreeMap<BudgetReservationId, PlannedBudgetDispatch>,
    retired_dispatch_owners: BTreeSet<String>,
    concurrent_dispatch_owners: BTreeSet<String>,
    // Keep each task's estimate and the reservation ID assigned at admission.
    // Settled IDs stay until batch end so they never count as pending again.
    concurrent_worker_batches:
        BTreeMap<String, BTreeMap<String, (usize, Option<BudgetReservationId>)>>,
    live_grants: BTreeMap<BudgetReservationId, usize>,
    live_observed_tokens: BTreeMap<BudgetReservationId, usize>,
    persisted_rolling_floors: BTreeMap<BudgetReservationId, usize>,
    stop_floor_persisted: BTreeSet<BudgetReservationId>,
    live_limits: BTreeMap<BudgetReservationId, usize>,
    partitioned_grants: BTreeSet<BudgetReservationId>,
    exhausted_grants: BTreeSet<BudgetReservationId>,
    observed_exhausted_grants: BTreeSet<BudgetReservationId>,
    consumed_tokens: usize,
    consumed_cost_usd: f64,
    reserved_tokens: usize,
    reserved_cost_usd: f64,
    unknown_reserved_costs: usize,
    usage_complete: bool,
    cost_complete: bool,
    force_stop: bool,
    persistent_reasons: BTreeSet<BudgetReason>,
    roles: BTreeMap<AgentRole, RoleState>,
}

impl LedgerState {
    fn depth_scope_committed(
        &self,
        scope: usize,
        exclude_active: Option<BudgetReservationId>,
    ) -> Result<usize> {
        let Some(depth) = &self.depth_budget else {
            return Err(BudgetError::InconsistentState);
        };
        let mut committed = 0usize;
        for charge in &self.charges {
            if depth.reservations.get(&charge.reservation_id) == Some(&scope) {
                committed = committed
                    .checked_add(charge.tokens)
                    .ok_or(BudgetError::TokenOverflow)?;
            }
        }
        for id in self.active.keys() {
            if Some(*id) != exclude_active && depth.reservations.get(&id.get()) == Some(&scope) {
                let tokens = self
                    .held_tokens(id)
                    .max(self.live_observed_tokens.get(id).copied().unwrap_or(0));
                committed = committed
                    .checked_add(tokens)
                    .ok_or(BudgetError::TokenOverflow)?;
            }
        }
        Ok(committed)
    }

    fn depth_scope_for(
        &self,
        role: AgentRole,
        identity: Option<(&str, Option<&str>)>,
    ) -> Result<Option<usize>> {
        let Some(depth) = &self.depth_budget else {
            return Ok(None);
        };
        let (task, parent) = identity.ok_or(BudgetError::InconsistentState)?;
        let mut matches = depth.scopes.iter().enumerate().filter(|(_, scope)| {
            scope.role == role
                && scope.task_ids.iter().any(|id| id == task)
                && scope
                    .parent_id
                    .as_deref()
                    .is_none_or(|expected| parent == Some(expected))
        });
        let (index, _) = matches.next().ok_or(BudgetError::InconsistentState)?;
        if matches.next().is_some() {
            return Err(BudgetError::InconsistentState);
        }
        Ok(Some(index))
    }

    fn depth_grant_limit(&self, id: BudgetReservationId) -> Result<Option<usize>> {
        let Some(depth) = &self.depth_budget else {
            return Ok(None);
        };
        let scope = *depth
            .reservations
            .get(&id.get())
            .ok_or(BudgetError::InconsistentState)?;
        let cap = depth
            .scopes
            .get(scope)
            .ok_or(BudgetError::InconsistentState)?
            .tokens;
        let other = self.depth_scope_committed(scope, Some(id))?;
        Ok(Some(cap.saturating_sub(other)))
    }

    fn can_stop_grant_locally(
        &self,
        limits: RunBudgetLimits,
        reservation: BudgetReservationId,
        simulated_tokens: usize,
    ) -> bool {
        // A capped Worker may have bound before any of its siblings reserved.
        let partitioned = self.partitioned_grants.contains(&reservation);
        let has_active_sibling = self.active.len() > 1;
        let projected_consumed = self
            .projected_consumed_tokens()
            .saturating_add(simulated_tokens);
        let observed_reserved = self
            .live_observed_tokens
            .keys()
            .filter(|&&id| id != reservation)
            .fold(self.held_tokens(&reservation), |total, id| {
                total.saturating_add(self.held_tokens(id))
            });
        let other_reserved = self.reserved_tokens.saturating_sub(observed_reserved);
        limits.hard_tokens.map_or(partitioned, |hard| {
            let remaining = hard.saturating_sub(projected_consumed);
            let has_headroom = projected_consumed.saturating_add(other_reserved) < hard;
            let has_unstarted_batch_worker = self
                .concurrent_worker_batches
                .values()
                .flat_map(BTreeMap::values)
                .any(|(_, started)| started.is_none());
            let capped_with_sibling = self.live_limits.contains_key(&reservation)
                && (has_active_sibling
                    || has_unstarted_batch_worker
                    || self
                        .planned_dispatches
                        .iter()
                        .any(|dispatch| self.protects_coordinator_headroom(dispatch)));
            remaining > 0
                && (has_active_sibling || has_headroom)
                && (partitioned || capped_with_sibling)
        })
    }

    fn record_live_observed(&mut self, id: BudgetReservationId, observed_tokens: u64) -> usize {
        let observed = usize::try_from(observed_tokens).unwrap_or(usize::MAX);
        let entry = self.live_observed_tokens.entry(id).or_insert(0);
        let previous = *entry;
        *entry = previous.max(observed);
        previous
    }

    fn rolling_floor(&self, id: BudgetReservationId) -> usize {
        self.active[&id]
            .tokens
            .max(self.persisted_rolling_floors.get(&id).copied().unwrap_or(0))
    }

    fn active_live_observed_tokens(&self) -> usize {
        self.live_observed_tokens
            .values()
            .fold(0usize, |total, &tokens| total.saturating_add(tokens))
    }

    fn projected_consumed_tokens(&self) -> usize {
        self.consumed_tokens
            .saturating_add(self.active_live_observed_tokens())
    }

    fn held_tokens(&self, id: &BudgetReservationId) -> usize {
        // A bound grant holds its full allowance, including the admission estimate.
        self.live_grants.get(id).copied().unwrap_or_else(|| {
            self.active
                .get(id)
                .map_or(0, |reservation| reservation.tokens)
        })
    }

    fn live_observed_overage(&self) -> usize {
        self.live_observed_tokens
            .iter()
            .fold(0usize, |total, (id, &observed)| {
                total.saturating_add(observed.saturating_sub(self.held_tokens(id)))
            })
    }

    fn active_committed_tokens(&self) -> Result<usize> {
        self.reserved_tokens
            .checked_add(self.live_observed_overage())
            .ok_or(BudgetError::TokenOverflow)
    }

    fn committed_tokens(&self) -> Result<usize> {
        let reserved_and_consumed = self
            .consumed_tokens
            .checked_add(self.reserved_tokens)
            .ok_or(BudgetError::TokenOverflow)?;
        Ok(reserved_and_consumed.saturating_add(self.live_observed_overage()))
    }

    fn protects_coordinator_headroom(&self, dispatch: &PlannedBudgetDispatch) -> bool {
        self.concurrent_dispatch_owners.len() > 1
            && self.concurrent_dispatch_owners.contains(&dispatch.owner)
    }
}

impl Default for LedgerState {
    fn default() -> Self {
        Self {
            depth_budget: None,
            charges: Vec::new(),
            dispatch_bindings: BTreeMap::new(),
            dispatch_pools: BTreeMap::new(),
            durable_dispatches: BTreeSet::new(),
            unbound_worker_settlements: BTreeSet::new(),
            next_reservation_id: 1,
            active: BTreeMap::new(),
            planned_dispatches: Vec::new(),
            active_planned_dispatches: BTreeMap::new(),
            retired_dispatch_owners: BTreeSet::new(),
            concurrent_dispatch_owners: BTreeSet::new(),
            concurrent_worker_batches: BTreeMap::new(),
            live_grants: BTreeMap::new(),
            live_observed_tokens: BTreeMap::new(),
            persisted_rolling_floors: BTreeMap::new(),
            stop_floor_persisted: BTreeSet::new(),
            live_limits: BTreeMap::new(),
            partitioned_grants: BTreeSet::new(),
            exhausted_grants: BTreeSet::new(),
            observed_exhausted_grants: BTreeSet::new(),
            consumed_tokens: 0,
            consumed_cost_usd: 0.0,
            reserved_tokens: 0,
            reserved_cost_usd: 0.0,
            unknown_reserved_costs: 0,
            usage_complete: true,
            cost_complete: true,
            force_stop: false,
            persistent_reasons: BTreeSet::new(),
            roles: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct RoleState {
    consumed_tokens: usize,
    consumed_cost_usd: f64,
    reserved_tokens: usize,
    reserved_cost_usd: f64,
    unknown_reserved_costs: usize,
    active_reservations: usize,
    usage_complete: bool,
    cost_complete: bool,
}

impl Default for RoleState {
    fn default() -> Self {
        Self {
            consumed_tokens: 0,
            consumed_cost_usd: 0.0,
            reserved_tokens: 0,
            reserved_cost_usd: 0.0,
            unknown_reserved_costs: 0,
            active_reservations: 0,
            usage_complete: true,
            cost_complete: true,
        }
    }
}

#[derive(Debug, Clone)]
struct ReconciliationCharge {
    tokens: usize,
    cost_usd: f64,
    usage_complete: bool,
    cost_complete: bool,
    reason: Option<BudgetReason>,
    stop_for_uncertainty: bool,
}

#[derive(Debug)]
enum UncertainRollingSettlement {
    Reconcile {
        charge: ReconciliationCharge,
        report: Box<BudgetChargeReport>,
    },
    Release,
}

impl UncertainRollingSettlement {
    fn apply(
        &self,
        state: &mut LedgerState,
        id: BudgetReservationId,
        limits: RunBudgetLimits,
    ) -> Result<()> {
        let reservation = remove_reservation(state, id)?;
        let dispatch = state.active_planned_dispatches.remove(&id);
        match self {
            Self::Reconcile { charge, report } => {
                apply_charge(state, reservation.role, charge, limits)?;
                if let Some(binding) = state.dispatch_bindings.get_mut(&id) {
                    binding.state = BudgetDispatchState::Settled;
                    binding.charged_tokens = Some(charge.tokens);
                    binding.usage_complete = Some(charge.usage_complete);
                }
                state.charges.push((**report).clone());
            }
            Self::Release => {
                if let Some(dispatch) = dispatch {
                    if !state.retired_dispatch_owners.contains(&dispatch.owner) {
                        state.planned_dispatches.push(dispatch);
                    }
                }
                if let Some((_, started)) = state
                    .concurrent_worker_batches
                    .values_mut()
                    .flat_map(BTreeMap::values_mut)
                    .find(|(_, started)| *started == Some(id))
                {
                    *started = None;
                }
                if state.durable_dispatches.contains(&id) {
                    if let Some(binding) = state.dispatch_bindings.get_mut(&id) {
                        binding.state = BudgetDispatchState::NotStarted;
                    }
                } else {
                    state.dispatch_bindings.remove(&id);
                }
            }
        }
        Ok(())
    }
}

fn rolling_binding_matches_supervisor_run(binding_run_id: &str, supervisor_run_id: &str) -> bool {
    binding_run_id == supervisor_run_id
        || supervisor_run_id
            .strip_suffix("-supervise")
            .is_some_and(|parent| parent == binding_run_id)
}

impl RunBudgetLedger {
    /// Install only from trusted in-process goal/spec lowering, before dispatch.
    pub(super) fn configure_depth_budget(&self, budget: DepthRuntimeBudget) -> Result<()> {
        let parent = usize::try_from(budget.split.parent_budget_tokens)
            .map_err(|_| BudgetError::TokenOverflow)?;
        let allocated = budget.scopes.iter().try_fold(0usize, |total, scope| {
            if scope.tokens == 0
                || scope.task_ids.is_empty()
                || scope.level == 0
                || scope.level > budget.split.depth
            {
                return Err(BudgetError::InconsistentState);
            }
            total
                .checked_add(scope.tokens)
                .ok_or(BudgetError::TokenOverflow)
        })?;
        if allocated.checked_add(
            usize::try_from(budget.split.reserve_tokens).map_err(|_| BudgetError::TokenOverflow)?,
        ) != Some(parent)
            || !budget.reservations.is_empty()
            || self.limits.hard_tokens != Some(parent)
        {
            return Err(BudgetError::InconsistentState);
        }
        let mut state = self.lock_state()?;
        if state.next_reservation_id != 1 || state.depth_budget.is_some() {
            return Err(BudgetError::InconsistentState);
        }
        state.depth_budget = Some(budget);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn new(limits: RunBudgetLimits) -> Result<Self> {
        Self::new_with_duration(limits, None)
    }

    #[cfg(test)]
    pub(super) fn new_with_duration(
        limits: RunBudgetLimits,
        max_duration_seconds: Option<u64>,
    ) -> Result<Self> {
        Self::new_composed(
            limits,
            RunBudgetLimits::default(),
            max_duration_seconds,
            None,
        )
    }

    /// Compose plan and CLI ceilings by taking the strictest bound of each
    /// resource, and retain both inputs on the ledger when the CLI set any.
    pub(super) fn new_composed(
        plan_limits: RunBudgetLimits,
        cli_limits: RunBudgetLimits,
        plan_max_duration_seconds: Option<u64>,
        cli_max_duration_seconds: Option<u64>,
    ) -> Result<Self> {
        validate_duration(plan_max_duration_seconds)?;
        validate_duration(cli_max_duration_seconds)?;
        let limits = plan_limits.strictest(cli_limits)?;
        let max_duration_seconds = match (plan_max_duration_seconds, cli_max_duration_seconds) {
            (Some(plan), Some(cli)) => Some(plan.min(cli)),
            (plan, cli) => plan.or(cli),
        };
        let sources = (cli_limits.has_any_ceiling() || cli_max_duration_seconds.is_some())
            .then_some(RunBudgetSources {
                plan: RunBudgetSource {
                    limits: plan_limits,
                    max_duration_seconds: plan_max_duration_seconds,
                },
                cli: RunBudgetSource {
                    limits: cli_limits,
                    max_duration_seconds: cli_max_duration_seconds,
                },
            });
        let mut ledger = Self {
            shared_account: crate::supervise::account_quota::capture()
                .map_err(BudgetError::SharedAccountUnavailable)?
                .unwrap_or_default(),
            operator_pricing: None,
            limits,
            max_duration_seconds,
            sources,
            prior_elapsed_seconds: 0,
            started_at: Instant::now(),
            session_id: random_identifier()
                .map_err(|error| BudgetError::SessionIdentityUnavailable(format!("{error:#}")))?,
            inner: Arc::new(Mutex::new(LedgerState::default())),
            changed: Arc::new(std::sync::Condvar::new()),
            rolling: None,
        };
        ledger.attach_rolling_budget()?;
        Ok(ledger)
    }

    /// Hydrates a [`RunBudgetLedger`] from an authenticated paused
    /// [`RunBudgetReport`] (for example when resuming a Run paused in
    /// `AwaitingHuman`), preserving all prior settled charges, live dispatch
    /// bindings, consumed totals, elapsed wall-clock seconds, and strict
    /// cumulative ceilings across waves (never loosening any paused bound).
    pub(super) fn from_paused_report(
        plan_limits: RunBudgetLimits,
        cli_limits: RunBudgetLimits,
        plan_max_duration_seconds: Option<u64>,
        cli_max_duration_seconds: Option<u64>,
        paused_report: &RunBudgetReport,
    ) -> Result<Self> {
        if !paused_report.new_dispatch_allowed
            || paused_report.active_reservations != 0
            || paused_report.reserved.tokens != 0
            || paused_report
                .reserved
                .cost_usd
                .is_some_and(|cost| cost != 0.0)
        {
            return Err(BudgetError::InconsistentState);
        }
        let baseline_limits = plan_limits.strictest(paused_report.limits)?;
        let baseline_duration = match (
            plan_max_duration_seconds,
            paused_report.max_duration_seconds,
        ) {
            (Some(plan), Some(paused)) => Some(plan.min(paused)),
            (plan, paused) => plan.or(paused),
        };
        let mut ledger = Self::new_composed(
            baseline_limits,
            cli_limits,
            baseline_duration,
            cli_max_duration_seconds,
        )?;
        // Enforce strictest-wins monotonicity against the paused report's bounds.
        if ledger.limits.strictest(paused_report.limits)? != ledger.limits {
            return Err(BudgetError::InconsistentState);
        }
        if let Some(paused_dur) = paused_report.max_duration_seconds {
            if ledger
                .max_duration_seconds
                .is_none_or(|effective| effective > paused_dur)
            {
                return Err(BudgetError::InconsistentState);
            }
        }
        if cli_limits.has_any_ceiling() || cli_max_duration_seconds.is_some() {
            let plan_source = paused_report
                .sources
                .as_ref()
                .map(|src| src.plan.clone())
                .unwrap_or(RunBudgetSource {
                    limits: baseline_limits,
                    max_duration_seconds: baseline_duration,
                });
            let merged_cli_limits = match paused_report.sources.as_ref() {
                Some(src) => src.cli.limits.strictest(cli_limits)?,
                None => cli_limits,
            };
            let merged_cli_duration = match (
                paused_report
                    .sources
                    .as_ref()
                    .and_then(|src| src.cli.max_duration_seconds),
                cli_max_duration_seconds,
            ) {
                (Some(prev), Some(next)) => Some(prev.min(next)),
                (prev, next) => prev.or(next),
            };
            ledger.sources = Some(RunBudgetSources {
                plan: plan_source,
                cli: RunBudgetSource {
                    limits: merged_cli_limits,
                    max_duration_seconds: merged_cli_duration,
                },
            });
        } else if paused_report.sources.is_some() {
            ledger.sources = paused_report.sources.clone();
        }
        ledger.prior_elapsed_seconds = paused_report.elapsed_seconds;
        {
            let mut state = ledger.lock_state()?;
            let mut max_id = 0u64;
            for binding in &paused_report.dispatch_bindings {
                if binding.state == BudgetDispatchState::Admitted || binding.reservation_id == 0 {
                    return Err(BudgetError::InconsistentState);
                }
                let id = BudgetReservationId(binding.reservation_id);
                max_id = max_id.max(binding.reservation_id);
                state.dispatch_bindings.insert(id, binding.clone());
                state.durable_dispatches.insert(id);
            }
            for charge in &paused_report.charges {
                max_id = max_id.max(charge.reservation_id);
            }
            state.charges = paused_report.charges.clone();
            state.depth_budget = paused_report.depth_budget.clone();
            if let Some(depth) = &state.depth_budget {
                max_id = max_id.max(depth.reservations.keys().next_back().copied().unwrap_or(0));
                if depth
                    .reservations
                    .values()
                    .any(|index| *index >= depth.scopes.len())
                    || state
                        .charges
                        .iter()
                        .any(|charge| !depth.reservations.contains_key(&charge.reservation_id))
                {
                    return Err(BudgetError::InconsistentState);
                }
            }
            state.next_reservation_id = max_id.checked_add(1).ok_or(BudgetError::TokenOverflow)?;
            state.consumed_tokens = paused_report.consumed.tokens;
            state.consumed_cost_usd = paused_report.consumed.cost_usd.unwrap_or(0.0);
            state.usage_complete = paused_report.usage_complete;
            state.cost_complete = paused_report.cost_complete;
            for role_report in &paused_report.roles {
                if role_report.active_reservations != 0 || role_report.reserved.tokens != 0 {
                    return Err(BudgetError::InconsistentState);
                }
                state.roles.insert(
                    role_report.role,
                    RoleState {
                        consumed_tokens: role_report.consumed.tokens,
                        consumed_cost_usd: role_report.consumed.cost_usd.unwrap_or(0.0),
                        reserved_tokens: 0,
                        reserved_cost_usd: 0.0,
                        unknown_reserved_costs: 0,
                        active_reservations: 0,
                        usage_complete: role_report.usage_complete,
                        cost_complete: role_report.consumed.cost_usd.is_some(),
                    },
                );
            }
        }
        Ok(ledger)
    }

    fn attach_rolling_budget(&mut self) -> Result<()> {
        let Some(binding) = current_rolling_binding() else {
            return Ok(());
        };
        let ledger =
            WorkspaceBudgetLedger::open_or_create(&binding.repo).map_err(rolling_ledger_error)?;
        let attached = AttachedRollingBudget {
            ledger,
            uncertain_stop_floor: None,
            uncertain_settlements: BTreeMap::new(),
            quota: Some(binding.quota),
            repo: binding.repo,
            run_id: binding.run_id,
            quota_pools: BTreeMap::new(),
            quota_config: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            frozen_bindings: BTreeMap::new(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            usage_data_dir: None,
        };
        let now = unix_now().map_err(rolling_ledger_error)?;
        {
            let mut state = self.lock_state()?;
            let reasons = attached.active_stop_reasons(now, &state, &self.session_id)?;
            if !reasons.is_empty() {
                state.force_stop = true;
                state.persistent_reasons.extend(reasons);
            }
        }
        self.rolling = Some(Arc::new(Mutex::new(attached)));
        Ok(())
    }

    /// Attach the validated operator quota config to this run ledger before
    /// scheduler threads begin. The runtime map is immutable after attachment.
    pub(super) fn attach_quota_config(
        &mut self,
        repo: &Path,
        run_id: &str,
        config: &QuotaConfig,
    ) -> Result<()> {
        config
            .validate()
            .map_err(|error| BudgetError::QuotaConfigInvalid(error.to_string()))?;
        if run_id.is_empty() {
            return Err(BudgetError::QuotaConfigInvalid(
                "workspace quota run id cannot be empty".to_string(),
            ));
        }
        let mut quota_pools = BTreeMap::<String, Vec<PoolKey>>::new();
        for pool in &config.pools {
            quota_pools
                .entry(pool.runtime.as_str().to_string())
                .or_default()
                .push(pool.key());
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let frozen_bindings = crate::account_usage_sink::freeze_pool_bindings(config);
        if let Some(rolling) = &self.rolling {
            if Arc::strong_count(rolling) != 1 {
                return Err(BudgetError::QuotaConfigInvalid(
                    "operator quota config must be attached before the run ledger is shared"
                        .to_string(),
                ));
            }
            let mut attached = rolling.lock().map_err(|_| BudgetError::Poisoned)?;
            if attached.repo != repo
                || !rolling_binding_matches_supervisor_run(&attached.run_id, run_id)
            {
                return Err(BudgetError::QuotaConfigInvalid(
                    "operator quota config repository/run binding does not match the rolling budget ledger"
                        .to_string(),
                ));
            }
            attached.quota_pools = quota_pools;
            attached.quota_config = Some(config.clone());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                attached.frozen_bindings = frozen_bindings;
            }
            return Ok(());
        }

        let ledger = WorkspaceBudgetLedger::open_or_create(repo).map_err(rolling_ledger_error)?;
        self.rolling = Some(Arc::new(Mutex::new(AttachedRollingBudget {
            ledger,
            uncertain_stop_floor: None,
            uncertain_settlements: BTreeMap::new(),
            quota: None,
            repo: repo.to_path_buf(),
            run_id: run_id.to_string(),
            quota_pools,
            quota_config: Some(config.clone()),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            frozen_bindings,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            usage_data_dir: None,
        })));
        Ok(())
    }

    pub(super) fn effective_limits(&self) -> RunBudgetLimits {
        self.limits
    }

    pub(super) fn has_depth_budget(&self) -> Result<bool> {
        Ok(self.lock_state()?.depth_budget.is_some())
    }

    pub(super) fn require_depth_grant(&self, id: BudgetReservationId) -> Result<()> {
        let state = self.lock_state()?;
        if state.depth_budget.is_some() && !state.live_grants.contains_key(&id) {
            return Err(BudgetError::InconsistentState);
        }
        Ok(())
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn has_no_quota_state(&self) -> bool {
        self.lock_rolling().is_ok_and(|rolling| {
            rolling
                .is_none_or(|attached| attached.quota.is_none() && attached.quota_pools.is_empty())
        }) && self.shared_account.has_no_account_state()
    }

    #[cfg(test)]
    fn new_with_elapsed(
        limits: RunBudgetLimits,
        max_duration_seconds: Option<u64>,
        elapsed: Duration,
    ) -> Result<Self> {
        let mut ledger = Self::new_with_duration(limits, max_duration_seconds)?;
        ledger.started_at = Instant::now() - elapsed;
        Ok(ledger)
    }

    /// Snapshot used only by authenticated depth checkpoint accounting.
    pub(super) fn depth_checkpoint_reservation(
        &self,
        id: BudgetReservationId,
    ) -> Result<Option<(BudgetReservation, usize)>> {
        let state = self.lock_state()?;
        if state.depth_budget.is_none() {
            return Ok(None);
        }
        let reservation = state
            .active
            .get(&id)
            .ok_or(BudgetError::UnknownReservation(id.get()))?;
        Ok(Some((reservation.clone(), state.held_tokens(&id))))
    }

    /// Immediate admission seam for deterministic ledger tests.
    #[cfg(test)]
    pub(super) fn reserve(&self, request: BudgetReservationRequest) -> Result<BudgetAdmission> {
        validate_reservation_request(&request)?;
        let mut state = self.lock_state()?;
        self.reserve_locked(&mut state, request, None)
    }

    pub(super) fn configure_planned_dispatches(
        &self,
        mut dispatches: Vec<PlannedBudgetDispatch>,
    ) -> Result<()> {
        let mut state = self.lock_state()?;
        if self.limits.hard_tokens.is_none()
            || state.next_reservation_id != 1
            || !state.planned_dispatches.is_empty()
            || dispatches
                .iter()
                .any(|dispatch| dispatch.estimate_tokens == 0)
        {
            return Err(BudgetError::InconsistentState);
        }
        dispatches.retain(|dispatch| !state.retired_dispatch_owners.contains(&dispatch.owner));
        state.planned_dispatches = dispatches;
        Ok(())
    }

    pub(super) fn append_planned_dispatches(
        &self,
        mut dispatches: Vec<PlannedBudgetDispatch>,
    ) -> Result<()> {
        let mut state = self.lock_state()?;
        if self.limits.hard_tokens.is_none()
            || dispatches
                .iter()
                .any(|dispatch| dispatch.estimate_tokens == 0)
        {
            return Err(BudgetError::InconsistentState);
        }
        dispatches.retain(|dispatch| !state.retired_dispatch_owners.contains(&dispatch.owner));
        state.planned_dispatches.extend(dispatches);
        Ok(())
    }

    pub(super) fn has_planned_dispatches(&self) -> Result<bool> {
        let state = self.lock_state()?;
        Ok(!state.planned_dispatches.is_empty()
            || !state.active_planned_dispatches.is_empty()
            || !state.concurrent_dispatch_owners.is_empty())
    }

    pub(super) fn protect_concurrent_dispatch_owners(
        &self,
        owners: impl Iterator<Item = String>,
    ) -> Result<()> {
        let mut state = self.lock_state()?;
        state.concurrent_dispatch_owners = owners
            .filter(|owner| !state.retired_dispatch_owners.contains(owner))
            .collect();
        Ok(())
    }

    pub(super) fn retire_planned_dispatch_owner(&self, owner: &str) -> Result<()> {
        let mut state = self.lock_state()?;
        state.retired_dispatch_owners.insert(owner.to_owned());
        state
            .planned_dispatches
            .retain(|dispatch| dispatch.owner != owner);
        state.concurrent_dispatch_owners.remove(owner);
        state.concurrent_worker_batches.remove(owner);
        Ok(())
    }

    pub(super) fn set_concurrent_worker_batch<'a>(
        &self,
        owner: &str,
        workers: impl Iterator<Item = (&'a str, usize)>,
    ) -> Result<()> {
        let mut state = self.lock_state()?;
        if state.retired_dispatch_owners.contains(owner) {
            return Ok(());
        }
        let workers = workers
            .map(|(task, estimate_tokens)| (task.to_owned(), (estimate_tokens, None)))
            .collect::<BTreeMap<_, _>>();
        if workers.is_empty() {
            state.concurrent_worker_batches.remove(owner);
        } else {
            state
                .concurrent_worker_batches
                .insert(owner.to_owned(), workers);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn has_concurrent_worker_batches(&self) -> Result<bool> {
        Ok(!self.lock_state()?.concurrent_worker_batches.is_empty())
    }

    /// Only live execution grants justify waiting. Original estimates, cost ceilings,
    /// uncertainty and a latched breach still refuse immediately. The condition and
    /// reservation share one lock, so a competing grant cannot turn a retry into a
    /// false permanent refusal. Cancellation interrupts grant waits; immediate
    /// accounting admission/refusal remains available when finalizing completed
    /// work. Process launch retains its independent cancellation gate.
    pub(super) fn reserve_waiting_for_live_grants(
        &self,
        request: BudgetReservationRequest,
        timeout: Duration,
        cancelled: impl FnMut() -> bool,
    ) -> Result<BudgetAdmission> {
        self.reserve_dispatch_waiting_for_live_grants(request, None, timeout, cancelled)
    }

    pub(super) fn reserve_dispatch_waiting_for_live_grants(
        &self,
        request: BudgetReservationRequest,
        identity: Option<(&str, Option<&str>)>,
        timeout: Duration,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<BudgetAdmission> {
        validate_reservation_request(&request)?;
        let started = Instant::now();
        let mut state = self.lock_state()?;
        if !self.request_waits_for_live_grants(&state, &request)? {
            return self.reserve_locked(&mut state, request, identity);
        }
        drop(state);
        loop {
            // Once waiting starts, cancellation wins even if a concurrent
            // settlement makes capacity available before this wakeup. A stop
            // predicate can itself consult this ledger.
            if cancelled() {
                return Err(BudgetError::AdmissionCancelled);
            }
            let mut state = self.lock_state()?;
            if !self.request_waits_for_live_grants(&state, &request)? {
                return self.reserve_locked(&mut state, request, identity);
            }
            let remaining = timeout
                .checked_sub(started.elapsed())
                .filter(|remaining| !remaining.is_zero())
                .ok_or(BudgetError::AdmissionWaitExpired)?;
            drop(
                self.changed
                    .wait_timeout(state, remaining.min(Duration::from_millis(50)))
                    .map_err(|_| BudgetError::Poisoned)?,
            );
        }
    }

    fn request_waits_for_live_grants(
        &self,
        state: &LedgerState,
        request: &BudgetReservationRequest,
    ) -> Result<bool> {
        let fits = |state: &LedgerState| -> Result<bool> {
            let report = self.report_for_state(state)?;
            let projected = state
                .committed_tokens()?
                .checked_add(request.tokens)
                .ok_or(BudgetError::TokenOverflow)?;
            let cost_fits = match (self.limits.hard_cost_usd, request.cost_usd) {
                (Some(limit), Some(cost)) => !cost_exceeds(
                    checked_cost_add(
                        checked_cost_add(state.consumed_cost_usd, state.reserved_cost_usd)?,
                        cost,
                    )?,
                    limit,
                ),
                (Some(_), None) => false,
                (None, _) => true,
            };
            Ok(report.new_dispatch_allowed
                && self
                    .limits
                    .hard_tokens
                    .is_none_or(|limit| projected <= limit)
                && cost_fits)
        };
        if state.force_stop
            || state.live_grants.is_empty()
            || (request.cost_usd.is_none() && self.limits.has_cost_ceiling())
            || fits(state)?
        {
            return Ok(false);
        }
        fits(&self.without_live_grant_extras(state)?)
    }

    fn reserve_locked(
        &self,
        state: &mut LedgerState,
        request: BudgetReservationRequest,
        identity: Option<(&str, Option<&str>)>,
    ) -> Result<BudgetAdmission> {
        self.recover_rolling_budget(state)?;
        let current_report = self.report_for_state(state)?;
        if !current_report.new_dispatch_allowed {
            return Ok(BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                report: current_report,
            });
        }
        // Depth scopes are disjoint node allocations. Admission and grant binding
        // share this lock, so a sibling that starts later cannot lose its share.
        let depth_scope = state.depth_scope_for(request.role, identity)?;
        if let Some(scope) = depth_scope {
            let limit = state
                .depth_budget
                .as_ref()
                .and_then(|depth| depth.scopes.get(scope))
                .ok_or(BudgetError::InconsistentState)?
                .tokens;
            let committed = state.depth_scope_committed(scope, None)?;
            if committed
                .checked_add(request.tokens)
                .ok_or(BudgetError::TokenOverflow)?
                > limit
            {
                return Ok(BudgetAdmission::Refused {
                    refusal: BudgetAdmissionRefusal::DepthTokenCeiling {
                        limit,
                        committed,
                        requested: request.tokens,
                    },
                    report: current_report,
                });
            }
        }
        if request.cost_usd.is_none() && self.limits.has_cost_ceiling() {
            let mut next = state.clone();
            next.force_stop = true;
            next.persistent_reasons.insert(BudgetReason::MissingPricing);
            let report = self.report_for_state(&next)?;
            *state = next;
            self.changed.notify_all();
            return Ok(BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::MissingCostEstimate,
                report,
            });
        }

        let committed_tokens = state.committed_tokens()?;
        let projected_tokens = committed_tokens
            .checked_add(request.tokens)
            .ok_or(BudgetError::TokenOverflow)?;
        if let Some(limit) = self
            .limits
            .hard_tokens
            .filter(|limit| projected_tokens > *limit)
        {
            let mut next = state.clone();
            next.force_stop = true;
            next.persistent_reasons
                .insert(BudgetReason::HardTokenCeilingReached);
            let report = self.report_for_state(&next)?;
            *state = next;
            self.changed.notify_all();
            return Ok(BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit,
                    committed: committed_tokens,
                    requested: request.tokens,
                },
                report,
            });
        }

        let committed_cost_usd =
            checked_cost_add(state.consumed_cost_usd, state.reserved_cost_usd)?;
        if let (Some(requested_usd), Some(limit_usd)) =
            (request.cost_usd, self.limits.hard_cost_usd)
        {
            let projected_cost_usd = checked_cost_add(committed_cost_usd, requested_usd)?;
            if cost_exceeds(projected_cost_usd, limit_usd) {
                let mut next = state.clone();
                next.force_stop = true;
                next.persistent_reasons
                    .insert(BudgetReason::HardCostCeilingReached);
                let report = self.report_for_state(&next)?;
                *state = next;
                self.changed.notify_all();
                return Ok(BudgetAdmission::Refused {
                    refusal: BudgetAdmissionRefusal::HardCostCeiling {
                        limit_usd,
                        committed_usd: committed_cost_usd,
                        requested_usd,
                    },
                    report,
                });
            }
        }

        if let Some(refusal) = self.rolling_admission_refusal(state, &request)? {
            let mut next = state.clone();
            let latch_stop = if !state.active.is_empty()
                && matches!(
                    refusal,
                    BudgetAdmissionRefusal::HardTokenCeiling { .. }
                        | BudgetAdmissionRefusal::HardCostCeiling { .. }
                ) {
                let rolling = self.lock_rolling()?.ok_or(BudgetError::InconsistentState)?;
                let now = unix_now().map_err(rolling_ledger_error)?;
                let reasons = rolling.active_stop_reasons(now, state, &self.session_id)?;
                let latch_stop = !reasons.is_empty();
                next.persistent_reasons.extend(reasons);
                latch_stop
            } else {
                true
            };
            next.force_stop = true;
            match &refusal {
                BudgetAdmissionRefusal::HardTokenCeiling { .. } => {
                    next.persistent_reasons
                        .insert(BudgetReason::HardTokenCeilingReached);
                }
                BudgetAdmissionRefusal::HardCostCeiling { .. } => {
                    next.persistent_reasons
                        .insert(BudgetReason::HardCostCeilingReached);
                }
                BudgetAdmissionRefusal::MissingCostEstimate => {
                    next.persistent_reasons.insert(BudgetReason::MissingPricing);
                }
                BudgetAdmissionRefusal::NewDispatchStopped => {}
                BudgetAdmissionRefusal::DepthTokenCeiling { .. } => {
                    return Err(BudgetError::InconsistentState);
                }
            }
            let report = self.report_for_state(&next)?;
            if latch_stop {
                *state = next;
                self.changed.notify_all();
            }
            return Ok(BudgetAdmission::Refused { refusal, report });
        }

        let id = BudgetReservationId(state.next_reservation_id);
        let next_id = state
            .next_reservation_id
            .checked_add(1)
            .ok_or(BudgetError::ReservationIdExhausted)?;
        let reservation = BudgetReservation {
            id,
            role: request.role,
            tokens: request.tokens,
            cost_usd: request.cost_usd,
        };
        let mut next = state.clone();
        next.next_reservation_id = next_id;
        if let Some(scope) = depth_scope {
            next.depth_budget
                .as_mut()
                .ok_or(BudgetError::InconsistentState)?
                .reservations
                .insert(id.get(), scope);
        }
        if let Some((task_id, parent)) = identity {
            if let Some(index) = next
                .planned_dispatches
                .iter()
                .position(|dispatch| dispatch.matches(request.role, task_id, parent))
            {
                let dispatch = next.planned_dispatches.swap_remove(index);
                if dispatch.estimate_tokens != reservation.tokens {
                    return Err(BudgetError::InconsistentState);
                }
                next.active_planned_dispatches.insert(id, dispatch);
            }
            if request.role == AgentRole::Worker {
                if let Some((_, started)) = parent
                    .and_then(|owner| next.concurrent_worker_batches.get_mut(owner))
                    .and_then(|batch| batch.get_mut(task_id))
                {
                    *started = Some(id);
                }
            }
        }
        add_reservation(&mut next, reservation.clone())?;
        let report = self.report_for_state(&next)?;
        self.persist_rolling_reservation(&reservation)?;
        *state = next;
        self.changed.notify_all();
        Ok(BudgetAdmission::Admitted {
            reservation,
            report,
        })
    }

    /// A stop latch also applies to admitted children that have not invoked a provider yet.
    pub(super) fn dispatch_stopped(&self) -> bool {
        self.lock_state().map_or(true, |state| state.force_stop)
    }

    fn reservation_stopped(&self, id: BudgetReservationId) -> bool {
        self.lock_state().map_or(true, |state| {
            state.force_stop
                || state.exhausted_grants.contains(&id)
                || !state.active.contains_key(&id)
        })
    }

    pub(crate) fn live_cost_stop_handle(
        &self,
        id: BudgetReservationId,
    ) -> Option<LiveBudgetStopHandle> {
        if !self.limits.has_any_ceiling() && self.rolling.is_none() {
            return None;
        }
        if self
            .lock_state()
            .is_ok_and(|state| state.live_grants.contains_key(&id))
        {
            return None;
        }
        Some(LiveBudgetStopHandle {
            ledger: self.clone(),
            reservation: id,
        })
    }

    /// Admission estimates are not execution caps. Allocate the uncommitted hard
    /// balance across pending reservations, with headroom for concurrently
    /// schedulable coordinators. Issued grants are immutable and disjoint.
    pub(crate) fn live_token_grant(
        &self,
        id: BudgetReservationId,
    ) -> Result<Option<LiveTokenGrant>> {
        let limit = self.lock_state()?.live_limits.get(&id).copied();
        self.live_token_grant_with_limit(id, limit)
    }

    pub(super) fn configure_live_token_limit(
        &self,
        id: BudgetReservationId,
        limit: usize,
    ) -> Result<()> {
        let mut state = self.lock_state()?;
        let reservation = state
            .active
            .get(&id)
            .ok_or(BudgetError::UnknownReservation(id.get()))?;
        if limit < reservation.tokens
            || state.live_grants.contains_key(&id)
            || state.live_limits.contains_key(&id)
            || self.limits.hard_tokens.is_none()
        {
            return Err(BudgetError::InconsistentState);
        }
        state.live_limits.insert(id, limit);
        Ok(())
    }

    pub(crate) fn live_token_grant_with_limit(
        &self,
        id: BudgetReservationId,
        limit: Option<usize>,
    ) -> Result<Option<LiveTokenGrant>> {
        let mut state = self.lock_state()?;
        let reservation = state
            .active
            .get(&id)
            .cloned()
            .ok_or(BudgetError::UnknownReservation(id.get()))?;
        let Some(hard) = self.limits.hard_tokens else {
            return Ok(None);
        };
        let limit = match (limit, state.depth_grant_limit(id)?) {
            (Some(configured), Some(depth)) => Some(configured.min(depth)),
            (configured, depth) => configured.or(depth),
        };
        let tokens = if let Some(tokens) = state.live_grants.get(&id) {
            if limit.is_some_and(|limit| *tokens > limit) {
                return Err(BudgetError::InconsistentState);
            }
            *tokens
        } else {
            let available = hard.saturating_sub(state.committed_tokens()?);
            let unpartitioned_pending = state
                .active
                .len()
                .checked_sub(state.live_grants.len())
                .filter(|count| *count > 0)
                .ok_or(BudgetError::InconsistentState)?;
            let mut pending = unpartitioned_pending;
            let mut headroom = 0usize;
            let mut direct_worker_headroom = 0usize;
            if state.concurrent_dispatch_owners.len() > 1
                || !state.concurrent_worker_batches.is_empty()
            {
                // Retain the admission estimates for Workers, continuations and
                // reviews in these subtrees. Only actual pending reservations
                // and unstarted concurrent turns share the extra balance.
                let mut unrepresented_owners = BTreeSet::new();
                if state.concurrent_dispatch_owners.len() > 1 {
                    unrepresented_owners.clone_from(&state.concurrent_dispatch_owners);
                }
                for dispatch in state.active_planned_dispatches.values() {
                    unrepresented_owners.remove(&dispatch.owner);
                }
                let mut planned_batch_workers = BTreeSet::new();
                for dispatch in &state.planned_dispatches {
                    let pending_batch_worker = dispatch.role == AgentRole::Worker
                        && state
                            .concurrent_worker_batches
                            .get(&dispatch.owner)
                            .and_then(|batch| batch.get(&dispatch.task_id))
                            .is_some_and(|(_, started)| started.is_none());
                    if state.protects_coordinator_headroom(dispatch) && dispatch.is_direct_worker()
                    {
                        direct_worker_headroom = direct_worker_headroom
                            .checked_add(dispatch.estimate_tokens)
                            .ok_or(BudgetError::TokenOverflow)?;
                    } else if pending_batch_worker || state.protects_coordinator_headroom(dispatch)
                    {
                        headroom = headroom
                            .checked_add(dispatch.estimate_tokens)
                            .ok_or(BudgetError::TokenOverflow)?;
                    }
                    if pending_batch_worker {
                        // The first pending Worker represents its owner if
                        // that subtree has no admitted dispatch yet.
                        unrepresented_owners.remove(&dispatch.owner);
                        pending = pending.checked_add(1).ok_or(BudgetError::TokenOverflow)?;
                        planned_batch_workers
                            .insert((dispatch.owner.as_str(), dispatch.task_id.as_str()));
                    }
                }
                // Pending Workers without a planned dispatch keep the estimate
                // registered for their batch entry.
                for (owner, batch) in &state.concurrent_worker_batches {
                    for (task, (estimate_tokens, started)) in batch {
                        match started {
                            Some(id) if state.active.contains_key(id) => {
                                unrepresented_owners.remove(owner);
                            }
                            None if !planned_batch_workers
                                .contains(&(owner.as_str(), task.as_str())) =>
                            {
                                headroom = headroom
                                    .checked_add(*estimate_tokens)
                                    .ok_or(BudgetError::TokenOverflow)?;
                                pending =
                                    pending.checked_add(1).ok_or(BudgetError::TokenOverflow)?;
                                unrepresented_owners.remove(owner);
                            }
                            _ => {}
                        }
                    }
                }
                pending = pending
                    .checked_add(unrepresented_owners.len())
                    .ok_or(BudgetError::TokenOverflow)?;
            }
            // Direct Workers already share the balance as concurrent owners.
            // Cap the share if their estimates need more room than the split leaves.
            let available_after_headroom = available.saturating_sub(headroom);
            let extra_allowance = (available_after_headroom / pending)
                .min(available_after_headroom.saturating_sub(direct_worker_headroom));
            let allowance = reservation
                .tokens
                .checked_add(extra_allowance)
                .ok_or(BudgetError::TokenOverflow)?;
            let tokens = limit.map_or(allowance, |limit| allowance.min(limit));
            let unpartitioned_allowance = reservation
                .tokens
                .checked_add(available / unpartitioned_pending)
                .ok_or(BudgetError::TokenOverflow)?;
            let unpartitioned_tokens = limit.map_or(unpartitioned_allowance, |limit| {
                unpartitioned_allowance.min(limit)
            });
            if tokens < reservation.tokens {
                return Err(BudgetError::InconsistentState);
            }
            let extra = tokens - reservation.tokens;
            let mut next = state.clone();
            next.reserved_tokens = next
                .reserved_tokens
                .checked_add(extra)
                .ok_or(BudgetError::TokenOverflow)?;
            let role = next
                .roles
                .get_mut(&reservation.role)
                .ok_or(BudgetError::InconsistentState)?;
            role.reserved_tokens = role
                .reserved_tokens
                .checked_add(extra)
                .ok_or(BudgetError::TokenOverflow)?;
            next.live_grants.insert(id, tokens);
            if next.depth_budget.is_some() {
                // Local exhaustion must spare independently allocated siblings,
                // even when no sibling has reached reservation admission yet.
                next.partitioned_grants.insert(id);
            }
            if let Some(limit) = limit {
                next.live_limits.entry(id).or_insert(limit);
            }
            let lone_allowance = hard.saturating_sub(state.consumed_tokens);
            let lone_tokens = limit.map_or(lone_allowance, |limit| lone_allowance.min(limit));
            if tokens < unpartitioned_tokens || (state.active.len() > 1 && tokens < lone_tokens) {
                next.partitioned_grants.insert(id);
            }
            *state = next;
            self.changed.notify_all();
            tokens
        };
        Ok(Some(LiveTokenGrant {
            ledger: self.clone(),
            reservation: id,
            tokens: u64::try_from(tokens).map_err(|_| BudgetError::TokenOverflow)?,
        }))
    }

    pub(super) fn bind_dispatch(
        &self,
        id: BudgetReservationId,
        invocation: BudgetDispatchInvocation,
        grant: &LiveTokenGrant,
    ) -> Result<BudgetDispatchBinding> {
        let mut state = self.lock_state()?;
        let reservation = state
            .active
            .get(&id)
            .ok_or(BudgetError::UnknownReservation(id.get()))?;
        if state.dispatch_bindings.contains_key(&id)
            || state.force_stop
            || grant.reservation != id
            || !Arc::ptr_eq(&self.inner, &grant.ledger.inner)
            || state.live_grants.get(&id).map(|tokens| *tokens as u64) != Some(grant.tokens)
        {
            return Err(BudgetError::InconsistentState);
        }
        let binding = BudgetDispatchBinding {
            version: 1,
            reservation_id: id.get(),
            grant_id: format!("{}/grant/{}", self.session_id, id.get()),
            grant_tokens: *state
                .live_grants
                .get(&id)
                .ok_or(BudgetError::InconsistentState)? as u64,
            estimate_tokens: reservation.tokens,
            invocation,
            consumed_before: state.consumed_tokens,
            reserved_at_admission: state.reserved_tokens,
            active_at_admission: state.active.len(),
            hard_tokens: self
                .limits
                .hard_tokens
                .ok_or(BudgetError::InconsistentState)?,
            state: BudgetDispatchState::Admitted,
            thread_id: None,
            turn_id: None,
            invocation_verified: false,
            charged_tokens: None,
            usage_complete: None,
        };
        // The launch account is first known here: it must be the account the
        // configured pool is bound to, and the proposed dispatch is checked
        // against that exact pool's durable ceiling, whatever the number of
        // configured pools.
        // A live grant lets the worker spend up to its whole grant: the hold covers
        // the granted ceiling, never only the smaller admission estimate.
        let granted =
            usize::try_from(binding.grant_tokens).map_err(|_| BudgetError::TokenOverflow)?;
        if let Some(pool) = self.hold_dispatch_pool_tokens(
            id,
            &binding.invocation.runtime,
            &binding.invocation.account,
            binding.estimate_tokens.max(granted),
        )? {
            state.dispatch_pools.insert(id, pool);
        }
        state.dispatch_bindings.insert(id, binding.clone());
        Ok(binding)
    }

    pub(super) fn observe_dispatch_identity(
        &self,
        id: BudgetReservationId,
        invocation: Option<&BudgetDispatchInvocation>,
        thread_id: Option<String>,
        turn_id: Option<String>,
    ) -> Result<bool> {
        let mut state = self.lock_state()?;
        let Some(binding) = state.dispatch_bindings.get_mut(&id) else {
            return Ok(true);
        };
        if binding.state != BudgetDispatchState::Admitted {
            return Err(BudgetError::InconsistentState);
        }
        binding.invocation_verified = invocation == Some(&binding.invocation);
        if binding.invocation_verified {
            binding.thread_id = thread_id;
            binding.turn_id = turn_id;
        }
        Ok(binding.invocation_verified)
    }

    /// Records the parent-held identity of a settled terminal Worker dispatch
    /// without a live budget binding. Records nothing, and returns false, unless
    /// the reservation is settled with a complete Worker charge and has no
    /// dispatch binding (#1058).
    pub(super) fn record_unbound_worker_settlement(
        &self,
        id: BudgetReservationId,
        assignment_id: &str,
        parent_id: Option<&str>,
    ) -> Result<bool> {
        let mut state = self.lock_state()?;
        if state.dispatch_bindings.contains_key(&id)
            || state.active.contains_key(&id)
            || !state.charges.iter().any(|charge| {
                charge.reservation_id == id.get()
                    && charge.role == AgentRole::Worker
                    && charge.usage_complete
            })
        {
            return Ok(false);
        }
        Ok(state
            .unbound_worker_settlements
            .insert(UnboundWorkerSettlement {
                reservation_id: id.get(),
                assignment_id: assignment_id.to_string(),
                parent_id: parent_id.map(str::to_string),
            }))
    }

    pub(super) fn unbound_worker_settlements(&self) -> Result<Vec<UnboundWorkerSettlement>> {
        Ok(self
            .lock_state()?
            .unbound_worker_settlements
            .iter()
            .cloned()
            .collect())
    }

    /// Called only after the admission is present in the authenticated journal.
    /// A failed pre-append admission must disappear when its reservation is released.
    pub(super) fn confirm_dispatch_admission(&self, id: BudgetReservationId) -> Result<()> {
        let mut state = self.lock_state()?;
        if !state.dispatch_bindings.contains_key(&id) {
            return Err(BudgetError::InconsistentState);
        }
        state.durable_dispatches.insert(id);
        Ok(())
    }

    pub(super) fn discard_unconfirmed_dispatch(&self, id: BudgetReservationId) -> Result<()> {
        let mut state = self.lock_state()?;
        if !state.durable_dispatches.contains(&id) {
            state.dispatch_bindings.remove(&id);
        }
        Ok(())
    }

    /// Replaces an active reservation with conservative consumed usage in one transaction.
    pub(super) fn reconcile(
        &self,
        id: BudgetReservationId,
        measurement: UsageMeasurement,
    ) -> Result<BudgetReconciliation> {
        self.reconcile_with_pool(id, measurement, None, None, None)
    }

    /// Reconcile a completed dispatch into both the run budget and the unique
    /// configured quota pool for `runtime`.
    pub(super) fn reconcile_quota_runtime(
        &self,
        id: BudgetReservationId,
        measurement: UsageMeasurement,
        runtime: &str,
        pricing: Option<ChargePricing>,
    ) -> Result<BudgetReconciliation> {
        // The pool frozen when the dispatch was admitted/bound is charged; the
        // runtime name alone only resolves a dispatch that never froze one.
        let frozen = self.lock_state()?.dispatch_pools.get(&id).cloned();
        let pool = match frozen {
            Some(pool) => pool,
            None => {
                let rolling = self
                    .lock_rolling()?
                    .ok_or_else(|| BudgetError::QuotaPoolUnavailable(runtime.to_string()))?;
                rolling.pool_for_unfrozen_dispatch(
                    runtime,
                    &durable_reservation_id(&rolling.run_id, &self.session_id, id),
                )?
            }
        };
        self.reconcile_with_pool(id, measurement, Some(pool), Some(runtime), pricing)
    }

    /// Reconcile through the configured per-runtime pool when a quota config
    /// was attached, otherwise preserve the legacy aggregate-only behavior.
    pub(super) fn reconcile_for_runtime_if_configured(
        &self,
        id: BudgetReservationId,
        measurement: UsageMeasurement,
        runtime: Option<&str>,
    ) -> Result<BudgetReconciliation> {
        self.reconcile_priced_dispatch(id, measurement, runtime, None)
    }

    pub(super) fn reconcile_priced_dispatch(
        &self,
        id: BudgetReservationId,
        measurement: UsageMeasurement,
        runtime: Option<&str>,
        pricing: Option<ChargePricing>,
    ) -> Result<BudgetReconciliation> {
        let quota_configured = self
            .lock_rolling()?
            .is_some_and(|rolling| !rolling.quota_pools.is_empty());
        if quota_configured {
            let runtime = runtime.ok_or_else(|| {
                BudgetError::QuotaPoolUnavailable("<missing-runtime>".to_string())
            })?;
            self.reconcile_quota_runtime(id, measurement, runtime, pricing)
        } else {
            self.reconcile_with_pool(id, measurement, None, runtime, pricing)
        }
    }

    /// Read a fresh selector projection through the same held authenticated
    /// ledger instance used for completed reconciliation writes.
    pub(super) fn quota_consumption_ledger(
        &self,
        config: &QuotaConfig,
        now_unix_seconds: u64,
    ) -> Result<ConsumptionLedger> {
        let attached = self.lock_rolling()?.ok_or_else(|| {
            BudgetError::QuotaConfigInvalid(
                "operator quota config is not attached to the run ledger".to_string(),
            )
        })?;
        if attached.quota_pools.is_empty() {
            return Err(BudgetError::QuotaConfigInvalid(
                "operator quota config is not attached to the run ledger".to_string(),
            ));
        }
        // Settlement already mirrored each completion; this reconciles anything
        // journaled by a previous session (best effort, idempotent per source).
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        crate::account_usage_sink::mirror_workspace_usage_best_effort(
            &attached.ledger,
            config,
            &attached.frozen_bindings,
            &crate::account_usage_sink::WorkspaceSource::for_repo(&attached.repo),
            now_unix_seconds,
        );
        attached
            .ledger
            .quota_consumption_ledger(
                config,
                &|pool| attached.frozen_incarnation(pool),
                now_unix_seconds,
            )
            .map_err(rolling_ledger_error)
    }

    fn reconcile_with_pool(
        &self,
        id: BudgetReservationId,
        measurement: UsageMeasurement,
        pool: Option<PoolKey>,
        runtime: Option<&str>,
        pricing: Option<ChargePricing>,
    ) -> Result<BudgetReconciliation> {
        validate_measurement(&measurement)?;
        let mut state = self.lock_state()?;
        self.recover_rolling_budget(&mut state)?;
        let reservation = state
            .active
            .get(&id)
            .cloned()
            .ok_or(BudgetError::UnknownReservation(id.get()))?;
        let live_floor = state.live_observed_tokens.get(&id).copied().unwrap_or(0);
        let mut charge = reconciliation_charge_for_runtime(&reservation, &measurement, runtime)?;
        if live_floor > charge.tokens {
            charge.tokens = live_floor;
            charge.cost_usd = conservative_cost(Some(charge.cost_usd), reservation.cost_usd);
            charge.usage_complete = false;
            charge.cost_complete = false;
            charge.reason = Some(BudgetReason::EstimatedProviderUsage);
            charge.stop_for_uncertainty = true;
        }
        let mut pricing = pricing.unwrap_or_else(|| ChargePricing {
            basis: if charge.cost_complete && is_fake_backed_runtime(runtime) {
                ChargePricingBasis::Synthetic
            } else if charge.cost_complete {
                ChargePricingBasis::Unattributed
            } else {
                ChargePricingBasis::Unpriced
            },
            contract: self.operator_pricing.as_ref().map(|view| view.provenance()),
            runtime: runtime.map(str::to_string),
            model: None,
        });
        if charge.cost_complete && is_fake_backed_runtime(runtime) {
            pricing.basis = ChargePricingBasis::Synthetic;
        } else if !charge.usage_complete {
            let observed_cost = match &measurement {
                UsageMeasurement::Reliable { cost_usd, .. }
                | UsageMeasurement::Estimated { cost_usd, .. } => *cost_usd,
                UsageMeasurement::Missing | UsageMeasurement::ProviderCapacityRejected { .. } => {
                    None
                }
            };
            pricing.basis = if reservation.cost_usd.or(observed_cost).is_some() {
                ChargePricingBasis::ConservativeReservation
            } else {
                ChargePricingBasis::Unpriced
            };
        }
        let settlement = UncertainRollingSettlement::Reconcile {
            charge: charge.clone(),
            report: Box::new(BudgetChargeReport {
                reservation_id: id.get(),
                role: reservation.role,
                tokens: charge.tokens,
                cost_usd: charge.cost_complete.then_some(charge.cost_usd),
                usage_complete: charge.usage_complete,
                pricing: pricing.clone(),
            }),
        };
        let report =
            self.settle_with_rolling(&mut state, id, charge.tokens, settlement, |rolling, now| {
                self.reconcile_rolling_reservation(
                    rolling,
                    now,
                    id,
                    &charge,
                    pool.as_ref(),
                    &pricing,
                )
            })?;
        Ok(BudgetReconciliation {
            reservation,
            charged: BudgetAmount {
                tokens: charge.tokens,
                cost_usd: charge.cost_complete.then_some(charge.cost_usd),
            },
            report,
        })
    }

    /// Releases this run's in-memory reservation.
    ///
    /// When an aggregate rolling quota is attached, the durable reservation is
    /// conservatively charged in full: callers do not currently provide an
    /// authenticated pre-invocation state that would make a zero-use release
    /// safe after a process crash.
    pub(super) fn release(&self, id: BudgetReservationId) -> Result<BudgetRelease> {
        let mut state = self.lock_state()?;
        self.recover_rolling_budget(&mut state)?;
        let reservation = state
            .active
            .get(&id)
            .cloned()
            .ok_or(BudgetError::UnknownReservation(id.get()))?;
        let observed_floor = state.live_observed_tokens.get(&id).copied().unwrap_or(0);
        let persisted_floor = state
            .persisted_rolling_floors
            .get(&id)
            .copied()
            .unwrap_or(0);
        let tokens = reservation.tokens.max(observed_floor).max(persisted_floor);
        let report = self.settle_with_rolling(
            &mut state,
            id,
            tokens,
            UncertainRollingSettlement::Release,
            |rolling, now| {
                self.persist_conservative_rolling_abandonment(rolling, now, &reservation, tokens)
            },
        )?;
        Ok(BudgetRelease {
            reservation,
            report,
        })
    }

    pub(super) fn report(&self) -> Result<RunBudgetReport> {
        let state = self.lock_state()?;
        self.report_for_state(&state)
    }

    /// Distinguish temporarily held execution capacity from a terminal budget stop.
    /// The second value permits waiting only: it never authorizes a reservation or
    /// changes the report. Keep every other ceiling and uncertainty gate in force.
    pub(super) fn concurrent_admission_report(&self) -> Result<(RunBudgetReport, bool)> {
        let state = self.lock_state()?;
        let report = self.report_for_state(&state)?;
        if report.new_dispatch_allowed || state.force_stop || state.live_grants.is_empty() {
            return Ok((report, false));
        }
        let wait = self
            .report_for_state(&self.without_live_grant_extras(&state)?)?
            .new_dispatch_allowed;
        Ok((report, wait))
    }

    fn without_live_grant_extras(&self, state: &LedgerState) -> Result<LedgerState> {
        let mut without_grant_extras = state.clone();
        for (id, tokens) in &state.live_grants {
            let reservation = state.active.get(id).ok_or(BudgetError::InconsistentState)?;
            let extra = tokens
                .checked_sub(reservation.tokens)
                .ok_or(BudgetError::InconsistentState)?;
            without_grant_extras.reserved_tokens = without_grant_extras
                .reserved_tokens
                .checked_sub(extra)
                .ok_or(BudgetError::InconsistentState)?;
            let role = without_grant_extras
                .roles
                .get_mut(&reservation.role)
                .ok_or(BudgetError::InconsistentState)?;
            role.reserved_tokens = role
                .reserved_tokens
                .checked_sub(extra)
                .ok_or(BudgetError::InconsistentState)?;
        }
        without_grant_extras.live_grants.clear();
        Ok(without_grant_extras)
    }

    fn report_for_state(&self, state: &LedgerState) -> Result<RunBudgetReport> {
        let mut report = report_for(
            self.limits,
            self.max_duration_seconds,
            self.sources.clone(),
            state,
            Duration::from_secs(self.prior_elapsed_seconds)
                .saturating_add(self.started_at.elapsed()),
        )?;
        report.pricing_contract = self.operator_pricing.as_ref().map(|view| view.provenance());
        Ok(report)
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, LedgerState>> {
        self.inner.lock().map_err(|_| BudgetError::Poisoned)
    }

    fn lock_rolling(&self) -> Result<Option<MutexGuard<'_, AttachedRollingBudget>>> {
        self.rolling
            .as_ref()
            .map(|rolling| rolling.lock().map_err(|_| BudgetError::Poisoned))
            .transpose()
    }

    fn recover_rolling_budget(&self, state: &mut LedgerState) -> Result<()> {
        if let Some(mut rolling) = self.lock_rolling()? {
            rolling.recover_stop_floor(state, &self.session_id, self.limits)?;
        }
        Ok(())
    }

    fn persist_live_observation(
        &self,
        state: &mut LedgerState,
        id: BudgetReservationId,
        previous: usize,
        scope: LiveObservationScope,
    ) {
        let hard_ceiling_reached = self
            .limits
            .hard_tokens
            .is_some_and(|hard| state.projected_consumed_tokens() >= hard);
        let scope = if hard_ceiling_reached {
            LiveObservationScope::RunExhaustion
        } else {
            scope
        };
        let mut reasons = self
            .record_rolling_observation(state, id, previous, scope)
            // Keep the in-memory high-water mark for settlement if persistence fails.
            .unwrap_or_else(|_| vec![BudgetReason::MissingProviderUsage]);
        if hard_ceiling_reached {
            reasons.push(BudgetReason::HardTokenCeilingReached);
        }
        if !reasons.is_empty() {
            state.force_stop = true;
            state.persistent_reasons.extend(reasons);
            self.changed.notify_all();
        }
    }

    fn record_rolling_observation(
        &self,
        state: &mut LedgerState,
        id: BudgetReservationId,
        previous: usize,
        scope: LiveObservationScope,
    ) -> Result<Vec<BudgetReason>> {
        let Some(mut rolling) = self.lock_rolling()? else {
            return Ok(Vec::new());
        };
        if rolling.quota.is_none() {
            return Ok(Vec::new());
        }
        rolling.recover_stop_floor(state, &self.session_id, self.limits)?;
        let now = unix_now().map_err(rolling_ledger_error)?;
        let stop_reasons = rolling.active_stop_reasons(now, state, &self.session_id)?;
        if !stop_reasons.is_empty() || matches!(scope, LiveObservationScope::RunExhaustion) {
            self.flush_active_rolling_floors(state, &mut rolling, now)?;
            return Ok(stop_reasons);
        }
        let Some(&observed) = state.live_observed_tokens.get(&id) else {
            // A recovered terminal can remove the reservation that sent this notice.
            return Ok(stop_reasons);
        };
        let floor = state.rolling_floor(id);
        if (matches!(scope, LiveObservationScope::LocalExhaustion)
            || (state.exhausted_grants.contains(&id) && !state.stop_floor_persisted.contains(&id)))
            && observed > floor
        {
            // A capacity stop may have used the stop-floor slot before the grant was
            // exhausted. The first grant crossing still requires a durable checkpoint.
            self.persist_stop_floor(state, &mut rolling, id, observed, now, false)?;
            return Ok(stop_reasons);
        }
        if observed <= floor || observed <= previous || observed < floor.saturating_mul(2) {
            return Ok(stop_reasons);
        }
        if state.stop_floor_persisted.contains(&id) {
            let local_drain = matches!(scope, LiveObservationScope::Pointwise)
                && !state.force_stop
                && state.exhausted_grants.contains(&id);
            self.persist_stop_floor(state, &mut rolling, id, observed, now, local_drain)?;
            return Ok(stop_reasons);
        }
        let reservation_id = durable_reservation_id(&rolling.run_id, &self.session_id, id);
        match rolling
            .ledger
            .record_reservation_floor(reservation_id, observed, now)
        {
            Ok(()) => {
                state.persisted_rolling_floors.insert(id, observed);
                Ok(stop_reasons)
            }
            Err(error) if error.is::<BudgetJournalCapacityError>() => {
                if state.can_stop_grant_locally(self.limits, id, 0) {
                    self.persist_stop_floor(state, &mut rolling, id, observed, now, false)?;
                    state.exhausted_grants.insert(id);
                    state
                        .persistent_reasons
                        .insert(BudgetReason::LiveTokenGrantExhausted);
                    self.changed.notify_all();
                    Ok(stop_reasons)
                } else {
                    self.flush_active_rolling_floors(state, &mut rolling, now)?;
                    Ok(vec![BudgetReason::MissingProviderUsage])
                }
            }
            Err(error) => Err(rolling_ledger_error(error)),
        }
    }

    fn flush_active_rolling_floors(
        &self,
        state: &mut LedgerState,
        rolling: &mut AttachedRollingBudget,
        now: u64,
    ) -> Result<()> {
        rolling.recover_stop_floor(state, &self.session_id, self.limits)?;
        let (unflushed, refresh): (Vec<_>, Vec<_>) = state
            .live_observed_tokens
            .iter()
            .filter_map(|(&id, &observed)| {
                (observed > state.rolling_floor(id)).then_some((id, observed))
            })
            .partition(|(id, _)| !state.stop_floor_persisted.contains(id));
        for (id, observed) in unflushed {
            self.persist_stop_floor(state, rolling, id, observed, now, false)?;
        }
        for (id, observed) in refresh {
            if observed >= state.rolling_floor(id).saturating_mul(2) {
                self.persist_stop_floor(state, rolling, id, observed, now, true)?;
            }
        }
        Ok(())
    }

    fn persist_stop_floor(
        &self,
        state: &mut LedgerState,
        rolling: &mut AttachedRollingBudget,
        id: BudgetReservationId,
        observed: usize,
        now: u64,
        allow_refresh_capacity_skip: bool,
    ) -> Result<()> {
        let refresh = state.stop_floor_persisted.contains(&id);
        // Keep every sibling's unused stop-floor slot, even without a higher observation yet.
        let remaining =
            state.active.len() - state.stop_floor_persisted.len() - usize::from(!refresh);
        let reservation_id = durable_reservation_id(&rolling.run_id, &self.session_id, id);
        match rolling
            .ledger
            .record_stop_reservation_floor(reservation_id, observed, now, remaining)
        {
            Ok(()) => {
                state.persisted_rolling_floors.insert(id, observed);
                state.stop_floor_persisted.insert(id);
                Ok(())
            }
            Err(error)
                if allow_refresh_capacity_skip
                    && refresh
                    && error.is::<BudgetJournalCapacityError>() =>
            {
                Ok(())
            }
            Err(error) => {
                // Both callers resync before writing, so only this append can be unresolved.
                if rolling.ledger.has_unrecovered_append() {
                    rolling.uncertain_stop_floor = Some((id, observed));
                }
                Err(rolling_ledger_error(error))
            }
        }
    }

    fn rolling_admission_refusal(
        &self,
        state: &LedgerState,
        request: &BudgetReservationRequest,
    ) -> Result<Option<BudgetAdmissionRefusal>> {
        let Some(rolling) = self.lock_rolling()? else {
            return Ok(None);
        };
        let Some(quota) = rolling.quota else {
            return Ok(None);
        };
        let now = unix_now().map_err(rolling_ledger_error)?;
        if rolling.ledger.any_active_rate_limit(now).is_some() {
            return Ok(Some(BudgetAdmissionRefusal::NewDispatchStopped));
        }
        if request.cost_usd.is_none() && quota.max_cost_usd.is_some() {
            return Ok(Some(BudgetAdmissionRefusal::MissingCostEstimate));
        }
        let usage = rolling.usage_excluding_active(quota, now, state, &self.session_id)?;
        let committed = usage
            .tokens
            .checked_add(state.active_committed_tokens()?)
            .ok_or(BudgetError::TokenOverflow)?;
        let projected_tokens = committed
            .checked_add(request.tokens)
            .ok_or(BudgetError::TokenOverflow)?;
        if let Some(limit) = quota.max_tokens.filter(|limit| projected_tokens > *limit) {
            return Ok(Some(BudgetAdmissionRefusal::HardTokenCeiling {
                limit,
                committed,
                requested: request.tokens,
            }));
        }
        if let (Some(requested_usd), Some(limit_usd)) = (request.cost_usd, quota.max_cost_usd) {
            let Some(window_cost) = usage.cost_usd else {
                return Ok(Some(BudgetAdmissionRefusal::MissingCostEstimate));
            };
            let committed_usd = checked_cost_add(window_cost, state.reserved_cost_usd)?;
            let projected_cost_usd = checked_cost_add(committed_usd, requested_usd)?;
            if crate::budget_ledger::rolling_cost_exceeds(projected_cost_usd, limit_usd) {
                return Ok(Some(BudgetAdmissionRefusal::HardCostCeiling {
                    limit_usd,
                    committed_usd,
                    requested_usd,
                }));
            }
        }
        Ok(None)
    }

    fn settle_with_rolling(
        &self,
        state: &mut LedgerState,
        id: BudgetReservationId,
        tokens: usize,
        settlement: UncertainRollingSettlement,
        persist: impl FnOnce(&mut AttachedRollingBudget, u64) -> Result<()>,
    ) -> Result<RunBudgetReport> {
        let mut next = state.clone();
        settlement.apply(&mut next, id, self.limits)?;
        let durable = (|| {
            let Some(mut rolling) = self.lock_rolling()? else {
                return Ok(None);
            };
            let now = unix_now().map_err(rolling_ledger_error)?;
            if let Err(error) = persist(&mut rolling, now) {
                if rolling.quota.is_some() && rolling.ledger.has_unrecovered_append() {
                    rolling.uncertain_settlements.insert(id, settlement);
                }
                return Err(error);
            }
            Ok(Some((rolling, now)))
        })();
        let durable = match durable {
            Ok(durable) => durable,
            Err(error) => {
                // Keep the reservation pending and preserve the floor for any retry.
                state.force_stop = true;
                state.persistent_reasons.extend(next.persistent_reasons);
                let floor = state.live_observed_tokens.entry(id).or_default();
                *floor = (*floor).max(tokens);
                self.changed.notify_all();
                return Err(error);
            }
        };

        let Some((mut rolling, now)) = durable else {
            let report = self.report_for_state(&next)?;
            *state = next;
            self.changed.notify_all();
            return Ok(report);
        };

        // Commit the terminal in memory before flushing siblings, which can fail independently.
        *state = next;
        self.changed.notify_all();
        let reasons = rolling
            .active_stop_reasons(now, state, &self.session_id)
            .inspect_err(|_| state.force_stop = true)?;
        if state.force_stop || !reasons.is_empty() {
            state.force_stop = true;
            state.persistent_reasons.extend(reasons);
            self.changed.notify_all();
            self.flush_active_rolling_floors(state, &mut rolling, now)?;
        }
        self.report_for_state(state)
    }

    fn reconcile_rolling_reservation(
        &self,
        rolling: &mut AttachedRollingBudget,
        now: u64,
        reservation_id: BudgetReservationId,
        charge: &ReconciliationCharge,
        pool: Option<&PoolKey>,
        pricing: &ChargePricing,
    ) -> Result<()> {
        let run_id = rolling.run_id.clone();
        let durable_id = durable_reservation_id(&run_id, &self.session_id, reservation_id);
        let account_incarnation = pool.and_then(|pool| rolling.frozen_incarnation(pool));
        if rolling.quota.is_some() || rolling.ledger.has_reservation(&durable_id) {
            rolling
                .ledger
                .reconcile_reservation_with_pricing(
                    DurableBudgetReconciliation {
                        reservation_id: durable_id.clone(),
                        tokens: charge.tokens,
                        requests: if pool.is_some() { 1 } else { 0 },
                        cost_usd: charge.cost_complete.then_some(charge.cost_usd),
                        pool: pool.cloned(),
                        account_incarnation: account_incarnation.clone(),
                        unix_seconds: now,
                    },
                    Some(pricing.clone()),
                )
                .map_err(rolling_ledger_error)?;
        } else if let Some(pool) = pool {
            let tokens = u64::try_from(charge.tokens).map_err(|_| BudgetError::TokenOverflow)?;
            rolling
                .ledger
                .record_completed_pool_consumption_with_pricing(
                    CompletedPoolConsumption {
                        completion_id: format!(
                            "{run_id}/session/{}/reservation/{}",
                            self.session_id,
                            reservation_id.get()
                        ),
                        pool: pool.clone(),
                        account_incarnation: account_incarnation.clone(),
                        tokens,
                        requests: 1,
                        cost_usd: charge.cost_complete.then_some(charge.cost_usd),
                        unix_seconds: now,
                    },
                    Some(pricing.clone()),
                )
                .map_err(rolling_ledger_error)?;
        }
        // Settlement-time reconciliation: the journaled actual replaces the
        // pre-dispatch hold in one locked usage-ledger transaction, visible to
        // every workspace right away.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(pool) = pool {
            // A refused projection or write is a settlement failure, never a
            // clean success: the hold would otherwise expire with no
            // replacement charge in the shared ledger. The settlement stays
            // pending (the supervisor stops new dispatch) and replays
            // idempotently.
            let source = crate::account_usage_sink::WorkspaceSource::for_repo(&rolling.repo);
            let hold_id = pool_hold_id(&durable_id);
            match &rolling.usage_data_dir {
                Some(data_dir) => crate::account_usage_sink::settle_pool_hold_with_consumption_in(
                    data_dir,
                    &rolling.ledger,
                    pool,
                    &rolling.frozen_bindings,
                    &source,
                    &hold_id,
                    now,
                ),
                None => crate::account_usage_sink::settle_pool_hold_with_consumption(
                    &rolling.ledger,
                    pool,
                    &rolling.frozen_bindings,
                    &source,
                    &hold_id,
                    now,
                ),
            }
            .map_err(rolling_ledger_error)?;
        }
        Ok(())
    }

    fn persist_rolling_reservation(&self, reservation: &BudgetReservation) -> Result<()> {
        let Some(mut rolling) = self.lock_rolling()? else {
            return Ok(());
        };
        let now = unix_now().map_err(rolling_ledger_error)?;
        let reservation_id =
            durable_reservation_id(&rolling.run_id, &self.session_id, reservation.id);
        let sole_pool = match rolling
            .quota_pools
            .values()
            .map(Vec::as_slice)
            .collect::<Vec<_>>()
            .as_slice()
        {
            [[pool]] => Some(pool.clone()),
            _ => None,
        };
        // Hold the proposed dispatch against the durable account ceiling under
        // the usage-ledger lock; a refusal or unverifiable limit blocks it. The
        // dispatched runtime is not known yet unless exactly one pool is
        // configured; with several pools the hold is taken per runtime when the
        // dispatch binds to its runtime (`hold_runtime_pool_tokens`).
        if let Some(pool) = sole_pool.as_ref() {
            rolling.hold_pool_tokens(pool, &reservation_id, reservation.tokens, now)?;
        }
        if rolling.quota.is_none() {
            return Ok(());
        }
        let (pool, requests) = match sole_pool {
            Some(pool) => (Some(pool), 1_u64),
            None => (None, 0),
        };
        let account_incarnation = pool
            .as_ref()
            .and_then(|pool| rolling.frozen_incarnation(pool));
        rolling
            .ledger
            .record_reservation_with_pricing(
                DurableBudgetReservation {
                    reservation_id,
                    tokens: reservation.tokens,
                    requests,
                    cost_usd: reservation.cost_usd,
                    pool,
                    account_incarnation,
                    unix_seconds: now,
                },
                Some(self.reservation_pricing(reservation)),
            )
            .map_err(rolling_ledger_error)?;
        Ok(())
    }

    /// Hold the dispatch against the durable ceiling of the pool it consumes and
    /// return that exact pool. With the launch `account` known the pool is the
    /// one bound to that account (a mismatch fails closed); without it, the
    /// runtime's unique configured pool. The hold id equals the sole-pool
    /// admission hold, so it replaces rather than doubles it. A runtime without
    /// a resolvable pool has no ceiling to check here; its settlement still
    /// fails closed on the missing or ambiguous pool.
    fn hold_dispatch_pool_tokens(
        &self,
        id: BudgetReservationId,
        runtime: &str,
        account: &BudgetAccountIdentity,
        tokens: usize,
    ) -> Result<Option<PoolKey>> {
        let Some(mut rolling) = self.lock_rolling()? else {
            return Ok(None);
        };
        // A runtime without any configured pool has no ceiling to check. An
        // ambiguous pool (several accounts and no matching launch account) or a
        // launch under another account fails closed instead of skipping the check.
        let pool = match rolling.pool_for_invocation(runtime, account) {
            Ok(pool) => pool,
            Err(BudgetError::QuotaPoolUnavailable(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let now = unix_now().map_err(rolling_ledger_error)?;
        let durable_id = durable_reservation_id(&rolling.run_id, &self.session_id, id);
        rolling.hold_pool_tokens(&pool, &durable_id, tokens, now)?;
        // Persist the binding so crash recovery charges the exact pool and
        // account incarnation, with or without the optional rolling budget: the
        // durable usage hold above is active either way.
        let incarnation = rolling.frozen_incarnation(&pool);
        if rolling.ledger.has_reservation(&durable_id) {
            rolling
                .ledger
                .record_reservation_pool_binding(durable_id, pool.clone(), incarnation, now)
                .map_err(rolling_ledger_error)?;
        } else {
            // The rolling budget is disabled, so admission recorded no durable
            // reservation: record the pool-bound one here and let settlement
            // replace it, exactly as the enabled budget does.
            rolling
                .ledger
                .record_reservation_with_pricing(
                    DurableBudgetReservation {
                        reservation_id: durable_id,
                        tokens,
                        requests: 1,
                        cost_usd: None,
                        pool: Some(pool.clone()),
                        account_incarnation: incarnation,
                        unix_seconds: now,
                    },
                    Some(ChargePricing {
                        basis: ChargePricingBasis::Unpriced,
                        contract: self.operator_pricing.as_ref().map(|view| view.provenance()),
                        runtime: None,
                        model: None,
                    }),
                )
                .map_err(rolling_ledger_error)?;
        }
        Ok(Some(pool))
    }

    /// Admission-time check of every managed launch (every runtime, not only the
    /// live-granted Codex Supervisor Workers): the launch's own `account` must be
    /// the account the runtime's pool is bound to, the proposed dispatch is held
    /// against that pool's durable ceiling and the pool is frozen (and durably
    /// recorded) for settlement. A refusal blocks the dispatch.
    pub(crate) fn hold_runtime_pool_at_admission(
        &self,
        id: BudgetReservationId,
        runtime: &str,
        tokens: usize,
        account: &BudgetAccountIdentity,
    ) -> Result<()> {
        let mut state = self.lock_state()?;
        if let Some(pool) = self.hold_dispatch_pool_tokens(id, runtime, account, tokens)? {
            state.dispatch_pools.insert(id, pool);
        }
        Ok(())
    }

    fn persist_conservative_rolling_abandonment(
        &self,
        rolling: &mut AttachedRollingBudget,
        now: u64,
        reservation: &BudgetReservation,
        tokens: usize,
    ) -> Result<()> {
        // An abandoned dispatch keeps its durable pool hold until the ledger
        // expires it: its usage is unknown, so the hold stays conservative.
        let reservation_id =
            durable_reservation_id(&rolling.run_id, &self.session_id, reservation.id);
        if rolling.quota.is_none() && !rolling.ledger.has_pending_reservation(&reservation_id) {
            return Ok(());
        }
        rolling
            .ledger
            .reconcile_reservation_with_pricing(
                DurableBudgetReconciliation {
                    reservation_id,
                    tokens,
                    requests: 0,
                    cost_usd: reservation.cost_usd,
                    pool: None,
                    account_incarnation: None,
                    unix_seconds: now,
                },
                Some(self.reservation_pricing(reservation)),
            )
            .map_err(rolling_ledger_error)?;
        Ok(())
    }

    fn reservation_pricing(&self, reservation: &BudgetReservation) -> ChargePricing {
        ChargePricing {
            basis: if reservation.cost_usd.is_some() {
                ChargePricingBasis::ConservativeReservation
            } else {
                ChargePricingBasis::Unpriced
            },
            contract: self.operator_pricing.as_ref().map(|view| view.provenance()),
            runtime: None,
            model: None,
        }
    }

    /// Records a runtime provider error on the workspace rolling ledger.
    ///
    /// `ProviderError::RateLimited` latches the default pool for the configured
    /// window and stops new admission. Other errors are ignored. The runtime
    /// attachment seam lives here so dispatch paths can fail closed without
    /// this module depending on forbidden callers.
    #[allow(dead_code)]
    pub(super) fn record_provider_error(&self, error: &ProviderError) -> Result<()> {
        if !provider_error_is_rate_limited(error) {
            return Ok(());
        }
        let ProviderError::RateLimited(detail) = error else {
            return Ok(());
        };
        let mut state = self.lock_state()?;
        state.force_stop = true;
        state
            .persistent_reasons
            .insert(BudgetReason::MissingProviderUsage);
        self.changed.notify_all();
        let Some(mut rolling) = self.lock_rolling()? else {
            return Err(BudgetError::RollingLedgerUnavailable(
                "provider rate limit reported without a bound rolling budget ledger".to_string(),
            ));
        };
        rolling.recover_stop_floor(&mut state, &self.session_id, self.limits)?;
        let now = unix_now().map_err(rolling_ledger_error)?;
        let window_seconds = rolling
            .quota
            .ok_or_else(|| {
                BudgetError::RollingLedgerUnavailable(
                    "provider rate-limit latching requires an aggregate rolling quota".to_string(),
                )
            })?
            .window_seconds;
        let rate_limit_result = rolling
            .ledger
            .record_rate_limited(
                crate::budget_ledger::DEFAULT_RATE_LIMIT_POOL,
                detail,
                window_seconds,
                now,
            )
            .map_err(rolling_ledger_error);
        let flush_result = self.flush_active_rolling_floors(&mut state, &mut rolling, now);
        rate_limit_result?;
        flush_result
    }
}

/// Usage-ledger-safe identifier of a pool hold (the journal id contains path
/// separators the strict identifier grammar rejects).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pool_hold_id(durable_id: &str) -> String {
    let digest = crate::artifacts::state_auth::sha256_hex(durable_id.as_bytes());
    format!("res-{}", &digest[..32])
}

fn durable_reservation_id(
    run_id: &str,
    session_id: &str,
    reservation_id: BudgetReservationId,
) -> String {
    format!(
        "{run_id}/session/{session_id}/reservation/{}",
        reservation_id.get()
    )
}

impl AttachedRollingBudget {
    fn recover_stop_floor(
        &mut self,
        state: &mut LedgerState,
        session_id: &str,
        limits: RunBudgetLimits,
    ) -> Result<()> {
        self.ledger
            .resync_after_failed_publish()
            .map_err(rolling_ledger_error)?;
        while let Some((&id, settlement)) = self.uncertain_settlements.first_key_value() {
            let durable_id = durable_reservation_id(&self.run_id, session_id, id);
            if self.ledger.reservation_is_terminal(&durable_id) {
                // Apply the recovered transition to current state, including sibling progress
                // recorded since the failed append.
                let mut next = state.clone();
                settlement.apply(&mut next, id, limits)?;
                *state = next;
            }
            self.uncertain_settlements.remove(&id);
        }
        if let Some((id, attempted)) = self.uncertain_stop_floor.take() {
            let reservation_id = durable_reservation_id(&self.run_id, session_id, id);
            if state.active.contains_key(&id)
                && self
                    .ledger
                    .pending_reservation_floor(&reservation_id)
                    .is_some_and(|floor| floor >= attempted)
            {
                state.persisted_rolling_floors.insert(id, attempted);
                state.stop_floor_persisted.insert(id);
            }
        }
        Ok(())
    }

    fn usage_excluding_active(
        &self,
        quota: RollingBudgetQuota,
        now: u64,
        state: &LedgerState,
        session_id: &str,
    ) -> Result<RollingBudgetUsage> {
        let current_reservations = state
            .active
            .keys()
            .map(|id| durable_reservation_id(&self.run_id, session_id, *id))
            .collect();
        self.ledger
            .usage_in_window_excluding(quota.window_seconds, now, &current_reservations)
            .map_err(rolling_ledger_error)
    }

    fn active_stop_reasons(
        &self,
        now: u64,
        state: &LedgerState,
        session_id: &str,
    ) -> Result<Vec<BudgetReason>> {
        let Some(quota) = self.quota else {
            return Ok(Vec::new());
        };
        if self.ledger.any_active_rate_limit(now).is_some() {
            return Ok(vec![BudgetReason::MissingProviderUsage]);
        }
        let usage = self.usage_excluding_active(quota, now, state, session_id)?;
        let consumed = usage
            .tokens
            .saturating_add(state.active_live_observed_tokens());
        let mut reasons = Vec::new();
        if quota.max_tokens.is_some_and(|limit| consumed >= limit) {
            reasons.push(BudgetReason::HardTokenCeilingReached);
        }
        if let Some(limit) = quota.max_cost_usd {
            match usage.cost_usd {
                Some(cost)
                    if crate::budget_ledger::rolling_cost_exceeds(cost, limit) || cost >= limit =>
                {
                    reasons.push(BudgetReason::HardCostCeilingReached);
                }
                None => reasons.push(BudgetReason::MissingPricing),
                Some(_) => {}
            }
        }
        Ok(reasons)
    }
}

fn rolling_ledger_error(error: anyhow::Error) -> BudgetError {
    BudgetError::RollingLedgerUnavailable(format!("{error:#}"))
}

fn validate_duration(value: Option<u64>) -> Result<()> {
    if value == Some(0) {
        return Err(BudgetError::ZeroLimit {
            name: "maximum duration",
        });
    }
    Ok(())
}

fn validate_token_limit(value: Option<usize>, name: &'static str) -> Result<()> {
    if value == Some(0) {
        return Err(BudgetError::ZeroLimit { name });
    }
    Ok(())
}

fn validate_cost_limit(value: Option<f64>, name: &'static str) -> Result<()> {
    if value.is_some_and(|limit| !limit.is_finite() || limit <= 0.0) {
        return Err(BudgetError::InvalidCostLimit { name });
    }
    Ok(())
}

fn validate_reservation_request(request: &BudgetReservationRequest) -> Result<()> {
    if request.tokens == 0 {
        return Err(BudgetError::EmptyReservation);
    }
    if request
        .cost_usd
        .is_some_and(|cost| !cost.is_finite() || cost < 0.0)
    {
        return Err(BudgetError::InvalidReservationCost);
    }
    Ok(())
}

fn validate_measurement(measurement: &UsageMeasurement) -> Result<()> {
    let cost_usd = match measurement {
        UsageMeasurement::Reliable { cost_usd, .. }
        | UsageMeasurement::Estimated { cost_usd, .. } => *cost_usd,
        UsageMeasurement::Missing | UsageMeasurement::ProviderCapacityRejected { .. } => None,
    };
    if cost_usd.is_some_and(|cost| !cost.is_finite() || cost < 0.0) {
        return Err(BudgetError::InvalidUsageCost);
    }
    Ok(())
}

fn add_reservation(state: &mut LedgerState, reservation: BudgetReservation) -> Result<()> {
    state.reserved_tokens = state
        .reserved_tokens
        .checked_add(reservation.tokens)
        .ok_or(BudgetError::TokenOverflow)?;
    match reservation.cost_usd {
        Some(cost_usd) => {
            state.reserved_cost_usd = checked_cost_add(state.reserved_cost_usd, cost_usd)?;
        }
        None => {
            state.unknown_reserved_costs = state
                .unknown_reserved_costs
                .checked_add(1)
                .ok_or(BudgetError::TokenOverflow)?;
            state
                .persistent_reasons
                .insert(BudgetReason::MissingPricing);
        }
    }
    let role = state.roles.entry(reservation.role).or_default();
    role.reserved_tokens = role
        .reserved_tokens
        .checked_add(reservation.tokens)
        .ok_or(BudgetError::TokenOverflow)?;
    match reservation.cost_usd {
        Some(cost_usd) => {
            role.reserved_cost_usd = checked_cost_add(role.reserved_cost_usd, cost_usd)?;
        }
        None => {
            role.unknown_reserved_costs = role
                .unknown_reserved_costs
                .checked_add(1)
                .ok_or(BudgetError::TokenOverflow)?;
        }
    }
    role.active_reservations = role
        .active_reservations
        .checked_add(1)
        .ok_or(BudgetError::TokenOverflow)?;
    if state.active.insert(reservation.id, reservation).is_some() {
        return Err(BudgetError::InconsistentState);
    }
    Ok(())
}

fn remove_reservation(
    state: &mut LedgerState,
    id: BudgetReservationId,
) -> Result<BudgetReservation> {
    let reservation = state
        .active
        .remove(&id)
        .ok_or(BudgetError::UnknownReservation(id.get()))?;
    state.live_limits.remove(&id);
    state.live_observed_tokens.remove(&id);
    state.persisted_rolling_floors.remove(&id);
    state.stop_floor_persisted.remove(&id);
    state.partitioned_grants.remove(&id);
    state.exhausted_grants.remove(&id);
    state.observed_exhausted_grants.remove(&id);
    let held_tokens = state.live_grants.remove(&id).unwrap_or(reservation.tokens);
    state.reserved_tokens = state
        .reserved_tokens
        .checked_sub(held_tokens)
        .ok_or(BudgetError::InconsistentState)?;
    match reservation.cost_usd {
        Some(cost_usd) => {
            state.reserved_cost_usd = checked_cost_sub(state.reserved_cost_usd, cost_usd)?;
        }
        None => {
            state.unknown_reserved_costs = state
                .unknown_reserved_costs
                .checked_sub(1)
                .ok_or(BudgetError::InconsistentState)?;
        }
    }
    let role = state
        .roles
        .get_mut(&reservation.role)
        .ok_or(BudgetError::InconsistentState)?;
    role.reserved_tokens = role
        .reserved_tokens
        .checked_sub(held_tokens)
        .ok_or(BudgetError::InconsistentState)?;
    match reservation.cost_usd {
        Some(cost_usd) => {
            role.reserved_cost_usd = checked_cost_sub(role.reserved_cost_usd, cost_usd)?;
        }
        None => {
            role.unknown_reserved_costs = role
                .unknown_reserved_costs
                .checked_sub(1)
                .ok_or(BudgetError::InconsistentState)?;
        }
    }
    role.active_reservations = role
        .active_reservations
        .checked_sub(1)
        .ok_or(BudgetError::InconsistentState)?;
    Ok(reservation)
}

fn is_fake_backed_runtime(runtime: Option<&str>) -> bool {
    runtime.is_some_and(|name| name == "fake")
}

fn reconciliation_charge_for_runtime(
    reservation: &BudgetReservation,
    measurement: &UsageMeasurement,
    runtime: Option<&str>,
) -> Result<ReconciliationCharge> {
    if matches!(measurement, UsageMeasurement::Missing) && is_fake_backed_runtime(runtime) {
        return Ok(ReconciliationCharge {
            tokens: reservation.tokens,
            cost_usd: observed_cost_or_reserved(None, reservation.cost_usd),
            usage_complete: true,
            cost_complete: reservation.cost_usd.is_some(),
            reason: None,
            stop_for_uncertainty: false,
        });
    }
    reconciliation_charge(reservation, measurement)
}

fn reconciliation_charge(
    reservation: &BudgetReservation,
    measurement: &UsageMeasurement,
) -> Result<ReconciliationCharge> {
    let charge = match measurement {
        UsageMeasurement::Reliable { tokens, cost_usd } => ReconciliationCharge {
            tokens: *tokens,
            cost_usd: observed_cost_or_reserved(*cost_usd, reservation.cost_usd),
            usage_complete: true,
            cost_complete: cost_usd.is_some(),
            reason: cost_usd
                .is_none()
                .then_some(BudgetReason::MissingActualCost),
            stop_for_uncertainty: cost_usd.is_none(),
        },
        UsageMeasurement::Estimated { tokens, cost_usd } => ReconciliationCharge {
            tokens: (*tokens).max(reservation.tokens),
            cost_usd: conservative_cost(*cost_usd, reservation.cost_usd),
            usage_complete: false,
            cost_complete: false,
            reason: Some(BudgetReason::EstimatedProviderUsage),
            stop_for_uncertainty: true,
        },
        UsageMeasurement::Missing => ReconciliationCharge {
            tokens: reservation.tokens,
            cost_usd: reservation.cost_usd.map_or(0.0, |cost_usd| cost_usd),
            usage_complete: false,
            cost_complete: false,
            reason: Some(BudgetReason::MissingProviderUsage),
            stop_for_uncertainty: true,
        },
        UsageMeasurement::ProviderCapacityRejected { reported_tokens } => ReconciliationCharge {
            tokens: reported_tokens.unwrap_or(reservation.tokens),
            cost_usd: reservation.cost_usd.unwrap_or(0.0),
            usage_complete: reported_tokens.is_some(),
            cost_complete: false,
            reason: Some(if reported_tokens.is_some() {
                BudgetReason::MissingActualCost
            } else {
                BudgetReason::EstimatedProviderUsage
            }),
            // A reservation is an estimate, not a session-wide upper bound.
            // Even a rejected request can follow many already-billed turns.
            stop_for_uncertainty: true,
        },
    };
    if !charge.cost_usd.is_finite() {
        return Err(BudgetError::CostOverflow);
    }
    Ok(charge)
}

fn conservative_cost(observed: Option<f64>, reserved: Option<f64>) -> f64 {
    match (observed, reserved) {
        (Some(observed), Some(reserved)) => observed.max(reserved),
        (Some(observed), None) => observed,
        (None, Some(reserved)) => reserved,
        (None, None) => 0.0,
    }
}

fn observed_cost_or_reserved(observed: Option<f64>, reserved: Option<f64>) -> f64 {
    match (observed, reserved) {
        (Some(observed), _) => observed,
        (None, Some(reserved)) => reserved,
        (None, None) => 0.0,
    }
}

fn apply_charge(
    state: &mut LedgerState,
    role: AgentRole,
    charge: &ReconciliationCharge,
    limits: RunBudgetLimits,
) -> Result<()> {
    state.consumed_tokens = state
        .consumed_tokens
        .checked_add(charge.tokens)
        .ok_or(BudgetError::TokenOverflow)?;
    state.consumed_cost_usd = checked_cost_add(state.consumed_cost_usd, charge.cost_usd)?;
    if limits
        .hard_tokens
        .is_some_and(|hard| state.projected_consumed_tokens() >= hard)
    {
        state.force_stop = true;
        state
            .persistent_reasons
            .insert(BudgetReason::HardTokenCeilingReached);
    }
    if limits
        .hard_cost_usd
        .is_some_and(|hard| cost_reaches(state.consumed_cost_usd, hard))
    {
        state.force_stop = true;
        state
            .persistent_reasons
            .insert(BudgetReason::HardCostCeilingReached);
    }
    state.usage_complete &= charge.usage_complete;
    state.cost_complete &= charge.cost_complete;
    if let Some(reason) = charge.reason {
        state.persistent_reasons.insert(reason);
    }
    let uncertainty_affects_enforcement = match charge.reason {
        Some(BudgetReason::MissingActualCost) => limits.has_cost_ceiling(),
        Some(BudgetReason::EstimatedProviderUsage | BudgetReason::MissingProviderUsage) => {
            limits.has_any_ceiling()
        }
        _ => false,
    };
    if charge.stop_for_uncertainty && uncertainty_affects_enforcement {
        state.force_stop = true;
    }

    let role = state.roles.entry(role).or_default();
    role.consumed_tokens = role
        .consumed_tokens
        .checked_add(charge.tokens)
        .ok_or(BudgetError::TokenOverflow)?;
    role.consumed_cost_usd = checked_cost_add(role.consumed_cost_usd, charge.cost_usd)?;
    role.usage_complete &= charge.usage_complete;
    role.cost_complete &= charge.cost_complete;
    Ok(())
}

fn report_for(
    limits: RunBudgetLimits,
    max_duration_seconds: Option<u64>,
    sources: Option<RunBudgetSources>,
    state: &LedgerState,
    elapsed: Duration,
) -> Result<RunBudgetReport> {
    let committed_tokens = state.committed_tokens()?;
    let reserved_cost_complete = state.unknown_reserved_costs == 0;
    let committed_cost_complete = state.cost_complete && reserved_cost_complete;
    let committed_cost_usd = checked_cost_add(state.consumed_cost_usd, state.reserved_cost_usd)?;
    let mut reasons = state.persistent_reasons.clone();

    let soft_tokens_reached = limits
        .soft_tokens
        .is_some_and(|limit| committed_tokens >= limit);
    if soft_tokens_reached {
        reasons.insert(BudgetReason::SoftTokenCeilingReached);
    }
    let hard_tokens_reached = limits
        .hard_tokens
        .is_some_and(|limit| committed_tokens >= limit);
    if hard_tokens_reached {
        reasons.insert(BudgetReason::HardTokenCeilingReached);
    }
    let soft_cost_reached = committed_cost_complete
        && limits
            .soft_cost_usd
            .is_some_and(|limit| cost_reaches(committed_cost_usd, limit));
    if soft_cost_reached {
        reasons.insert(BudgetReason::SoftCostCeilingReached);
    }
    let hard_cost_reached = committed_cost_complete
        && limits
            .hard_cost_usd
            .is_some_and(|limit| cost_reaches(committed_cost_usd, limit));
    if hard_cost_reached {
        reasons.insert(BudgetReason::HardCostCeilingReached);
    }
    let max_duration_reached =
        max_duration_seconds.is_some_and(|limit| elapsed >= Duration::from_secs(limit));
    if max_duration_reached {
        reasons.insert(BudgetReason::MaxDurationReached);
    }
    let cost_ceiling_unenforceable = limits.has_cost_ceiling() && !committed_cost_complete;
    let new_dispatch_allowed = !state.force_stop
        && !hard_tokens_reached
        && !hard_cost_reached
        && !max_duration_reached
        && !cost_ceiling_unenforceable;
    let action = if !new_dispatch_allowed {
        BudgetAction::OwnerEscalation
    } else if reasons.is_empty() {
        BudgetAction::Continue
    } else {
        BudgetAction::Degrade
    };

    let roles = state
        .roles
        .iter()
        .map(|(role, role_state)| RoleBudgetReport {
            role: *role,
            consumed: BudgetAmount {
                tokens: role_state.consumed_tokens,
                cost_usd: role_state
                    .cost_complete
                    .then_some(role_state.consumed_cost_usd),
            },
            reserved: BudgetAmount {
                tokens: role_state.reserved_tokens,
                cost_usd: (role_state.unknown_reserved_costs == 0)
                    .then_some(role_state.reserved_cost_usd),
            },
            active_reservations: role_state.active_reservations,
            usage_complete: role_state.usage_complete,
        })
        .collect();

    Ok(RunBudgetReport {
        depth_budget: state.depth_budget.clone(),
        pricing_contract: None,
        charges: state.charges.clone(),
        dispatch_bindings: state.dispatch_bindings.values().cloned().collect(),
        cost_complete: state.cost_complete,
        limits,
        max_duration_seconds,
        sources,
        consumed: BudgetAmount {
            tokens: state.consumed_tokens,
            cost_usd: state.cost_complete.then_some(state.consumed_cost_usd),
        },
        reserved: BudgetAmount {
            tokens: state.reserved_tokens,
            cost_usd: reserved_cost_complete.then_some(state.reserved_cost_usd),
        },
        committed: BudgetAmount {
            tokens: committed_tokens,
            cost_usd: committed_cost_complete.then_some(committed_cost_usd),
        },
        remaining: BudgetRemaining {
            soft_tokens: limits
                .soft_tokens
                .map(|limit| limit.saturating_sub(committed_tokens)),
            hard_tokens: limits
                .hard_tokens
                .map(|limit| limit.saturating_sub(committed_tokens)),
            soft_cost_usd: committed_cost_complete
                .then(|| {
                    limits
                        .soft_cost_usd
                        .map(|limit| cost_remaining(limit, committed_cost_usd))
                        .transpose()
                })
                .transpose()?
                .flatten(),
            hard_cost_usd: committed_cost_complete
                .then(|| {
                    limits
                        .hard_cost_usd
                        .map(|limit| cost_remaining(limit, committed_cost_usd))
                        .transpose()
                })
                .transpose()?
                .flatten(),
            max_duration_seconds: max_duration_seconds
                .map(|limit| limit.saturating_sub(elapsed.as_secs())),
        },
        elapsed_seconds: elapsed.as_secs(),
        roles,
        active_reservations: state.active.len(),
        usage_complete: state.usage_complete,
        action,
        new_dispatch_allowed,
        reasons: reasons.into_iter().collect(),
    })
}

fn checked_cost_add(left: f64, right: f64) -> Result<f64> {
    let total = left + right;
    if total.is_finite() {
        Ok(total)
    } else {
        Err(BudgetError::CostOverflow)
    }
}

fn cost_tolerance(left: f64, right: f64) -> f64 {
    f64::EPSILON * left.abs().max(right.abs()) * 8.0
}

fn cost_exceeds(value: f64, limit: f64) -> bool {
    value - limit > cost_tolerance(value, limit)
}

fn cost_reaches(value: f64, limit: f64) -> bool {
    !cost_exceeds(limit, value)
}

fn cost_remaining(limit: f64, committed: f64) -> Result<f64> {
    if cost_reaches(committed, limit) {
        Ok(0.0)
    } else {
        checked_cost_sub(limit, committed)
    }
}

fn checked_cost_sub(total: f64, amount: f64) -> Result<f64> {
    let remaining = total - amount;
    if !remaining.is_finite() {
        return Err(BudgetError::CostOverflow);
    }
    if remaining < -cost_tolerance(total, amount) {
        return Err(BudgetError::InconsistentState);
    }
    Ok(remaining.max(0.0))
}

/// Registered-account fixture shared by the quota-ceiling tests.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) mod account_ceiling_fixture {
    use super::*;
    use crate::account_usage_sink::DurableAccountBinding;
    use crate::optimizer::quota_pools::{
        AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
        RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
    };
    use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
    use coding_agent_manager_lib::account_limits::{AccountLimits, AccountLimitsStore};
    use coding_agent_manager_lib::account_usage::{
        Measurement, UsageRecorder, UsageUnit, WindowRef,
    };
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
    use coding_agent_manager_lib::paths::stored_accounts_path;

    pub(crate) struct CeilingFixture {
        pub data: tempfile::TempDir,
        pub config: QuotaConfig,
        pub pool: PoolKey,
        pub binding: DurableAccountBinding,
    }

    /// A registered `provider` account `account_id` whose pool for `runtime` has
    /// `capacity` tokens, a 50% hard ceiling and `consumed` tokens already used.
    pub(crate) fn fixture(
        runtime: &str,
        provider: &str,
        account_id: &str,
        capacity: u64,
        consumed: f64,
    ) -> CeilingFixture {
        let data = tempfile::tempdir().expect("data dir");
        let incarnation = StoredAccountRegistry::new(stored_accounts_path(data.path()))
            .enroll_complete_under_lock(
                provider,
                account_id,
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
                |_| Ok(Some(account_id.to_owned())),
            )
            .expect("enroll")
            .expect("incarnation");
        AccountLimitsStore::load(data.path())
            .and_then(|mut store| {
                store.set(
                    provider,
                    account_id,
                    &incarnation,
                    AccountLimits {
                        hard_threshold: Some(0.5),
                        ..AccountLimits::default()
                    },
                )
            })
            .expect("limits");
        let now = unix_now().expect("now");
        let binding = DurableAccountBinding {
            provider_id: provider.to_owned(),
            account_id: account_id.to_owned(),
            account_incarnation: incarnation.clone(),
        };
        assert!(UsageRecorder::new(data.path())
            .record_attributed(
                &WindowRef {
                    provider_id: provider,
                    account_id,
                    account_incarnation: &incarnation,
                    window_label: "unbounded",
                    resets_at_unix: None,
                },
                UsageUnit::Tokens,
                "ws-existing",
                consumed,
                1,
                Measurement::Observed,
                i64::try_from(now).expect("now fits"),
            )
            .expect("record"));
        let pool = EntitlementDescriptor {
            runtime: crate::optimizer::ids::RuntimeSlug::new(runtime).expect("runtime"),
            account: AccountId::new(account_id).expect("account"),
            pool_kind: PoolKind::Metered,
            window: ResetWindow::None,
            nominal_capacity: NominalCapacity::Units(capacity),
            rate_limits: RateLimits::default(),
            priority_tier: None,
            exhaustion_behavior: ExhaustionBehavior::FailClosed,
            authorized_alternatives: Vec::new(),
            declared_list_price_microunits: Some(1),
        };
        let key = pool.key();
        CeilingFixture {
            data,
            config: QuotaConfig {
                version: QUOTA_CONFIG_VERSION,
                pools: vec![pool],
            },
            pool: key,
            binding,
        }
    }

    impl CeilingFixture {
        /// The quota config with a second pool of another runtime, so the run has
        /// several pools and the sole-pool admission hold does not apply.
        pub(crate) fn multi_pool_config(&self) -> QuotaConfig {
            let mut config = self.config.clone();
            let mut other = config.pools[0].clone();
            other.runtime = crate::optimizer::ids::RuntimeSlug::new("codex").expect("runtime");
            other.account = AccountId::new("other").expect("account");
            other.nominal_capacity = NominalCapacity::Unknown;
            config.pools.push(other);
            config
        }
    }

    impl RunBudgetLedger {
        /// Freeze `pool` to `binding` and point the durable documents at `data`,
        /// as attaching the quota config does against the real data directory.
        pub(crate) fn freeze_pool_for_test(
            &self,
            pool: PoolKey,
            binding: DurableAccountBinding,
            data: &Path,
        ) -> Result<()> {
            let mut rolling = self
                .lock_rolling()?
                .ok_or_else(|| BudgetError::QuotaConfigInvalid("no quota config".to_owned()))?;
            rolling.frozen_bindings.insert(pool, binding);
            rolling.usage_data_dir = Some(data.to_path_buf());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::{
        io::Read,
        process::{Command, Stdio},
    };
    use std::{
        sync::{Arc, Barrier},
        thread,
    };

    #[test]
    fn capacity_settlement_releases_estimates_without_bypassing_token_ceiling() {
        for reported_tokens in [Some(0), Some(18), None, Some(1_000), Some(1_100)] {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(1_000),
                ..Default::default()
            })
            .unwrap();
            let reservation = ledger
                .reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens: 400,
                    cost_usd: None,
                })
                .unwrap()
                .reservation()
                .unwrap()
                .clone();
            let settled = ledger
                .reconcile_for_runtime_if_configured(
                    reservation.id,
                    UsageMeasurement::ProviderCapacityRejected { reported_tokens },
                    Some("vibe"),
                )
                .unwrap();
            let charged = reported_tokens.unwrap_or(400);
            assert_eq!(settled.report.consumed.tokens, charged);
            assert_eq!(settled.report.reserved.tokens, 0);
            assert_eq!(settled.report.active_reservations, 0);
            assert_eq!(settled.report.usage_complete, reported_tokens.is_some());
            assert_eq!(settled.report.consumed.cost_usd, None);
            assert_eq!(
                settled.report.new_dispatch_allowed,
                reported_tokens.is_some() && charged < 1_000
            );
            assert_eq!(settled.report.charges[0].tokens, charged);
            // Admission still checks the next reservation against remaining tokens.
            assert!(matches!(
                ledger
                    .reserve(BudgetReservationRequest {
                        role: AgentRole::Auditor,
                        tokens: 1_001 - charged.min(1_000),
                        cost_usd: None,
                    })
                    .unwrap(),
                BudgetAdmission::Refused { .. }
            ));
            assert!(ledger
                .reconcile(reservation.id, UsageMeasurement::Missing)
                .is_err());
        }
    }

    #[test]
    fn capacity_settlement_cannot_make_unknown_usd_spend_enforceable() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_cost_usd: Some(2.0),
            ..Default::default()
        })
        .unwrap();
        let reservation = ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 400,
                cost_usd: Some(1.0),
            })
            .unwrap()
            .reservation()
            .unwrap()
            .clone();
        let settled = ledger
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::ProviderCapacityRejected {
                    reported_tokens: Some(18),
                },
                Some("vibe"),
            )
            .unwrap();
        assert_eq!(settled.report.consumed.tokens, 18);
        assert!(!settled.report.cost_complete);
        assert!(!settled.report.new_dispatch_allowed);
        assert!(matches!(
            ledger
                .reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens: 1,
                    cost_usd: Some(0.01),
                })
                .unwrap(),
            BudgetAdmission::Refused { .. }
        ));
    }

    #[test]
    fn mid_session_capacity_without_export_never_reopens_estimated_token_budget() {
        for measurement in [
            UsageMeasurement::ProviderCapacityRejected {
                reported_tokens: None,
            },
            // A partial export is only a floor: earlier turns can exceed the
            // 400k estimate while the native launch allows up to 10M tokens.
            UsageMeasurement::Estimated {
                tokens: 2_000_000,
                cost_usd: None,
            },
            UsageMeasurement::Missing,
        ] {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(3_000_000),
                ..Default::default()
            })
            .unwrap();
            let reservation = ledger
                .reserve(BudgetReservationRequest {
                    role: AgentRole::Worker,
                    tokens: 400_000,
                    cost_usd: None,
                })
                .unwrap()
                .reservation()
                .unwrap()
                .clone();
            let settled = ledger
                .reconcile_for_runtime_if_configured(
                    reservation.id,
                    measurement.clone(),
                    Some("vibe"),
                )
                .unwrap();
            assert!(!settled.report.usage_complete);
            assert!(!settled.report.new_dispatch_allowed);
            if matches!(measurement, UsageMeasurement::Estimated { .. }) {
                assert_eq!(settled.report.consumed.tokens, 2_000_000);
            }
            assert!(matches!(
                ledger
                    .reserve(BudgetReservationRequest {
                        role: AgentRole::Worker,
                        tokens: 1,
                        cost_usd: None,
                    })
                    .unwrap(),
                BudgetAdmission::Refused { .. }
            ));
        }
    }

    fn token_limits(soft_tokens: usize, hard_tokens: usize) -> RunBudgetLimits {
        RunBudgetLimits {
            soft_tokens: Some(soft_tokens),
            hard_tokens: Some(hard_tokens),
            soft_cost_usd: None,
            hard_cost_usd: None,
        }
    }

    fn cost_limits(soft_cost_usd: f64, hard_cost_usd: f64) -> RunBudgetLimits {
        RunBudgetLimits {
            soft_tokens: None,
            hard_tokens: None,
            soft_cost_usd: Some(soft_cost_usd),
            hard_cost_usd: Some(hard_cost_usd),
        }
    }

    fn request(tokens: usize, cost_usd: Option<f64>) -> BudgetReservationRequest {
        BudgetReservationRequest {
            role: AgentRole::Worker,
            tokens,
            cost_usd,
        }
    }

    fn admitted_reservation(admission: BudgetAdmission) -> BudgetReservation {
        match admission {
            BudgetAdmission::Admitted { reservation, .. } => reservation,
            BudgetAdmission::Refused { refusal, .. } => {
                panic!("expected admitted reservation, got {refusal:?}")
            }
        }
    }

    #[test]
    fn checkpoint_recovery_settles_multiple_grants_once_at_reservation_floors() {
        let ledger = RunBudgetLedger::new(token_limits(900, 1000)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(10, Some(0.25))).unwrap());
        let second = admitted_reservation(ledger.reserve(request(20, Some(0.5))).unwrap());
        for reservation in [&first, &second] {
            let grant = ledger.live_token_grant(reservation.id).unwrap().unwrap();
            ledger
                .bind_dispatch(
                    reservation.id,
                    BudgetDispatchInvocation {
                        run_id: "recovery".into(),
                        assignment_id: format!("worker-{}", reservation.id.get()),
                        parent_id: Some("parent".into()),
                        attempt: 1,
                        runtime: "codex".into(),
                        account: BudgetAccountIdentity::LocalAuth,
                        command_sha256: "b".repeat(64),
                    },
                    &grant,
                )
                .unwrap();
        }
        let original = ledger.report().unwrap();
        let reservations = [(first.id.get(), first.clone()), (second.id.get(), second)]
            .into_iter()
            .collect();
        let partial = original
            .reconcile_interrupted_dispatches_matching(&reservations, Some(first.id.get()))
            .unwrap();
        assert_eq!(partial.consumed.tokens, 10);
        assert_eq!(partial.active_reservations, 1);
        assert_eq!(partial.reserved.cost_usd, Some(0.5));
        let recovered = partial
            .reconcile_interrupted_dispatches(&reservations)
            .unwrap();
        assert_eq!(recovered.consumed.tokens, 30);
        assert_eq!(recovered.reserved.tokens, 0);
        assert_eq!(recovered.active_reservations, 0);
        assert_eq!(recovered.charges.len(), 2);
        assert_eq!(recovered.reserved.cost_usd, Some(0.0));
        assert_eq!(recovered.consumed.cost_usd, None);
        assert!(!recovered.new_dispatch_allowed);
        assert!(!recovered.usage_complete);
        assert_eq!(
            recovered,
            recovered
                .reconcile_interrupted_dispatches(&reservations)
                .unwrap()
        );
    }

    #[test]
    fn cancelled_wait_token_preserves_immediate_budget_admission_and_refusal() {
        let ledger = RunBudgetLedger::new(token_limits(100_000, 220_000)).unwrap();
        let review = admitted_reservation(
            ledger
                .reserve_waiting_for_live_grants(
                    BudgetReservationRequest {
                        role: AgentRole::Auditor,
                        tokens: 1_000,
                        cost_usd: Some(0.1),
                    },
                    Duration::ZERO,
                    || true,
                )
                .unwrap(),
        );
        assert_eq!(review.role, AgentRole::Auditor);
        assert_eq!(ledger.report().unwrap().reserved.tokens, 1_000);
        ledger.release(review.id).unwrap();
        assert_eq!(ledger.report().unwrap().active_reservations, 0);
        assert!(matches!(
            ledger
                .reserve_waiting_for_live_grants(
                    request(220_001, Some(0.1)),
                    Duration::ZERO,
                    || true,
                )
                .unwrap(),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling { .. },
                ..
            }
        ));
        assert_eq!(ledger.report().unwrap().reserved.tokens, 0);
    }

    #[test]
    fn cancelled_live_grant_wait_cannot_admit_after_settlement() {
        let ledger = RunBudgetLedger::new(token_limits(100_000, 220_000)).unwrap();
        let child = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
        let grant = ledger.live_token_grant(child.id).unwrap().unwrap();
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiting_ledger = ledger.clone();
        let waiting_cancelled = Arc::clone(&cancelled);
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let mut checks = 0;
            let result = waiting_ledger.reserve_waiting_for_live_grants(
                request(1_000, Some(0.1)),
                Duration::from_secs(2),
                || {
                    checks += 1;
                    if checks == 2 {
                        waiting_tx.send(()).unwrap();
                    }
                    waiting_cancelled.load(std::sync::atomic::Ordering::SeqCst)
                },
            );
            done_tx.send(result).unwrap();
        });
        waiting_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("entered grant wait");
        assert!(!grant.stopped());
        cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        ledger
            .reconcile(
                child.id,
                UsageMeasurement::Reliable {
                    tokens: 37_000,
                    cost_usd: Some(0.1),
                },
            )
            .unwrap();
        assert!(matches!(
            done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("cancelled grant wait terminates"),
            Err(BudgetError::AdmissionCancelled)
        ));
        waiter.join().unwrap();
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 37_000);
        assert_eq!(report.reserved.tokens, 0);
        assert_eq!(report.active_reservations, 0);
    }

    #[test]
    fn ssh_inherited_budget_stop_can_poll_during_a_live_grant_wait() {
        use crate::{external_agent::ExternalAgentCommand, process_runner::ProcessCancellation};
        use std::sync::atomic::{AtomicU64, Ordering};

        for case in ["settled", "cancelled", "deadline", "unknown usage"] {
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            let peer = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let grant = ledger.live_token_grant(sibling.id).unwrap().unwrap();
            assert_eq!(grant.tokens(), 50, "{case}");

            let mut command = ExternalAgentCommand::codex(
                "codex",
                ".",
                "prompt",
                "log",
                "report",
                Duration::from_secs(2),
            );
            command.live_budget_stop = ledger.live_cost_stop_handle(peer.id);
            let parent = ProcessCancellation::new();
            let inherited = command.live_cost_cancellation_scope(&parent).unwrap();
            let clock = Arc::new(AtomicU64::new(0));
            let deadline_clock = Arc::clone(&clock);
            let recapture = inherited
                .child_scope_with_stop_check(move || deadline_clock.load(Ordering::SeqCst) >= 50);
            assert!(!recapture.is_cancelled(), "{case}");

            let request = request(40, None);
            assert!(ledger
                .request_waits_for_live_grants(&ledger.lock_state().unwrap(), &request)
                .unwrap());
            let mut polls = 0;
            let result =
                ledger.reserve_waiting_for_live_grants(request, Duration::from_secs(2), || {
                    // Fail immediately on the original implementation instead of
                    // deadlocking this test when the real stop handle reenters.
                    assert!(
                        ledger.inner.try_lock().is_ok(),
                        "stop callback held the ledger: {case}"
                    );
                    polls += 1;
                    if polls == 2 {
                        ledger
                            .reconcile(
                                sibling.id,
                                if case == "unknown usage" {
                                    UsageMeasurement::Missing
                                } else {
                                    UsageMeasurement::Reliable {
                                        tokens: 20,
                                        cost_usd: None,
                                    }
                                },
                            )
                            .unwrap();
                        match case {
                            "cancelled" => parent.cancel(),
                            "deadline" => clock.store(50, Ordering::SeqCst),
                            _ => {}
                        }
                    }
                    recapture.is_cancelled()
                });
            assert_eq!(polls, 2, "{case}");
            let report = ledger.report().unwrap();
            if case == "settled" {
                let local = admitted_reservation(result.unwrap());
                assert_eq!(local.tokens, 40);
                assert_eq!(report.active_reservations, 2);
                assert_eq!(report.reserved.tokens, 60);
                ledger.release(local.id).unwrap();
            } else {
                assert!(
                    matches!(result, Err(BudgetError::AdmissionCancelled)),
                    "{case}"
                );
                assert_eq!(report.active_reservations, 1);
                assert_eq!(report.reserved.tokens, 20);
                if case == "unknown usage" {
                    assert!(inherited.is_cancelled());
                    assert!(!parent.is_cancelled());
                    assert!(!report.usage_complete);
                }
            }
            ledger.release(peer.id).unwrap();
            assert_eq!(ledger.report().unwrap().active_reservations, 0);
        }
    }

    #[test]
    fn live_grant_admission_wait_has_finite_deadline_and_cancellation() {
        let ledger = RunBudgetLedger::new(token_limits(100_000, 220_000)).unwrap();
        let child = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
        let grant = ledger.live_token_grant(child.id).unwrap().unwrap();
        assert!(matches!(
            ledger.reserve_waiting_for_live_grants(
                request(1_000, Some(0.1)),
                Duration::ZERO,
                || false,
            ),
            Err(BudgetError::AdmissionWaitExpired)
        ));
        assert!(matches!(
            ledger.reserve_waiting_for_live_grants(
                request(1_000, Some(0.1)),
                Duration::from_secs(1),
                || true,
            ),
            Err(BudgetError::AdmissionCancelled)
        ));
        assert!(!grant.stopped());
        assert_eq!(ledger.report().unwrap().reserved.tokens, 220_000);
        ledger.release(child.id).unwrap();
        // No grant holder exists: permanent refusals must never enter the wait.
        let ledger = RunBudgetLedger::new(token_limits(50, 100)).unwrap();
        admitted_reservation(ledger.reserve(request(60, Some(0.1))).unwrap());
        assert!(matches!(
            ledger
                .reserve_waiting_for_live_grants(request(41, Some(0.1)), Duration::ZERO, || false,)
                .unwrap(),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling { .. },
                ..
            }
        ));
    }

    #[test]
    fn live_grant_admission_wait_wakes_for_settlement_and_terminal_stop() {
        for breach in [false, true] {
            let ledger = RunBudgetLedger::new(token_limits(100_000, 220_000)).unwrap();
            let child = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
            let grant = ledger.live_token_grant(child.id).unwrap().unwrap();
            let waiting_ledger = ledger.clone();
            let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let waiter = std::thread::spawn(move || {
                let mut checks = 0;
                let result = waiting_ledger.reserve_waiting_for_live_grants(
                    BudgetReservationRequest {
                        role: AgentRole::Auditor,
                        tokens: 1_000,
                        cost_usd: Some(0.1),
                    },
                    Duration::from_secs(2),
                    || {
                        checks += 1;
                        if checks == 2 {
                            waiting_tx.send(()).unwrap();
                        }
                        false
                    },
                );
                done_tx.send(result).unwrap();
            });
            waiting_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("entered grant wait");
            assert!(!grant.stopped());
            if breach {
                grant.exhaust();
            } else {
                ledger
                    .reconcile(
                        child.id,
                        UsageMeasurement::Reliable {
                            tokens: 37_000,
                            cost_usd: Some(0.1),
                        },
                    )
                    .unwrap();
            }
            let admission = done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("finite grant wait")
                .unwrap();
            waiter.join().unwrap();
            if breach {
                assert!(matches!(
                    admission,
                    BudgetAdmission::Refused {
                        refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                        ..
                    }
                ));
            } else {
                let review = admitted_reservation(admission);
                assert_eq!(review.role, AgentRole::Auditor);
                assert_eq!(ledger.report().unwrap().consumed.tokens, 37_000);
                ledger.release(review.id).unwrap();
            }
        }
    }

    #[test]
    fn live_grant_releases_unused_balance_without_changing_admission_estimate() {
        let ledger = RunBudgetLedger::new(token_limits(100_000, 220_000)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
        let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        assert_eq!(grant.tokens(), 220_000);
        let (report, wait) = ledger.concurrent_admission_report().unwrap();
        assert!(!report.new_dispatch_allowed);
        assert!(wait);
        assert!(!grant.stopped());
        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 37_000,
                    cost_usd: Some(0.5),
                },
            )
            .unwrap();
        assert_eq!(settled.reservation.tokens, 16_384);
        assert_eq!(settled.charged.tokens, 37_000);
        assert!(grant.stopped());
        let next = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
        assert_eq!(
            ledger.live_token_grant(next.id).unwrap().unwrap().tokens(),
            183_000
        );
    }

    #[test]
    fn live_grant_wait_does_not_override_cost_or_original_reservation_ceiling() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(220_000),
            hard_cost_usd: Some(1.0),
            ..Default::default()
        })
        .unwrap();
        let reservation = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
        ledger.live_token_grant(reservation.id).unwrap().unwrap();
        let (report, wait) = ledger.concurrent_admission_report().unwrap();
        assert!(!report.new_dispatch_allowed);
        assert!(!wait, "held tokens must not mask a reached cost ceiling");

        let ledger = RunBudgetLedger::new(token_limits(100_000, 220_000)).unwrap();
        let reservation =
            admitted_reservation(ledger.reserve(request(220_000, Some(1.0))).unwrap());
        ledger.live_token_grant(reservation.id).unwrap().unwrap();
        assert!(!ledger.concurrent_admission_report().unwrap().1);
    }

    #[test]
    fn disjoint_live_grants_keep_sibling_running_until_uncertain_settlement() {
        let ledger = RunBudgetLedger::new(token_limits(100_000, 220_000)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
        let second = admitted_reservation(ledger.reserve(request(16_384, Some(1.0))).unwrap());
        let a = ledger.live_token_grant(first.id).unwrap().unwrap();
        let b = ledger.live_token_grant(second.id).unwrap().unwrap();
        assert_eq!((a.tokens(), b.tokens()), (110_000, 110_000));
        assert_eq!(ledger.live_token_grant(first.id).unwrap().unwrap(), a);
        assert!(!a.stopped());
        assert!(!b.stopped());
        assert_eq!(ledger.report().unwrap().reserved.tokens, 220_000);
        assert!(matches!(
            ledger.reserve(request(1, Some(0.0))).unwrap(),
            BudgetAdmission::Refused { .. }
        ));
        assert!(
            !a.stopped(),
            "temporary grant exhaustion must not cancel its holder"
        );
        a.exhaust();
        assert!(a.stopped());
        assert!(!b.stopped());
        assert!(!ledger.dispatch_stopped());
        assert!(ledger.concurrent_admission_report().unwrap().1);
        ledger
            .reconcile(
                first.id,
                UsageMeasurement::Estimated {
                    tokens: 120_000,
                    cost_usd: None,
                },
            )
            .unwrap();
        assert!(b.stopped());
        assert!(ledger.dispatch_stopped());
        assert!(!ledger.concurrent_admission_report().unwrap().1);
        let report = ledger.report().unwrap();
        assert_eq!(report.consumed.tokens, 120_000);
        assert_eq!(report.reserved.tokens, 110_000);
        assert!(!report.usage_complete);
        assert!(report.consumed.cost_usd.is_none());
        assert!(!report.new_dispatch_allowed);
        assert!(ledger
            .reconcile(first.id, UsageMeasurement::Missing)
            .is_err());
        ledger.release(second.id).unwrap();
        assert_eq!(ledger.report().unwrap().reserved.tokens, 0);
    }

    #[test]
    fn cumulative_live_observations_stop_the_run_before_settlement() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(25, None)).unwrap());
        let second = admitted_reservation(ledger.reserve(request(25, None)).unwrap());
        let a = ledger
            .live_token_grant_with_limit(first.id, Some(25))
            .unwrap()
            .unwrap();
        let b = ledger
            .live_token_grant_with_limit(second.id, Some(25))
            .unwrap()
            .unwrap();
        assert_eq!((a.tokens(), b.tokens()), (25, 25));

        a.exhaust_with_observed(50);
        a.exhaust_with_observed(40);
        assert!(!ledger.dispatch_stopped());
        assert!(!b.stopped());

        b.exhaust_with_observed(50);
        assert!(ledger.dispatch_stopped());
        assert!(b.stopped());
        let BudgetAdmission::Refused { refusal, report } =
            ledger.reserve(request(1, None)).unwrap()
        else {
            panic!("the run reached its hard ceiling before settlement");
        };
        assert!(matches!(
            refusal,
            BudgetAdmissionRefusal::NewDispatchStopped
        ));
        assert!(report
            .reasons
            .contains(&BudgetReason::HardTokenCeilingReached));
        assert_eq!(report.consumed.tokens, 0);
        assert_eq!(report.reserved.tokens, 50);

        ledger.release(first.id).unwrap();
        a.exhaust_with_observed(75);
        assert_eq!(
            ledger.lock_state().unwrap().live_observed_tokens,
            BTreeMap::from([(second.id, 50)])
        );
    }

    #[test]
    fn below_grant_observation_completes_hard_token_ceiling_in_either_order() {
        for below_grant_first in [false, true] {
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            let first = admitted_reservation(ledger.reserve(request(35, None)).unwrap());
            let second = admitted_reservation(ledger.reserve(request(15, None)).unwrap());
            let a = ledger
                .live_token_grant_with_limit(first.id, Some(60))
                .unwrap()
                .unwrap();
            let b = ledger
                .live_token_grant_with_limit(second.id, Some(60))
                .unwrap()
                .unwrap();
            assert_eq!((a.tokens(), b.tokens()), (60, 40));

            let mut observations = [(&a, 70), (&b, 30)];
            if below_grant_first {
                observations.swap(0, 1);
            }
            let [(first, first_tokens), (second, second_tokens)] = observations;
            first.record_observed(first_tokens);
            if first_tokens >= first.tokens() {
                first.exhaust_with_observed(first_tokens);
            }
            first.record_observed(first_tokens - 1);
            assert!(!ledger.dispatch_stopped());
            assert!(!second.stopped());

            second.record_observed(second_tokens);
            let state = ledger.lock_state().unwrap();
            assert!(state.force_stop);
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
            drop(state);
            assert!(a.stopped());
            assert!(b.stopped());
        }
    }

    #[test]
    fn settled_and_live_observed_tokens_stop_active_sibling_at_hard_ceiling() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        let live = admitted_reservation(ledger.reserve(request(50, None)).unwrap());
        let settling = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let grant = ledger.live_token_grant(live.id).unwrap().unwrap();
        assert!(grant.tokens() > 60);
        grant.record_observed(60);
        assert!(!grant.stopped());
        assert!(!ledger.dispatch_stopped());

        let settled = ledger
            .reconcile(
                settling.id,
                UsageMeasurement::Reliable {
                    tokens: 40,
                    cost_usd: Some(0.0),
                },
            )
            .unwrap();

        assert_eq!(settled.report.consumed.tokens, 40);
        assert_eq!(settled.report.active_reservations, 1);
        assert!(ledger.dispatch_stopped());
        assert!(grant.stopped());
        assert!(settled
            .report
            .reasons
            .contains(&BudgetReason::HardTokenCeilingReached));
    }

    #[test]
    fn live_overshoot_reduces_headroom_for_new_reservations() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(25, None)).unwrap());
        let second = admitted_reservation(ledger.reserve(request(25, None)).unwrap());
        let grant = ledger
            .live_token_grant_with_limit(first.id, Some(25))
            .unwrap()
            .unwrap();

        grant.exhaust_with_observed(50);
        assert_eq!(
            ledger
                .lock_state()
                .unwrap()
                .active_committed_tokens()
                .unwrap(),
            75
        );
        assert!(ledger.report().unwrap().new_dispatch_allowed);
        let BudgetAdmission::Refused { refusal, .. } = ledger.reserve(request(26, None)).unwrap()
        else {
            panic!("live overshoot leaves only 25 tokens for a new reservation");
        };
        assert!(matches!(
            refusal,
            BudgetAdmissionRefusal::HardTokenCeiling {
                limit: 100,
                committed: 75,
                requested: 26,
            }
        ));
        assert!(ledger.lock_state().unwrap().active.contains_key(&second.id));
    }

    fn ledger_with_planned_sibling() -> RunBudgetLedger {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        ledger
            .configure_planned_dispatches(vec![PlannedBudgetDispatch {
                owner: "second-owner".into(),
                task_id: "second-worker".into(),
                role: AgentRole::Worker,
                estimate_tokens: 60,
            }])
            .unwrap();
        ledger
            .protect_concurrent_dispatch_owners(
                ["first-owner", "second-owner"]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
        ledger
    }

    fn reserve_planned_sibling(ledger: &RunBudgetLedger) -> BudgetReservation {
        admitted_reservation(
            ledger
                .reserve_dispatch_waiting_for_live_grants(
                    request(60, None),
                    Some(("second-worker", Some("second-owner"))),
                    Duration::ZERO,
                    || false,
                )
                .unwrap(),
        )
    }

    #[test]
    fn partitioned_grant_exhaustion_preserves_bound_and_unbound_siblings() {
        for sibling_has_grant in [false, true] {
            let ledger = ledger_with_planned_sibling();
            let first = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
            let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
            assert_eq!(grant.tokens(), 40);
            assert!(ledger
                .lock_state()
                .unwrap()
                .partitioned_grants
                .contains(&first.id));
            let sibling = reserve_planned_sibling(&ledger);
            let sibling_grant =
                sibling_has_grant.then(|| ledger.live_token_grant(sibling.id).unwrap().unwrap());
            let report = ledger.report().unwrap();
            assert_eq!(report.consumed.tokens, 0);
            assert_eq!(report.reserved.tokens, 100);

            grant.exhaust();

            assert!(grant.stopped());
            assert!(!ledger.dispatch_stopped());
            let sibling_grant = sibling_grant
                .unwrap_or_else(|| ledger.live_token_grant(sibling.id).unwrap().unwrap());
            assert_eq!(sibling_grant.tokens(), 60);
            assert!(!sibling_grant.stopped());
            let state = ledger.lock_state().unwrap();
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::LiveTokenGrantExhausted));
            assert!(!state
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
        }
    }

    #[test]
    fn sibling_reserved_before_first_grant_is_protected_from_exhaustion() {
        for sibling_bound_before_exhaustion in [false, true] {
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(100),
                ..Default::default()
            })
            .unwrap();
            let first = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(60, None)).unwrap());
            let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
            let sibling_grant = sibling_bound_before_exhaustion
                .then(|| ledger.live_token_grant(sibling.id).unwrap().unwrap());
            assert_eq!(grant.tokens(), 40);
            assert!(ledger
                .lock_state()
                .unwrap()
                .partitioned_grants
                .contains(&first.id));

            grant.exhaust();

            let sibling_grant = sibling_grant
                .unwrap_or_else(|| ledger.live_token_grant(sibling.id).unwrap().unwrap());
            assert_eq!(sibling_grant.tokens(), 60);
            assert!(!sibling_grant.stopped());
            let state = ledger.lock_state().unwrap();
            assert!(!state.force_stop);
            assert_eq!(state.exhausted_grants, BTreeSet::from([first.id]));
        }
    }

    #[test]
    fn capped_grant_exhaustion_protects_sibling_reserved_after_binding() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let grant = ledger
            .live_token_grant_with_limit(first.id, Some(25))
            .unwrap()
            .unwrap();
        assert_eq!(grant.tokens(), 25);
        assert!(ledger.lock_state().unwrap().partitioned_grants.is_empty());
        let sibling = admitted_reservation(ledger.reserve(request(20, None)).unwrap());

        grant.exhaust();

        assert!(grant.stopped());
        let sibling_grant = ledger.live_token_grant(sibling.id).unwrap().unwrap();
        assert!(!sibling_grant.stopped());
        let state = ledger.lock_state().unwrap();
        assert!(!state.force_stop);
        assert_eq!(state.exhausted_grants, BTreeSet::from([first.id]));
    }

    #[test]
    fn capped_worker_exhaustion_after_sibling_settles_stops_dispatch() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        let w1 = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let w2 = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        ledger.configure_live_token_limit(w1.id, 25).unwrap();
        let w1_grant = ledger.live_token_grant(w1.id).unwrap().unwrap();
        assert_eq!(w1_grant.tokens(), 25);
        assert!(!ledger
            .lock_state()
            .unwrap()
            .partitioned_grants
            .contains(&w1.id));

        ledger
            .reconcile(
                w2.id,
                UsageMeasurement::Reliable {
                    tokens: 20,
                    cost_usd: Some(0.0),
                },
            )
            .unwrap();
        assert!(!ledger.dispatch_stopped());
        w1_grant.exhaust();
        assert!(ledger.dispatch_stopped());
        assert!(ledger.lock_state().unwrap().exhausted_grants.is_empty());

        let settled = ledger
            .reconcile(
                w1.id,
                UsageMeasurement::Reliable {
                    tokens: 25,
                    cost_usd: Some(0.0),
                },
            )
            .unwrap();
        assert_eq!(settled.report.consumed.tokens, 45);
        assert!(ledger.dispatch_stopped());
    }

    #[test]
    fn capped_worker_exhaustion_after_coordinator_retires_stops_dispatch() {
        for retire_sibling in [false, true] {
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            ledger
                .configure_planned_dispatches(vec![
                    PlannedBudgetDispatch {
                        owner: "coord-a".into(),
                        task_id: "worker-a".into(),
                        role: AgentRole::Worker,
                        estimate_tokens: 20,
                    },
                    // coord-a's continuation remains pending while its Worker runs.
                    PlannedBudgetDispatch {
                        owner: "coord-a".into(),
                        task_id: "coord-a".into(),
                        role: AgentRole::ChildOrchestrator,
                        estimate_tokens: 20,
                    },
                    PlannedBudgetDispatch {
                        owner: "coord-b".into(),
                        task_id: "coord-b".into(),
                        role: AgentRole::ChildOrchestrator,
                        estimate_tokens: 20,
                    },
                ])
                .unwrap();
            ledger
                .protect_concurrent_dispatch_owners(
                    ["coord-a", "coord-b"].into_iter().map(str::to_owned),
                )
                .unwrap();
            let worker = admitted_reservation(
                ledger
                    .reserve_dispatch_waiting_for_live_grants(
                        request(20, None),
                        Some(("worker-a", Some("coord-a"))),
                        Duration::ZERO,
                        || false,
                    )
                    .unwrap(),
            );
            let grant = ledger
                .live_token_grant_with_limit(worker.id, Some(25))
                .unwrap()
                .unwrap();
            assert_eq!(grant.tokens(), 25);
            {
                let state = ledger.lock_state().unwrap();
                assert!(!state.partitioned_grants.contains(&worker.id));
                assert!(state.concurrent_dispatch_owners.contains("coord-a"));
                assert!(state.concurrent_dispatch_owners.contains("coord-b"));
            }

            if retire_sibling {
                ledger.retire_planned_dispatch_owner("coord-b").unwrap();
                assert!(!ledger
                    .lock_state()
                    .unwrap()
                    .concurrent_dispatch_owners
                    .contains("coord-b"));
            }

            grant.exhaust();

            assert!(grant.stopped());
            assert_eq!(ledger.dispatch_stopped(), retire_sibling);
            let state = ledger.lock_state().unwrap();
            if retire_sibling {
                assert!(state.exhausted_grants.is_empty());
            } else {
                assert!(state.exhausted_grants.contains(&worker.id));
            }
        }
    }

    #[test]
    fn capped_batch_worker_exhaustion_only_protects_unstarted_or_active_siblings() {
        for (sibling_started, sibling_settled) in [(false, false), (true, false), (true, true)] {
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            ledger
                .set_concurrent_worker_batch("owner", [("w1", 20), ("w2", 20)].into_iter())
                .unwrap();
            let reserve_worker = |task| {
                admitted_reservation(
                    ledger
                        .reserve_dispatch_waiting_for_live_grants(
                            request(20, None),
                            Some((task, Some("owner"))),
                            Duration::ZERO,
                            || false,
                        )
                        .unwrap(),
                )
            };
            let w1 = reserve_worker("w1");
            let w1_grant = ledger
                .live_token_grant_with_limit(w1.id, Some(25))
                .unwrap()
                .unwrap();
            assert_eq!(w1_grant.tokens(), 25);
            assert!(ledger.lock_state().unwrap().partitioned_grants.is_empty());

            if sibling_started {
                let w2 = reserve_worker("w2");
                if sibling_settled {
                    ledger
                        .reconcile(
                            w2.id,
                            UsageMeasurement::Reliable {
                                tokens: 20,
                                cost_usd: Some(0.0),
                            },
                        )
                        .unwrap();
                    let state = ledger.lock_state().unwrap();
                    assert_eq!(state.active.len(), 1);
                    assert_eq!(
                        state.concurrent_worker_batches["owner"]["w2"].1,
                        Some(w2.id)
                    );
                }
            }

            assert!(!ledger.dispatch_stopped());
            w1_grant.exhaust();
            assert!(w1_grant.stopped());
            let state = ledger.lock_state().unwrap();
            assert_eq!(state.force_stop, sibling_settled);
            assert_eq!(state.exhausted_grants.contains(&w1.id), !sibling_settled);
        }
    }

    #[test]
    fn single_owner_batch_preserves_an_unstarted_workers_headroom() {
        for planned in [true, false] {
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            if planned {
                ledger
                    .configure_planned_dispatches(vec![PlannedBudgetDispatch {
                        owner: "owner".into(),
                        task_id: "sibling".into(),
                        role: AgentRole::Worker,
                        estimate_tokens: 65,
                    }])
                    .unwrap();
            }
            ledger
                .protect_concurrent_dispatch_owners(std::iter::once("owner".into()))
                .unwrap();
            ledger
                .set_concurrent_worker_batch("owner", [("first", 20), ("sibling", 65)].into_iter())
                .unwrap();
            let reserve_worker = |task, tokens| {
                admitted_reservation(
                    ledger
                        .reserve_dispatch_waiting_for_live_grants(
                            request(tokens, None),
                            Some((task, Some("owner"))),
                            Duration::ZERO,
                            || false,
                        )
                        .unwrap(),
                )
            };
            let first = reserve_worker("first", 20);
            let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
            assert_eq!(grant.tokens(), 27, "planned={planned}");
            let binding = ledger
                .bind_dispatch(
                    first.id,
                    BudgetDispatchInvocation {
                        run_id: "single-owner-batch".into(),
                        assignment_id: "first".into(),
                        parent_id: Some("owner".into()),
                        attempt: 1,
                        runtime: "codex".into(),
                        account: BudgetAccountIdentity::LocalAuth,
                        command_sha256: "b".repeat(64),
                    },
                    &grant,
                )
                .unwrap();
            assert_eq!(binding.grant_tokens, 27);

            grant.exhaust();

            assert!(grant.stopped());
            assert!(!ledger.dispatch_stopped());
            ledger
                .reconcile(
                    first.id,
                    UsageMeasurement::Reliable {
                        tokens: 27,
                        cost_usd: Some(0.0),
                    },
                )
                .unwrap();
            let sibling = reserve_worker("sibling", 65);
            let sibling_grant = ledger.live_token_grant(sibling.id).unwrap().unwrap();
            assert_eq!(sibling_grant.tokens(), 73, "planned={planned}");
            assert!(!sibling_grant.stopped());
        }
    }

    #[test]
    fn auditor_grant_preserves_unplanned_batch_worker_headroom() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        ledger
            .set_concurrent_worker_batch("owner", [("w1", 40), ("w2", 40)].into_iter())
            .unwrap();
        let reserve_and_bind = |task, role, tokens| {
            let reservation = admitted_reservation(
                ledger
                    .reserve_dispatch_waiting_for_live_grants(
                        BudgetReservationRequest {
                            role,
                            tokens,
                            cost_usd: None,
                        },
                        Some((task, Some("owner"))),
                        Duration::ZERO,
                        || false,
                    )
                    .unwrap(),
            );
            let grant = ledger.live_token_grant(reservation.id).unwrap().unwrap();
            ledger
                .bind_dispatch(
                    reservation.id,
                    BudgetDispatchInvocation {
                        run_id: "batch-headroom".into(),
                        assignment_id: task.into(),
                        parent_id: Some("owner".into()),
                        attempt: 1,
                        runtime: "codex".into(),
                        account: BudgetAccountIdentity::LocalAuth,
                        command_sha256: "b".repeat(64),
                    },
                    &grant,
                )
                .unwrap()
                .grant_tokens
        };

        assert_eq!(reserve_and_bind("w1", AgentRole::Worker, 40), 50);
        assert_eq!(reserve_and_bind("audit", AgentRole::Auditor, 10), 10);
        assert_eq!(ledger.report().unwrap().reserved.tokens, 60);
        assert_eq!(reserve_and_bind("w2", AgentRole::Worker, 40), 40);
    }

    #[test]
    fn lone_unbatched_worker_at_explicit_cap_stops_the_run() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        let worker = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        ledger.configure_live_token_limit(worker.id, 25).unwrap();
        let grant = ledger.live_token_grant(worker.id).unwrap().unwrap();
        assert_eq!(grant.tokens(), 25);
        assert!(ledger.lock_state().unwrap().partitioned_grants.is_empty());

        grant.exhaust();

        assert!(ledger.dispatch_stopped());
        assert!(ledger.lock_state().unwrap().exhausted_grants.is_empty());
    }

    #[test]
    fn lone_grant_at_hard_token_ceiling_stops_the_run() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(100),
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(100, None)).unwrap());
        let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        assert_eq!(grant.tokens(), 100);
        assert!(ledger.lock_state().unwrap().partitioned_grants.is_empty());

        grant.exhaust();

        assert!(ledger.dispatch_stopped());
    }

    #[test]
    fn settled_hard_token_ceiling_stops_sibling_after_partitioned_exhaustion() {
        for tokens in [100, 101] {
            let ledger = ledger_with_planned_sibling();
            let first = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
            let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
            let sibling = reserve_planned_sibling(&ledger);
            let sibling_grant = ledger.live_token_grant(sibling.id).unwrap().unwrap();
            grant.exhaust();
            assert!(grant.stopped());
            assert!(!ledger.dispatch_stopped());
            assert!(!sibling_grant.stopped());

            let settled = ledger
                .reconcile(
                    first.id,
                    UsageMeasurement::Reliable {
                        tokens,
                        cost_usd: Some(0.0),
                    },
                )
                .unwrap();

            assert_eq!(settled.report.consumed.tokens, tokens);
            assert!(ledger.dispatch_stopped());
            assert!(sibling_grant.stopped());
            assert!(ledger
                .lock_state()
                .unwrap()
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
        }
    }

    #[test]
    fn observed_hard_token_ceiling_stops_partitioned_and_capped_grants_before_settlement() {
        for cap in [None, Some(20)] {
            for observed in [90, 91] {
                let ledger = ledger_with_planned_sibling();
                let settled = admitted_reservation(ledger.reserve(request(10, None)).unwrap());
                ledger
                    .reconcile(
                        settled.id,
                        UsageMeasurement::Reliable {
                            tokens: 10,
                            cost_usd: Some(0.0),
                        },
                    )
                    .unwrap();
                let worker = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
                let grant = ledger
                    .live_token_grant_with_limit(worker.id, cap)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    ledger
                        .lock_state()
                        .unwrap()
                        .partitioned_grants
                        .contains(&worker.id),
                    cap.is_none(),
                );

                grant.exhaust_with_observed(30);
                assert!(grant.stopped());
                assert!(!ledger.dispatch_stopped());
                assert!(ledger.report().unwrap().new_dispatch_allowed);

                grant.exhaust_with_observed(observed);
                let state = ledger.lock_state().unwrap();
                assert!(state.force_stop);
                assert_eq!(state.consumed_tokens, 10);
                assert!(state.active.contains_key(&worker.id));
                assert!(state
                    .persistent_reasons
                    .contains(&BudgetReason::HardTokenCeilingReached));
                drop(state);

                let admission = ledger
                    .reserve_dispatch_waiting_for_live_grants(
                        request(60, None),
                        Some(("second-worker", Some("second-owner"))),
                        Duration::ZERO,
                        || false,
                    )
                    .unwrap();
                assert!(matches!(
                    admission,
                    BudgetAdmission::Refused {
                        refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                        ..
                    }
                ));
            }
        }
    }

    #[test]
    fn explicit_worker_cap_does_not_mark_a_grant_partitioned() {
        let ledger = ledger_with_planned_sibling();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        // Headroom leaves an allowance of 26 tokens; without partitioning it is 100.
        ledger.configure_live_token_limit(first.id, 25).unwrap();
        let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        assert_eq!(grant.tokens(), 25);
        assert!(!ledger
            .lock_state()
            .unwrap()
            .partitioned_grants
            .contains(&first.id));

        grant.exhaust();
        assert!(grant.stopped());
        assert!(!ledger.dispatch_stopped());
    }

    #[test]
    fn cost_only_hard_ceiling_stops_an_active_sibling_without_a_token_grant() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_cost_usd: Some(1.0),
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let sibling = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
        assert!(ledger.live_token_grant(sibling.id).unwrap().is_none());
        assert!(!stop.stopped());

        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 20,
                    cost_usd: Some(1.0),
                },
            )
            .unwrap();

        assert_eq!(settled.report.consumed.cost_usd, Some(1.0));
        assert!(ledger.dispatch_stopped());
        assert!(stop.stopped());
    }

    #[test]
    fn mixed_hard_ceilings_stop_an_active_sibling_without_a_token_grant() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(100),
            hard_cost_usd: Some(1.0),
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let sibling = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
        assert!(!stop.stopped());

        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 20,
                    cost_usd: Some(1.0),
                },
            )
            .unwrap();

        assert_eq!(settled.report.active_reservations, 1);
        assert!(settled
            .report
            .reasons
            .contains(&BudgetReason::HardCostCeilingReached));
        assert!(stop.stopped());
    }

    #[test]
    fn token_only_ceiling_stops_granted_and_ungranted_siblings() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(100),
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let granted = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let ungranted = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let grant = ledger.live_token_grant(granted.id).unwrap().unwrap();
        let granted_stop = grant.stop_handle();
        let ungranted_stop = ledger.live_cost_stop_handle(ungranted.id).unwrap();
        assert!(!granted_stop.stopped());
        assert!(!ungranted_stop.stopped());

        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 100,
                    cost_usd: None,
                },
            )
            .unwrap();

        assert_eq!(settled.report.active_reservations, 2);
        assert!(ledger.dispatch_stopped());
        assert!(granted_stop.stopped());
        assert!(ungranted_stop.stopped());
    }

    #[test]
    fn settled_hard_cost_ceiling_stops_active_sibling() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(100),
            hard_cost_usd: Some(1.0),
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let sibling = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let sibling_grant = ledger.live_token_grant(sibling.id).unwrap().unwrap();
        let stop = sibling_grant.stop_handle();
        assert!(ledger.live_cost_stop_handle(sibling.id).is_none());
        assert!(!sibling_grant.stopped());
        assert!(!stop.stopped());

        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 20,
                    cost_usd: Some(1.0),
                },
            )
            .unwrap();

        assert_eq!(settled.report.consumed.cost_usd, Some(1.0));
        assert!(ledger.dispatch_stopped());
        assert!(sibling_grant.stopped());
        assert!(stop.stopped());
        assert!(ledger
            .lock_state()
            .unwrap()
            .persistent_reasons
            .contains(&BudgetReason::HardCostCeilingReached));
    }

    #[test]
    fn limits_are_strict_and_ordered() {
        let unknown = serde_json::from_str::<RunBudgetLimits>(
            r#"{"soft_tokens":10,"hard_tokens":20,"extra":1}"#,
        );
        assert!(unknown.is_err());
        assert_eq!(
            RunBudgetLedger::new(token_limits(20, 10)).expect_err("invalid limit order"),
            BudgetError::InvalidLimitOrder { resource: "token" }
        );
        assert_eq!(
            RunBudgetLedger::new(RunBudgetLimits {
                soft_tokens: None,
                hard_tokens: Some(0),
                soft_cost_usd: None,
                hard_cost_usd: None,
            })
            .expect_err("zero limit"),
            BudgetError::ZeroLimit { name: "hard token" }
        );
    }

    #[test]
    fn cli_hard_limits_tighten_plan_limits_and_clamp_soft_thresholds() {
        let plan = RunBudgetLimits {
            soft_tokens: Some(100),
            hard_tokens: Some(200),
            soft_cost_usd: Some(0.5),
            hard_cost_usd: Some(1.0),
        };
        let cli = RunBudgetLimits {
            hard_tokens: Some(50),
            hard_cost_usd: Some(0.4),
            ..RunBudgetLimits::default()
        };

        assert_eq!(
            plan.strictest(cli).expect("compose strictest limits"),
            RunBudgetLimits {
                soft_tokens: Some(50),
                hard_tokens: Some(50),
                soft_cost_usd: Some(0.4),
                hard_cost_usd: Some(0.4),
            }
        );
    }

    #[test]
    fn composed_cli_overrides_persist_plan_and_cli_sources_on_the_ledger() {
        let plan = RunBudgetLimits {
            soft_tokens: Some(100),
            hard_tokens: Some(200),
            soft_cost_usd: Some(0.5),
            hard_cost_usd: Some(1.0),
        };
        let cli = RunBudgetLimits {
            hard_tokens: Some(50),
            hard_cost_usd: Some(0.4),
            ..RunBudgetLimits::default()
        };
        let ledger = RunBudgetLedger::new_composed(plan, cli, Some(600), Some(300))
            .expect("composed ledger");
        let report = ledger.report().expect("composed report");

        assert_eq!(
            report.limits,
            RunBudgetLimits {
                soft_tokens: Some(50),
                hard_tokens: Some(50),
                soft_cost_usd: Some(0.4),
                hard_cost_usd: Some(0.4),
            }
        );
        assert_eq!(report.max_duration_seconds, Some(300));
        assert_eq!(
            report.sources,
            Some(RunBudgetSources {
                plan: RunBudgetSource {
                    limits: plan,
                    max_duration_seconds: Some(600),
                },
                cli: RunBudgetSource {
                    limits: cli,
                    max_duration_seconds: Some(300),
                },
            })
        );

        let plan_only = RunBudgetLedger::new_with_duration(plan, Some(600)).expect("plan ledger");
        assert!(plan_only
            .report()
            .expect("plan-only report")
            .sources
            .is_none());
    }

    #[test]
    fn elapsed_duration_stops_new_dispatch_and_is_reported() {
        let ledger = RunBudgetLedger::new_with_elapsed(
            RunBudgetLimits::default(),
            Some(5),
            Duration::from_secs(6),
        )
        .expect("duration ledger");

        let report = ledger.report().expect("duration report");
        assert_eq!(report.max_duration_seconds, Some(5));
        assert!(report.elapsed_seconds >= 6);
        assert_eq!(report.remaining.max_duration_seconds, Some(0));
        assert!(!report.new_dispatch_allowed);
        assert_eq!(report.action, BudgetAction::OwnerEscalation);
        assert!(report.reasons.contains(&BudgetReason::MaxDurationReached));
        assert!(matches!(
            ledger.reserve(request(1, None)).expect("duration refusal"),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                ..
            }
        ));

        assert_eq!(
            RunBudgetLedger::new_with_duration(RunBudgetLimits::default(), Some(0))
                .expect_err("zero duration must fail"),
            BudgetError::ZeroLimit {
                name: "maximum duration"
            }
        );
    }

    #[test]
    fn soft_ceiling_degrades_and_hard_ceiling_stops_new_dispatch() {
        let ledger = RunBudgetLedger::new(token_limits(50, 100)).expect("ledger");
        let first = ledger.reserve(request(60, None)).expect("reserve");
        assert!(first.reservation().is_some());
        assert_eq!(first.report().action, BudgetAction::Degrade);
        assert!(first.report().new_dispatch_allowed);

        let second = ledger.reserve(request(40, None)).expect("reserve");
        assert_eq!(second.report().committed.tokens, 100);
        assert_eq!(second.report().action, BudgetAction::OwnerEscalation);
        assert!(!second.report().new_dispatch_allowed);

        let refused = ledger.reserve(request(1, None)).expect("refusal");
        assert!(matches!(
            refused,
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                ..
            }
        ));
    }

    #[test]
    fn concurrent_reservations_cannot_oversubscribe_the_hard_ceiling() {
        let ledger =
            Arc::new(RunBudgetLedger::new(token_limits(90, 100)).expect("concurrent ledger"));
        let barrier = Arc::new(Barrier::new(3));
        let handles = (0..2)
            .map(|_| {
                let ledger = Arc::clone(&ledger);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    ledger.reserve(request(60, None))
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();

        let outcomes = handles
            .into_iter()
            .map(|handle| handle.join().expect("reservation thread").expect("ledger"))
            .collect::<Vec<_>>();
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, BudgetAdmission::Admitted { .. }))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        BudgetAdmission::Refused {
                            refusal: BudgetAdmissionRefusal::HardTokenCeiling { .. },
                            ..
                        }
                    )
                })
                .count(),
            1
        );
        assert_eq!(ledger.report().expect("report").reserved.tokens, 60);
    }

    #[test]
    fn soft_and_exact_hard_cost_boundaries_degrade_then_stop() {
        let ledger = RunBudgetLedger::new(cost_limits(0.5, 1.0)).expect("cost ledger");
        let first = ledger
            .reserve(request(100, Some(0.5)))
            .expect("soft-boundary reservation");
        assert!(first.reservation().is_some());
        assert_eq!(first.report().action, BudgetAction::Degrade);
        assert!(first.report().new_dispatch_allowed);
        assert!(first
            .report()
            .reasons
            .contains(&BudgetReason::SoftCostCeilingReached));

        let exact = ledger
            .reserve(request(100, Some(0.5)))
            .expect("exact hard-boundary reservation");
        assert!(exact.reservation().is_some());
        assert_eq!(exact.report().committed.cost_usd, Some(1.0));
        assert_eq!(exact.report().remaining.hard_cost_usd, Some(0.0));
        assert_eq!(exact.report().action, BudgetAction::OwnerEscalation);
        assert!(!exact.report().new_dispatch_allowed);
        assert!(exact
            .report()
            .reasons
            .contains(&BudgetReason::HardCostCeilingReached));
    }

    #[test]
    fn decimal_exact_hard_cost_boundary_is_admitted_with_zero_remaining() {
        let ledger = RunBudgetLedger::new(cost_limits(0.1, 0.3)).expect("decimal cost ledger");
        admitted_reservation(
            ledger
                .reserve(request(100, Some(0.1)))
                .expect("first decimal reservation"),
        );

        let exact = ledger
            .reserve(request(100, Some(0.2)))
            .expect("decimal exact-boundary reservation");
        assert!(exact.reservation().is_some());
        assert_eq!(exact.report().remaining.hard_cost_usd, Some(0.0));
        assert_eq!(exact.report().action, BudgetAction::OwnerEscalation);
        assert!(!exact.report().new_dispatch_allowed);
        assert!(exact
            .report()
            .reasons
            .contains(&BudgetReason::HardCostCeilingReached));

        let over_ledger =
            RunBudgetLedger::new(cost_limits(0.1, 0.3)).expect("near-over cost ledger");
        admitted_reservation(
            over_ledger
                .reserve(request(100, Some(0.1)))
                .expect("near-over first reservation"),
        );
        assert!(matches!(
            over_ledger
                .reserve(request(100, Some(0.200_001)))
                .expect("near-over boundary refusal"),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardCostCeiling { .. },
                ..
            }
        ));
    }

    #[test]
    fn over_hard_cost_boundary_is_refused_without_mutating_commitments() {
        let ledger = RunBudgetLedger::new(cost_limits(0.5, 1.0)).expect("cost ledger");
        let first = ledger
            .reserve(request(100, Some(0.6)))
            .expect("first reservation");
        assert!(first.reservation().is_some());

        let over = ledger
            .reserve(request(100, Some(0.400_001)))
            .expect("over-boundary refusal");
        assert!(matches!(
            over,
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardCostCeiling { .. },
                ..
            }
        ));
        let report = ledger.report().expect("stable report");
        assert_eq!(report.reserved.cost_usd, Some(0.6));
        assert_eq!(report.active_reservations, 1);
        assert!(!report.new_dispatch_allowed);
        assert!(report
            .reasons
            .contains(&BudgetReason::HardCostCeilingReached));
    }

    #[test]
    fn concurrent_cost_reservations_cannot_oversubscribe_hard_ceiling() {
        let ledger =
            Arc::new(RunBudgetLedger::new(cost_limits(0.9, 1.0)).expect("concurrent cost ledger"));
        let barrier = Arc::new(Barrier::new(3));
        let handles = (0..2)
            .map(|_| {
                let ledger = Arc::clone(&ledger);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    ledger.reserve(request(100, Some(0.6)))
                })
            })
            .collect::<Vec<_>>();
        barrier.wait();

        let outcomes = handles
            .into_iter()
            .map(|handle| handle.join().expect("reservation thread").expect("ledger"))
            .collect::<Vec<_>>();
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, BudgetAdmission::Admitted { .. }))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        BudgetAdmission::Refused {
                            refusal: BudgetAdmissionRefusal::HardCostCeiling { .. },
                            ..
                        }
                    )
                })
                .count(),
            1
        );
        assert_eq!(
            ledger.report().expect("report").reserved.cost_usd,
            Some(0.6)
        );
    }

    #[test]
    fn reliable_usage_reconciles_reservation_to_actual_consumption() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            soft_tokens: Some(80),
            hard_tokens: Some(100),
            soft_cost_usd: Some(0.8),
            hard_cost_usd: Some(1.0),
        })
        .expect("ledger");
        let reservation =
            admitted_reservation(ledger.reserve(request(60, Some(0.6))).expect("reserve"));
        let reconciliation = ledger
            .reconcile(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 35,
                    cost_usd: Some(0.35),
                },
            )
            .expect("reconcile");

        assert_eq!(
            reconciliation.charged,
            BudgetAmount {
                tokens: 35,
                cost_usd: Some(0.35),
            }
        );
        assert_eq!(reconciliation.report.consumed.tokens, 35);
        assert_eq!(reconciliation.report.reserved.tokens, 0);
        assert_eq!(reconciliation.report.active_reservations, 0);
        assert!(reconciliation.report.usage_complete);
        assert!(reconciliation.report.new_dispatch_allowed);
    }

    #[test]
    fn report_attributes_active_reservations_by_role() {
        let ledger = RunBudgetLedger::new(token_limits(800, 1_000)).expect("ledger");
        ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 100,
                cost_usd: Some(1.0),
            })
            .expect("worker reservation");
        let admission = ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Auditor,
                tokens: 200,
                cost_usd: Some(2.0),
            })
            .expect("auditor reservation");

        let report = admission.report();
        let worker = report
            .roles
            .iter()
            .find(|role| role.role == AgentRole::Worker)
            .expect("worker report");
        let auditor = report
            .roles
            .iter()
            .find(|role| role.role == AgentRole::Auditor)
            .expect("auditor report");
        assert_eq!(worker.reserved.tokens, 100);
        assert_eq!(worker.active_reservations, 1);
        assert_eq!(auditor.reserved.tokens, 200);
        assert_eq!(auditor.active_reservations, 1);
        assert_eq!(report.reserved.tokens, 300);
    }

    #[test]
    fn incomplete_unpriced_usage_keeps_unpriced_basis_in_reports_and_rolling_records() {
        for reserved_cost in [None, Some(0.0), Some(2.0)] {
            for measurement in [
                UsageMeasurement::Estimated {
                    tokens: 10,
                    cost_usd: None,
                },
                UsageMeasurement::Estimated {
                    tokens: 10,
                    cost_usd: Some(0.0),
                },
                UsageMeasurement::Estimated {
                    tokens: 10,
                    cost_usd: Some(1.0),
                },
                UsageMeasurement::Missing,
            ] {
                let observed_cost = match &measurement {
                    UsageMeasurement::Estimated { cost_usd, .. } => *cost_usd,
                    _ => None,
                };
                let expected_basis = if reserved_cost.or(observed_cost).is_some() {
                    ChargePricingBasis::ConservativeReservation
                } else {
                    ChargePricingBasis::Unpriced
                };
                let runtime = if expected_basis == ChargePricingBasis::Unpriced {
                    "gemini-cli"
                } else {
                    "codex"
                };
                let (_temp, repo) = rolling_repo();
                let _binding =
                    crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(1000), "basis")
                        .unwrap();
                let ledger = RunBudgetLedger::new(token_limits(500, 1000)).unwrap();
                let reservation =
                    admitted_reservation(ledger.reserve(request(100, reserved_cost)).unwrap());
                let reconciliation = ledger
                    .reconcile_priced_dispatch(
                        reservation.id,
                        measurement,
                        Some(runtime),
                        Some(ChargePricing {
                            basis: ChargePricingBasis::Unpriced,
                            runtime: Some(runtime.to_string()),
                            ..Default::default()
                        }),
                    )
                    .unwrap();
                let charge = &reconciliation.report.charges[0];
                assert_eq!(charge.pricing.basis, expected_basis);
                assert_eq!(charge.cost_usd, None);
                assert_eq!(reconciliation.charged.cost_usd, None);
                assert_eq!(reconciliation.report.consumed.cost_usd, None);
                assert!(!reconciliation.report.cost_complete);
                assert!(!charge.usage_complete);
                let encoded = serde_json::to_value(&reconciliation.report).unwrap();
                assert!(encoded["charges"][0]["cost_usd"].is_null());
                assert_eq!(encoded["cost_complete"], false);
                drop(ledger);
                let history = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
                assert_eq!(history.settled_pricing(), vec![&charge.pricing]);
            }
        }
    }

    #[test]
    fn estimated_usage_charges_at_least_the_reservation_and_latches_stop() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            soft_tokens: Some(500),
            hard_tokens: Some(1_000),
            soft_cost_usd: Some(5.0),
            hard_cost_usd: Some(10.0),
        })
        .expect("ledger");
        let reservation =
            admitted_reservation(ledger.reserve(request(200, Some(2.0))).expect("reserve"));
        let reconciliation = ledger
            .reconcile(
                reservation.id,
                UsageMeasurement::Estimated {
                    tokens: 100,
                    cost_usd: Some(1.0),
                },
            )
            .expect("reconcile");

        assert_eq!(reconciliation.charged.tokens, 200);
        assert_eq!(reconciliation.charged.cost_usd, None);
        assert_eq!(reconciliation.report.consumed.cost_usd, None);
        assert!(!reconciliation.report.usage_complete);
        assert!(!reconciliation.report.new_dispatch_allowed);
        assert_eq!(reconciliation.report.action, BudgetAction::OwnerEscalation);
        assert!(reconciliation
            .report
            .reasons
            .contains(&BudgetReason::EstimatedProviderUsage));
        let state = ledger
            .lock_state()
            .expect("inspect conservative estimated charge");
        assert_eq!(state.consumed_cost_usd, 2.0);
    }

    #[test]
    fn uncertain_settlement_latch_survives_later_success_of_already_admitted_dispatch() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            soft_tokens: Some(500),
            hard_tokens: Some(1_000),
            soft_cost_usd: Some(5.0),
            hard_cost_usd: Some(10.0),
        })
        .expect("ledger");
        let uncertain =
            admitted_reservation(ledger.reserve(request(200, Some(2.0))).expect("reserve A"));
        let later_success =
            admitted_reservation(ledger.reserve(request(200, Some(2.0))).expect("reserve B"));

        let uncertain_reconciliation = ledger
            .reconcile(
                uncertain.id,
                UsageMeasurement::Estimated {
                    tokens: 100,
                    cost_usd: Some(1.0),
                },
            )
            .expect("reconcile A");
        assert!(!uncertain_reconciliation.report.new_dispatch_allowed);
        assert_eq!(
            uncertain_reconciliation.report.action,
            BudgetAction::OwnerEscalation
        );

        let successful_reconciliation = ledger
            .reconcile(
                later_success.id,
                UsageMeasurement::Reliable {
                    tokens: 100,
                    cost_usd: Some(1.0),
                },
            )
            .expect("reconcile B");
        assert_eq!(successful_reconciliation.report.active_reservations, 0);
        assert_eq!(
            successful_reconciliation.report.reserved,
            BudgetAmount {
                tokens: 0,
                cost_usd: Some(0.0),
            }
        );
        assert!(!successful_reconciliation.report.new_dispatch_allowed);
        assert_eq!(
            successful_reconciliation.report.action,
            BudgetAction::OwnerEscalation
        );
        assert!(successful_reconciliation
            .report
            .reasons
            .contains(&BudgetReason::EstimatedProviderUsage));

        assert!(matches!(
            ledger.reserve(request(1, Some(0.01))).expect("refuse C"),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                ..
            }
        ));
    }

    #[test]
    fn reliable_tokens_with_missing_actual_cost_stop_cost_enforcement() {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            soft_tokens: Some(500),
            hard_tokens: Some(1_000),
            soft_cost_usd: Some(5.0),
            hard_cost_usd: Some(10.0),
        })
        .expect("ledger");
        let reservation =
            admitted_reservation(ledger.reserve(request(200, Some(2.0))).expect("reserve"));
        let reconciliation = ledger
            .reconcile(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 150,
                    cost_usd: None,
                },
            )
            .expect("reconcile");

        assert_eq!(reconciliation.charged.tokens, 150);
        assert_eq!(reconciliation.charged.cost_usd, None);
        assert_eq!(reconciliation.report.consumed.cost_usd, None);
        assert_eq!(reconciliation.report.committed.cost_usd, None);
        assert_eq!(reconciliation.report.remaining.hard_cost_usd, None);
        assert!(reconciliation.report.usage_complete);
        assert!(!reconciliation.report.new_dispatch_allowed);
        assert_eq!(reconciliation.report.action, BudgetAction::OwnerEscalation);
        assert!(reconciliation
            .report
            .reasons
            .contains(&BudgetReason::MissingActualCost));
    }

    #[test]
    fn missing_usage_preserves_the_reserved_charge_without_claiming_known_cost() {
        let ledger = RunBudgetLedger::new(token_limits(500, 1_000)).expect("ledger");
        let reservation =
            admitted_reservation(ledger.reserve(request(250, Some(2.5))).expect("reserve"));
        let reconciliation = ledger
            .reconcile(reservation.id, UsageMeasurement::Missing)
            .expect("reconcile");

        assert_eq!(reconciliation.charged.tokens, 250);
        assert_eq!(reconciliation.charged.cost_usd, None);
        assert_eq!(reconciliation.report.consumed.tokens, 250);
        assert_eq!(reconciliation.report.consumed.cost_usd, None);
        assert!(reconciliation
            .report
            .reasons
            .contains(&BudgetReason::MissingProviderUsage));
        assert!(!reconciliation.report.new_dispatch_allowed);
    }

    #[test]
    fn fake_backed_missing_usage_under_a_hard_ceiling_does_not_stop_dispatch() {
        let ledger = RunBudgetLedger::new(token_limits(500, 1_000)).expect("ledger");
        let reservation =
            admitted_reservation(ledger.reserve(request(250, Some(2.5))).expect("reserve"));
        let reconciliation = ledger
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Missing,
                Some("fake"),
            )
            .expect("reconcile fake-backed assignment");

        assert_eq!(reconciliation.charged.tokens, 250);
        assert!(reconciliation.report.usage_complete);
        assert!(!reconciliation
            .report
            .reasons
            .contains(&BudgetReason::MissingProviderUsage));
        assert!(reconciliation.report.new_dispatch_allowed);

        let second = ledger
            .reserve(request(100, Some(1.0)))
            .expect("second fake-backed reservation after missing usage");
        assert!(second.reservation().is_some());
    }

    #[test]
    fn real_provider_missing_usage_under_a_hard_ceiling_stays_fail_closed() {
        let ledger = RunBudgetLedger::new(token_limits(500, 1_000)).expect("ledger");
        let reservation =
            admitted_reservation(ledger.reserve(request(250, Some(2.5))).expect("reserve"));
        let reconciliation = ledger
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Missing,
                Some("codex"),
            )
            .expect("reconcile real provider missing usage");

        assert!(reconciliation
            .report
            .reasons
            .contains(&BudgetReason::MissingProviderUsage));
        assert!(!reconciliation.report.new_dispatch_allowed);
        assert!(matches!(
            ledger.reserve(request(1, Some(0.01))).expect("refuse next"),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                ..
            }
        ));
    }

    #[test]
    fn missing_pricing_is_refused_when_cost_is_enforced_and_explicit_otherwise() {
        let cost_ledger = RunBudgetLedger::new(RunBudgetLimits {
            soft_tokens: None,
            hard_tokens: Some(1_000),
            soft_cost_usd: Some(1.0),
            hard_cost_usd: Some(2.0),
        })
        .expect("cost ledger");
        let refusal = cost_ledger.reserve(request(100, None)).expect("refusal");
        assert!(matches!(
            refusal,
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::MissingCostEstimate,
                ..
            }
        ));
        assert_eq!(cost_ledger.report().expect("report").reserved.tokens, 0);
        assert!(
            !cost_ledger
                .report()
                .expect("latched pricing refusal")
                .new_dispatch_allowed
        );

        let token_ledger = RunBudgetLedger::new(token_limits(500, 1_000)).expect("token ledger");
        let admission = token_ledger
            .reserve(request(100, None))
            .expect("token-only admission");
        assert_eq!(admission.report().reserved.cost_usd, None);
        assert_eq!(admission.report().action, BudgetAction::Degrade);
        assert!(admission
            .report()
            .reasons
            .contains(&BudgetReason::MissingPricing));
    }

    #[test]
    fn release_restores_reserved_capacity_without_consumption() {
        let ledger = RunBudgetLedger::new(token_limits(70, 100)).expect("ledger");
        let reservation =
            admitted_reservation(ledger.reserve(request(70, Some(0.7))).expect("reserve"));
        let release = ledger.release(reservation.id).expect("release");

        assert_eq!(release.reservation, reservation);
        assert_eq!(release.report.consumed.tokens, 0);
        assert_eq!(release.report.reserved.tokens, 0);
        assert!(release.report.new_dispatch_allowed);
    }

    fn rolling_repo() -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::TempDir::new().expect("temporary directory");
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo).expect("initialize repository");
        (temp, repo)
    }

    fn rolling_quota(max_tokens: usize) -> crate::budget_ledger::RollingBudgetQuota {
        crate::budget_ledger::RollingBudgetQuota {
            max_tokens: Some(max_tokens),
            max_cost_usd: None,
            window_seconds: crate::budget_ledger::DEFAULT_ROLLING_WINDOW_SECONDS,
        }
    }

    #[test]
    fn priced_measurement_below_live_floor_is_incomplete() {
        let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
        let reservation = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        ledger
            .live_cost_stop_handle(reservation.id)
            .unwrap()
            .record_observed(80);

        let settled = ledger
            .reconcile(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 10,
                    cost_usd: Some(0.01),
                },
            )
            .unwrap();
        assert_eq!(settled.charged.tokens, 80);
        assert_eq!(settled.charged.cost_usd, None);
        assert!(!settled.report.usage_complete);
        assert!(!settled.report.cost_complete);
        assert!(settled
            .report
            .reasons
            .contains(&BudgetReason::EstimatedProviderUsage));
        assert!(ledger.dispatch_stopped());
        assert_eq!(ledger.lock_state().unwrap().consumed_cost_usd, 0.25);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_settlement_keeps_funded_sibling_running() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "funded-sibling")
                .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let first = admitted_reservation(ledger.reserve(request(50, None)).unwrap());
        let second = admitted_reservation(ledger.reserve(request(50, None)).unwrap());
        let second_stop = ledger.live_cost_stop_handle(second.id).unwrap();

        ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 50,
                    cost_usd: Some(0.0),
                },
            )
            .unwrap();
        assert!(!second_stop.stopped());
        assert!(matches!(
            ledger.reserve(request(1, None)).unwrap(),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: 100,
                    committed: 100,
                    requested: 1,
                },
                ..
            }
        ));
        assert!(!second_stop.stopped());
        ledger
            .reconcile(
                second.id,
                UsageMeasurement::Reliable {
                    tokens: 50,
                    cost_usd: Some(0.0),
                },
            )
            .unwrap();
        assert!(ledger.dispatch_stopped());
    }

    #[cfg(unix)]
    #[test]
    fn rolling_settlement_counts_active_siblings_live_usage() {
        let (_temp, repo) = rolling_repo();
        let _guard = crate::budget_ledger::bind_rolling_budget(
            &repo,
            rolling_quota(100),
            "observed-sibling",
        )
        .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let first = admitted_reservation(ledger.reserve(request(50, None)).unwrap());
        let second = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let second_stop = ledger.live_cost_stop_handle(second.id).unwrap();
        second_stop.record_observed(50);
        assert!(!second_stop.stopped());

        ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 50,
                    cost_usd: Some(0.0),
                },
            )
            .unwrap();
        assert!(second_stop.stopped());
    }

    #[cfg(unix)]
    #[test]
    fn rolling_live_observation_stops_active_sibling_at_quota() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "live-quota")
                .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let first = admitted_reservation(ledger.reserve(request(50, None)).unwrap());
        let second = admitted_reservation(ledger.reserve(request(50, None)).unwrap());
        let second_stop = ledger.live_cost_stop_handle(second.id).unwrap();
        ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 90,
                    cost_usd: None,
                },
            )
            .unwrap();
        assert!(!second_stop.stopped());

        second_stop.record_observed(10);
        assert!(second_stop.stopped());
        assert!(ledger.dispatch_stopped());
        assert!(ledger
            .report()
            .unwrap()
            .reasons
            .contains(&BudgetReason::HardTokenCeilingReached));
    }

    #[cfg(unix)]
    #[test]
    fn rolling_exhaustion_drain_persists_geometric_floors() {
        let (_temp, repo) = rolling_repo();
        let _guard = crate::budget_ledger::bind_rolling_budget(
            &repo,
            rolling_quota(1_000),
            "exhaustion-drain",
        )
        .unwrap();
        let ledger = RunBudgetLedger::new(token_limits(20, 20)).unwrap();
        let reservation = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let grant = ledger.live_token_grant(reservation.id).unwrap().unwrap();
        assert_eq!(grant.tokens(), 20);
        let events_before_drain = ledger.lock_rolling().unwrap().unwrap().ledger.event_count();

        for observed in 21..=120 {
            grant.exhaust_with_observed(observed);
        }

        let floor_events =
            ledger.lock_rolling().unwrap().unwrap().ledger.event_count() - events_before_drain;
        assert!(floor_events <= 8, "persisted {floor_events} drain floors");
        let state = ledger.lock_state().unwrap();
        assert_eq!(state.persisted_rolling_floors[&reservation.id], 84);
        assert_eq!(state.live_observed_tokens[&reservation.id], 120);
        assert!(state.force_stop);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_live_floor_appends_geometrically_and_persists_large_jumps() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(1_000), "live-floors")
                .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let first_stop = ledger.live_cost_stop_handle(first.id).unwrap();
        for observed in 21..=520 {
            first_stop.record_observed(observed);
        }
        let floor_events = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
        assert_eq!(floor_events(), 5); // Admission plus floors at 40, 80, 160 and 320.
        assert_eq!(
            ledger.lock_state().unwrap().live_observed_tokens[&first.id],
            520
        );

        let second = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let second_stop = ledger.live_cost_stop_handle(second.id).unwrap();
        let before_jump = floor_events();
        second_stop.record_observed(80);
        assert_eq!(floor_events(), before_jump + 1);
        assert_eq!(
            ledger.lock_state().unwrap().persisted_rolling_floors[&second.id],
            80
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_live_floor_persists_on_quota_crossing_and_exhaustion() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "quota-crossing")
                .unwrap();
        let ledger = RunBudgetLedger::new(token_limits(150, 200)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(50, None)).unwrap());
        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 50,
                    cost_usd: Some(0.0),
                },
            )
            .unwrap();
        assert!(settled.report.new_dispatch_allowed);
        let second = admitted_reservation(ledger.reserve(request(30, None)).unwrap());
        let grant = ledger.live_token_grant(second.id).unwrap().unwrap();
        grant.record_observed(49);
        assert!(!ledger
            .lock_state()
            .unwrap()
            .persisted_rolling_floors
            .contains_key(&second.id));
        grant.record_observed(50);
        assert_eq!(
            ledger.lock_state().unwrap().persisted_rolling_floors[&second.id],
            50
        );
        grant.record_observed(51);
        assert_eq!(
            ledger.lock_state().unwrap().persisted_rolling_floors[&second.id],
            50
        );
        grant.record_observed(100);
        assert_eq!(
            ledger.lock_state().unwrap().persisted_rolling_floors[&second.id],
            100
        );
        let floor_events = ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
        grant.exhaust_with_observed(100);
        assert_eq!(
            ledger.lock_rolling().unwrap().unwrap().ledger.event_count(),
            floor_events
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_quota_stop_persists_all_active_observation_floors() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(100);
        {
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "sibling-floors").unwrap();
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let first = admitted_reservation(ledger.reserve(request(20, Some(0.2))).unwrap());
            let second = admitted_reservation(ledger.reserve(request(40, Some(0.4))).unwrap());
            let first_stop = ledger.live_cost_stop_handle(first.id).unwrap();
            let second_stop = ledger.live_cost_stop_handle(second.id).unwrap();
            first_stop.record_observed(38);
            assert!(!first_stop.stopped());
            assert!(ledger
                .lock_state()
                .unwrap()
                .persisted_rolling_floors
                .is_empty());

            second_stop.record_observed(62);
            assert!(first_stop.stopped());
            assert!(second_stop.stopped());
            let state = ledger.lock_state().unwrap();
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(first.id, 38), (second.id, 62)])
            );
            assert_eq!(
                ledger.lock_rolling().unwrap().unwrap().ledger.event_count(),
                4
            );
        }

        for operation in ["recover unsettled siblings", "replay recovered siblings"] {
            let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect(operation);
            assert_eq!(reopened.event_count(), 6);
            let usage = reopened
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap();
            assert_eq!(usage.tokens, 100);
            assert_eq!(usage.cost_usd, None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn rolling_local_grant_stop_preserves_sibling_floor_and_terminal_slots() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(120);
        let now = unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1).unwrap();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "local-grant-stop").unwrap();
        {
            let ledger = RunBudgetLedger::new(token_limits(130, 140)).unwrap();
            let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
            let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
            let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
            assert_eq!(grant.tokens(), 60);
            assert!(ledger
                .lock_state()
                .unwrap()
                .partitioned_grants
                .contains(&first.id));
            assert_eq!(event_count(), 4092);

            stop.record_observed(47);
            grant.exhaust_with_observed(61);
            assert!(grant.stopped());
            assert!(grant.locally_exhausted());
            assert!(!stop.stopped());
            assert!(!ledger.dispatch_stopped());
            assert_eq!(event_count(), 4093);
            {
                let state = ledger.lock_state().unwrap();
                assert_eq!(state.stop_floor_persisted, BTreeSet::from([first.id]));
                assert_eq!(
                    state.persisted_rolling_floors,
                    BTreeMap::from([(first.id, 61)])
                );
            }

            grant.record_observed(62);
            stop.record_observed(65);
            assert!(stop.stopped());
            assert!(!grant.locally_exhausted());
            assert_eq!(event_count(), 4094);
            let state = ledger.lock_state().unwrap();
            assert_eq!(
                state.stop_floor_persisted,
                BTreeSet::from([first.id, sibling.id])
            );
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(first.id, 61), (sibling.id, 65)])
            );
            assert_eq!(
                state.persistent_reasons,
                BTreeSet::from([
                    BudgetReason::LiveTokenGrantExhausted,
                    BudgetReason::HardTokenCeilingReached,
                    BudgetReason::MissingPricing,
                ])
            );
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(recovered.event_count(), 4096);
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            126
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_ordinary_floor_capacity_stop_preserves_sibling_slots() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(120);
        let now = unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1).unwrap();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "ordinary-floor-capacity")
                .unwrap();
        let ledger = RunBudgetLedger::new(token_limits(130, 140)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let sibling = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
        let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        let first_stop = grant.stop_handle();
        let sibling_stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
        let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
        assert_eq!(grant.tokens(), 60);
        assert_eq!(event_count(), 4092);

        sibling_stop.record_observed(47);
        first_stop.record_observed(61);
        assert!(first_stop.stopped());
        assert!(!sibling_stop.stopped());
        assert!(!ledger.dispatch_stopped());
        grant.exhaust_with_observed(61);
        assert_eq!(event_count(), 4093);
        {
            let state = ledger.lock_state().unwrap();
            assert_eq!(state.stop_floor_persisted, BTreeSet::from([first.id]));
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(first.id, 61)])
            );
        }

        sibling_stop.record_observed(65);
        assert!(sibling_stop.stopped());
        assert_eq!(event_count(), 4094);
        assert_eq!(
            ledger.lock_state().unwrap().persisted_rolling_floors[&sibling.id],
            65
        );
        for (id, tokens) in [(first.id, 61), (sibling.id, 65)] {
            ledger
                .reconcile(
                    id,
                    UsageMeasurement::Reliable {
                        tokens,
                        cost_usd: None,
                    },
                )
                .unwrap();
        }
        assert_eq!(event_count(), 4096);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_grant_crossing_after_capacity_stop_persists_or_fails_closed() {
        for settle_siblings in [true, false] {
            let (_temp, repo) = rolling_repo();
            let quota = rolling_quota(120);
            let now = unix_now().unwrap();
            WorkspaceBudgetLedger::seed_history(&repo, 4087, now - quota.window_seconds - 1)
                .unwrap();
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "capacity-stop-crossing")
                    .unwrap();
            {
                let ledger = RunBudgetLedger::new(token_limits(170, 180)).unwrap();
                let reserve =
                    || admitted_reservation(ledger.reserve(request(20, None)).unwrap()).id;
                let first = reserve();
                let siblings = [reserve(), reserve()];
                let grant = ledger.live_token_grant(first).unwrap().unwrap();
                let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
                assert_eq!(grant.tokens(), 60);
                assert_eq!(event_count(), 4090);

                grant.record_observed(40);
                assert!(grant.locally_exhausted());
                assert_eq!(event_count(), 4091);
                {
                    let state = ledger.lock_state().unwrap();
                    assert_eq!(state.stop_floor_persisted, BTreeSet::from([first]));
                    assert_eq!(state.persisted_rolling_floors[&first], 40);
                    assert!(!state.observed_exhausted_grants.contains(&first));
                }

                for sibling in siblings {
                    if settle_siblings {
                        // Settlement releases each sibling's unused stop-floor slot.
                        ledger
                            .reconcile(
                                sibling,
                                UsageMeasurement::Reliable {
                                    tokens: 20,
                                    cost_usd: None,
                                },
                            )
                            .unwrap();
                    } else {
                        // Fill the last two non-terminal slots with sibling stop floors.
                        let sibling_grant = ledger
                            .live_token_grant_with_limit(sibling, Some(20))
                            .unwrap()
                            .unwrap();
                        sibling_grant.exhaust_with_observed(21);
                        assert!(sibling_grant.locally_exhausted());
                    }
                }
                assert_eq!(event_count(), 4093);
                assert!(!ledger.dispatch_stopped());

                grant.exhaust_with_observed(61);
                let expected_floor = if settle_siblings { 61 } else { 40 };
                {
                    let state = ledger.lock_state().unwrap();
                    assert!(state.observed_exhausted_grants.contains(&first));
                    assert_eq!(state.live_observed_tokens[&first], 61);
                    assert_eq!(state.persisted_rolling_floors[&first], expected_floor);
                    assert_eq!(state.force_stop, !settle_siblings);
                    assert_eq!(
                        state
                            .persistent_reasons
                            .contains(&BudgetReason::MissingProviderUsage),
                        !settle_siblings
                    );
                }
                assert_eq!(event_count(), if settle_siblings { 4094 } else { 4093 });

                if settle_siblings {
                    // One non-terminal slot remains, but this tick is below the doubling threshold.
                    grant.exhaust_with_observed(62);
                    assert!(grant.locally_exhausted());
                    assert_eq!(event_count(), 4094);
                    let state = ledger.lock_state().unwrap();
                    assert_eq!(state.live_observed_tokens[&first], 62);
                    assert_eq!(state.persisted_rolling_floors[&first], 61);
                }
            }

            let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            assert_eq!(
                recovered.event_count(),
                if settle_siblings { 4095 } else { 4096 }
            );
            assert_eq!(
                recovered
                    .usage_in_window(quota.window_seconds, unix_now().unwrap())
                    .unwrap()
                    .tokens,
                if settle_siblings { 101 } else { 82 }
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rolling_run_wide_capacity_stop_flushes_both_observation_floors() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(120);
        let now = unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1).unwrap();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "run-wide-capacity").unwrap();
        {
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let first_stop = ledger.live_cost_stop_handle(first.id).unwrap();
            let sibling_stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
            assert_eq!(event_count(), 4092);

            sibling_stop.record_observed(30);
            assert_eq!(event_count(), 4092);
            assert!(!sibling_stop.stopped());
            first_stop.record_observed(40);
            assert!(ledger.dispatch_stopped());
            assert!(first_stop.stopped() && sibling_stop.stopped());
            assert_eq!(event_count(), 4094);
            let state = ledger.lock_state().unwrap();
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::MissingProviderUsage));
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(first.id, 40), (sibling.id, 30)])
            );
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(recovered.event_count(), 4096);
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            70
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_capped_grant_capacity_stop_is_local_with_open_ceilings() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(120);
        let now = unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1).unwrap();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "capped-floor-capacity")
                .unwrap();
        {
            let ledger = RunBudgetLedger::new(token_limits(130, 140)).unwrap();
            let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            // Bind before the sibling reserves so this capped grant is not partitioned.
            let grant = ledger
                .live_token_grant_with_limit(first.id, Some(45))
                .unwrap()
                .unwrap();
            let sibling = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
            let sibling_stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            assert_eq!(grant.tokens(), 45);
            assert!(!grant.locally_exhausted());
            assert!(!ledger
                .lock_state()
                .unwrap()
                .partitioned_grants
                .contains(&first.id));
            assert_eq!(
                ledger.lock_rolling().unwrap().unwrap().ledger.event_count(),
                4092
            );

            grant.record_observed(41);
            assert!(grant.stopped());
            assert!(grant.locally_exhausted());
            assert!(!sibling_stop.stopped());
            assert!(!ledger.dispatch_stopped());
            assert_eq!(
                ledger.lock_rolling().unwrap().unwrap().ledger.event_count(),
                4093
            );
            let state = ledger.lock_state().unwrap();
            assert!(!state.force_stop);
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::LiveTokenGrantExhausted));
            assert_eq!(state.stop_floor_persisted, BTreeSet::from([first.id]));
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(first.id, 41)])
            );
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            81
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_local_grant_first_overshoot_persists_below_geometric_threshold() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(1_000);
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "first-local-overshoot")
                .unwrap();
        {
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let grant = ledger
                .live_token_grant_with_limit(first.id, Some(20))
                .unwrap()
                .unwrap();
            let sibling = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            assert_eq!(grant.tokens(), 20);
            let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
            let before = event_count();

            grant.exhaust_with_observed(20);
            assert!(grant.locally_exhausted());
            assert_eq!(event_count(), before);
            assert!(ledger.lock_state().unwrap().stop_floor_persisted.is_empty());

            grant.record_observed(25);
            assert_eq!(event_count(), before + 1);
            {
                let state = ledger.lock_state().unwrap();
                assert!(!state.force_stop);
                assert_eq!(state.stop_floor_persisted, BTreeSet::from([first.id]));
                assert_eq!(state.persisted_rolling_floors[&first.id], 25);
            }
            // Later drain observations retain the geometric checkpoint policy.
            grant.record_observed(26);
            assert_eq!(event_count(), before + 1);
            ledger
                .reconcile(
                    sibling.id,
                    UsageMeasurement::Reliable {
                        tokens: 0,
                        cost_usd: None,
                    },
                )
                .unwrap();
            assert!(grant.locally_exhausted());
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            25
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_settlement_run_stop_flushes_sibling_below_rolling_quota() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(350);
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "settlement-run-stop").unwrap();
        {
            let ledger = RunBudgetLedger::new(token_limits(250, 250)).unwrap();
            let first = admitted_reservation(ledger.reserve(request(100, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(100, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            stop.record_observed(140);
            assert!(!stop.stopped());
            assert!(ledger
                .lock_state()
                .unwrap()
                .persisted_rolling_floors
                .is_empty());

            let settled = ledger
                .reconcile(
                    first.id,
                    UsageMeasurement::Reliable {
                        tokens: 120,
                        cost_usd: None,
                    },
                )
                .unwrap();
            assert_eq!(settled.charged.tokens, 120);
            assert!(stop.stopped());
            assert!(!settled.report.new_dispatch_allowed);
            let state = ledger.lock_state().unwrap();
            assert!(state.force_stop);
            assert_eq!(state.persisted_rolling_floors[&sibling.id], 140);
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
        }

        // The sibling never settles: crash recovery must retain its observed floor.
        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            260
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_recovers_stop_floor_before_flushing_sibling_at_capacity() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(120);
        let now = unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1).unwrap();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "stop-floor-recovery").unwrap();
        {
            let ledger = RunBudgetLedger::new(token_limits(130, 140)).unwrap();
            let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
            let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
            let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
            assert_eq!(grant.tokens(), 60);
            assert_eq!(event_count(), 4092);

            stop.record_observed(47);
            // Fail the stop-floor append's directory sync and its immediate recovery sync.
            crate::state_journal::fail_next_journal_directory_syncs(2);
            grant.exhaust_with_observed(61);
            assert!(ledger.dispatch_stopped());
            assert!(stop.stopped());
            assert_eq!(event_count(), 4092);
            assert!(ledger.lock_state().unwrap().stop_floor_persisted.is_empty());

            // The higher drain observation reaches the quota and flushes both reservations.
            grant.record_observed(73);
            assert_eq!(event_count(), 4094);
            {
                let state = ledger.lock_state().unwrap();
                assert_eq!(
                    state.stop_floor_persisted,
                    BTreeSet::from([first.id, sibling.id])
                );
                assert_eq!(
                    state.persisted_rolling_floors,
                    BTreeMap::from([(first.id, 61), (sibling.id, 47)])
                );
            }

            for (id, tokens) in [(first.id, 73), (sibling.id, 47)] {
                ledger
                    .reconcile(
                        id,
                        UsageMeasurement::Reliable {
                            tokens,
                            cost_usd: None,
                        },
                    )
                    .unwrap();
            }
            assert_eq!(event_count(), 4096);
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(recovered.event_count(), 4096);
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            120
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_provider_rate_limit_flushes_active_floor_at_capacity() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(120);
        let now = unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4093, now - quota.window_seconds - 1).unwrap();
        {
            let _guard = crate::budget_ledger::bind_rolling_budget(
                &repo,
                quota,
                "provider-rate-limit-capacity",
            )
            .unwrap();
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let reservation = admitted_reservation(ledger.reserve(request(30, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(reservation.id).unwrap();
            let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
            stop.record_observed(45);
            assert_eq!(event_count(), 4094);
            assert!(!stop.stopped());
            assert!(!ledger
                .lock_state()
                .unwrap()
                .persisted_rolling_floors
                .contains_key(&reservation.id));

            let result = ledger
                .record_provider_error(&ProviderError::RateLimited("tokens per minute".into()));
            assert!(matches!(
                result,
                Err(BudgetError::RollingLedgerUnavailable(msg)) if msg.contains("capacity")
            ));
            assert!(stop.stopped());
            assert!(ledger.dispatch_stopped());
            assert_eq!(event_count(), 4095);
            assert_eq!(
                ledger.lock_state().unwrap().persisted_rolling_floors[&reservation.id],
                45
            );
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(recovered.event_count(), 4096);
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            45
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_run_grant_stop_persists_active_sibling_floor_with_quota_headroom() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(200);
        {
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "run-grant-stop").unwrap();
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(40, None)).unwrap());
            let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
            let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();

            stop.record_observed(47);
            assert!(!stop.stopped());
            assert_eq!(ledger.lock_state().unwrap().rolling_floor(sibling.id), 40);

            grant.exhaust_with_observed(61);
            assert!(ledger.dispatch_stopped());
            assert!(grant.stopped());
            assert!(stop.stopped());
            assert_eq!(
                ledger.lock_state().unwrap().persisted_rolling_floors,
                BTreeMap::from([(first.id, 61), (sibling.id, 47)])
            );
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            108
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_run_hard_ceiling_flushes_observation_below_floor_threshold() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(200);
        {
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "run-hard-floor").unwrap();
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            let settled = admitted_reservation(ledger.reserve(request(70, None)).unwrap());
            ledger
                .reconcile(
                    settled.id,
                    UsageMeasurement::Reliable {
                        tokens: 70,
                        cost_usd: None,
                    },
                )
                .unwrap();
            let worker = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(worker.id).unwrap();

            stop.record_observed(30);
            assert!(stop.stopped());
            let state = ledger.lock_state().unwrap();
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
            assert_eq!(state.persisted_rolling_floors[&worker.id], 30);
        }

        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            100
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_settlement_stop_persists_active_sibling_floor() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(250);
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "settlement-stop").unwrap();
        {
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let sibling = admitted_reservation(ledger.reserve(request(100, None)).unwrap());
            let settling = admitted_reservation(ledger.reserve(request(100, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            stop.record_observed(140);
            assert!(!stop.stopped());
            assert!(ledger
                .lock_state()
                .unwrap()
                .persisted_rolling_floors
                .is_empty());

            let settled = ledger
                .reconcile(
                    settling.id,
                    UsageMeasurement::Reliable {
                        tokens: 120,
                        cost_usd: None,
                    },
                )
                .unwrap();
            assert_eq!(settled.charged.tokens, 120);
            assert!(!settled.report.new_dispatch_allowed);
            assert!(stop.stopped());
            assert_eq!(
                ledger.lock_state().unwrap().persisted_rolling_floors[&sibling.id],
                140
            );
        }

        let reopened = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let usage = reopened
            .lock_rolling()
            .unwrap()
            .unwrap()
            .ledger
            .usage_in_window(quota.window_seconds, unix_now().unwrap())
            .unwrap();
        assert_eq!(usage.tokens, 260);
        assert!(matches!(
            reopened.reserve(request(1, None)).unwrap(),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rolling_settlement_preserves_sibling_terminal_slot_when_refresh_exceeds_capacity() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(200);
        let now = unix_now().unwrap();
        WorkspaceBudgetLedger::seed_history(&repo, 4090, now - quota.window_seconds - 1).unwrap();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "settlement-floor-capacity")
                .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(200),
            hard_cost_usd: Some(1.0),
            ..RunBudgetLimits::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let sibling = admitted_reservation(ledger.reserve(request(20, Some(0.25))).unwrap());
        let first_grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        let sibling_grant = ledger.live_token_grant(sibling.id).unwrap().unwrap();
        first_grant.record_observed(40);
        sibling_grant.record_observed(40);
        assert!(first_grant.locally_exhausted() && sibling_grant.locally_exhausted());
        sibling_grant.record_observed(80);
        let event_count = || ledger.lock_rolling().unwrap().unwrap().ledger.event_count();
        assert_eq!(event_count(), 4094);
        assert!(!ledger.dispatch_stopped());

        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 40,
                    cost_usd: Some(1.0),
                },
            )
            .unwrap();
        assert_eq!(settled.charged.tokens, 40);
        assert_eq!(event_count(), 4095);
        {
            let state = ledger.lock_state().unwrap();
            assert!(state.force_stop);
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::HardCostCeilingReached));
            assert!(!state.active.contains_key(&first.id));
            assert_eq!(state.consumed_tokens, 40);
            assert_eq!(state.charges.len(), 1);
            assert!(state.active.contains_key(&sibling.id));
            assert_eq!(state.persisted_rolling_floors[&sibling.id], 40);
            assert_eq!(state.live_observed_tokens[&sibling.id], 80);
        }

        let settled = ledger
            .reconcile(
                sibling.id,
                UsageMeasurement::Reliable {
                    tokens: 80,
                    cost_usd: Some(0.25),
                },
            )
            .unwrap();
        assert_eq!(settled.charged.tokens, 80);
        assert_eq!(event_count(), 4096);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_settlement_commits_before_sibling_floor_publish_failure() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(250);
        let run_id = "settlement-floor-publish-failure";
        let _guard = crate::budget_ledger::bind_rolling_budget(&repo, quota, run_id).unwrap();
        let ledger = RunBudgetLedger::new(token_limits(450, 500)).unwrap();
        let first = admitted_reservation(ledger.reserve(request(100, None)).unwrap());
        let sibling = admitted_reservation(ledger.reserve(request(100, None)).unwrap());
        let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        ledger
            .bind_dispatch(
                first.id,
                BudgetDispatchInvocation {
                    run_id: run_id.into(),
                    assignment_id: "first".into(),
                    parent_id: None,
                    attempt: 1,
                    runtime: "codex".into(),
                    account: BudgetAccountIdentity::LocalAuth,
                    command_sha256: "b".repeat(64),
                },
                &grant,
            )
            .unwrap();
        let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
        grant.record_observed(105);
        stop.record_observed(140);
        assert!(!stop.stopped());

        // The terminal is record 3 and the first sibling floor is record 4.
        let blocked_record = repo
            .join(".git/maco/state")
            .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
            .join("workspace/00000000000000000004.json");
        std::fs::create_dir(&blocked_record).unwrap();
        let error = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 120,
                    cost_usd: None,
                },
            )
            .unwrap_err();
        assert!(matches!(
            error,
            BudgetError::RollingLedgerUnavailable(message)
                if message.contains("failed to persist a rolling budget journal record")
        ));
        {
            let state = ledger.lock_state().unwrap();
            assert!(!state.active.contains_key(&first.id));
            assert!(!state.live_grants.contains_key(&first.id));
            assert!(!state.live_observed_tokens.contains_key(&first.id));
            let binding = &state.dispatch_bindings[&first.id];
            assert_eq!(binding.state, BudgetDispatchState::Settled);
            assert_eq!(binding.charged_tokens, Some(120));
            assert_eq!(state.consumed_tokens, 120);
            assert_eq!(state.charges.len(), 1);
            assert!(state.active.contains_key(&sibling.id));
            assert!(state.force_stop);
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
            assert!(state.persisted_rolling_floors.is_empty());
        }
        assert!(stop.stopped());

        std::fs::remove_dir(blocked_record).unwrap();
        stop.record_observed(141);
        {
            let state = ledger.lock_state().unwrap();
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(sibling.id, 141)])
            );
            assert!(!state
                .persistent_reasons
                .contains(&BudgetReason::MissingProviderUsage));
        }
        assert_eq!(
            ledger.lock_rolling().unwrap().unwrap().ledger.event_count(),
            4
        );
        drop((grant, stop, ledger));
        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(recovered.event_count(), 5);
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            261
        );
    }

    #[cfg(unix)]
    #[test]
    fn rolling_quota_admission_counts_active_live_overage() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "live-overage")
                .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(200),
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let grant = ledger
            .live_token_grant_with_limit(first.id, Some(20))
            .unwrap()
            .unwrap();
        assert_eq!(grant.tokens(), 20);
        grant.record_observed(75);

        assert!(matches!(
            ledger.reserve(request(10, None)).unwrap(),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: 100,
                    committed: 95,
                    requested: 10,
                },
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rolling_only_stop_handle_counts_active_live_overage() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "rolling-only")
                .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: None,
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        assert!(ledger.live_token_grant(first.id).unwrap().is_none());
        let stop = ledger.live_cost_stop_handle(first.id).unwrap();
        stop.record_observed(75);
        admitted_reservation(ledger.reserve(request(20, None)).unwrap());

        assert!(matches!(
            ledger.reserve(request(10, None)).unwrap(),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: 100,
                    committed: 95,
                    requested: 10,
                },
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rolling_only_live_floor_survives_failed_settlement_and_recovery() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(100);
        let _guard = crate::budget_ledger::bind_rolling_budget(
            &repo,
            quota,
            "failed-rolling-only-settlement",
        )
        .unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let stop = ledger.live_cost_stop_handle(first.id).unwrap();
        stop.record_observed(80);
        assert!(!stop.stopped());

        let blocked_record = repo
            .join(".git/maco/state")
            .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
            .join("workspace/00000000000000000003.json");
        std::fs::create_dir(&blocked_record).unwrap();
        let error = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 80,
                    cost_usd: None,
                },
            )
            .unwrap_err();
        assert!(matches!(
            error,
            BudgetError::RollingLedgerUnavailable(message)
                if message.contains("failed to persist a rolling budget journal record")
        ));
        assert!(stop.stopped());
        std::fs::remove_dir(blocked_record).unwrap();
        drop((stop, ledger));

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        let usage = reopened
            .usage_in_window(quota.window_seconds, unix_now().unwrap())
            .unwrap();
        assert_eq!(usage.tokens, 80);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_floor_write_failure_latches_and_settlement_retries_after_restore() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(100);
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "failed-floor-write").unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let stop = ledger.live_cost_stop_handle(first.id).unwrap();

        // The reservation is record 1, so the floor append targets record 2.
        let blocked_record = repo
            .join(".git/maco/state")
            .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
            .join("workspace/00000000000000000002.json");
        std::fs::create_dir(&blocked_record).unwrap();
        std::thread::scope(|scope| {
            let (entering_wait, ready) = std::sync::mpsc::channel();
            let waiter_ledger = &ledger;
            let waiter = scope.spawn(move || {
                let mut state = waiter_ledger.lock_state().unwrap();
                entering_wait.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !state.force_stop {
                    let (next, timeout) = waiter_ledger
                        .changed
                        .wait_timeout(state, deadline.saturating_duration_since(Instant::now()))
                        .unwrap();
                    assert!(!timeout.timed_out(), "floor failure did not wake waiter");
                    state = next;
                }
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            stop.record_observed(80);
            waiter.join().unwrap();
        });
        {
            let state = ledger.lock_state().unwrap();
            assert!(state.force_stop);
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::MissingProviderUsage));
            assert_eq!(state.live_observed_tokens.get(&first.id), Some(&80));
            assert!(!state.persisted_rolling_floors.contains_key(&first.id));
        }

        std::fs::remove_dir(blocked_record).unwrap();
        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 10,
                    cost_usd: None,
                },
            )
            .unwrap();
        assert_eq!(settled.charged.tokens, 80);
        drop((stop, ledger));
        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        let usage = reopened
            .usage_in_window(quota.window_seconds, unix_now().unwrap())
            .unwrap();
        assert_eq!(usage.tokens, 80);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_drain_observation_resyncs_after_failed_floor_publish() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(1_000);
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "floor-publish-recovery")
                .unwrap();
        {
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let reservation = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(reservation.id).unwrap();

            // Fail the append's directory sync and its immediate recovery sync.
            crate::state_journal::fail_next_journal_directory_syncs(2);
            stop.record_observed(40);
            assert!(stop.stopped());
            let recovery_error = ledger
                .lock_rolling()
                .unwrap()
                .unwrap()
                .ledger
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap_err();
            assert!(recovery_error
                .to_string()
                .contains("must recover its partially published record"));

            stop.record_observed(80);
            assert_eq!(
                ledger.lock_state().unwrap().persisted_rolling_floors[&reservation.id],
                80
            );
            let rolling = ledger.lock_rolling().unwrap().unwrap();
            assert_eq!(rolling.ledger.event_count(), 3);
        }

        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        let usage = reopened
            .usage_in_window(quota.window_seconds, unix_now().unwrap())
            .unwrap();
        assert_eq!(usage.tokens, 80);
    }

    #[cfg(unix)]
    #[test]
    fn rolling_recovers_published_terminal_before_flushing_sibling() {
        for release in [false, true] {
            let (_temp, repo) = rolling_repo();
            let quota = rolling_quota(120);
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "terminal-recovery")
                    .unwrap();
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let first = admitted_reservation(ledger.reserve(request(35, Some(0.2))).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(40, Some(0.4))).unwrap());
            let first_stop = ledger.live_cost_stop_handle(first.id).unwrap();
            let sibling_stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            first_stop.record_observed(55);
            sibling_stop.record_observed(47);

            // Fail the terminal's publish sync and its immediate recovery sync.
            crate::state_journal::fail_next_journal_directory_syncs(2);
            let error = if release {
                ledger.release(first.id).unwrap_err()
            } else {
                ledger
                    .reconcile(
                        first.id,
                        UsageMeasurement::Reliable {
                            tokens: 55,
                            cost_usd: Some(0.2),
                        },
                    )
                    .unwrap_err()
            };
            crate::state_journal::fail_next_journal_directory_syncs(0);
            assert!(
                matches!(error, BudgetError::RollingLedgerUnavailable(message)
                if message.contains("failed to recover a partially published rolling budget journal"))
            );
            assert!(ledger.lock_state().unwrap().active.contains_key(&first.id));
            assert!(ledger
                .lock_rolling()
                .unwrap()
                .unwrap()
                .uncertain_settlements
                .contains_key(&first.id));

            sibling_stop.record_observed(68);
            let state = ledger.lock_state().unwrap();
            assert_eq!(
                state.active.keys().copied().collect::<Vec<_>>(),
                [sibling.id]
            );
            assert_eq!(
                state.live_observed_tokens,
                BTreeMap::from([(sibling.id, 68)])
            );
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(sibling.id, 68)])
            );
            assert_eq!(state.stop_floor_persisted, BTreeSet::from([sibling.id]));
            assert_eq!(state.reserved_tokens, 40);
            assert_eq!(state.consumed_tokens, if release { 0 } else { 55 });
            assert_eq!(state.charges.len(), usize::from(!release));
            assert_eq!(
                state.persistent_reasons,
                BTreeSet::from([BudgetReason::HardTokenCeilingReached])
            );
            let rolling = ledger.lock_rolling().unwrap().unwrap();
            assert!(rolling.uncertain_settlements.is_empty());
            assert_eq!(rolling.ledger.event_count(), 4);
            let usage = rolling
                .ledger
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap();
            assert_eq!(usage.tokens, 123);
        }
    }

    #[cfg(unix)]
    #[test]
    fn rolling_journal_write_failure_stops_siblings_and_retains_retry_floor() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(100);
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "failed-settlement").unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(75),
            ..Default::default()
        })
        .unwrap();
        let first = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let sibling = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
        let grant = ledger.live_token_grant(first.id).unwrap().unwrap();
        grant.record_observed(40);
        let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
        assert!(!stop.stopped());

        // Two reservations and the live floor precede the failing settlement append.
        let blocked_record = repo
            .join(".git/maco/state")
            .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
            .join("workspace/00000000000000000004.json");
        std::fs::create_dir(&blocked_record).unwrap();
        std::thread::scope(|scope| {
            let (entering_wait, ready) = std::sync::mpsc::channel();
            let waiter_ledger = &ledger;
            let waiter = scope.spawn(move || {
                let mut state = waiter_ledger.lock_state().unwrap();
                entering_wait.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while !state.force_stop {
                    let (next, timeout) = waiter_ledger
                        .changed
                        .wait_timeout(state, deadline.saturating_duration_since(Instant::now()))
                        .unwrap();
                    assert!(
                        !timeout.timed_out(),
                        "settlement failure did not wake waiter"
                    );
                    state = next;
                }
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();

            let error = ledger
                .reconcile(
                    first.id,
                    UsageMeasurement::Reliable {
                        tokens: 80,
                        cost_usd: None,
                    },
                )
                .unwrap_err();
            assert!(matches!(
                error,
                BudgetError::RollingLedgerUnavailable(message)
                    if message.contains("failed to persist a rolling budget journal record")
            ));
            waiter.join().unwrap();
        });
        assert!(stop.stopped());
        {
            let state = ledger.lock_state().unwrap();
            assert!(state.force_stop);
            assert!(state
                .persistent_reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
            assert_eq!(state.live_observed_tokens.get(&first.id), Some(&80));
            assert!(state.active.contains_key(&first.id));
            assert_eq!(state.consumed_tokens, 0);
        }

        std::fs::remove_dir(blocked_record).unwrap();
        let settled = ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 10,
                    cost_usd: None,
                },
            )
            .unwrap();
        assert_eq!(settled.charged.tokens, 80);
        assert!(stop.stopped());
        drop((grant, stop, ledger));
        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        let usage = reopened
            .usage_in_window(quota.window_seconds, unix_now().unwrap())
            .unwrap();
        // The settlement retains 80 and recovery charges the sibling's recorded 20.
        assert_eq!(usage.tokens, 100);
    }

    const LIVE_FLOOR_MEASUREMENTS: [UsageMeasurement; 4] = [
        UsageMeasurement::Missing,
        UsageMeasurement::Estimated {
            tokens: 10,
            cost_usd: None,
        },
        UsageMeasurement::ProviderCapacityRejected {
            reported_tokens: Some(10),
        },
        UsageMeasurement::Reliable {
            tokens: 10,
            cost_usd: Some(0.0),
        },
    ];

    fn assert_live_observation_floor(ledger: &RunBudgetLedger, measurement: UsageMeasurement) {
        let reservation = admitted_reservation(ledger.reserve(request(25, None)).unwrap());
        let grant = ledger.live_token_grant(reservation.id).unwrap().unwrap();
        grant.record_observed(75);

        let settled = ledger.reconcile(reservation.id, measurement).unwrap();
        assert_eq!(settled.charged.tokens, 75);
        assert_eq!(settled.report.consumed.tokens, 75);
    }

    #[test]
    fn live_observation_floor_is_charged_to_run_ledger() {
        for measurement in LIVE_FLOOR_MEASUREMENTS {
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            assert_live_observation_floor(&ledger, measurement);
        }
    }

    #[cfg(unix)]
    #[test]
    fn live_observation_floor_is_charged_to_rolling_quota() {
        for measurement in LIVE_FLOOR_MEASUREMENTS {
            let (_temp, repo) = rolling_repo();
            let quota = rolling_quota(100);
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "observed-floor-run")
                    .unwrap();
            let ledger = RunBudgetLedger::new(token_limits(90, 100)).unwrap();
            assert_live_observation_floor(&ledger, measurement);
            drop(ledger);
            let rolling = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            let usage = rolling
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap();
            assert_eq!(usage.tokens, 75);
        }
    }

    fn quota_config(runtime: &str) -> QuotaConfig {
        QuotaConfig {
            version: crate::optimizer::quota_pools::QUOTA_CONFIG_VERSION,
            pools: vec![crate::optimizer::quota_pools::EntitlementDescriptor {
                runtime: crate::optimizer::ids::RuntimeSlug::new(runtime).expect("runtime"),
                account: crate::optimizer::quota_pools::AccountId::new("operator")
                    .expect("account"),
                pool_kind: crate::optimizer::quota_pools::PoolKind::Metered,
                window: crate::optimizer::quota_pools::ResetWindow::None,
                nominal_capacity: crate::optimizer::quota_pools::NominalCapacity::Unknown,
                rate_limits: crate::optimizer::quota_pools::RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: crate::optimizer::quota_pools::ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: Some(1),
            }],
        }
    }

    #[test]
    fn quota_config_attachment_routes_completed_reconciliation_to_pool() {
        let (_temp, repo) = rolling_repo();
        let config = quota_config("gpt-5.6-sol");
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        ledger
            .attach_quota_config(&repo, "quota-run", &config)
            .expect("attach config");
        let reservation =
            admitted_reservation(ledger.reserve(request(20, Some(0.2))).expect("reserve"));
        ledger
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 12,
                    cost_usd: Some(0.12),
                },
                Some("gpt-5.6-sol"),
            )
            .expect("reconcile pool");

        drop(ledger);
        let workspace = WorkspaceBudgetLedger::open_or_create(&repo).expect("workspace ledger");
        let usage = workspace
            .pool_usage(
                &config.pools[0].key(),
                crate::budget_ledger::unix_now().expect("now"),
            )
            .expect("pool usage");
        assert_eq!(usage.tokens, 12);
        assert_eq!(usage.requests, 1);
        assert_eq!(usage.cost_usd, Some(0.12));
    }

    #[test]
    fn two_accounts_for_one_runtime_are_never_resolved_by_guessing() {
        let (_temp, repo) = rolling_repo();
        let mut config = quota_config("codex");
        let mut sibling = config.pools[0].clone();
        sibling.account = crate::optimizer::quota_pools::AccountId::new("second").expect("account");
        config.pools.push(sibling);
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        ledger
            .attach_quota_config(&repo, "ambiguous-run", &config)
            .expect("attach config");
        let reservation =
            admitted_reservation(ledger.reserve(request(20, Some(0.2))).expect("reserve"));
        // The launch account is not bound, so completed usage is refused rather
        // than charged to whichever pool is listed first.
        assert!(matches!(
            ledger.reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 12,
                    cost_usd: Some(0.12),
                },
                Some("codex"),
            ),
            Err(BudgetError::QuotaPoolAmbiguous(runtime)) if runtime == "codex"
        ));
        drop(ledger);
        let workspace = WorkspaceBudgetLedger::open_or_create(&repo).expect("workspace ledger");
        for pool in &config.pools {
            let usage = workspace
                .pool_usage(&pool.key(), crate::budget_ledger::unix_now().expect("now"))
                .expect("pool usage");
            assert_eq!(usage.tokens, 0, "no account was charged");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn admission_refuses_a_dispatch_whose_proposed_spend_passes_the_account_ceiling() {
        use super::account_ceiling_fixture::fixture;
        // A Claude dispatch (no live grant, no account bound yet): usage 100 is
        // below the 500-token ceiling (50% of 1000) but 100 + 450 is not.
        let fx = fixture("claude", "claude-code", "work", 1_000, 100.0);
        let (_temp, repo) = rolling_repo();
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        // Two pools (two runtimes): the sole-pool hold at `reserve` does not
        // apply, so only the admission-time runtime check can stop the dispatch.
        ledger
            .attach_quota_config(&repo, "claude-run", &fx.multi_pool_config())
            .expect("attach config");
        ledger
            .freeze_pool_for_test(fx.pool.clone(), fx.binding.clone(), fx.data.path())
            .expect("freeze");
        let account = BudgetAccountIdentity::Selected {
            authority_id: "authority".to_owned(),
            provider_id: "claude-code".to_owned(),
            account_id: "work".to_owned(),
            account_incarnation: fx.binding.account_incarnation.clone(),
            selection_revision: 1,
        };
        let too_big = admitted_reservation(ledger.reserve(request(450, None)).expect("reserve"));
        assert!(matches!(
            ledger.hold_runtime_pool_at_admission(too_big.id, "claude", 450, &account),
            Err(BudgetError::QuotaConfigInvalid(message)) if message.contains("would be exceeded")
        ));
        let fits = admitted_reservation(ledger.reserve(request(300, None)).expect("reserve"));
        ledger
            .hold_runtime_pool_at_admission(fits.id, "claude", 300, &account)
            .expect("100 used + 300 proposed stays under the ceiling");
        // The admitted hold counts for the next proposal: 100 + 300 + 150 > 500.
        let next = admitted_reservation(ledger.reserve(request(150, None)).expect("reserve"));
        assert!(matches!(
            ledger.hold_runtime_pool_at_admission(next.id, "claude", 150, &account),
            Err(BudgetError::QuotaConfigInvalid(_))
        ));
        // A launch under another account (or without a managed account) never
        // reaches the bound pool: it is refused before any hold is taken.
        let stray = admitted_reservation(ledger.reserve(request(10, None)).expect("reserve"));
        for other in [
            BudgetAccountIdentity::Selected {
                authority_id: "authority".to_owned(),
                provider_id: "claude-code".to_owned(),
                account_id: "someone-else".to_owned(),
                account_incarnation: fx.binding.account_incarnation.clone(),
                selection_revision: 1,
            },
            BudgetAccountIdentity::LocalAuth,
            BudgetAccountIdentity::Unspecified,
        ] {
            assert!(
                matches!(
                    ledger.hold_runtime_pool_at_admission(stray.id, "claude", 10, &other),
                    Err(BudgetError::QuotaConfigInvalid(message))
                        if message.contains("different account")
                ),
                "{other:?}"
            );
        }
        assert!(!ledger
            .lock_state()
            .expect("state")
            .dispatch_pools
            .contains_key(&stray.id));
        // The settlement charges the exact pool frozen at admission.
        assert_eq!(
            ledger
                .lock_state()
                .expect("state")
                .dispatch_pools
                .get(&fits.id),
            Some(&fx.pool)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn launch_account_must_match_the_bound_pool_and_settlement_uses_the_frozen_pool() {
        use super::account_ceiling_fixture::fixture;
        let fx = fixture("codex", "codex-cli", "work", 1_000, 0.0);
        let mut config = fx.config.clone();
        let mut sibling = config.pools[0].clone();
        sibling.account = crate::optimizer::quota_pools::AccountId::new("second").expect("account");
        config.pools.push(sibling);
        let second = config.pools[1].key();
        let (_temp, repo) = rolling_repo();
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        ledger
            .attach_quota_config(&repo, "bound-run", &config)
            .expect("attach config");
        ledger
            .freeze_pool_for_test(fx.pool.clone(), fx.binding.clone(), fx.data.path())
            .expect("freeze");
        let selected = |account_id: &str, incarnation: &str| BudgetAccountIdentity::Selected {
            authority_id: "authority".to_owned(),
            provider_id: "codex-cli".to_owned(),
            account_id: account_id.to_owned(),
            account_incarnation: incarnation.to_owned(),
            selection_revision: 1,
        };
        {
            let rolling = ledger.lock_rolling().expect("lock").expect("rolling");
            // The exact bound account resolves the exact pool.
            assert_eq!(
                rolling
                    .pool_for_invocation(
                        "codex",
                        &selected("work", &fx.binding.account_incarnation)
                    )
                    .expect("bound pool"),
                fx.pool
            );
            // Another account, a replaced incarnation, a local login and an
            // unspecified launch all fail closed against the bound pool.
            for account in [
                selected("second", &fx.binding.account_incarnation),
                selected("work", "ffffffffffffffffffffffffffffffff"),
                BudgetAccountIdentity::LocalAuth,
                BudgetAccountIdentity::Unspecified,
            ] {
                assert!(
                    matches!(
                        rolling.pool_for_invocation("codex", &account),
                        Err(BudgetError::QuotaConfigInvalid(message))
                            if message.contains("different account")
                    ),
                    "{account:?}"
                );
            }
        }
        // Two pools share the runtime, yet a dispatch bound to one settles into
        // exactly that pool.
        let reservation =
            admitted_reservation(ledger.reserve(request(20, Some(0.2))).expect("reserve"));
        ledger
            .lock_state()
            .expect("state")
            .dispatch_pools
            .insert(reservation.id, fx.pool.clone());
        ledger
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 12,
                    cost_usd: Some(0.12),
                },
                Some("codex"),
            )
            .expect("settle into the frozen pool");
        drop(ledger);
        let workspace = WorkspaceBudgetLedger::open_or_create(&repo).expect("workspace ledger");
        let now = crate::budget_ledger::unix_now().expect("now");
        assert_eq!(
            workspace.pool_usage(&fx.pool, now).expect("work").tokens,
            12
        );
        assert_eq!(
            workspace.pool_usage(&second, now).expect("second").tokens,
            0
        );
        // The charge was journaled under the frozen incarnation.
        assert_eq!(
            workspace
                .pool_usage_for_incarnation(&fx.pool, now, &fx.binding.account_incarnation)
                .expect("incarnation")
                .tokens,
            12
        );
    }

    #[test]
    fn an_ambiguous_runtime_pool_fails_closed_at_admission() {
        let (_temp, repo) = rolling_repo();
        let mut config = quota_config("claude");
        let mut sibling = config.pools[0].clone();
        sibling.account = crate::optimizer::quota_pools::AccountId::new("second").expect("account");
        config.pools.push(sibling);
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        ledger
            .attach_quota_config(&repo, "ambiguous-admission", &config)
            .expect("attach config");
        let reservation =
            admitted_reservation(ledger.reserve(request(20, Some(0.2))).expect("reserve"));
        // Two accounts, none bound to the launch: the proposed spend can be held
        // against no single pool, so the dispatch is refused instead of skipped.
        assert!(matches!(
            ledger.hold_runtime_pool_at_admission(
                reservation.id,
                "claude",
                20,
                &BudgetAccountIdentity::Unspecified,
            ),
            Err(BudgetError::QuotaPoolAmbiguous(runtime)) if runtime == "claude"
        ));
        // A runtime without any configured pool has no ceiling to check.
        assert!(ledger
            .hold_runtime_pool_at_admission(
                reservation.id,
                "vibe",
                20,
                &BudgetAccountIdentity::Unspecified,
            )
            .is_ok());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_live_grant_holds_its_whole_granted_ceiling_against_the_pool() {
        use super::account_ceiling_fixture::fixture;
        let selected =
            |fx: &super::account_ceiling_fixture::CeilingFixture| BudgetDispatchInvocation {
                run_id: "grant-run".into(),
                assignment_id: "worker".into(),
                parent_id: None,
                attempt: 1,
                runtime: "codex".into(),
                account: BudgetAccountIdentity::Selected {
                    authority_id: "authority".to_owned(),
                    provider_id: "codex-cli".to_owned(),
                    account_id: "work".to_owned(),
                    account_incarnation: fx.binding.account_incarnation.clone(),
                    selection_revision: 1,
                },
                command_sha256: "c".repeat(64),
            };
        let bound = |consumed: f64| {
            let fx = fixture("codex", "codex-cli", "work", 1_000, consumed);
            let (temp, repo) = rolling_repo();
            let mut ledger = RunBudgetLedger::new(token_limits(450, 500)).expect("run ledger");
            ledger
                .attach_quota_config(&repo, "grant-run", &fx.config)
                .expect("attach config");
            ledger
                .freeze_pool_for_test(fx.pool.clone(), fx.binding.clone(), fx.data.path())
                .expect("freeze");
            (fx, temp, ledger)
        };

        // 100 used + a 100-token estimate fits the 500-token ceiling, but the
        // grant lets the worker spend far more than its estimate: the whole
        // granted ceiling is held and refused.
        let (fx, _temp, ledger) = bound(100.0);
        let reservation =
            admitted_reservation(ledger.reserve(request(100, None)).expect("reserve"));
        let grant = ledger
            .live_token_grant(reservation.id)
            .expect("grant")
            .expect("live");
        assert!(grant.tokens > 400, "the grant is {}", grant.tokens);
        let refused = ledger.bind_dispatch(reservation.id, selected(&fx), &grant);
        assert!(
            matches!(
                &refused,
                Err(BudgetError::QuotaConfigInvalid(message)) if message.contains("would be exceeded")
            ),
            "{refused:?}"
        );
        assert!(ledger
            .lock_state()
            .expect("state")
            .dispatch_bindings
            .is_empty());

        // With room for the whole grant the durable hold is the grant, not the
        // estimate, so concurrent dispatches see the ceiling it can reach.
        let (fx, _temp, ledger) = bound(0.0);
        let reservation =
            admitted_reservation(ledger.reserve(request(100, None)).expect("reserve"));
        let grant = ledger
            .live_token_grant(reservation.id)
            .expect("grant")
            .expect("live");
        ledger
            .bind_dispatch(reservation.id, selected(&fx), &grant)
            .expect("the grant fits under the ceiling");
        let clock = coding_agent_manager_lib::account_usage::clock_from_unix(
            i64::try_from(unix_now().expect("now")).expect("now fits"),
        )
        .expect("clock");
        let usage = coding_agent_manager_lib::account_usage::AccountUsageLedger::load(
            &coding_agent_manager_lib::paths::account_usage_path(fx.data.path()),
            clock,
        )
        .expect("usage ledger");
        let held = usage.reserved_total(
            "codex-cli",
            "work",
            &fx.binding.account_incarnation,
            "unbounded",
            coding_agent_manager_lib::account_usage::UsageUnit::Tokens,
            clock,
        );
        assert_eq!(held, grant.tokens as f64);
        assert!(held > 100.0);
    }

    /// Two pools of one runtime (two accounts), no rolling budget attached.
    #[cfg(target_os = "linux")]
    fn disabled_rolling_budget_ledger(
        fx: &super::account_ceiling_fixture::CeilingFixture,
        repo: &Path,
    ) -> (RunBudgetLedger, PoolKey, BudgetAccountIdentity) {
        let mut config = fx.config.clone();
        let mut sibling = config.pools[0].clone();
        sibling.account = crate::optimizer::quota_pools::AccountId::new("second").expect("account");
        config.pools.push(sibling);
        let second = config.pools[1].key();
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        ledger
            .attach_quota_config(repo, "disabled-run", &config)
            .expect("attach config");
        ledger
            .freeze_pool_for_test(fx.pool.clone(), fx.binding.clone(), fx.data.path())
            .expect("freeze");
        let account = BudgetAccountIdentity::Selected {
            authority_id: "authority".to_owned(),
            provider_id: "codex-cli".to_owned(),
            account_id: "work".to_owned(),
            account_incarnation: fx.binding.account_incarnation.clone(),
            selection_revision: 1,
        };
        (ledger, second, account)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn crash_recovery_binds_the_exact_pool_even_when_the_rolling_budget_is_disabled() {
        use super::account_ceiling_fixture::fixture;
        let fx = fixture("codex", "codex-cli", "work", 1_000, 0.0);
        let (_temp, repo) = rolling_repo();
        let (ledger, second, account) = disabled_rolling_budget_ledger(&fx, &repo);
        let reservation = admitted_reservation(ledger.reserve(request(20, None)).expect("reserve"));
        ledger
            .hold_runtime_pool_at_admission(reservation.id, "codex", 20, &account)
            .expect("admitted");
        // The process dies before the dispatch settles.
        drop(ledger);
        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).expect("recover");
        let now = crate::budget_ledger::unix_now().expect("now");
        let usage = recovered
            .pool_usage_for_incarnation(&fx.pool, now, &fx.binding.account_incarnation)
            .expect("bound pool");
        assert_eq!((usage.tokens, usage.requests), (20, 1));
        assert_eq!(
            recovered.pool_usage(&second, now).expect("other").tokens,
            0,
            "the sibling account's pool is never charged"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_disabled_rolling_budget_settlement_charges_the_bound_pool_exactly_once() {
        use super::account_ceiling_fixture::fixture;
        let fx = fixture("codex", "codex-cli", "work", 1_000, 0.0);
        let (_temp, repo) = rolling_repo();
        let (ledger, second, account) = disabled_rolling_budget_ledger(&fx, &repo);
        let reservation = admitted_reservation(ledger.reserve(request(20, None)).expect("reserve"));
        ledger
            .hold_runtime_pool_at_admission(reservation.id, "codex", 20, &account)
            .expect("admitted");
        ledger
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 12,
                    cost_usd: None,
                },
                Some("codex"),
            )
            .expect("settle");
        drop(ledger);
        let reopened = WorkspaceBudgetLedger::open_or_create(&repo).expect("reopen");
        let now = crate::budget_ledger::unix_now().expect("now");
        let usage = reopened
            .pool_usage_for_incarnation(&fx.pool, now, &fx.binding.account_incarnation)
            .expect("bound pool");
        assert_eq!(usage.tokens, 12, "the actual replaces the held estimate");
        assert_eq!(reopened.pool_usage(&second, now).expect("other").tokens, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_refused_shared_ledger_projection_fails_the_settlement_instead_of_succeeding() {
        use super::account_ceiling_fixture::fixture;
        let fx = fixture("codex", "codex-cli", "work", 1_000, 0.0);
        let (_temp, repo) = rolling_repo();
        let (ledger, _second, account) = disabled_rolling_budget_ledger(&fx, &repo);
        let reservation = admitted_reservation(ledger.reserve(request(20, None)).expect("reserve"));
        ledger
            .hold_runtime_pool_at_admission(reservation.id, "codex", 20, &account)
            .expect("admitted");
        // The shared usage ledger can no longer be updated (tampered document).
        std::fs::write(
            coding_agent_manager_lib::paths::account_usage_path(fx.data.path()),
            b"{not json",
        )
        .expect("corrupt the shared ledger");
        let settled = ledger.reconcile_for_runtime_if_configured(
            reservation.id,
            UsageMeasurement::Reliable {
                tokens: 12,
                cost_usd: None,
            },
            Some("codex"),
        );
        assert!(
            settled.is_err(),
            "a failed shared-ledger projection must not report a clean settlement"
        );
        assert!(
            ledger
                .lock_state()
                .expect("state")
                .active
                .contains_key(&reservation.id),
            "the reservation stays pending instead of silently expiring its hold"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_restored_dispatch_settles_into_its_durably_bound_pool() {
        use super::account_ceiling_fixture::fixture;
        let fx = fixture("codex", "codex-cli", "work", 1_000, 0.0);
        let mut config = fx.config.clone();
        let mut sibling = config.pools[0].clone();
        sibling.account = crate::optimizer::quota_pools::AccountId::new("second").expect("account");
        config.pools.push(sibling);
        let second = config.pools[1].key();
        let (_temp, repo) = rolling_repo();
        // A rolling budget journals every reservation, so a crash leaves it behind.
        let guard = crate::budget_ledger::bind_rolling_budget(
            &repo,
            rolling_quota(1_000_000),
            "restored-run",
        )
        .expect("bind rolling budget");
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        ledger
            .attach_quota_config(&repo, "restored-run-supervise", &config)
            .expect("attach config");
        ledger
            .freeze_pool_for_test(fx.pool.clone(), fx.binding.clone(), fx.data.path())
            .expect("freeze");
        let reservation =
            admitted_reservation(ledger.reserve(request(20, Some(0.2))).expect("reserve"));
        ledger
            .hold_runtime_pool_at_admission(
                reservation.id,
                "codex",
                20,
                &BudgetAccountIdentity::Selected {
                    authority_id: "authority".to_owned(),
                    provider_id: "codex-cli".to_owned(),
                    account_id: "work".to_owned(),
                    account_incarnation: fx.binding.account_incarnation.clone(),
                    selection_revision: 1,
                },
            )
            .expect("admitted");
        // A restored run lost its in-memory pool freeze: the durable binding of
        // the reservation still names the exact pool, so the settlement is not
        // ambiguous between the two accounts of the runtime.
        ledger
            .lock_state()
            .expect("state")
            .dispatch_pools
            .remove(&reservation.id);
        ledger
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 12,
                    cost_usd: Some(0.12),
                },
                Some("codex"),
            )
            .expect("settle into the durably bound pool");
        drop(ledger);
        drop(guard);
        let workspace = WorkspaceBudgetLedger::open_or_create(&repo).expect("workspace ledger");
        let now = crate::budget_ledger::unix_now().expect("now");
        assert_eq!(
            workspace
                .pool_usage_for_incarnation(&fx.pool, now, &fx.binding.account_incarnation)
                .expect("bound")
                .tokens,
            12
        );
        assert_eq!(
            workspace.pool_usage(&second, now).expect("second").tokens,
            0
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_dispatch_that_never_verified_its_launch_account_cannot_settle_into_a_bound_pool() {
        use super::account_ceiling_fixture::fixture;
        let fx = fixture("claude", "claude-code", "work", 1_000, 0.0);
        let (_temp, repo) = rolling_repo();
        let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger");
        ledger
            .attach_quota_config(&repo, "unverified-run", &fx.multi_pool_config())
            .expect("attach config");
        ledger
            .freeze_pool_for_test(fx.pool.clone(), fx.binding.clone(), fx.data.path())
            .expect("freeze");
        let reservation =
            admitted_reservation(ledger.reserve(request(20, Some(0.2))).expect("reserve"));
        let refused = ledger.reconcile_for_runtime_if_configured(
            reservation.id,
            UsageMeasurement::Reliable {
                tokens: 12,
                cost_usd: Some(0.12),
            },
            Some("claude"),
        );
        assert!(
            matches!(
                &refused,
                Err(BudgetError::QuotaConfigInvalid(message))
                    if message.contains("never verified")
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn autopilot_outer_rolling_binding_composes_only_with_exact_nested_supervise_identity() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "autopilot-run")
                .expect("bind outer Autopilot rolling budget");
        let config = quota_config("codex");
        let mut nested =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("nested supervisor run ledger");
        nested
            .attach_quota_config(&repo, "autopilot-run-supervise", &config)
            .expect("exact nested supervise identity composes with outer binding");
        let reservation = admitted_reservation(
            nested
                .reserve(request(9, None))
                .expect("combined rolling and quota reservation"),
        );
        nested
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 9,
                    cost_usd: None,
                },
                Some("codex"),
            )
            .expect("combined rolling and exact quota reconciliation");
        drop(nested);

        let mut unrelated =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("unrelated supervisor ledger");
        assert!(matches!(
            unrelated.attach_quota_config(&repo, "autopilot-run-worker", &config),
            Err(BudgetError::QuotaConfigInvalid(message))
                if message.contains("repository/run binding")
        ));
        drop(unrelated);
        drop(_guard);

        let workspace = WorkspaceBudgetLedger::open_or_create(&repo).expect("reopen workspace");
        let usage = workspace
            .pool_usage(
                &config.pools[0].key(),
                crate::budget_ledger::unix_now().expect("now"),
            )
            .expect("nested quota usage");
        assert_eq!(usage.tokens, 9);
        assert_eq!(usage.requests, 1);
    }

    #[test]
    fn runtime_aware_reconcile_preserves_no_config_behavior_and_refuses_unknown_configured_pool() {
        let legacy = RunBudgetLedger::new(RunBudgetLimits::default()).expect("legacy ledger");
        let reservation =
            admitted_reservation(legacy.reserve(request(10, None)).expect("legacy reserve"));
        legacy
            .reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 8,
                    cost_usd: None,
                },
                Some("unconfigured-runtime"),
            )
            .expect("legacy reconcile ignores quota runtime without config");
        assert_eq!(legacy.report().expect("legacy report").consumed.tokens, 8);

        let (_temp, repo) = rolling_repo();
        let mut configured =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("configured ledger");
        configured
            .attach_quota_config(&repo, "configured-run", &quota_config("configured"))
            .expect("attach config");
        let reservation = admitted_reservation(
            configured
                .reserve(request(10, None))
                .expect("configured reserve"),
        );
        assert!(matches!(
            configured.reconcile_for_runtime_if_configured(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens: 8,
                    cost_usd: None,
                },
                Some("unknown"),
            ),
            Err(BudgetError::QuotaPoolUnavailable(runtime)) if runtime == "unknown"
        ));
        configured
            .release(reservation.id)
            .expect("unknown runtime did not consume reservation");
    }

    #[test]
    fn resumed_run_session_does_not_alias_a_new_reservation_one_completion() {
        let (_temp, repo) = rolling_repo();
        let config = quota_config("gpt-5.6-sol");
        for tokens in [11, 13] {
            let mut ledger =
                RunBudgetLedger::new(RunBudgetLimits::default()).expect("run ledger session");
            ledger
                .attach_quota_config(&repo, "same-run-id", &config)
                .expect("attach same run id");
            let reservation = admitted_reservation(
                ledger
                    .reserve(request(tokens, None))
                    .expect("reservation one"),
            );
            assert_eq!(reservation.id.get(), 1);
            ledger
                .reconcile_for_runtime_if_configured(
                    reservation.id,
                    UsageMeasurement::Reliable {
                        tokens,
                        cost_usd: None,
                    },
                    Some("gpt-5.6-sol"),
                )
                .expect("record distinct session completion");
        }
        let workspace = WorkspaceBudgetLedger::open_or_create(&repo).expect("workspace ledger");
        let usage = workspace
            .pool_usage(
                &config.pools[0].key(),
                crate::budget_ledger::unix_now().expect("now"),
            )
            .expect("combined pool usage");
        assert_eq!(usage.tokens, 24);
        assert_eq!(usage.requests, 2);
    }

    #[test]
    fn rolling_quota_refuses_when_the_workspace_window_is_exhausted() {
        let (_temp, repo) = rolling_repo();
        let _guard = crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(50), "run-a")
            .expect("bind rolling quota");
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("rolling ledger");
        let first = admitted_reservation(ledger.reserve(request(40, None)).expect("reserve"));
        ledger
            .reconcile(
                first.id,
                UsageMeasurement::Reliable {
                    tokens: 40,
                    cost_usd: None,
                },
            )
            .expect("reconcile");

        let refused = ledger.reserve(request(20, None)).expect("rolling refusal");
        assert!(matches!(
            refused,
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling { limit: 50, .. },
                ..
            }
        ));
        assert!(!refused.report().new_dispatch_allowed);
    }

    #[test]
    fn second_run_sees_first_run_rolling_consumption() {
        let (_temp, repo) = rolling_repo();
        let _guard = crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "run-1")
            .expect("bind rolling quota");
        {
            let first = RunBudgetLedger::new(RunBudgetLimits::default()).expect("first run");
            let reservation =
                admitted_reservation(first.reserve(request(80, None)).expect("first reserve"));
            first
                .reconcile(
                    reservation.id,
                    UsageMeasurement::Reliable {
                        tokens: 80,
                        cost_usd: None,
                    },
                )
                .expect("first reconcile");
            assert_eq!(first.report().expect("first report").consumed.tokens, 80);
        }

        let second = RunBudgetLedger::new(RunBudgetLimits::default()).expect("second run");
        assert!(second.report().expect("second report").new_dispatch_allowed);
        let remaining = admitted_reservation(
            second
                .reserve(request(20, None))
                .expect("remaining reserve"),
        );
        assert_eq!(remaining.tokens, 20);
        assert!(matches!(
            second
                .reserve(request(1, None))
                .expect("over-window refusal"),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: 100,
                    committed: 100,
                    requested: 1,
                },
                ..
            }
        ));
    }

    #[test]
    fn aggregate_release_is_conservatively_charged_across_runs() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "release-run")
                .expect("bind rolling quota");
        {
            let first = RunBudgetLedger::new(RunBudgetLimits::default()).expect("first run");
            let reservation =
                admitted_reservation(first.reserve(request(60, None)).expect("reserve"));
            let released = first.release(reservation.id).expect("release locally");
            assert_eq!(released.report.consumed.tokens, 0);
            assert_eq!(released.report.committed.tokens, 0);
        }

        let second = RunBudgetLedger::new(RunBudgetLimits::default()).expect("second run");
        let refused = second
            .reserve(request(50, None))
            .expect("aggregate refusal");
        assert!(matches!(
            refused,
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: 100,
                    committed: 60,
                    requested: 50,
                },
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn aggregate_release_charges_above_reservation_observation_across_reopen() {
        for block_floor in [false, true] {
            let (_temp, repo) = rolling_repo();
            let quota = rolling_quota(100);
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "release-floor-run")
                    .expect("bind rolling quota");
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).expect("run");
            let reservation = admitted_reservation(ledger.reserve(request(20, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(reservation.id).unwrap();
            // The reservation is record 1, so the floor append targets record 2.
            let blocked_record = repo
                .join(".git/maco/state")
                .join(crate::budget_ledger::BUDGET_LEDGER_ROOT_NAME)
                .join("workspace/00000000000000000002.json");
            if block_floor {
                std::fs::create_dir(&blocked_record).unwrap();
            }
            stop.record_observed(80);
            if block_floor {
                std::fs::remove_dir(&blocked_record).unwrap();
            }

            ledger.release(reservation.id).expect("release");
            drop((stop, ledger));
            let reopened = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
            let usage = reopened
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap();
            assert_eq!(usage.tokens, 80, "block_floor={block_floor}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn rolling_abandonment_stop_persists_active_sibling_floor() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(100);
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, quota, "abandonment-stop").unwrap();
        {
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let first = admitted_reservation(ledger.reserve(request(60, None)).unwrap());
            let sibling = admitted_reservation(ledger.reserve(request(30, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            stop.record_observed(45);
            assert!(!stop.stopped());
            assert!(ledger
                .lock_state()
                .unwrap()
                .persisted_rolling_floors
                .is_empty());

            let release = ledger.release(first.id).unwrap();
            assert!(!release.report.new_dispatch_allowed);
            assert!(stop.stopped());
            let state = ledger.lock_state().unwrap();
            assert!(!state.active.contains_key(&first.id));
            assert_eq!(
                state.persisted_rolling_floors,
                BTreeMap::from([(sibling.id, 45)])
            );
        }

        let reopened = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let usage = reopened
            .lock_rolling()
            .unwrap()
            .unwrap()
            .ledger
            .usage_in_window(quota.window_seconds, unix_now().unwrap())
            .unwrap();
        assert_eq!(usage.tokens, 105);
        assert!(matches!(
            reopened.reserve(request(1, None)).unwrap(),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                ..
            }
        ));
    }

    #[test]
    fn aggregate_reconciliation_replaces_reservation_without_double_counting() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(100), "reconcile-run")
                .expect("bind rolling quota");
        {
            let first = RunBudgetLedger::new(RunBudgetLimits::default()).expect("first run");
            let reservation =
                admitted_reservation(first.reserve(request(80, None)).expect("reserve"));
            first
                .reconcile(
                    reservation.id,
                    UsageMeasurement::Reliable {
                        tokens: 20,
                        cost_usd: None,
                    },
                )
                .expect("reconcile actual usage");
        }

        let second = RunBudgetLedger::new(RunBudgetLimits::default()).expect("second run");
        let remaining = admitted_reservation(second.reserve(request(80, None)).expect("reserve"));
        assert_eq!(remaining.tokens, 80);
        assert!(matches!(
            second.reserve(request(1, None)).expect("aggregate refusal"),
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: 100,
                    committed: 100,
                    requested: 1,
                },
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn midflight_process_death_recovers_reserved_aggregate_usage() {
        use std::os::unix::fs::PermissionsExt;

        const CHILD_REPO_ENV: &str = "MARS_TEST_BUDGET_CRASH_REPO";
        const CHILD_READY_ENV: &str = "MARS_TEST_BUDGET_CRASH_READY";

        if let (Ok(repo), Ok(ready)) = (
            std::env::var(CHILD_REPO_ENV),
            std::env::var(CHILD_READY_ENV),
        ) {
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(50), "killed-run")
                    .expect("bind child rolling quota");
            let mut ledger =
                RunBudgetLedger::new(RunBudgetLimits::default()).expect("open child run ledger");
            ledger
                .attach_quota_config(
                    std::path::Path::new(&repo),
                    "killed-run",
                    &quota_config("codex"),
                )
                .expect("attach child quota pool so the reservation records pool attribution");
            let reservation = admitted_reservation(
                ledger
                    .reserve(request(40, None))
                    .expect("persist child reservation"),
            );
            assert_eq!(reservation.tokens, 40);

            let program = std::path::Path::new(&repo).join("fake-codex");
            std::fs::write(
                &program,
                "#!/usr/bin/env sh\nwhile IFS= read -r _line; do :; done\nprintf 'invoked\\n' > provider-invoked\nprintf '{\"type\":\"done\"}\\n'\n",
            )
            .expect("write fake external provider");
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
                .expect("make fake external provider executable");
            let prompt = std::path::Path::new(&repo).join("prompt.md");
            std::fs::write(&prompt, "exercise durable budget crash recovery\n")
                .expect("write fake provider prompt");
            for control_root in [".mars", ".mars-cache", ".codex", ".agents"] {
                std::fs::create_dir_all(std::path::Path::new(&repo).join(control_root))
                    .expect("create mandatory external-agent control root");
            }
            let provider_output = std::path::Path::new(&repo).join("provider-output");
            std::fs::create_dir(&provider_output).expect("create provider output directory");
            std::fs::set_permissions(&provider_output, std::fs::Permissions::from_mode(0o700))
                .expect("make provider output directory private");
            let command = crate::external_agent::ExternalAgentCommand::codex(
                &program,
                &repo,
                &prompt,
                provider_output.join("provider-events.jsonl"),
                provider_output.join("provider-last-message.txt"),
                Duration::from_secs(10),
            );
            let run = crate::external_agent::run_external_agent_nonpublishable_simulation(&command);
            assert_eq!(
                run.exit_code,
                Some(0),
                "fake external provider failed: {run:?}"
            );
            assert_eq!(run.error, None, "fake external provider failed: {run:?}");
            assert!(
                std::path::Path::new(&repo)
                    .join("provider-invoked")
                    .is_file(),
                "fake external provider did not reach invocation boundary: {run:?}"
            );
            std::fs::write(&ready, b"provider invocation completed")
                .expect("signal completed fake provider invocation");
            loop {
                thread::park();
            }
        }

        let (_temp, repo) = rolling_repo();
        let ready = repo.join("provider-runner-ready");
        let executable = std::env::current_exe().expect("resolve test executable");
        let mut child = Command::new(executable)
            .arg("--exact")
            .arg("supervise_budget::tests::midflight_process_death_recovers_reserved_aggregate_usage")
            .arg("--nocapture")
            .env(CHILD_REPO_ENV, &repo)
            .env(CHILD_READY_ENV, &ready)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn reservation child");

        let mut ready_seen = false;
        for _ in 0..1_000 {
            if ready.is_file() {
                ready_seen = true;
                break;
            }
            if let Some(status) = child.try_wait().expect("poll reservation child") {
                let mut stdout = String::new();
                if let Some(mut pipe) = child.stdout.take() {
                    pipe.read_to_string(&mut stdout)
                        .expect("read failed child stdout");
                }
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    pipe.read_to_string(&mut stderr)
                        .expect("read failed child stderr");
                }
                panic!(
                    "reservation child exited before kill with {status}; stdout={stdout:?}; stderr={stderr:?}"
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
        if !ready_seen {
            child.kill().expect("kill timed-out reservation child");
            panic!("reservation child did not durably reserve before timeout");
        }
        child.kill().expect("kill child mid-flight");
        let output = child
            .wait_with_output()
            .expect("collect killed reservation child");
        assert!(
            !output.status.success(),
            "killed child unexpectedly succeeded"
        );

        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(50), "recovery-run")
                .expect("bind recovery rolling quota");
        let recovery =
            RunBudgetLedger::new(RunBudgetLimits::default()).expect("recover workspace ledger");
        let admission = recovery
            .reserve(request(20, None))
            .expect("evaluate post-crash aggregate admission");
        assert!(matches!(
            admission,
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: 50,
                    committed: 40,
                    requested: 20,
                },
                ..
            }
        ));
        drop(recovery);
        let recovered_at = unix_now().expect("recovery timestamp");
        let pool = quota_config("codex").pools[0].key();
        let workspace =
            WorkspaceBudgetLedger::open_or_create(&repo).expect("inspect recovered ledger");
        let pool_usage = workspace
            .pool_usage(&pool, recovered_at)
            .expect("recovered pool attribution");
        assert_eq!(pool_usage.tokens, 40);
        assert_eq!(pool_usage.requests, 1);
    }

    #[cfg(unix)]
    #[test]
    fn provider_rate_limit_flushes_active_sibling_floor_for_recovery() {
        let (_temp, repo) = rolling_repo();
        let quota = rolling_quota(1_000);
        {
            let _guard =
                crate::budget_ledger::bind_rolling_budget(&repo, quota, "rate-limit-sibling")
                    .unwrap();
            let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
            let sibling = admitted_reservation(ledger.reserve(request(30, None)).unwrap());
            let stop = ledger.live_cost_stop_handle(sibling.id).unwrap();
            stop.record_observed(45);
            assert!(!stop.stopped());
            assert!(!ledger
                .lock_state()
                .unwrap()
                .persisted_rolling_floors
                .contains_key(&sibling.id));

            ledger
                .record_provider_error(&ProviderError::RateLimited("tokens per minute".into()))
                .unwrap();
            assert!(stop.stopped());
        }

        // Reopen with the sibling still pending, as it would be after a crash.
        let recovered = WorkspaceBudgetLedger::open_or_create(&repo).unwrap();
        assert_eq!(
            recovered
                .usage_in_window(quota.window_seconds, unix_now().unwrap())
                .unwrap()
                .tokens,
            45
        );
    }

    #[test]
    fn provider_rate_limit_latches_the_workspace_pool_across_runs() {
        let (_temp, repo) = rolling_repo();
        let _guard =
            crate::budget_ledger::bind_rolling_budget(&repo, rolling_quota(10_000), "run-rl")
                .expect("bind rolling quota");
        {
            let first = RunBudgetLedger::new(RunBudgetLimits::default()).expect("rate-limit run");
            first
                .record_provider_error(&crate::llm::ProviderError::RateLimited(
                    "tokens per minute".to_string(),
                ))
                .expect("record rate limit");
            assert!(matches!(
                first.reserve(request(1, None)).expect("latched refusal"),
                BudgetAdmission::Refused {
                    refusal: BudgetAdmissionRefusal::NewDispatchStopped,
                    ..
                }
            ));
        }

        let second = RunBudgetLedger::new(RunBudgetLimits::default()).expect("next run");
        assert!(
            !second
                .report()
                .expect("latched report")
                .new_dispatch_allowed
        );
        assert!(second
            .report()
            .expect("latched report")
            .reasons
            .contains(&BudgetReason::MissingProviderUsage));
    }

    #[test]
    fn from_paused_report_preserves_elapsed_duration_tightens_ceilings_and_rejects_nonzero_reserved_cost(
    ) {
        let initial = RunBudgetLedger::new_composed(
            RunBudgetLimits {
                hard_tokens: Some(1_000),
                hard_cost_usd: Some(2.0),
                ..Default::default()
            },
            RunBudgetLimits {
                hard_tokens: Some(800),
                ..Default::default()
            },
            Some(120),
            Some(60),
        )
        .expect("initial composed ledger");
        let mut paused = initial.report().expect("paused report");
        paused.elapsed_seconds = 45;

        // Nonzero reserved cost must be rejected fail-closed.
        let mut bad_reserved = paused.clone();
        bad_reserved.reserved.cost_usd = Some(0.10);
        assert!(matches!(
            RunBudgetLedger::from_paused_report(
                RunBudgetLimits::default(),
                RunBudgetLimits::default(),
                None,
                None,
                &bad_reserved,
            ),
            Err(BudgetError::InconsistentState)
        ));

        // A paused budget that already forbade new dispatch (e.g. force-stop) must fail closed.
        let mut stopped = paused.clone();
        stopped.new_dispatch_allowed = false;
        assert!(matches!(
            RunBudgetLedger::from_paused_report(
                RunBudgetLimits::default(),
                RunBudgetLimits::default(),
                None,
                None,
                &stopped,
            ),
            Err(BudgetError::InconsistentState)
        ));

        // Resuming without repeating prior CLI caps still enforces paused effective caps & elapsed_seconds.
        let restored = RunBudgetLedger::from_paused_report(
            RunBudgetLimits {
                hard_tokens: Some(1_000),
                hard_cost_usd: Some(2.0),
                ..Default::default()
            },
            RunBudgetLimits::default(),
            Some(120),
            None,
            &paused,
        )
        .expect("restored ledger");
        let restored_report = restored.report().expect("restored report");
        assert_eq!(restored_report.limits.hard_tokens, Some(800));
        assert_eq!(restored_report.max_duration_seconds, Some(60));
        assert!(restored_report.elapsed_seconds >= 45);
        assert!(restored_report.remaining.max_duration_seconds.unwrap() <= 15);
        assert_eq!(restored_report.sources, paused.sources);

        // Passing a tighter CLI duration cap on resume tightens further without loosening prior bounds.
        let tightened = RunBudgetLedger::from_paused_report(
            RunBudgetLimits {
                hard_tokens: Some(1_000),
                ..Default::default()
            },
            RunBudgetLimits {
                hard_tokens: Some(900),
                ..Default::default()
            },
            Some(120),
            Some(40),
            &paused,
        )
        .expect("tightened ledger");
        let tightened_report = tightened.report().expect("tightened report");
        assert_eq!(tightened_report.limits.hard_tokens, Some(800));
        assert_eq!(tightened_report.max_duration_seconds, Some(40));
        assert!(!tightened_report.new_dispatch_allowed);
    }
}
