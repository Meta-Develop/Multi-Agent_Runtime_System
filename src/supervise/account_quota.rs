//! Operator-owned shared-account dispatch routes, captured once by the run
//! budget ledger so scheduler threads cannot lose a thread-local binding.
//!
//! Bind before entering supervise/autopilot. All runtimes using one entitlement
//! must map to its SAME account ID and authority, irrespective of execution
//! host/workspace. Unmapped runtimes fence only their own observed route.

use super::{
    runtime_name, AgentRole, Finding, FindingSeverity, RunBudgetLedger, SupervisorRuntime,
};
use crate::{
    account_admission::{
        CoordinatorAccountAdmission, CoordinatorAccountReservation, ExhaustionStage,
        WeeklyAllowanceExhausted,
    },
    peer_quota::{authority::QuotaAttempt, PeerAdmissionRequest, PeerQuotaError, PeerUsageReceipt},
};
use anyhow::Context;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    marker::PhantomData,
    rc::Rc,
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone)]
pub struct SharedAccountRoute {
    pub runtime: String,
    pub admission: CoordinatorAccountAdmission,
}

thread_local! {
    static ROUTES: RefCell<Option<Vec<SharedAccountRoute>>> = const { RefCell::new(None) };
}

#[derive(Debug)]
pub struct SharedAccountBindGuard {
    previous: Option<Vec<SharedAccountRoute>>,
    _thread: PhantomData<Rc<()>>,
}

impl Drop for SharedAccountBindGuard {
    fn drop(&mut self) {
        ROUTES.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

/// Install explicit trusted operator configuration, never untrusted plan data.
/// Different runtime aliases may share an admission route, but duplicate keys
/// are refused rather than silently overwriting a required account guard.
pub fn bind_shared_account_routes(
    routes: Vec<SharedAccountRoute>,
) -> Result<SharedAccountBindGuard, PeerQuotaError> {
    validate_routes(&routes)?;
    Ok(ROUTES.with(|slot| SharedAccountBindGuard {
        previous: slot.replace(Some(routes)),
        _thread: PhantomData,
    }))
}

fn validate_routes(routes: &[SharedAccountRoute]) -> Result<(), PeerQuotaError> {
    let mut seen = std::collections::BTreeSet::new();
    if routes.len() > 32 {
        return Err(PeerQuotaError::InvalidRequest);
    }
    for route in routes {
        if !matches!(
            route.runtime.as_str(),
            "codex"
                | "claude-code"
                | "cursor"
                | "gemini-cli"
                | "grok"
                | "deepseek"
                | "vibe"
                | "fake"
        ) || !seen.insert(&route.runtime)
        {
            return Err(PeerQuotaError::InvalidRequest);
        }
        if routes
            .iter()
            .any(|other| !route.admission.compatible_authority(&other.admission))
        {
            return Err(PeerQuotaError::AuthorityMismatch);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SharedAccountDispatch {
    routes: BTreeMap<String, CoordinatorAccountAdmission>,
    reservations: Arc<Mutex<DispatchReservations>>,
    weekly_exhaustions: Arc<Mutex<BTreeMap<WeeklyAllowance, WeeklyAllowanceExhausted>>>,
}

type DispatchReservations = BTreeMap<u64, (String, DispatchClaim)>;

#[derive(Debug)]
enum DispatchClaim {
    Pending(CoordinatorAccountReservation),
    Attempted(PeerAdmissionRequest),
}

/// Result of recovering one SSH attempt's final allowance settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SshSettlement {
    /// No authority claim carries this attempt, so no hold is bound to it.
    NoClaim,
    /// The claim is bound, but no trusted final observation exists. The hold stays.
    AwaitingObservation,
    /// Exact authority receipt from a trusted observation, safe to replay.
    Settled(PeerUsageReceipt),
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum WeeklyAllowance {
    SharedAccount(u64),
    Runtime(String),
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct WeeklyReleaseRefused(&'static str);

#[derive(Debug, thiserror::Error)]
#[error("run-local weekly allowance notice closed the reservation fence")]
pub(super) struct WeeklyReservationRefused;

// Freshness bounds warnings and fallback authorization. A stale notice still
// closes admission until the known reset. Configured routes still require coordinator admission.
pub(crate) const WEEKLY_NOTICE_MAX_AGE_SECS: u64 = 300;
pub(crate) const WEEKLY_WARNING_PREFIX: &str = "Weekly account allowance exhausted";

pub(super) fn weekly_launch_refusal(
    ledger: &RunBudgetLedger,
    role: AgentRole,
    runtime: SupervisorRuntime,
) -> Option<Finding> {
    let now = crate::budget_ledger::unix_now().ok()?;
    let runtime = runtime_name(runtime);
    let observed = ledger.shared_account.weekly_exhaustion(runtime, now)?;
    Some(weekly_finding(
        observed,
        runtime,
        role.as_str(),
        ExhaustionStage::PreLaunch,
        None,
        None,
    ))
}

pub(super) fn observe_weekly_exhaustion(
    ledger: &RunBudgetLedger,
    role: AgentRole,
    runtime: SupervisorRuntime,
    observation: Option<WeeklyAllowanceExhausted>,
) -> Option<Finding> {
    let observation = observation?;
    let now = crate::budget_ledger::unix_now().ok()?;
    let runtime = runtime_name(runtime);
    ledger
        .shared_account
        .record_weekly_exhaustion(runtime, observation, now);
    observation
        .is_current(now, WEEKLY_NOTICE_MAX_AGE_SECS)
        .then(|| {
            weekly_finding(
                observation,
                runtime,
                role.as_str(),
                ExhaustionStage::MidExecution,
                None,
                None,
            )
        })
}

pub(super) fn weekly_finding(
    observation: WeeklyAllowanceExhausted,
    runtime: &str,
    role: &str,
    stage: ExhaustionStage,
    fallback_runtime: Option<&str>,
    checkpoint_attempt: Option<usize>,
) -> Finding {
    let reset = observation.reset_at_secs.map_or_else(
        || "unknown".to_owned(),
        |reset| format!("{reset} (Unix seconds)"),
    );
    let guidance = if observation.reset_at_secs.is_some() {
        "Wait for the reset and obtain fresh authorized capacity evidence"
    } else {
        "Obtain a trusted reset time or fresh authorized capacity evidence"
    };
    let action = match (stage, fallback_runtime, checkpoint_attempt) {
        (ExhaustionStage::PreLaunch, Some(target), _) => format!(
            "Excluded routes on that allowance and selected authorized route {target}; dispatch requires ordinary admission."
        ),
        (ExhaustionStage::PreLaunch, None, _) => format!(
            "Withheld the launch on that allowance. {guidance} before retrying, or authorize a separately funded route."
        ),
        (ExhaustionStage::MidExecution, Some(target), Some(attempt)) => format!(
            "Excluded routes on that allowance and selected authorized route {target} for the verified continuation after attempt {attempt}; dispatch requires ordinary admission."
        ),
        (ExhaustionStage::MidExecution, None, Some(attempt)) => format!(
            "Withheld the continuation after attempt {attempt} and retained its verified checkpoint. {guidance}, or authorize a separately funded route that meets the same gates."
        ),
        (ExhaustionStage::MidExecution, _, None) => format!(
            "Recorded exhaustion during execution. Keep recorded checkpoints and reconcile a verified restart point before relaunching interrupted work. {guidance}, or authorize a separately funded route that meets the same gates."
        ),
    };
    Finding {
        severity: FindingSeverity::Warning,
        message: format!(
            "{WEEKLY_WARNING_PREFIX} for runtime {runtime}, role {role}. Reset: {reset}. {action}"
        ),
        paths: Vec::new(),
    }
}

pub(crate) fn capture() -> Result<Option<SharedAccountDispatch>, PeerQuotaError> {
    let routes = ROUTES
        .with(|slot| slot.borrow().clone())
        .unwrap_or_default();
    validate_routes(&routes)?;
    Ok((!routes.is_empty()).then(|| {
        let dispatch = SharedAccountDispatch {
            routes: routes
                .iter()
                .map(|route| (route.runtime.clone(), route.admission.clone()))
                .collect(),
            reservations: Arc::new(Mutex::new(BTreeMap::new())),
            weekly_exhaustions: Arc::new(Mutex::new(BTreeMap::new())),
        };
        for route in routes {
            if let Some(observation) = route.admission.weekly_exhaustion() {
                if let Ok(now) = crate::budget_ledger::unix_now() {
                    dispatch.record_weekly_exhaustion(&route.runtime, observation, now);
                }
            }
        }
        dispatch
    }))
}

impl SharedAccountDispatch {
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn has_no_account_state(&self) -> bool {
        self.routes.is_empty()
            && self
                .reservations
                .lock()
                .is_ok_and(|claims| claims.is_empty())
            && self
                .weekly_exhaustions
                .lock()
                .is_ok_and(|observations| observations.is_empty())
    }

    pub(super) fn is_configured(&self) -> bool {
        !self.routes.is_empty()
    }

    fn weekly_allowance(&self, runtime: &str) -> WeeklyAllowance {
        match self.routes.get(runtime) {
            Some(route) => WeeklyAllowance::SharedAccount(route.account_id()),
            None => WeeklyAllowance::Runtime(runtime.to_owned()),
        }
    }

    pub(super) fn record_weekly_exhaustion(
        &self,
        runtime: &str,
        observation: WeeklyAllowanceExhausted,
        received_at_secs: u64,
    ) {
        if observation.observed_at_secs == 0
            || observation.observed_at_secs > received_at_secs
            || observation
                .reset_at_secs
                .is_some_and(|reset| reset <= observation.observed_at_secs)
        {
            return;
        }
        let mut observations = self
            .weekly_exhaustions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let current = observations
            .entry(self.weekly_allowance(runtime))
            .or_insert(observation);
        if observation.observed_at_secs >= current.observed_at_secs {
            let previous_reset = current
                .reset_at_secs
                .filter(|reset| *reset > observation.observed_at_secs);
            *current = WeeklyAllowanceExhausted {
                reset_at_secs: observation.reset_at_secs.or(previous_reset),
                ..observation
            };
        }
    }

    pub(super) fn weekly_exhaustion(
        &self,
        runtime: &str,
        now_secs: u64,
    ) -> Option<WeeklyAllowanceExhausted> {
        self.last_weekly_exhaustion(runtime)
            .filter(|observation| observation.is_current(now_secs, WEEKLY_NOTICE_MAX_AGE_SECS))
    }

    fn last_weekly_exhaustion(&self, runtime: &str) -> Option<WeeklyAllowanceExhausted> {
        self.weekly_exhaustions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&self.weekly_allowance(runtime))
            .copied()
    }

    pub(super) fn weekly_admission_error(
        &self,
        runtime: &str,
        now_secs: u64,
    ) -> Option<PeerQuotaError> {
        let observation = self.last_weekly_exhaustion(runtime)?;
        if observation
            .reset_at_secs
            .is_some_and(|reset| reset <= now_secs)
        {
            return None;
        }
        Some(
            if observation.is_current(now_secs, WEEKLY_NOTICE_MAX_AGE_SECS) {
                PeerQuotaError::QuotaExhausted
            } else {
                // A stale warning is unknown capacity. Require reconciliation rather
                // than reopening this allowance before a known reset.
                PeerQuotaError::LedgerStale
            },
        )
    }

    pub(super) fn fenced_quota_source<'a>(
        &self,
        input: &'a crate::selection::SelectionInput,
        now_secs: u64,
    ) -> Option<&'a str> {
        input
            .quota_source
            .as_ref()
            .map(|source| source.runtime.as_str())
            .filter(|runtime| self.weekly_admission_error(runtime, now_secs).is_some())
    }

    /// Require both the exact operator pool grant and a distinct coordinator
    /// account. The actual target still reserves and claims that account.
    pub(super) fn constrain_weekly_selection(
        &self,
        input: &mut crate::selection::SelectionInput,
        source_runtime: &str,
        now_secs: u64,
    ) {
        self.constrain_weekly_pools(
            &mut input.pools,
            input.quota_source.as_ref(),
            source_runtime,
            now_secs,
        );
    }

    pub(super) fn constrain_weekly_pools(
        &self,
        pools: &mut [crate::selection::RuntimePoolState],
        quota_source: Option<&crate::optimizer::quota_pools::PoolReference>,
        source_runtime: &str,
        now_secs: u64,
    ) {
        use crate::optimizer::quota_pools::{ExhaustionBehavior, PoolKind};

        let source_error = self.weekly_admission_error(source_runtime, now_secs);
        let Some(source_account) = self
            .routes
            .get(source_runtime)
            .filter(|_| source_error == Some(PeerQuotaError::QuotaExhausted))
        else {
            // Stale observations and unmapped allowances cannot authorize fallback.
            for pool in pools {
                if source_error.is_some()
                    || self
                        .weekly_admission_error(&pool.runtime, now_secs)
                        .is_some()
                {
                    pool.admission_open = false;
                }
            }
            return;
        };
        let authorized = pools
            .iter()
            .find(|pool| {
                pool.runtime == source_runtime
                    && pool.pool_reference.is_some()
                    && pool.pool_reference.as_ref() == quota_source
                    && pool.exhaustion_behavior == Some(ExhaustionBehavior::Degrade)
            })
            .map(|pool| pool.authorized_alternatives.clone())
            .unwrap_or_default();
        for pool in pools {
            let approved = pool
                .pool_reference
                .as_ref()
                .is_some_and(|pool| authorized.contains(pool))
                && matches!(
                    pool.pool_kind,
                    Some(PoolKind::SubscriptionIncluded | PoolKind::PrepaidCredits)
                )
                && pool.entitlement_bounded
                && pool.entitlement_remaining_units > 0
                && pool.marginal_cost_microunits == 0
                && self
                    .routes
                    .get(&pool.runtime)
                    .is_some_and(|target| target.separately_entitled_from(source_account))
                && self
                    .weekly_admission_error(&pool.runtime, now_secs)
                    .is_none();
            pool.admission_open &= approved;
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, DispatchReservations>, PeerQuotaError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
        loop {
            match self.reservations.try_lock() {
                Ok(held) => return Ok(held),
                Err(std::sync::TryLockError::WouldBlock)
                    if std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(1))
                }
                _ => return Err(PeerQuotaError::LedgerUnavailable),
            }
        }
    }

    fn check_weekly_admission(&self, runtime: &str) -> Result<(), PeerQuotaError> {
        let now = crate::budget_ledger::unix_now().map_err(|_| PeerQuotaError::ClockSkew)?;
        self.weekly_admission_error(runtime, now)
            .map_or(Ok(()), Err)
    }

    pub(crate) fn reserve(&self, id: u64, runtime: &str) -> anyhow::Result<()> {
        self.check_weekly_admission(runtime)
            .map_err(|error| match error {
                PeerQuotaError::QuotaExhausted | PeerQuotaError::LedgerStale => {
                    anyhow::Error::new(error).context(WeeklyReservationRefused)
                }
                _ => error.into(),
            })?;
        let Some(route) = self.routes.get(runtime) else {
            return Ok(());
        };
        let reservation = route.reserve()?;
        let mut reservations = self.lock()?;
        if reservations.contains_key(&id) {
            return Err(PeerQuotaError::ReservationConflict.into());
        }
        reservations.insert(
            id,
            (runtime.to_owned(), DispatchClaim::Pending(reservation)),
        );
        Ok(())
    }

    pub(super) fn claim_for_provider_release(
        &self,
        id: u64,
        runtime: &str,
        attempt: Option<QuotaAttempt>,
    ) -> anyhow::Result<()> {
        let check_weekly = |message: &'static str| {
            self.check_weekly_admission(runtime)
                .map_err(|error| match error {
                    PeerQuotaError::QuotaExhausted | PeerQuotaError::LedgerStale => {
                        anyhow::Error::new(error).context(WeeklyReleaseRefused(message))
                    }
                    _ => anyhow::Error::new(error).context(message),
                })
        };
        let claim_context = "shared account dispatch claim refused before provider invocation";
        check_weekly(claim_context)?;
        self.claim_reserved(id, runtime, attempt)
            .context(claim_context)?;
        // A sibling can observe exhaustion while the coordinator claim is in flight.
        check_weekly("weekly allowance fence closed before provider invocation")
    }

    #[cfg(all(test, unix))]
    fn claim(&self, id: u64, runtime: &str) -> Result<(), PeerQuotaError> {
        self.check_weekly_admission(runtime)?;
        self.claim_reserved(id, runtime, None)
    }

    pub(super) fn reserve_and_claim_for_ssh(
        &self,
        id: u64,
        runtime: &str,
        attempt: QuotaAttempt,
        require_route: bool,
    ) -> anyhow::Result<()> {
        if require_route && !self.routes.contains_key(runtime) {
            return Err(PeerQuotaError::LedgerUnavailable.into());
        }
        self.reserve(id, runtime).map_err(|error| {
            if error.is::<WeeklyReservationRefused>() {
                error.context(WeeklyReleaseRefused(
                    "weekly allowance fence closed before SSH provider invocation",
                ))
            } else {
                error
            }
        })?;
        self.claim_for_provider_release(id, runtime, Some(attempt))
    }

    fn claim_reserved(
        &self,
        id: u64,
        runtime: &str,
        attempt: Option<QuotaAttempt>,
    ) -> Result<(), PeerQuotaError> {
        let mut reservation = {
            let mut held = self.lock()?;
            match held.get_mut(&id) {
                Some((reserved_runtime, claim)) if reserved_runtime == runtime => {
                    let DispatchClaim::Pending(pending) = claim else {
                        return Err(PeerQuotaError::AlreadyClaimed);
                    };
                    let request = pending.request();
                    // Record the original request before I/O. A lost reply can
                    // mean that the authority already published the bound claim.
                    let DispatchClaim::Pending(reservation) =
                        std::mem::replace(claim, DispatchClaim::Attempted(request))
                    else {
                        unreachable!()
                    };
                    reservation
                }
                Some(_) => return Err(PeerQuotaError::ReservationConflict),
                None if self.routes.contains_key(runtime) => {
                    return Err(PeerQuotaError::ReservationUnknown)
                }
                None => return Ok(()),
            }
        };
        reservation.claim_inner(attempt)
    }

    /// Recover final settlement for an SSH attempt from its durable digest, for
    /// example after a coordinator restart or a lost settlement reply.
    ///
    /// This never reserves, claims or cancels and carries no usage amount: the
    /// authority can only apply a final observation that its trusted local
    /// observer already recorded for the exact claim, and replays an existing
    /// receipt unchanged. Remote token counters or a successful process exit are
    /// never evidence. Any refusal other than "no claim carries this attempt"
    /// (unreachable, stale, revoked, mismatched authority) is returned so the
    /// caller keeps the hold; a missing route never invents a settlement.
    pub(crate) fn settle_attempt(
        &self,
        attempt: QuotaAttempt,
    ) -> Result<SshSettlement, PeerQuotaError> {
        let mut seen = std::collections::BTreeSet::new();
        let mut outcome = SshSettlement::NoClaim;
        let mut refusal = None;
        for route in self.routes.values() {
            // Runtime aliases of one entitlement name the same authority binding.
            if !seen.insert((route.account_id(), route.host_id())) {
                continue;
            }
            match route.settle_attempt(attempt) {
                Ok(Some(receipt)) => {
                    self.forget_settled(receipt);
                    return Ok(SshSettlement::Settled(receipt));
                }
                Ok(None) => outcome = SshSettlement::AwaitingObservation,
                Err(PeerQuotaError::ReservationUnknown) => {}
                Err(error) => refusal = refusal.or(Some(error)),
            }
        }
        refusal.map_or(Ok(outcome), Err)
    }

    fn forget_settled(&self, receipt: PeerUsageReceipt) {
        if let Ok(mut held) = self.lock() {
            held.retain(|_, (_, claim)| {
                !matches!(claim, DispatchClaim::Attempted(request)
                    if request.account_id == receipt.settlement.account_id
                        && request.host_id == receipt.settlement.host_id
                        && request.reservation_id == receipt.settlement.reservation_id)
            });
        }
    }

    /// Retain the binding through a delayed observation or a lost settlement reply.
    pub(crate) fn finish(&self, id: u64) -> Result<Option<PeerUsageReceipt>, PeerQuotaError> {
        let (runtime, request) = {
            let mut held = self.lock()?;
            match held.get(&id) {
                Some((runtime, DispatchClaim::Attempted(request))) => (runtime.clone(), *request),
                Some((_, DispatchClaim::Pending(_))) => {
                    let pending = held.remove(&id);
                    drop(held);
                    drop(pending); // Cancel is fenced against a committed launch claim.
                    return Ok(None);
                }
                None => return Ok(None),
            }
        };
        let route = &self.routes[&runtime];
        // Even a locally journaled SSH rollback cannot refund a committed
        // claim. The authority can correlate its attempt hash, but has no
        // independent proof that the coordinator never submitted the launch.
        let receipt = match route.settle_claim(request) {
            Ok(None) => return Ok(None),
            Ok(Some(receipt)) => Some(receipt),
            Err(PeerQuotaError::ReservationNotClaimed) => {
                // Lost claim replies are ambiguous until the authority checks its fence.
                route.cancel_unclaimed(request)?;
                None
            }
            Err(error) => return Err(error),
        };
        self.lock()?.remove(&id);
        Ok(receipt)
    }
}

#[cfg(test)]
pub(super) mod tests;
