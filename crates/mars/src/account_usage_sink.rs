//! Mirrors supervised-run consumption and admission reservations into the
//! durable, secret-free account usage ledger of the account manager, and reads
//! the operator's limits and active holds back for admission.
//!
//! Binding rules:
//! * Only holds and consumption that resolve to a registered account
//!   incarnation are persisted; an unresolved binding is skipped, never guessed.
//! * A pool is bound to the account **incarnation frozen when the run attached
//!   its quota configuration** ([`freeze_pool_bindings`]). History is written
//!   only while that exact incarnation is still the registered one, so a
//!   replacement account never inherits (or is charged) its predecessor's usage.
//! * Consumption is attributed per workspace ([`WorkspaceSource`]): several
//!   workspaces sharing one account window add up, a replay replaces only the
//!   caller's own contribution, and conservative or reservation charges are
//!   labelled as estimates, never as measured actuals.
//! * Token holds (the unit the optimizer reads) and allowance-unit holds (the
//!   unit the shared-account coordinator reserves) are separate units and are
//!   never mixed.
//!
//! Mirroring failures never change an admission decision; a hold that
//! cannot be verified or that would pass an operator ceiling refuses admission.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
use coding_agent_manager_lib::account_limits::{AccountLimits, AccountLimitsStore};
use coding_agent_manager_lib::account_usage::{
    AccountUsageLedger, AttributedContribution, Measurement, ReserveDecision, UsageRecorder,
    UsageUnit, WindowRef,
};
use coding_agent_manager_lib::paths::{project_dirs, stored_accounts_path};

use crate::account_admission::{
    AllowanceWindow, DurableAccountUsageSink, DurableUsageError, DurableUsageHold,
    SharedAllowanceKey,
};
use crate::budget_ledger::{PoolConsumptionUsage, WorkspaceBudgetLedger};
use crate::optimizer::quota_pools::{
    NominalCapacity, PoolAccounting, PoolKey, PoolUsageLimits, QuotaConfig, ResetWindow,
};

/// Registered account an in-process identity resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableAccountBinding {
    pub provider_id: String,
    pub account_id: String,
    pub account_incarnation: String,
}

type KeyResolver = dyn Fn(&SharedAllowanceKey) -> Option<DurableAccountBinding> + Send + Sync;

/// Reservation holds are dropped by the ledger after this long if never settled.
const HOLD_TTL_SECS: i64 = 6 * 60 * 60;

const fn window_label(window: AllowanceWindow) -> &'static str {
    match window {
        AllowanceWindow::Session => "session",
        AllowanceWindow::Weekly => "weekly",
    }
}

/// [`DurableAccountUsageSink`] writing allowance-unit holds and settlements to
/// `account-usage.json` under a data dir.
pub struct AccountManagerUsageSink {
    data_dir: std::path::PathBuf,
    recorder: UsageRecorder,
    resolve: Arc<KeyResolver>,
}

impl std::fmt::Debug for AccountManagerUsageSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountManagerUsageSink")
            .finish_non_exhaustive()
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

impl AccountManagerUsageSink {
    pub fn new(
        data_dir: &Path,
        resolve: impl Fn(&SharedAllowanceKey) -> Option<DurableAccountBinding> + Send + Sync + 'static,
    ) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            recorder: UsageRecorder::new(data_dir),
            resolve: Arc::new(resolve),
        }
    }

    /// A sink bound to exactly one registered account incarnation, frozen by the
    /// caller. Every hold resolves to that binding regardless of its key.
    pub fn with_frozen_binding(data_dir: &Path, binding: DurableAccountBinding) -> Self {
        Self::new(data_dir, move |_| Some(binding.clone()))
    }

    /// A sink bound to the exact registered account `account_id` of `runtime`'s
    /// provider, frozen now. It records only while that same incarnation is
    /// still the registered one, so a replacement account never inherits (or is
    /// charged) its predecessor's holds. `None` when the account is not a
    /// complete registered account of that provider.
    pub fn for_registered_account(runtime: &str, account_id: &str) -> Option<Self> {
        let dirs = project_dirs()?;
        let data_dir = dirs.data_dir().to_path_buf();
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
        let frozen = bind_registered_account(&registry, runtime, account_id)
            .ok()
            .flatten()?;
        let runtime = runtime.to_owned();
        let account_id = account_id.to_owned();
        Some(Self::new(&data_dir, move |_| {
            let registry =
                StoredAccountRegistry::new(stored_accounts_path(project_dirs()?.data_dir()));
            // A sink resolver cannot carry an error: an unreadable registry
            // fails closed here (no binding, so the sink refuses to record).
            let current = bind_registered_account(&registry, &runtime, &account_id)
                .ok()
                .flatten()?;
            (current == frozen).then_some(current)
        }))
    }

    fn windows<'a>(
        binding: &'a DurableAccountBinding,
        hold: &DurableUsageHold,
    ) -> Vec<WindowRef<'a>> {
        hold.windows
            .iter()
            .map(|(window, reset)| WindowRef {
                provider_id: &binding.provider_id,
                account_id: &binding.account_id,
                account_incarnation: &binding.account_incarnation,
                window_label: window_label(*window),
                resets_at_unix: reset.and_then(|secs| i64::try_from(secs).ok()),
            })
            .collect()
    }
}

impl AccountManagerUsageSink {
    /// A failure to record a hold or a charge. It must stop the dispatch when
    /// the durable ledger enforces operator limits for the account (or the
    /// route is bound to a registered account whose binding no longer holds),
    /// and cannot be verified to be limit-free when the limits cannot be read.
    fn failure(&self, binding: Option<&DurableAccountBinding>, what: &str) -> DurableUsageError {
        let enforcement_required = binding.is_none_or(|binding| {
            AccountLimitsStore::load(&self.data_dir).map_or(true, |limits| {
                !limits
                    .limits_for(
                        &binding.provider_id,
                        &binding.account_id,
                        &binding.account_incarnation,
                    )
                    .is_empty()
            })
        });
        DurableUsageError {
            message: format!("the durable account usage ledger could not record the {what}"),
            enforcement_required,
        }
    }
}

impl AccountManagerUsageSink {
    /// The operator's hard ceiling of `binding`'s account in allowance units, per
    /// window of `hold`. The ceiling is the lower of the hard threshold and
    /// `1 - reserve floor` applied to the window's known capacity; no configured
    /// ceiling means no cap. A configured ceiling over a window whose capacity is
    /// unknown cannot be enforced, so it fails closed instead of being skipped.
    fn window_ceilings(
        &self,
        binding: &DurableAccountBinding,
        hold: &DurableUsageHold,
    ) -> Result<Vec<Option<f64>>, DurableUsageError> {
        let limits = AccountLimitsStore::load(&self.data_dir)
            .map_err(|_| self.failure(Some(binding), "reservation"))?;
        let configured = pool_limits(&limits.limits_for(
            &binding.provider_id,
            &binding.account_id,
            &binding.account_incarnation,
        ));
        let Some(ceiling_bp) = configured.hard_ceiling_basis_points() else {
            return Ok(vec![None; hold.windows.len()]);
        };
        hold.windows
            .iter()
            .map(|(window, _)| {
                hold.window_capacity_units
                    .iter()
                    .find(|(known, _)| known == window)
                    .map(|(_, capacity)| Some(*capacity as f64 * f64::from(ceiling_bp) / 10_000.0))
                    .ok_or_else(|| DurableUsageError {
                        message: "an operator ceiling is configured for the account but the \
                                  capacity of its allowance window is unknown"
                            .to_owned(),
                        enforcement_required: true,
                    })
            })
            .collect()
    }
}

impl DurableAccountUsageSink for AccountManagerUsageSink {
    fn reserved(&self, hold: &DurableUsageHold, now_secs: u64) -> Result<(), DurableUsageError> {
        let Some(binding) = (self.resolve)(&hold.key) else {
            return Err(self.failure(None, "reservation"));
        };
        let ceilings = self.window_ceilings(&binding, hold)?;
        let windows = Self::windows(&binding, hold);
        let checked: Vec<(&WindowRef<'_>, Option<f64>)> = windows.iter().zip(ceilings).collect();
        let recorded = self.recorder.reserve_checked(
            &checked,
            UsageUnit::AllowanceUnits,
            &hold.durable_id(),
            hold.units as f64,
            i64::try_from(now_secs).unwrap_or_else(|_| unix_now()),
            HOLD_TTL_SECS,
        );
        match recorded {
            Ok(ReserveDecision::Reserved(held)) if held == hold.windows.len() && held > 0 => Ok(()),
            Ok(ReserveDecision::Refused { .. }) => Err(DurableUsageError {
                message: "the dispatch would pass the operator ceiling of the account".to_owned(),
                enforcement_required: true,
            }),
            _ => Err(self.failure(Some(&binding), "reservation")),
        }
    }

    fn settled(&self, hold: &DurableUsageHold, actual_units: u64) -> Result<(), DurableUsageError> {
        let Some(binding) = (self.resolve)(&hold.key) else {
            return Err(self.failure(None, "settlement"));
        };
        // An authority receipt carries the trusted observed allowance units.
        let outcome = self.recorder.settle(
            &Self::windows(&binding, hold),
            UsageUnit::AllowanceUnits,
            &hold.durable_id(),
            actual_units as f64,
            1,
            Measurement::Observed,
            unix_now(),
        );
        match outcome {
            Ok(outcome) if outcome.charged() > 0 => Ok(()),
            _ => Err(self.failure(Some(&binding), "settlement")),
        }
    }

    fn released(&self, hold: &DurableUsageHold) -> Result<(), DurableUsageError> {
        let Some(binding) = (self.resolve)(&hold.key) else {
            return Err(self.failure(None, "release"));
        };
        self.recorder
            .release(
                &binding.provider_id,
                &binding.account_id,
                &binding.account_incarnation,
                &hold.durable_id(),
                unix_now(),
            )
            .map(|_| ())
            .map_err(|_| self.failure(Some(&binding), "release"))
    }
}

fn pool_window_label(window: ResetWindow) -> String {
    match window {
        ResetWindow::None => {
            coding_agent_manager_lib::account_usage::UNBOUNDED_ENTITLEMENT_LABEL.to_owned()
        }
        ResetWindow::RollingHours { hours } => format!("rolling-{hours}h"),
        ResetWindow::CalendarMonth => "calendar-month".to_owned(),
    }
}

/// Opaque identity of one workspace's contributions to shared account windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceSource(String);

impl WorkspaceSource {
    /// Stable, secret-free id derived from the workspace path: `ws-<16 hex>`.
    pub fn for_repo(repo: &Path) -> Self {
        let digest = crate::artifacts::state_auth::sha256_hex(repo.as_os_str().as_encoded_bytes());
        Self(format!("ws-{}", &digest[..16]))
    }

    /// A fixed id, for callers and tests that already hold an opaque identifier.
    pub fn named(id: &str) -> Self {
        Self(id.to_owned())
    }

    fn observed(&self) -> &str {
        &self.0
    }

    fn estimated(&self) -> String {
        format!("{}-est", self.0)
    }
}

/// One pool's authoritative window projection, ready to be mirrored.
#[derive(Debug, Clone)]
pub struct PoolWindowObservation {
    pub key: PoolKey,
    /// Registered account incarnation whose journal entries `usage` counts. An
    /// observation is only ever written for exactly this incarnation.
    pub incarnation: Option<String>,
    pub usage: PoolConsumptionUsage,
    /// Unix second at which the window next resets, when computable.
    pub reset_at_unix_seconds: Option<u64>,
}

fn observe_pool(
    ledger: &WorkspaceBudgetLedger,
    key: PoolKey,
    incarnation: Option<&str>,
    now_unix_seconds: u64,
) -> Result<PoolWindowObservation> {
    // Counting only the journal entries recorded under the bound incarnation
    // keeps a predecessor account's history out of its replacement.
    let usage = match incarnation {
        Some(incarnation) => {
            ledger.pool_usage_for_incarnation(&key, now_unix_seconds, incarnation)?
        }
        None => ledger.pool_usage(&key, now_unix_seconds)?,
    };
    let reset_at_unix_seconds = ledger.pool_reset_at(
        key.window,
        now_unix_seconds,
        usage.earliest_event_unix_seconds,
    )?;
    Ok(PoolWindowObservation {
        key,
        incarnation: incarnation.map(str::to_owned),
        usage,
        reset_at_unix_seconds,
    })
}

/// Project every configured pool of the authenticated workspace journal, each
/// restricted to the incarnation `resolve_pool` binds it to. A pool that binds
/// to no registered account is projected unfiltered (and is never written).
pub fn observe_workspace_pools(
    ledger: &WorkspaceBudgetLedger,
    config: &QuotaConfig,
    resolve_pool: &dyn Fn(&PoolKey) -> Option<DurableAccountBinding>,
    now_unix_seconds: u64,
) -> Result<Vec<PoolWindowObservation>> {
    config
        .pools
        .iter()
        .map(|entitlement| {
            let key = entitlement.key();
            let binding = resolve_pool(&key);
            observe_pool(
                ledger,
                key,
                binding.as_ref().map(|b| b.account_incarnation.as_str()),
                now_unix_seconds,
            )
        })
        .collect()
}

/// One reset-boundary slice of a pool observation, ready to be recorded.
struct ProjectedSlice {
    reset_at_unix_seconds: Option<i64>,
    tokens: u64,
    requests: u64,
    cost_usd: f64,
    estimated_tokens: u64,
    estimated_requests: u64,
    estimated_cost_usd: f64,
}

/// Split an observation into the slices that expire independently. A rolling
/// window slices by event time (`event + window length`); every other window,
/// and a projection that carries no event slices, is one slice with the
/// observation's own reset boundary.
fn projected_slices(observation: &PoolWindowObservation) -> Vec<ProjectedSlice> {
    let usage = &observation.usage;
    if let ResetWindow::RollingHours { hours } = observation.key.window {
        let length = u64::from(hours).saturating_mul(3_600);
        let sliced: Vec<ProjectedSlice> = usage
            .slices
            .iter()
            .filter_map(|slice| {
                let reset = slice.event_unix_seconds.checked_add(length)?;
                Some(ProjectedSlice {
                    reset_at_unix_seconds: Some(i64::try_from(reset).ok()?),
                    tokens: slice.tokens,
                    requests: slice.requests,
                    cost_usd: slice.cost_usd,
                    estimated_tokens: slice.estimated_tokens,
                    estimated_requests: slice.estimated_requests,
                    estimated_cost_usd: slice.estimated_cost_usd,
                })
            })
            .collect();
        if sliced.len() == usage.slices.len() && !sliced.is_empty() {
            return sliced;
        }
    }
    vec![ProjectedSlice {
        reset_at_unix_seconds: observation
            .reset_at_unix_seconds
            .and_then(|secs| i64::try_from(secs).ok()),
        tokens: usage.tokens,
        requests: usage.requests,
        cost_usd: usage.cost_usd.unwrap_or(0.0),
        estimated_tokens: usage.estimated_tokens,
        estimated_requests: usage.estimated_requests,
        estimated_cost_usd: usage.estimated_cost_usd,
    }]
}

fn push_pool_total<'a>(
    batch: &mut Vec<AttributedContribution<'a>>,
    window: &WindowRef<'a>,
    unit: UsageUnit,
    sources: (&'a str, &'a str),
    observed: f64,
    estimated: f64,
    requests: (u64, u64),
) {
    batch.push(AttributedContribution {
        window: window.clone(),
        unit,
        source: sources.0,
        amount: observed,
        requests: requests.0,
        measurement: Measurement::Observed,
    });
    // The estimated share is its own contribution: it taints the window total's
    // provenance only while it is non-zero.
    batch.push(AttributedContribution {
        window: window.clone(),
        unit,
        source: sources.1,
        amount: estimated,
        requests: requests.1,
        measurement: Measurement::Estimated,
    });
}

/// Write pool observations into the durable account-keyed ledger as this
/// workspace's attributed contribution: measured tokens as `local_observed`,
/// conservative or reservation charges as `local_estimated`, and USD when the
/// journal has a complete cost. A replay replaces only this workspace's own
/// contribution. Pools whose account does not resolve to the frozen, still
/// registered incarnation the observation was projected for are skipped.
/// Returns the contributions written.
pub fn write_pool_observations(
    observations: &[PoolWindowObservation],
    recorder: &UsageRecorder,
    resolve_pool: &dyn Fn(&PoolKey) -> Option<DurableAccountBinding>,
    source: &WorkspaceSource,
    now_unix_seconds: u64,
) -> Result<usize> {
    write_pool_observations_releasing(
        observations,
        recorder,
        resolve_pool,
        source,
        now_unix_seconds,
        None,
    )
}

/// [`write_pool_observations`] that also drops `release` (provider, account,
/// incarnation, hold id) in the same locked ledger transaction, so a reader
/// never sees the hold gone without the charge that replaces it.
fn write_pool_observations_releasing(
    observations: &[PoolWindowObservation],
    recorder: &UsageRecorder,
    resolve_pool: &dyn Fn(&PoolKey) -> Option<DurableAccountBinding>,
    source: &WorkspaceSource,
    now_unix_seconds: u64,
    release: Option<(&str, &str, &str, &str)>,
) -> Result<usize> {
    let now = i64::try_from(now_unix_seconds)?;
    let mut prepared = Vec::new();
    for observation in observations {
        let Some(binding) = resolve_pool(&observation.key) else {
            continue;
        };
        // An observation counts the journal of one incarnation only; it is never
        // written under another one.
        if observation.incarnation.as_deref() != Some(binding.account_incarnation.as_str()) {
            continue;
        }
        prepared.push((
            binding,
            pool_window_label(observation.key.window),
            observation,
        ));
    }
    let observed_source = source.observed();
    let estimated_source = source.estimated();
    let mut batch = Vec::new();
    for (binding, label, observation) in &prepared {
        let usage = &observation.usage;
        // A rolling window expires event by event: every slice is recorded under
        // its own `event time + window length` boundary, so an old event leaves
        // the account window while newer ones stay counted. The slices replace
        // this workspace's earlier contribution to the window as a set.
        for slice in projected_slices(observation) {
            let window = WindowRef {
                provider_id: &binding.provider_id,
                account_id: &binding.account_id,
                account_incarnation: &binding.account_incarnation,
                window_label: label,
                resets_at_unix: slice.reset_at_unix_seconds,
            };
            let estimated_tokens = slice.estimated_tokens.min(slice.tokens);
            let estimated_requests = slice.estimated_requests.min(slice.requests);
            push_pool_total(
                &mut batch,
                &window,
                UsageUnit::Tokens,
                (observed_source, &estimated_source),
                (slice.tokens - estimated_tokens) as f64,
                estimated_tokens as f64,
                (slice.requests - estimated_requests, estimated_requests),
            );
            if usage.cost_usd.is_some() {
                let estimated_cost = slice.estimated_cost_usd.clamp(0.0, slice.cost_usd);
                push_pool_total(
                    &mut batch,
                    &window,
                    UsageUnit::Usd,
                    (observed_source, &estimated_source),
                    slice.cost_usd - estimated_cost,
                    estimated_cost,
                    (0, 0),
                );
            }
        }
    }
    if batch.is_empty() && release.is_some() {
        // A hold is only ever dropped in the same transaction as the charge that
        // replaces it. With nothing to charge it stays until its TTL expires,
        // which is conservative.
        bail!("no projected charge replaces the hold; the hold is kept");
    }
    Ok(recorder.record_batch(&batch, release, now)?)
}

/// Mirror the authenticated workspace journal's per-pool usage into the
/// durable account-keyed ledger.
pub fn reconcile_workspace_usage(
    ledger: &WorkspaceBudgetLedger,
    config: &QuotaConfig,
    recorder: &UsageRecorder,
    resolve_pool: &dyn Fn(&PoolKey) -> Option<DurableAccountBinding>,
    source: &WorkspaceSource,
    now_unix_seconds: u64,
) -> Result<usize> {
    let observations = observe_workspace_pools(ledger, config, resolve_pool, now_unix_seconds)?;
    write_pool_observations(
        &observations,
        recorder,
        resolve_pool,
        source,
        now_unix_seconds,
    )
}

/// Account-manager provider id for an operator runtime slug (exact names only).
fn provider_for_runtime(runtime: &str) -> Option<&'static str> {
    Some(match runtime {
        "codex" | "codex-cli" => "codex-cli",
        "claude" | "claude-code" => "claude-code",
        "antigravity" | "agy" | "antigravity-cli" => "antigravity-cli",
        "vibe" | "vibe-cli" => "vibe-cli",
        "grok" | "grok-cli" => "grok-cli",
        "gemini" | "gemini-cli" => "gemini-cli",
        "cursor" => "cursor",
        "copilot" | "github-copilot" => "github-copilot",
        _ => return None,
    })
}

/// Split the shortest exact decimal form of a fraction into whole basis points
/// (rounded down) and whether a positive remainder was dropped. Pure integer
/// digit math over `f64::to_string`-style digits: there is no floating-point
/// scaling, so `0.81` is exactly `(8100, false)` and `0.49999999` is
/// `(4999, true)`.
fn basis_point_parts(value: f64) -> (u16, bool) {
    if !value.is_finite() || value <= 0.0 {
        return (0, false);
    }
    // `{:e}` is the shortest round-trip form: `8.1e-1`, `5e-8`, `1e0`.
    let text = format!("{value:e}");
    let (mantissa, exponent) = text.split_once('e').unwrap_or((text.as_str(), "0"));
    let exponent = exponent.parse::<i32>().unwrap_or(0);
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    // Digits before the decimal point after applying the exponent.
    let point = i32::try_from(whole.len()).unwrap_or(0) + exponent;
    if point > 4 {
        return (10_000, false);
    }
    let keep = point + 4;
    if keep <= 0 {
        return (0, digits.bytes().any(|byte| byte != b'0'));
    }
    let keep = usize::try_from(keep).unwrap_or(0);
    let (head, tail) = if keep >= digits.len() {
        (digits.as_str(), "")
    } else {
        digits.split_at(keep)
    };
    let padding = keep.saturating_sub(digits.len());
    let whole_bp =
        head.bytes()
            .chain(std::iter::repeat_n(b'0', padding))
            .fold(0_u32, |acc, byte| {
                acc.saturating_mul(10)
                    .saturating_add(u32::from(byte - b'0'))
            });
    let floor = u16::try_from(whole_bp.min(10_000)).unwrap_or(10_000);
    (floor, tail.bytes().any(|byte| byte != b'0'))
}

/// Basis points of a hard ceiling: rounded down, never up.
fn floor_basis_points(value: f64) -> u16 {
    basis_point_parts(value).0
}

/// Basis points rounded up (`reserve floor` / `soft` threshold).
fn ceil_basis_points(value: f64) -> u16 {
    let (floor, remainder) = basis_point_parts(value);
    (floor + u16::from(remainder)).min(10_000)
}

fn pool_limits(limits: &AccountLimits) -> PoolUsageLimits {
    let hard = limits.hard_threshold.map(floor_basis_points);
    let reserve = limits.reserve_floor.map(ceil_basis_points);
    let ceiling = match (hard, reserve.map(|bp| 10_000 - bp)) {
        (Some(hard), Some(reserve)) => Some(hard.min(reserve)),
        (hard, reserve) => hard.or(reserve),
    };
    PoolUsageLimits {
        // Rounded up so a tiny soft-only threshold is never `0`, but never
        // above the effective hard ceiling.
        soft_basis_points: limits.soft_threshold.map(|soft| {
            let soft = ceil_basis_points(soft);
            ceiling.map_or(soft, |ceiling| soft.min(ceiling))
        }),
        hard_basis_points: hard,
        reserve_floor_basis_points: reserve,
    }
}

/// Resolve per-pool operator limits and active reservations from explicit
/// stores. A pool is bound only when its runtime names a provider and its
/// account id exactly matches a complete registered account; every other pool
/// keeps no accounting (never guessed). Pure over the provided stores.
pub fn pool_accounting_from_stores(
    config: &QuotaConfig,
    registry: &StoredAccountRegistry,
    limits: &AccountLimitsStore,
    usage: &AccountUsageLedger,
    now: coding_agent_manager_lib::account_usage::UsageClock,
) -> BTreeMap<PoolKey, PoolAccounting> {
    let mut accounting = BTreeMap::new();
    for entitlement in &config.pools {
        let key = entitlement.key();
        let Some(account) = bind_pool(registry, &key).ok().flatten() else {
            continue;
        };
        let configured = pool_limits(&limits.limits_for(
            &account.provider_id,
            &account.account_id,
            &account.account_incarnation,
        ));
        let reserved = usage.reserved_total(
            &account.provider_id,
            &account.account_id,
            &account.account_incarnation,
            &pool_window_label(key.window),
            UsageUnit::Tokens,
            now,
        );
        let reserved_units = if reserved.is_finite() && reserved > 0.0 {
            reserved.round() as u64
        } else {
            0
        };
        // Settled consumption of every workspace in the shared account window,
        // so a fresh workspace sees usage other workspaces already recorded.
        let settled_units = coding_agent_manager_lib::account_usage::WindowScope::new(
            &account.provider_id,
            &account.account_id,
            &account.account_incarnation,
            Some(&pool_window_label(key.window)),
            None,
        )
        .map(|scope| usage.window_consumed(&scope, UsageUnit::Tokens, now))
        .filter(|settled| settled.is_finite() && *settled > 0.0)
        .map_or(0, |settled| settled.round() as u64);
        if configured.is_empty() && reserved_units == 0 && settled_units == 0 {
            continue;
        }
        accounting.insert(
            key,
            PoolAccounting {
                limits: configured,
                reserved_units,
                settled_units,
            },
        );
    }
    accounting
}

/// The complete registered account `account_id` of the provider `runtime`
/// launches. `Ok(None)` only when the registry was read cleanly and holds no
/// such account (or the runtime names no provider); an unreadable, corrupt or
/// locked registry is an error and never reads as "absent".
fn bind_registered_account(
    registry: &StoredAccountRegistry,
    runtime: &str,
    account_id: &str,
) -> Result<Option<DurableAccountBinding>> {
    let Some(provider) = provider_for_runtime(runtime) else {
        return Ok(None);
    };
    let accounts = registry
        .list_complete_accounts(provider)
        .with_context(|| format!("cannot read the account registry for provider '{provider}'"))?;
    Ok(accounts
        .iter()
        .find(|account| account.id == account_id)
        .map(|account| DurableAccountBinding {
            provider_id: provider.to_owned(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
        }))
}

fn bind_pool(
    registry: &StoredAccountRegistry,
    key: &PoolKey,
) -> Result<Option<DurableAccountBinding>> {
    bind_registered_account(registry, key.runtime.as_str(), key.account.as_str())
}

/// Registered account incarnation of each pool, captured once when the run
/// attaches its quota configuration.
pub type FrozenPoolBindings = BTreeMap<PoolKey, DurableAccountBinding>;

/// Freeze the exact registered account incarnation behind every configured pool
/// that resolves to one. Pools that do not resolve are absent (and so are never
/// mirrored); nothing is guessed.
pub fn freeze_pool_bindings(config: &QuotaConfig) -> FrozenPoolBindings {
    let Some(dirs) = project_dirs() else {
        return BTreeMap::new();
    };
    let registry = StoredAccountRegistry::new(stored_accounts_path(dirs.data_dir()));
    config
        .pools
        .iter()
        .filter_map(|pool| {
            let key = pool.key();
            // Best effort at attach time: a pool whose registry cannot be read
            // is simply never frozen, so nothing is mirrored for it.
            let binding = bind_pool(&registry, &key).ok().flatten()?;
            Some((key, binding))
        })
        .collect()
}

/// The frozen binding of `key` when that exact incarnation is still the
/// registered one; a replaced or absent account yields `Ok(None)` (read
/// cleanly) so nothing is attributed to its successor. A registry that cannot
/// be read is an error, never `Ok(None)`.
fn still_current_binding(
    registry: &StoredAccountRegistry,
    frozen: &FrozenPoolBindings,
    key: &PoolKey,
) -> Result<Option<DurableAccountBinding>> {
    let Some(binding) = frozen.get(key) else {
        return Ok(None);
    };
    Ok((bind_pool(registry, key)?.as_ref() == Some(binding)).then(|| binding.clone()))
}

/// Best-effort: mirror this workspace's per-pool usage into the application's
/// durable account usage ledger under the frozen pool bindings. Never fails the
/// caller.
pub fn mirror_workspace_usage_best_effort(
    ledger: &WorkspaceBudgetLedger,
    config: &QuotaConfig,
    frozen: &FrozenPoolBindings,
    source: &WorkspaceSource,
    now_unix_seconds: u64,
) {
    let Some(dirs) = project_dirs() else {
        return;
    };
    let data_dir = dirs.data_dir();
    let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
    let _ = reconcile_workspace_usage(
        ledger,
        config,
        &UsageRecorder::new(data_dir),
        &|key| still_current_binding(&registry, frozen, key).ok().flatten(),
        source,
        now_unix_seconds,
    );
}

/// Settle one pool right after its charge was journaled: the workspace's
/// attributed consumption is written and the pre-dispatch token hold is dropped
/// in ONE locked ledger transaction, so a concurrent dispatch never observes a
/// moment in which neither the hold nor the charge is present. The journal is
/// projected for the frozen incarnation only, and the write happens only while
/// that exact incarnation is still the registered one. Best effort: a failure
/// leaves the conservative hold in place until it expires: a journal projection
/// failure is returned as an error and never releases the hold with an empty
/// batch. A registry read, corruption or lock failure is likewise an error.
/// Returns the contributions written (0 only when the registry was read cleanly
/// and the pool is no longer bound to its frozen incarnation).
pub fn settle_pool_hold_with_consumption(
    ledger: &WorkspaceBudgetLedger,
    pool: &PoolKey,
    frozen: &FrozenPoolBindings,
    source: &WorkspaceSource,
    hold_id: &str,
    now_unix_seconds: u64,
) -> Result<usize> {
    let Some(dirs) = project_dirs() else {
        return Ok(0);
    };
    settle_pool_hold_with_consumption_in(
        dirs.data_dir(),
        ledger,
        pool,
        frozen,
        source,
        hold_id,
        now_unix_seconds,
    )
}

/// [`settle_pool_hold_with_consumption`] against an explicit application data
/// directory.
pub fn settle_pool_hold_with_consumption_in(
    data_dir: &Path,
    ledger: &WorkspaceBudgetLedger,
    pool: &PoolKey,
    frozen: &FrozenPoolBindings,
    source: &WorkspaceSource,
    hold_id: &str,
    now_unix_seconds: u64,
) -> Result<usize> {
    let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
    let Some(binding) = still_current_binding(&registry, frozen, pool)? else {
        // The registry was read cleanly and the frozen incarnation is no
        // longer the registered one: nothing is attributed to its successor
        // and the hold simply expires. A registry read error is returned above
        // instead, so the settlement stays pending and replays.
        return Ok(0);
    };
    // The write re-resolves under its own transaction; an error there skips the
    // observation and the empty batch keeps the hold (an error, not success).
    let resolve = |key: &PoolKey| still_current_binding(&registry, frozen, key).ok().flatten();
    let projected = observe_pool(
        ledger,
        pool.clone(),
        Some(&binding.account_incarnation),
        now_unix_seconds,
    );
    settle_projected_pool_hold(
        data_dir,
        &binding,
        projected,
        &resolve,
        source,
        hold_id,
        now_unix_seconds,
    )
}

/// Replace the hold of `binding` by the projected journal observation in one
/// transaction. A failed projection is returned as an error and the hold is
/// NEVER released with an empty batch.
fn settle_projected_pool_hold(
    data_dir: &Path,
    binding: &DurableAccountBinding,
    projected: Result<PoolWindowObservation>,
    resolve: &dyn Fn(&PoolKey) -> Option<DurableAccountBinding>,
    source: &WorkspaceSource,
    hold_id: &str,
    now_unix_seconds: u64,
) -> Result<usize> {
    let observation = projected?;
    let release = Some((
        binding.provider_id.as_str(),
        binding.account_id.as_str(),
        binding.account_incarnation.as_str(),
        hold_id,
    ));
    write_pool_observations_releasing(
        std::slice::from_ref(&observation),
        &UsageRecorder::new(data_dir),
        resolve,
        source,
        now_unix_seconds,
        release,
    )
}

/// Hard ceiling of a pool in its own capacity units: the lower of the operator's
/// hard threshold and `1 - reserve floor`, applied to the pool's declared
/// capacity. `None` when the pool has no ceiling or no known capacity.
fn pool_token_ceiling(capacity: NominalCapacity, limits: &PoolUsageLimits) -> Option<f64> {
    let NominalCapacity::Units(units) = capacity else {
        return None;
    };
    let ceiling_bp = limits.hard_ceiling_basis_points()?;
    Some(units as f64 * f64::from(ceiling_bp) / 10_000.0)
}

/// Outcome of a token reservation against a pool's durable ceiling.
#[derive(Debug, Clone, PartialEq)]
pub enum PoolHoldOutcome {
    /// Held (or no durable binding, limit or capacity applies).
    Admitted,
    /// The proposed dispatch plus current consumption plus every concurrent hold
    /// would pass the operator ceiling. Nothing was held.
    CeilingReached { projected: f64, ceiling: f64 },
}

/// Atomically hold `tokens` against a pool's durable window under the file
/// lock: consumption, every concurrent active hold and this dispatch are
/// checked together against the operator ceiling. A malformed or tampered usage
/// or limits document fails closed with an error.
pub fn reserve_pool_tokens(
    config: &QuotaConfig,
    frozen: &FrozenPoolBindings,
    pool: &PoolKey,
    reservation_id: &str,
    tokens: u64,
    now_unix_seconds: u64,
) -> Result<PoolHoldOutcome> {
    let Some(dirs) = project_dirs() else {
        return Ok(PoolHoldOutcome::Admitted);
    };
    reserve_pool_tokens_in(
        dirs.data_dir(),
        config,
        frozen,
        pool,
        reservation_id,
        tokens,
        now_unix_seconds,
    )
}

/// [`reserve_pool_tokens`] against an explicit application data directory.
pub fn reserve_pool_tokens_in(
    data_dir: &Path,
    config: &QuotaConfig,
    frozen: &FrozenPoolBindings,
    pool: &PoolKey,
    reservation_id: &str,
    tokens: u64,
    now_unix_seconds: u64,
) -> Result<PoolHoldOutcome> {
    let Some(binding) = frozen.get(pool) else {
        return Ok(PoolHoldOutcome::Admitted);
    };
    let limits = AccountLimitsStore::load(data_dir).context("cannot load the account limits")?;
    let configured = pool_limits(&limits.limits_for(
        &binding.provider_id,
        &binding.account_id,
        &binding.account_incarnation,
    ));
    let capacity = config
        .pools
        .iter()
        .find(|entitlement| &entitlement.key() == pool)
        .map_or(NominalCapacity::Unknown, |entitlement| {
            entitlement.nominal_capacity
        });
    let ceiling = pool_token_ceiling(capacity, &configured);
    if ceiling.is_none() && configured.hard_ceiling_basis_points().is_some() {
        return Err(anyhow!(
            "an operator ceiling is configured for pool account '{}' but its capacity is unknown",
            binding.account_id
        ));
    }
    let label = pool_window_label(pool.window);
    let window = WindowRef {
        provider_id: &binding.provider_id,
        account_id: &binding.account_id,
        account_incarnation: &binding.account_incarnation,
        window_label: &label,
        resets_at_unix: None,
    };
    let decision = UsageRecorder::new(data_dir)
        .reserve_checked(
            &[(&window, ceiling)],
            UsageUnit::Tokens,
            reservation_id,
            tokens as f64,
            i64::try_from(now_unix_seconds)?,
            HOLD_TTL_SECS,
        )
        .context("cannot record the durable token reservation")?;
    match decision {
        ReserveDecision::Reserved(_) => Ok(PoolHoldOutcome::Admitted),
        ReserveDecision::Refused { projected, ceiling } => {
            Ok(PoolHoldOutcome::CeilingReached { projected, ceiling })
        }
        ReserveDecision::Invalid => Err(anyhow!("the durable token reservation is malformed")),
    }
}

/// [`pool_accounting_from_stores`] over the application's data directory. No
/// account manager data directory means no accounting; a malformed, unsigned or
/// tampered limits or usage document fails closed.
pub fn live_pool_accounting(
    config: &QuotaConfig,
    now_unix_seconds: u64,
) -> Result<BTreeMap<PoolKey, PoolAccounting>> {
    let Some(dirs) = project_dirs() else {
        return Ok(BTreeMap::new());
    };
    let data_dir = dirs.data_dir();
    let now =
        coding_agent_manager_lib::account_usage::clock_from_unix(i64::try_from(now_unix_seconds)?)?;
    let limits = AccountLimitsStore::load(data_dir).context("cannot load the account limits")?;
    let usage = AccountUsageLedger::load(
        &coding_agent_manager_lib::paths::account_usage_path(data_dir),
        now,
    )
    .context("cannot load the durable account usage ledger")?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir));
    Ok(pool_accounting_from_stores(
        config, &registry, &limits, &usage, now,
    ))
}

/// Whether an observed registered account may take new work under its operator
/// limits (used for ordinary CAM account pools that have no operator quota
/// entitlement). `pressure_basis_points` is the verified utilization of the
/// governing window; `None` means no verified, unexpired evidence exists, which
/// fails closed when a hard threshold or reserve floor is configured.
pub fn account_limit_gate(
    provider_id: &str,
    account_id: &str,
    account_incarnation: &str,
    utilization: Option<f32>,
) -> Result<AccountLimitGate> {
    let Some(dirs) = project_dirs() else {
        return Ok(AccountLimitGate::Open {
            soft_reached: false,
        });
    };
    let limits = AccountLimitsStore::load(dirs.data_dir())
        .context("cannot load the account limits")?
        .limits_for(provider_id, account_id, account_incarnation);
    Ok(gate_for_limits(&limits, utilization))
}

/// Every threshold (`soft`, `hard`, `reserve`) is judged on the exact
/// fractional `utilization` via [`AccountLimits::evaluate`], never on rounded
/// basis points, so `soft = 0.50001`, `utilization = 0.50002` and
/// `hard = 0.50006` is open with the soft threshold reached.
fn gate_for_limits(limits: &AccountLimits, utilization: Option<f32>) -> AccountLimitGate {
    use coding_agent_manager_lib::account_limits::LimitState;
    match limits.evaluate(utilization) {
        LimitState::HardReached | LimitState::ReserveFloorReached => AccountLimitGate::Closed,
        LimitState::Unverifiable if limits.hard_ceiling().is_some() => AccountLimitGate::Closed,
        LimitState::SoftReached => AccountLimitGate::Open { soft_reached: true },
        _ => AccountLimitGate::Open {
            soft_reached: false,
        },
    }
}

/// Result of [`account_limit_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountLimitGate {
    /// Admission is open; `soft_reached` marks a reached soft threshold.
    Open { soft_reached: bool },
    /// The hard ceiling is reached or cannot be verified.
    Closed,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(soft: Option<f64>, hard: Option<f64>, reserve: Option<f64>) -> PoolUsageLimits {
        pool_limits(&AccountLimits {
            soft_threshold: soft,
            hard_threshold: hard,
            reserve_floor: reserve,
        })
    }

    #[test]
    fn ordinary_account_at_soft_threshold_reports_soft_reached() {
        let configured = AccountLimits {
            soft_threshold: Some(0.5),
            hard_threshold: Some(0.9),
            reserve_floor: None,
        };
        assert_eq!(
            gate_for_limits(&configured, Some(0.6)),
            AccountLimitGate::Open { soft_reached: true }
        );
        assert_eq!(
            gate_for_limits(&configured, Some(0.1)),
            AccountLimitGate::Open {
                soft_reached: false
            }
        );
        assert_eq!(
            gate_for_limits(&configured, Some(0.95)),
            AccountLimitGate::Closed
        );
    }

    #[test]
    fn soft_reached_uses_fractional_utilization_not_rounded_basis_points() {
        let configured = AccountLimits {
            soft_threshold: Some(0.50001),
            hard_threshold: Some(0.9),
            reserve_floor: None,
        };
        // Both utilizations round to 5000 bps, but only 0.50002 passes soft.
        assert_eq!(
            gate_for_limits(&configured, Some(0.50002)),
            AccountLimitGate::Open { soft_reached: true }
        );
        assert_eq!(
            gate_for_limits(&configured, Some(0.50000)),
            AccountLimitGate::Open {
                soft_reached: false
            }
        );
    }

    #[test]
    fn hard_and_soft_are_judged_on_exact_utilization_not_basis_points() {
        let configured = AccountLimits {
            soft_threshold: Some(0.50001),
            hard_threshold: Some(0.50006),
            reserve_floor: None,
        };
        assert_eq!(
            gate_for_limits(&configured, Some(0.50002)),
            AccountLimitGate::Open { soft_reached: true }
        );
        assert_eq!(
            gate_for_limits(&configured, Some(0.50007)),
            AccountLimitGate::Closed
        );
    }

    #[test]
    fn exact_digit_parsing_has_no_scaling_drift() {
        assert_eq!(basis_point_parts(0.81), (8100, false));
        assert_eq!(basis_point_parts(0.95), (9500, false));
        assert_eq!(basis_point_parts(0.49999999), (4999, true));
        assert_eq!(basis_point_parts(0.00000005), (0, true));
        assert_eq!(basis_point_parts(0.00004), (0, true));
        assert_eq!(basis_point_parts(1.0), (10_000, false));
    }

    #[test]
    fn hard_just_below_half_stays_below_5000_bps() {
        let limits = limits(None, Some(0.49999999), None);
        assert_eq!(limits.hard_basis_points, Some(4999));
        assert!(limits.validate().is_ok());
    }

    #[test]
    fn soft_and_reserve_complement_pass_validation() {
        let limits = limits(Some(0.19), None, Some(0.81));
        assert_eq!(limits.soft_basis_points, Some(1900));
        assert_eq!(limits.reserve_floor_basis_points, Some(8100));
        assert_eq!(limits.hard_ceiling_basis_points(), Some(1900));
        assert!(limits.validate().is_ok());
    }

    #[test]
    fn tiny_soft_only_threshold_is_one_basis_point() {
        let limits = limits(Some(0.00004), None, None);
        assert_eq!(limits.soft_basis_points, Some(1));
        assert!(limits.validate().is_ok());
    }
    use crate::optimizer::quota_pools::AccountId;
    use coding_agent_manager_lib::account_usage::{clock_from_unix, WindowScope};
    use coding_agent_manager_lib::paths::account_usage_path;
    use tempfile::TempDir;

    fn pool_key(window: ResetWindow) -> PoolKey {
        PoolKey {
            runtime: crate::optimizer::ids::RuntimeSlug::new("codex").expect("runtime"),
            account: AccountId::new("acct-1").expect("account"),
            window,
        }
    }

    pub(super) fn binding(inc: &str) -> DurableAccountBinding {
        DurableAccountBinding {
            provider_id: "codex-cli".to_owned(),
            account_id: "acct-1".to_owned(),
            account_incarnation: inc.to_owned(),
        }
    }

    /// Enroll `acct-1` as a complete registered account under `data_dir` and
    /// return its authority-assigned incarnation: durable writers refuse any
    /// account the registry does not know.
    pub(super) fn register(data_dir: &Path) -> String {
        StoredAccountRegistry::new(stored_accounts_path(data_dir))
            .enroll_complete_under_lock(
                "codex-cli",
                "acct-1",
                coding_agent_manager_lib::model::AuthKind::OAuth,
                coding_agent_manager_lib::model::StoredAccountMaterial::VendorHome,
                |_| Ok(Some("Acct".to_owned())),
            )
            .expect("enroll")
            .expect("newly enrolled")
    }

    fn usage(tokens: u64, estimated_tokens: u64) -> PoolConsumptionUsage {
        PoolConsumptionUsage {
            tokens,
            requests: 2,
            cost_usd: Some(1.5),
            estimated_tokens,
            estimated_requests: u64::from(estimated_tokens > 0),
            estimated_cost_usd: 0.0,
            observation_revision: "rev-1".to_owned(),
            earliest_event_unix_seconds: Some(10_000),
            slices: Vec::new(),
        }
    }

    fn observation(inc: &str, window: ResetWindow, reset: Option<u64>) -> PoolWindowObservation {
        PoolWindowObservation {
            key: pool_key(window),
            incarnation: Some(inc.to_owned()),
            usage: usage(120, 0),
            reset_at_unix_seconds: reset,
        }
    }

    fn load(data: &Path, now: i64) -> AccountUsageLedger {
        AccountUsageLedger::load(
            &account_usage_path(data),
            clock_from_unix(now).expect("clock"),
        )
        .expect("load")
    }

    #[test]
    fn pool_observations_are_mirrored_per_account_with_local_provenance() {
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        let recorder = UsageRecorder::new(&data);
        let observations = [observation(&inc, window, Some(10_000 + 5 * 3_600))];
        let source = WorkspaceSource::named("ws-a");

        let written = write_pool_observations(
            &observations,
            &recorder,
            &|_| Some(binding(&inc)),
            &source,
            10_100,
        )
        .expect("write");
        assert_eq!(
            written, 4,
            "tokens and a complete USD cost, observed and estimated shares"
        );
        // Replaying is idempotent: the source's total replaces, not adds.
        write_pool_observations(
            &observations,
            &recorder,
            &|_| Some(binding(&inc)),
            &source,
            10_200,
        )
        .expect("replay");

        let stored = load(&data, 10_200);
        assert_eq!(stored.consumption_count(), 2);
        let raw = std::fs::read_to_string(account_usage_path(&data)).expect("raw");
        assert!(raw.contains("\"local_observed\""));
        assert!(
            !raw.contains("\"local_estimated\""),
            "no estimate, no taint"
        );
        assert!(raw.contains("\"consumed\": 120.0"));
        assert!(raw.contains("\"windowLabel\": \"rolling-5h\""));
        assert!(raw.contains("\"unit\": \"usd\""));
        assert!(raw.contains("\"integrity\": \"hmac-sha256-v1:"));
        assert!(
            !raw.contains("rev-1"),
            "journal revisions are not persisted"
        );

        // Unknown cost stays absent; an unresolved account is skipped, never guessed.
        let mut unpriced = observation(&inc, ResetWindow::None, None);
        unpriced.usage.cost_usd = None;
        let other = UsageRecorder::new(&data);
        assert_eq!(
            write_pool_observations(
                &[unpriced.clone()],
                &other,
                &|_| Some(binding(&inc)),
                &source,
                10_200
            )
            .expect("unpriced"),
            2
        );
        assert_eq!(
            write_pool_observations(&[unpriced], &other, &|_| None, &source, 10_200).expect("skip"),
            0
        );
    }

    #[test]
    fn workspaces_sharing_an_account_window_never_overwrite_each_other() {
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let recorder = UsageRecorder::new(&data);
        let month = ResetWindow::CalendarMonth;
        let reset = Some(2_000_000_000);
        let resolve = |_: &PoolKey| Some(binding(&inc));

        let mut first = observation(&inc, month, reset);
        first.usage = usage(100, 0);
        let mut second = observation(&inc, month, reset);
        second.usage = usage(40, 0);
        write_pool_observations(
            &[first],
            &recorder,
            &resolve,
            &WorkspaceSource::named("ws-a"),
            10_100,
        )
        .expect("a");
        write_pool_observations(
            &[second],
            &recorder,
            &resolve,
            &WorkspaceSource::named("ws-b"),
            10_110,
        )
        .expect("b");
        // Workspace B later projects an empty window: only B's share shrinks.
        let mut empty = observation(&inc, month, reset);
        empty.usage = usage(0, 0);
        write_pool_observations(
            &[empty],
            &recorder,
            &resolve,
            &WorkspaceSource::named("ws-b"),
            10_120,
        )
        .expect("b empty");

        let raw = std::fs::read_to_string(account_usage_path(&data)).expect("raw");
        let ledger = load(&data, 10_200);
        let detail = coding_agent_manager_lib::account_usage::build_account_detail(
            &coding_agent_manager_lib::account_usage::AccountDetailInput {
                provider_id: "codex-cli",
                account_id: "acct-1",
                account_incarnation: &inc,
                snapshots: &[],
                throttled_until: None,
                ledger: &ledger,
                limits: AccountLimits::default(),
                now: clock_from_unix(10_200).expect("clock"),
            },
        );
        let tokens = detail
            .windows
            .iter()
            .find(|window| window.unit == UsageUnit::Tokens)
            .expect("tokens");
        assert_eq!(tokens.consumed, Some(100.0), "{raw}");
    }

    #[test]
    fn estimated_charges_are_labelled_estimates_not_observations() {
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let recorder = UsageRecorder::new(&data);
        let mut mixed = observation(&inc, ResetWindow::None, None);
        mixed.usage = usage(120, 50);
        write_pool_observations(
            &[mixed],
            &recorder,
            &|_| Some(binding(&inc)),
            &WorkspaceSource::named("ws-a"),
            10_100,
        )
        .expect("write");
        let raw = std::fs::read_to_string(account_usage_path(&data)).expect("raw");
        let document: serde_json::Value = serde_json::from_str(&raw).expect("document");
        let row = |unit: &str| {
            document["consumption"]
                .as_array()
                .and_then(|rows| rows.iter().find(|row| row["unit"] == unit))
                .cloned()
                .unwrap_or_default()
        };
        // Tokens mix a measured part and a conservative estimate: the row is an
        // estimate in total and each attribution says which part is which.
        let tokens = row("tokens");
        assert_eq!(tokens["provenance"], "local_estimated", "{raw}");
        assert_eq!(tokens["consumed"], 120.0);
        // Dollars were fully measured and stay labelled observed.
        assert_eq!(row("usd")["provenance"], "local_observed", "{raw}");
    }

    #[test]
    fn frozen_binding_is_attributed_only_while_it_is_still_registered() {
        let key = pool_key(ResetWindow::None);
        let inc = "0123456789abcdef0123456789abcdef";
        let frozen: FrozenPoolBindings = BTreeMap::from([(key.clone(), binding(inc))]);
        let temp = TempDir::new().expect("temp");
        let registry = StoredAccountRegistry::new(stored_accounts_path(temp.path()));
        // No registered account matches: nothing is attributed to anyone.
        assert!(still_current_binding(&registry, &frozen, &key)
            .expect("clean read")
            .is_none());
        assert!(still_current_binding(&registry, &BTreeMap::new(), &key)
            .expect("clean read")
            .is_none());
    }

    #[test]
    fn a_registry_read_error_is_an_error_and_never_an_absent_account() {
        let key = pool_key(ResetWindow::None);
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let frozen: FrozenPoolBindings = BTreeMap::from([(key.clone(), binding(&inc))]);
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
        assert_eq!(
            still_current_binding(&registry, &frozen, &key)
                .expect("clean read")
                .as_ref(),
            Some(&binding(&inc))
        );
        // A cleanly read registry that no longer holds the frozen incarnation
        // is the only way a binding reads as absent.
        let replaced: FrozenPoolBindings =
            BTreeMap::from([(key.clone(), binding("fedcba9876543210fedcba9876543210"))]);
        assert!(still_current_binding(&registry, &replaced, &key)
            .expect("clean read")
            .is_none());
        // A corrupt registry is a read failure on both binding paths.
        std::fs::write(stored_accounts_path(&data), b"{ not json").expect("corrupt");
        assert!(still_current_binding(&registry, &frozen, &key).is_err());
        assert!(bind_registered_account(&registry, "codex", "acct-1").is_err());
    }

    #[test]
    fn runtime_slugs_resolve_only_to_exact_provider_ids() {
        assert_eq!(provider_for_runtime("codex"), Some("codex-cli"));
        assert_eq!(provider_for_runtime("claude"), Some("claude-code"));
        assert_eq!(provider_for_runtime("Codex"), None);
        assert_eq!(provider_for_runtime("codex-experimental"), None);
    }

    #[test]
    fn account_limits_round_conservatively() {
        let limits = pool_limits(&AccountLimits {
            soft_threshold: Some(0.50006),
            hard_threshold: Some(0.50006),
            reserve_floor: Some(0.00004),
        });
        let exact = pool_limits(&AccountLimits {
            soft_threshold: None,
            hard_threshold: Some(0.49999995),
            reserve_floor: Some(0.00000005),
        });
        assert_eq!(exact.hard_basis_points, Some(4_999));
        assert_eq!(exact.reserve_floor_basis_points, Some(1));
        let ninety_five = pool_limits(&AccountLimits {
            soft_threshold: None,
            hard_threshold: Some(0.95),
            reserve_floor: None,
        });
        assert_eq!(ninety_five.hard_basis_points, Some(9_500));
        assert_eq!(limits.hard_basis_points, Some(5_000));
        assert_eq!(limits.soft_basis_points, Some(5_000));
        assert_eq!(limits.reserve_floor_basis_points, Some(1));
        assert_eq!(limits.hard_ceiling_basis_points(), Some(5_000));
    }

    #[test]
    fn account_limits_map_to_pool_basis_points() {
        let limits = pool_limits(&AccountLimits {
            soft_threshold: Some(0.8),
            hard_threshold: Some(0.95),
            reserve_floor: Some(0.1),
        });
        assert_eq!(limits.soft_basis_points, Some(8_000));
        assert_eq!(limits.hard_basis_points, Some(9_500));
        assert_eq!(limits.reserve_floor_basis_points, Some(1_000));
        assert_eq!(limits.hard_ceiling_basis_points(), Some(9_000));
        assert!(pool_limits(&AccountLimits::default()).is_empty());
        assert_eq!(
            pool_token_ceiling(NominalCapacity::Units(1_000), &limits),
            Some(900.0)
        );
        assert_eq!(pool_token_ceiling(NominalCapacity::Unknown, &limits), None);
    }

    fn hold(key: &SharedAllowanceKey) -> DurableUsageHold {
        DurableUsageHold {
            key: key.clone(),
            namespace: "coord-7-11".to_owned(),
            reservation_id: 1,
            units: 40,
            windows: vec![(AllowanceWindow::Weekly, None)],
            window_capacity_units: Vec::new(),
        }
    }

    #[test]
    fn sink_persists_only_resolved_holds_and_settles_them() {
        let temp = TempDir::new().expect("temp");
        let inc = register(temp.path());
        let key = SharedAllowanceKey::new("codex", "acct-1", "subscription", "chat").expect("key");
        let bound = binding(&inc);
        let sink = AccountManagerUsageSink::new(temp.path(), move |key| {
            (key.account_id() == "acct-1").then(|| bound.clone())
        });
        let hold = hold(&key);
        sink.reserved(&hold, unix_now().unsigned_abs())
            .expect("reserved");
        let path = account_usage_path(temp.path());
        let raw = std::fs::read_to_string(&path).expect("hold persisted");
        assert!(raw.contains("\"allowance_units\"") && raw.contains("weekly"));
        assert!(raw.contains("coord-7-11-1"), "stable, restart-safe hold id");
        assert!(
            !raw.contains("subscription"),
            "billing path is not persisted"
        );

        sink.settled(&hold, 25).expect("settled");
        let after = std::fs::read_to_string(&path).expect("settled");
        assert!(after.contains("\"consumed\": 25.0"));
        assert!(!after.contains("reservationId"));
        // Replaying the settlement (restart recovery) never charges twice.
        sink.settled(&hold, 25).expect("replayed");
        let replayed = std::fs::read_to_string(&path).expect("replayed");
        assert!(replayed.contains("\"consumed\": 25.0"), "{replayed}");

        // An unresolved account writes nothing.
        let other = TempDir::new().expect("other");
        let blind = AccountManagerUsageSink::new(other.path(), |_| None);
        let refused = blind
            .reserved(&hold, unix_now().unsigned_abs())
            .expect_err("an unresolved binding is reported, not swallowed");
        assert!(refused.enforcement_required);
        assert!(!account_usage_path(other.path()).exists());
    }

    #[test]
    fn fresh_workspace_pool_accounting_sees_other_workspaces_settled_usage() {
        use crate::budget_ledger::PoolUsageSlice;
        use crate::optimizer::quota_pools::{
            EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind, PoolLimitState,
            RateLimits, QUOTA_CONFIG_VERSION,
        };
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        let key = pool_key(window);
        let at = 1_000_000_u64;
        let reset = at + 5 * 3_600;
        // Another workspace settled 950 of 1000 tokens against the shared window.
        write_pool_observations(
            &[PoolWindowObservation {
                key: key.clone(),
                incarnation: Some(inc.clone()),
                usage: PoolConsumptionUsage {
                    tokens: 950,
                    requests: 1,
                    cost_usd: None,
                    earliest_event_unix_seconds: Some(at),
                    slices: vec![PoolUsageSlice {
                        event_unix_seconds: at,
                        tokens: 950,
                        requests: 1,
                        ..PoolUsageSlice::default()
                    }],
                    ..usage(0, 0)
                },
                reset_at_unix_seconds: Some(reset),
            }],
            &UsageRecorder::new(&data),
            &|_| Some(binding(&inc)),
            &WorkspaceSource::named("ws-other"),
            at + 10,
        )
        .expect("write");
        let mut limits = AccountLimitsStore::load(&data).expect("limits");
        limits
            .set(
                "codex-cli",
                "acct-1",
                &inc,
                AccountLimits {
                    soft_threshold: None,
                    hard_threshold: Some(0.9),
                    reserve_floor: None,
                },
            )
            .expect("set limits");
        let config = QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![EntitlementDescriptor {
                runtime: key.runtime.clone(),
                account: key.account.clone(),
                pool_kind: PoolKind::SubscriptionIncluded,
                window,
                nominal_capacity: NominalCapacity::Units(1_000),
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: None,
            }],
        };
        let now = clock_from_unix(i64::try_from(at + 60).expect("time")).expect("clock");
        let ledger = load(&data, i64::try_from(at + 60).expect("time"));
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
        let accounting = pool_accounting_from_stores(&config, &registry, &limits, &ledger, now);
        let pool = accounting.get(&key).expect("bound pool");
        assert_eq!(pool.settled_units, 950);
        // The fresh workspace's own journal is empty (0 tokens); the settled
        // usage alone closes the hard-capped pool.
        let pressure = u16::try_from(pool.settled_units * 10_000 / 1_000).expect("bp");
        assert_eq!(
            pool.limits.evaluate(Some(pressure)),
            PoolLimitState::HardReached
        );
    }

    #[test]
    fn rolling_events_leave_the_durable_window_one_by_one() {
        use crate::budget_ledger::PoolUsageSlice;
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        let recorder = UsageRecorder::new(&data);
        // Events at "10:00" and "12:00" of a 5h rolling window.
        let (ten, twelve) = (1_000_000_u64, 1_000_000_u64 + 2 * 3_600);
        let slice = |at: u64, tokens: u64| PoolUsageSlice {
            event_unix_seconds: at,
            tokens,
            requests: 1,
            ..PoolUsageSlice::default()
        };
        let projected = |slices: Vec<PoolUsageSlice>| {
            let tokens = slices.iter().map(|slice| slice.tokens).sum();
            PoolWindowObservation {
                key: pool_key(window),
                incarnation: Some(inc.clone()),
                usage: PoolConsumptionUsage {
                    tokens,
                    requests: slices.len() as u64,
                    cost_usd: None,
                    earliest_event_unix_seconds: slices.first().map(|s| s.event_unix_seconds),
                    slices,
                    ..usage(0, 0)
                },
                reset_at_unix_seconds: Some(ten + 5 * 3_600),
            }
        };
        let write = |observation: PoolWindowObservation, source: &str, at: u64| {
            write_pool_observations(
                &[observation],
                &recorder,
                &|_| Some(binding(&inc)),
                &WorkspaceSource::named(source),
                at,
            )
            .expect("write")
        };
        write(
            projected(vec![slice(ten, 100), slice(twelve, 50)]),
            "ws-a",
            twelve + 10,
        );
        let any =
            WindowScope::new("codex-cli", "acct-1", &inc, Some("rolling-5h"), None).expect("scope");
        let consumed = |at: u64| {
            let now = i64::try_from(at).expect("time");
            load(&data, now).window_consumed(
                &any,
                UsageUnit::Tokens,
                clock_from_unix(now).expect("clock"),
            )
        };
        assert_eq!(consumed(ten + 5 * 3_600 - 1), 150.0);
        // 15:00: only the 10:00 event aged out; 12:00 counts until 17:00.
        assert_eq!(consumed(ten + 5 * 3_600), 50.0);
        assert_eq!(consumed(twelve + 5 * 3_600 - 1), 50.0);
        assert_eq!(consumed(twelve + 5 * 3_600), 0.0);
        // A second workspace on the same account adds its own slices, and the
        // first workspace's replay (only the 12:00 event is left) replaces just
        // its own contribution instead of doubling it.
        write(
            projected(vec![slice(twelve + 600, 7)]),
            "ws-b",
            twelve + 700,
        );
        write(projected(vec![slice(twelve, 50)]), "ws-a", ten + 5 * 3_600);
        assert_eq!(consumed(ten + 5 * 3_600 + 1), 57.0);
    }

    #[test]
    fn coordinator_reservations_enforce_the_account_hard_ceiling() {
        use coding_agent_manager_lib::account_limits::AccountLimits;
        let temp = TempDir::new().expect("temp");
        let inc = register(temp.path());
        AccountLimitsStore::load(temp.path())
            .and_then(|mut store| {
                store.set(
                    "codex-cli",
                    "acct-1",
                    &inc,
                    AccountLimits {
                        hard_threshold: Some(0.5),
                        ..AccountLimits::default()
                    },
                )
            })
            .expect("limits");
        let key = SharedAllowanceKey::new("codex", "acct-1", "subscription", "chat").expect("key");
        let sink = AccountManagerUsageSink::with_frozen_binding(temp.path(), binding(&inc));
        let sized = |reservation_id: u64, units: u64, capacity: Option<u64>| DurableUsageHold {
            reservation_id,
            units,
            window_capacity_units: capacity
                .map(|capacity| vec![(AllowanceWindow::Weekly, capacity)])
                .unwrap_or_default(),
            ..hold(&key)
        };
        let now = unix_now().unsigned_abs();
        // 50% of a 100-unit week is 50 units.
        sink.reserved(&sized(1, 40, Some(100)), now)
            .expect("40 fits");
        let refused = sink
            .reserved(&sized(2, 20, Some(100)), now)
            .expect_err("40 held + 20 proposed passes the 50-unit ceiling");
        assert!(refused.enforcement_required);
        assert!(refused.message.contains("ceiling"), "{refused}");
        let raw = std::fs::read_to_string(account_usage_path(temp.path())).expect("raw");
        assert!(!raw.contains("coord-7-11-2"), "a refusal holds nothing");
        // A ceiling over a window of unknown capacity cannot be enforced.
        let unknown = sink
            .reserved(&sized(3, 1, None), now)
            .expect_err("unknown capacity fails closed");
        assert!(unknown.enforcement_required);
        // Without a configured ceiling no capacity is needed.
        let free = TempDir::new().expect("free");
        let free_inc = register(free.path());
        AccountManagerUsageSink::with_frozen_binding(free.path(), binding(&free_inc))
            .reserved(&sized(4, 1_000, None), now)
            .expect("no ceiling, no cap");
    }

    #[test]
    fn released_holds_charge_nothing_and_late_settlements_keep_the_actual() {
        let temp = TempDir::new().expect("temp");
        let inc = register(temp.path());
        let key = SharedAllowanceKey::new("codex", "acct-1", "subscription", "chat").expect("key");
        let sink = AccountManagerUsageSink::with_frozen_binding(temp.path(), binding(&inc));
        let hold = hold(&key);
        sink.reserved(&hold, unix_now().unsigned_abs())
            .expect("reserved");
        sink.released(&hold).expect("released");
        let raw = std::fs::read_to_string(account_usage_path(temp.path())).expect("raw");
        assert!(
            !raw.contains("coord-7-11-1") && !raw.contains("\"consumed\": 40"),
            "{raw}"
        );

        // The hold was already dropped (for example expired and pruned) before
        // the authority's receipt replayed: the actual still lands.
        sink.settled(&hold, 12).expect("settled");
        let raw = std::fs::read_to_string(account_usage_path(temp.path())).expect("raw");
        assert!(raw.contains("\"consumed\": 12.0"), "{raw}");
    }

    #[test]
    fn settlement_replaces_the_token_hold_with_the_charge_in_one_transaction() {
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        let recorder = UsageRecorder::new(&data);
        let bound = binding(&inc);
        let label = pool_window_label(window);
        let hold = WindowRef {
            provider_id: &bound.provider_id,
            account_id: &bound.account_id,
            account_incarnation: &bound.account_incarnation,
            window_label: &label,
            resets_at_unix: None,
        };
        assert_eq!(
            recorder
                .reserve(
                    std::slice::from_ref(&hold),
                    UsageUnit::Tokens,
                    "res-hold-1",
                    500.0,
                    10_000,
                    HOLD_TTL_SECS,
                )
                .expect("reserve"),
            1
        );
        let observations = [observation(&inc, window, Some(10_000 + 5 * 3_600))];
        let written = write_pool_observations_releasing(
            &observations,
            &recorder,
            &|_| Some(binding(&inc)),
            &WorkspaceSource::named("ws-a"),
            10_100,
            Some((
                bound.provider_id.as_str(),
                bound.account_id.as_str(),
                bound.account_incarnation.as_str(),
                "res-hold-1",
            )),
        )
        .expect("settle");
        assert!(written > 0);
        // A single read after the settlement finds the charge and no hold: there
        // is no intermediate state with neither.
        let stored = load(&data, 10_200);
        assert_eq!(stored.reservation_count(), 0);
        assert!(stored.consumption_count() > 0);
    }

    #[test]
    fn an_observation_is_never_written_for_another_incarnation() {
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        // Projected for a predecessor incarnation, bound now to its replacement.
        let predecessor = "fedcba9876543210fedcba9876543210";
        let stale = [observation(predecessor, window, Some(10_000 + 5 * 3_600))];
        let written = write_pool_observations(
            &stale,
            &UsageRecorder::new(&data),
            &|_| Some(binding(&inc)),
            &WorkspaceSource::named("ws-a"),
            10_100,
        )
        .expect("write");
        assert_eq!(written, 0);
        assert!(!account_usage_path(&data).exists());
    }

    /// Hold `tokens` under `hold_id` in the pool window of `window`.
    fn hold_tokens(data: &Path, inc: &str, window: ResetWindow, hold_id: &str) {
        let bound = binding(inc);
        let label = pool_window_label(window);
        let held = WindowRef {
            provider_id: &bound.provider_id,
            account_id: &bound.account_id,
            account_incarnation: &bound.account_incarnation,
            window_label: &label,
            resets_at_unix: None,
        };
        assert_eq!(
            UsageRecorder::new(data)
                .reserve(
                    std::slice::from_ref(&held),
                    UsageUnit::Tokens,
                    hold_id,
                    500.0,
                    10_000,
                    HOLD_TTL_SECS,
                )
                .expect("reserve"),
            1
        );
    }

    #[test]
    fn a_failed_journal_projection_never_releases_the_hold() {
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        hold_tokens(&data, &inc, window, "res-hold-1");
        let bound = binding(&inc);
        let resolve = |_: &PoolKey| Some(binding(&inc));
        let failed = settle_projected_pool_hold(
            &data,
            &bound,
            Err(anyhow!("journal projection failed")),
            &resolve,
            &WorkspaceSource::named("ws-a"),
            "res-hold-1",
            10_100,
        );
        assert!(failed.is_err(), "the projection error is returned");
        assert_eq!(load(&data, 10_200).reservation_count(), 1, "hold kept");

        // With a projection the same call replaces the hold by the charge.
        let written = settle_projected_pool_hold(
            &data,
            &bound,
            Ok(observation(&inc, window, Some(10_000 + 5 * 3_600))),
            &resolve,
            &WorkspaceSource::named("ws-a"),
            "res-hold-1",
            10_100,
        )
        .expect("settled");
        assert!(written > 0);
        let stored = load(&data, 10_200);
        assert_eq!(stored.reservation_count(), 0);
        assert!(stored.consumption_count() > 0);
    }

    #[test]
    fn a_hold_is_never_released_with_an_empty_batch() {
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        hold_tokens(&data, &inc, window, "res-hold-2");
        let bound = binding(&inc);
        let refused = write_pool_observations_releasing(
            &[],
            &UsageRecorder::new(&data),
            &|_| Some(binding(&inc)),
            &WorkspaceSource::named("ws-a"),
            10_100,
            Some((
                bound.provider_id.as_str(),
                bound.account_id.as_str(),
                bound.account_incarnation.as_str(),
                "res-hold-2",
            )),
        );
        assert!(refused.is_err());
        assert_eq!(load(&data, 10_200).reservation_count(), 1, "hold kept");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_journal_tests {
    use super::*;
    use crate::budget_ledger::CompletedPoolConsumption;
    use crate::optimizer::quota_pools::{
        AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
        RateLimits, QUOTA_CONFIG_VERSION,
    };
    use git2::Repository;
    use tempfile::TempDir;

    fn pool_key(window: ResetWindow) -> PoolKey {
        PoolKey {
            runtime: crate::optimizer::ids::RuntimeSlug::new("codex").expect("runtime"),
            account: AccountId::new("acct-1").expect("account"),
            window,
        }
    }

    use super::tests::{binding, register};

    fn config(window: ResetWindow) -> QuotaConfig {
        QuotaConfig {
            version: QUOTA_CONFIG_VERSION,
            pools: vec![EntitlementDescriptor {
                runtime: pool_key(window).runtime,
                account: pool_key(window).account,
                pool_kind: PoolKind::Metered,
                window,
                nominal_capacity: NominalCapacity::Unknown,
                rate_limits: RateLimits::default(),
                priority_tier: None,
                exhaustion_behavior: ExhaustionBehavior::FailClosed,
                authorized_alternatives: Vec::new(),
                declared_list_price_microunits: Some(1),
            }],
        }
    }

    #[test]
    fn workspace_journal_usage_reconciles_into_the_durable_ledger() {
        let temp = TempDir::new().expect("temp");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("repo");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("ledger");
        ledger
            .record_completed_pool_consumption(CompletedPoolConsumption {
                completion_id: "run-a/reservation/1".to_owned(),
                account_incarnation: Some(inc.clone()),
                pool: pool_key(window),
                tokens: 120,
                requests: 2,
                cost_usd: Some(1.5),
                unix_seconds: 10_000,
            })
            .expect("consume");
        let written = reconcile_workspace_usage(
            &ledger,
            &config(window),
            &UsageRecorder::new(&data),
            &|_| Some(binding(&inc)),
            &WorkspaceSource::for_repo(&repo),
            10_100,
        )
        .expect("reconcile");
        assert_eq!(written, 4);
    }

    #[test]
    fn settlement_returns_an_error_on_a_registry_read_error_and_zero_when_replaced() {
        let temp = TempDir::new().expect("temp");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("repo");
        let data = temp.path().join("data");
        let inc = register(&data);
        let key = pool_key(ResetWindow::None);
        let ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("ledger");
        let source = WorkspaceSource::for_repo(&repo);
        let replaced: FrozenPoolBindings =
            BTreeMap::from([(key.clone(), binding("fedcba9876543210fedcba9876543210"))]);
        assert_eq!(
            settle_pool_hold_with_consumption_in(
                &data, &ledger, &key, &replaced, &source, "hold-1", 10_000,
            )
            .expect("clean replacement"),
            0
        );
        let frozen: FrozenPoolBindings = BTreeMap::from([(key.clone(), binding(&inc))]);
        std::fs::write(stored_accounts_path(&data), b"{ not json").expect("corrupt");
        let settled = settle_pool_hold_with_consumption_in(
            &data, &ledger, &key, &frozen, &source, "hold-1", 10_000,
        );
        assert!(settled.is_err(), "{settled:?}");
    }

    #[test]
    fn a_replaced_accounts_journal_is_never_replayed_into_its_replacement() {
        let temp = TempDir::new().expect("temp");
        let repo = temp.path().join("repo");
        Repository::init(&repo).expect("repo");
        let data = temp.path().join("data");
        let inc = register(&data);
        let predecessor = "fedcba9876543210fedcba9876543210";
        let window = ResetWindow::RollingHours { hours: 5 };
        let mut ledger = WorkspaceBudgetLedger::open_or_create(&repo).expect("ledger");
        for (id, incarnation, tokens) in [
            ("run-a/old", Some(predecessor.to_owned()), 900),
            ("run-a/legacy", None, 700),
            ("run-a/new", Some(inc.clone()), 120),
        ] {
            ledger
                .record_completed_pool_consumption(CompletedPoolConsumption {
                    completion_id: id.to_owned(),
                    account_incarnation: incarnation,
                    pool: pool_key(window),
                    tokens,
                    requests: 1,
                    cost_usd: None,
                    unix_seconds: 10_000,
                })
                .expect("consume");
        }
        let replacement = ledger
            .pool_usage_for_incarnation(&pool_key(window), 10_100, &inc)
            .expect("replacement usage");
        assert_eq!(
            replacement.tokens, 120,
            "only the replacement's own entries count"
        );
        let all = ledger.pool_usage(&pool_key(window), 10_100).expect("all");
        assert_eq!(all.tokens, 1_720, "the selector's pool view is unchanged");
        let observations =
            observe_workspace_pools(&ledger, &config(window), &|_| Some(binding(&inc)), 10_100)
                .expect("observe");
        assert_eq!(observations[0].usage.tokens, 120);
    }

    #[test]
    fn the_dispatch_is_checked_against_the_ceiling_of_each_pool() {
        use coding_agent_manager_lib::account_limits::AccountLimitsStore;
        let temp = TempDir::new().expect("temp");
        let data = temp.path().join("data");
        let inc = register(&data);
        let window = ResetWindow::RollingHours { hours: 5 };
        let mut quota = config(window);
        quota.pools[0].nominal_capacity = NominalCapacity::Units(1_000);
        let key = pool_key(window);
        let frozen: FrozenPoolBindings = BTreeMap::from([(key.clone(), binding(&inc))]);
        AccountLimitsStore::load(&data)
            .expect("limits")
            .set(
                "codex-cli",
                "acct-1",
                &inc,
                AccountLimits {
                    hard_threshold: Some(0.5),
                    ..AccountLimits::default()
                },
            )
            .expect("configure");
        let held = |id: &str, tokens: u64| {
            reserve_pool_tokens_in(&data, &quota, &frozen, &key, id, tokens, 10_000)
                .expect("reserve")
        };
        assert_eq!(held("res-a", 300), PoolHoldOutcome::Admitted);
        // 300 held + 300 proposed passes the 500-token ceiling.
        assert!(matches!(
            held("res-b", 300),
            PoolHoldOutcome::CeilingReached { .. }
        ));
        // Re-holding the same id replaces it, so the same dispatch never doubles.
        assert_eq!(held("res-a", 450), PoolHoldOutcome::Admitted);
        // A pool without a frozen binding has no durable ceiling to check.
        let other = PoolKey {
            account: AccountId::new("acct-2").expect("account"),
            ..key.clone()
        };
        assert_eq!(
            reserve_pool_tokens_in(&data, &quota, &frozen, &other, "res-c", 900, 10_000)
                .expect("unbound"),
            PoolHoldOutcome::Admitted
        );
    }
}
