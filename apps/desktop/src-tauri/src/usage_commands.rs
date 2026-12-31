//! Multi-account usage, ranking and selection-policy IPC.
//!
//! Every complete registered account of a provider is a selection candidate.
//! By default (`Auto`) the core ranker orders them from verified usage and reset
//! timing; a provider may instead be pinned to one account. Only non-secret
//! identifiers, labels and verified quota snapshots cross IPC: this module never
//! fabricates utilization, and a remote authority fails closed because its
//! accounts cannot be probed or relayed from this process.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use coding_agent_manager_core::account_limits::{
    AccountLimits, AccountLimitsStore, ExhaustionWarning,
};
use coding_agent_manager_core::account_selection::{
    best_eligible, rank_accounts, AccountCandidateUsage, AccountEligibility, AccountSelectionMode,
    ProviderSelectionPolicy, SelectionPolicyStore,
};
use coding_agent_manager_core::account_usage::{
    build_account_detail, totals_by_unit, AccountDetailInput, AccountUsageDetail,
    AccountUsageLedger, GoverningWindow, UnitTotal,
};
use coding_agent_manager_core::quota_cache::{self, ObservedQuotaCache};
use coding_agent_manager_core::reset_override::{
    ManualResetOverride, ResetOverrideSource, ResetOverrideStore,
};

use crate::account_authority::{ObservationOutcome, ObserveCategory, StoredAccountRegistry};
use crate::error::{Error, Result};
use crate::model::{
    QuotaSnapshot, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::providers::observe::observe_all_accounts_with_deadline;
use crate::providers::ProviderAdapter;
use crate::storage;
use crate::{paths, providers};

use super::adapter_for;
use super::authority_client::{account_authority, AccountAuthority};

/// Shared wall-clock budget for probing every account of one provider.
const REFRESH_DEADLINE: Duration = Duration::from_secs(15);

/// Why an account can or cannot be selected right now (wire form).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountEligibilityWire {
    Eligible,
    Throttled,
    Exhausted,
    /// The operator's hard threshold or reserve floor was reached.
    LimitReached,
    /// A hard limit is configured but cannot be verified (no fresh evidence).
    LimitUnverifiable,
}

impl From<AccountEligibility> for AccountEligibilityWire {
    fn from(value: AccountEligibility) -> Self {
        match value {
            AccountEligibility::Eligible => Self::Eligible,
            AccountEligibility::Throttled => Self::Throttled,
            AccountEligibility::Exhausted => Self::Exhausted,
            AccountEligibility::LimitReached => Self::LimitReached,
            AccountEligibility::LimitUnverifiable => Self::LimitUnverifiable,
        }
    }
}

/// A manual quota reset announcement, with RFC 3339 timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualResetOverrideWire {
    pub provider_id: String,
    pub account_id: Option<String>,
    pub resets_at: String,
    pub created_at: String,
    pub source: ResetOverrideSource,
    pub note: Option<String>,
}

impl From<ManualResetOverride> for ManualResetOverrideWire {
    fn from(entry: ManualResetOverride) -> Self {
        Self {
            provider_id: entry.provider_id,
            account_id: entry.account_id,
            resets_at: entry.resets_at,
            created_at: entry.created_at,
            source: entry.source,
            note: entry.note,
        }
    }
}

/// One registered account with its rank and verified usage.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RankedAccountUsage {
    pub account_id: String,
    pub label: String,
    /// One-based position in the ranking (best first).
    pub rank: u32,
    pub eligibility: AccountEligibilityWire,
    /// Verified utilization is at or above the near-exhaustion threshold.
    pub near_exhaustion: bool,
    /// The account `Auto` mode would use right now.
    pub is_auto_selected: bool,
    pub is_pinned: bool,
    /// The account selected for the next app-owned launch.
    pub is_selected: bool,
    pub throttled_until: Option<String>,
    pub effective_resets_at: Option<String>,
    pub manual_reset_override: Option<ManualResetOverrideWire>,
    pub learned_burn_rate_per_hour: Option<f64>,
    pub burn_rate_samples: u32,
    pub burn_down_boost: f64,
    /// Verified, non-expired snapshots only; empty means "no signal".
    pub quota: Vec<QuotaSnapshot>,
    /// The latest refresh probe for this account failed (set only by refresh).
    pub refresh_failed: bool,
    /// Unit-tagged windows with provenance, active reservations, configured
    /// limits and exhaustion warnings (additive to the fields above).
    pub detail: AccountUsageDetail,
}

/// Per-provider multi-account usage summary.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderAccountUsage {
    pub provider_id: String,
    pub selection_mode: AccountSelectionMode,
    pub pinned_account_id: Option<String>,
    /// `Some` only in `Auto` mode when an eligible account exists.
    pub auto_selected_account_id: Option<String>,
    pub accounts: Vec<RankedAccountUsage>,
    /// Cross-account totals grouped by unit; incomparable units are never
    /// collapsed into one number.
    pub totals_by_unit: Vec<UnitTotal>,
    /// Every account's exhaustion warnings, most urgent accounts first.
    pub warnings: Vec<ExhaustionWarning>,
    pub provider_reset_override: Option<ManualResetOverrideWire>,
    pub reset_overrides: Vec<ManualResetOverrideWire>,
}

/// Application data directory (non-secret documents and the usage ledger).
fn data_dir() -> Result<PathBuf> {
    paths::project_dirs()
        .map(|dirs| dirs.data_dir().to_path_buf())
        .ok_or_else(|| Error::ConfigRead {
            provider: "selection-policy".to_owned(),
            reason: "the application data directory could not be resolved".to_owned(),
        })
}

/// Desktop observed-quota cache persisted to the secret-free `usage-ledger.json`
/// so verified quota and 429 cooldowns survive restarts.
///
/// The very instance the relay records its live response-header observations
/// into, so there is a single writer and an observation is durable on receipt.
pub(crate) fn desktop_usage_cache() -> Arc<ObservedQuotaCache> {
    static CACHE: OnceLock<Arc<ObservedQuotaCache>> = OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| match data_dir() {
        Ok(dir) => {
            quota_cache::shared_persistent_observed_quota_cache(paths::usage_ledger_path(&dir))
        }
        Err(_) => Arc::new(ObservedQuotaCache::new()),
    }))
}

pub(crate) fn apply_desktop_reset_overrides(now: OffsetDateTime) -> Result<ResetOverrideStore> {
    let overrides = ResetOverrideStore::load(&data_dir()?)?;
    apply_shared_reset_overrides(&desktop_usage_cache(), &overrides, now);
    Ok(overrides)
}

pub(crate) fn apply_shared_reset_overrides(
    cache: &ObservedQuotaCache,
    overrides: &ResetOverrideStore,
    now: OffsetDateTime,
) {
    quota_cache::global_observed_quota_cache().apply_reset_overrides(overrides, now);
    cache.apply_reset_overrides(overrides, now);
}

fn live_incarnations(accounts: &[StoredAccountMetadata]) -> Vec<(String, String)> {
    accounts
        .iter()
        .map(|account| (account.id.clone(), account.account_incarnation.clone()))
        .collect()
}

/// Copy live relay observations (HTTP headers and 429 cooldowns recorded in the
/// process-wide relay cache) into `desktop` for exactly the registered accounts.
pub(crate) fn absorb_relay_observations(
    relay_cache: &ObservedQuotaCache,
    desktop: &ObservedQuotaCache,
    provider_id: &str,
    accounts: &[StoredAccountMetadata],
    now: OffsetDateTime,
) {
    for account in accounts {
        let incarnation = Some(account.account_incarnation.as_str());
        let snapshots = relay_cache.snapshots_for_account_incarnation_at(
            provider_id,
            &account.id,
            incarnation,
            now,
        );
        if !snapshots.is_empty() {
            desktop.record_all_for_incarnation(provider_id, incarnation, snapshots);
        }
        if let Some(observation) = relay_cache.throttle_observation_for_incarnation_at(
            provider_id,
            &account.id,
            incarnation,
            now,
        ) {
            desktop.record_throttle_observation_for_incarnation(
                provider_id,
                &account.id,
                incarnation,
                observation.until,
                observation.recorded_at,
            );
        }
    }
}

/// Seed the relay cache with persisted desktop observations so a restarted relay
/// honors known cooldowns and usage before its first upstream response.
pub(crate) fn seed_relay_cache(
    desktop: &ObservedQuotaCache,
    relay_cache: &ObservedQuotaCache,
    provider_id: &str,
    accounts: &[StoredAccountMetadata],
    now: OffsetDateTime,
) {
    absorb_relay_observations(desktop, relay_cache, provider_id, accounts, now);
}

/// Merge the process-wide relay cache into the persistent desktop cache for one
/// provider's registered accounts (best effort; an unreadable registry is skipped).
pub(crate) fn absorb_relay_for_provider(registry: &StoredAccountRegistry, provider_id: &str) {
    let Ok(accounts) = registry.list_complete_accounts(provider_id) else {
        return;
    };
    absorb_relay_observations(
        quota_cache::global_observed_quota_cache().as_ref(),
        desktop_usage_cache().as_ref(),
        provider_id,
        &accounts,
        OffsetDateTime::now_utc(),
    );
}

/// Seed the relay cache from the persistent desktop cache for every provider
/// named by the relay's rules (best effort).
pub(crate) fn seed_relay_for_provider(registry: &StoredAccountRegistry, provider_id: &str) {
    let overrides = data_dir().and_then(|dir| ResetOverrideStore::load(&dir));
    seed_relay_for_provider_with(
        registry,
        provider_id,
        desktop_usage_cache().as_ref(),
        quota_cache::global_observed_quota_cache().as_ref(),
        overrides.as_ref().ok(),
        OffsetDateTime::now_utc(),
    );
}

fn seed_relay_for_provider_with(
    registry: &StoredAccountRegistry,
    provider_id: &str,
    desktop: &ObservedQuotaCache,
    relay_cache: &ObservedQuotaCache,
    overrides: Option<&ResetOverrideStore>,
    now: OffsetDateTime,
) {
    let Ok(accounts) = registry.list_complete_accounts(provider_id) else {
        return;
    };
    if let Some(overrides) = overrides {
        desktop.apply_reset_overrides(overrides, now);
        relay_cache.apply_reset_overrides(overrides, now);
    }
    seed_relay_cache(desktop, relay_cache, provider_id, &accounts, now);
}

fn parse_rfc3339(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).ok()
}

fn format_rfc3339(value: OffsetDateTime) -> Option<String> {
    value.format(&Rfc3339).ok()
}

/// Governing verified window for ranking: the open window closest to its limit
/// AFTER each window's own active holds are added, so a lower-consumption window
/// with a large hold can be the binding one.
fn candidate_for(
    account: &StoredAccountMetadata,
    governing: Option<GoverningWindow<'_>>,
    throttled_until: Option<OffsetDateTime>,
) -> AccountCandidateUsage {
    let mut candidate = AccountCandidateUsage::unknown(account.id.clone());
    candidate.is_selected = account.is_selected;
    candidate.throttled_until = throttled_until;
    if let Some(governing) = governing {
        candidate.utilization = Some(governing.utilization);
        candidate.window_label = governing.snapshot.window_label.clone();
        candidate.resets_at = governing
            .snapshot
            .resets_at
            .as_deref()
            .and_then(parse_rfc3339);
    }
    candidate
}

/// Build one provider's usage summary from verified cache contents, merging
/// durable local consumption/reservations, manual reset overrides and learned
/// burn rates, and enforcing per-account limits.
/// Pure with respect to the registry: callers pass the accounts and policy they read.
#[allow(clippy::too_many_arguments)]
pub(crate) fn provider_usage_with_accounting(
    provider_id: &str,
    accounts: &[StoredAccountMetadata],
    policy: &ProviderSelectionPolicy,
    cache: &ObservedQuotaCache,
    usage: &AccountUsageLedger,
    limits_for: &dyn Fn(&StoredAccountMetadata) -> AccountLimits,
    overrides: &ResetOverrideStore,
    refresh_failed: &[String],
    now: OffsetDateTime,
) -> ProviderAccountUsage {
    let mut quotas: Vec<Vec<QuotaSnapshot>> = Vec::with_capacity(accounts.len());
    let mut details: Vec<AccountUsageDetail> = Vec::with_capacity(accounts.len());
    let mut candidates = Vec::with_capacity(accounts.len());
    for account in accounts {
        let snapshots = cache.snapshots_for_account_incarnation_at(
            provider_id,
            &account.id,
            Some(account.account_incarnation.as_str()),
            now,
        );
        let throttled = cache.throttle_until_for_incarnation_at(
            provider_id,
            &account.id,
            Some(account.account_incarnation.as_str()),
            now,
        );
        let limits = limits_for(account);
        details.push(build_account_detail(&AccountDetailInput {
            provider_id,
            account_id: &account.id,
            account_incarnation: &account.account_incarnation,
            snapshots: &snapshots,
            throttled_until: throttled,
            ledger: usage,
            limits,
            now,
        }));
        let governing = usage.governing_window(
            provider_id,
            &account.id,
            &account.account_incarnation,
            &snapshots,
            now,
        );
        let mut candidate = candidate_for(account, governing, throttled).with_limits(&limits);
        candidate.manual_resets_at =
            overrides.effective_manual_reset_at(provider_id, &account.id, now);
        if let Some(rate) =
            cache.learned_burn_rate(provider_id, &account.id, candidate.window_label.as_deref())
        {
            candidate.learned_burn_rate_per_hour = Some(rate.utilization_per_hour);
            candidate.burn_rate_samples = rate.sample_count;
        }
        candidates.push(candidate);
        quotas.push(snapshots);
    }

    let ranked = rank_accounts(&candidates, now);
    let auto_best = best_eligible(&ranked).map(|account| account.account_id.clone());
    let auto_selected = match policy.mode {
        AccountSelectionMode::Auto => auto_best,
        AccountSelectionMode::Pinned => None,
    };

    let rows = ranked
        .iter()
        .enumerate()
        .filter_map(|(index, ranked_account)| {
            let position = accounts
                .iter()
                .position(|account| account.id == ranked_account.account_id)?;
            let account = accounts.get(position)?;
            let quota = quotas.get(position).cloned().unwrap_or_default();
            let detail = details.get(position).cloned()?;
            let candidate = candidates.get(position)?;
            Some(RankedAccountUsage {
                account_id: account.id.clone(),
                label: account.label.clone(),
                rank: u32::try_from(index + 1).unwrap_or(u32::MAX),
                eligibility: ranked_account.eligibility.into(),
                near_exhaustion: ranked_account.near_exhaustion,
                is_auto_selected: auto_selected.as_deref() == Some(account.id.as_str()),
                is_pinned: policy.mode == AccountSelectionMode::Pinned
                    && policy.pinned_account_id.as_deref() == Some(account.id.as_str()),
                is_selected: account.is_selected,
                throttled_until: ranked_account.throttled_until.and_then(format_rfc3339),
                effective_resets_at: ranked_account.resets_at.and_then(format_rfc3339),
                manual_reset_override: overrides
                    .effective_manual_override(provider_id, &account.id, now)
                    .map(Into::into),
                learned_burn_rate_per_hour: candidate.learned_burn_rate_per_hour,
                burn_rate_samples: candidate.burn_rate_samples,
                burn_down_boost: ranked_account.burn_down_boost,
                quota,
                refresh_failed: refresh_failed.iter().any(|id| id == &account.id),
                detail,
            })
        })
        .collect::<Vec<_>>();
    let totals = totals_by_unit(
        rows.iter()
            .map(|row| (row.account_id.as_str(), &row.detail)),
    );
    let warnings = rows
        .iter()
        .flat_map(|row| row.detail.warnings.iter().cloned())
        .collect();

    let reset_overrides: Vec<ManualResetOverrideWire> = overrides
        .list_active(Some(provider_id), now)
        .into_iter()
        .map(Into::into)
        .collect();
    ProviderAccountUsage {
        provider_id: provider_id.to_owned(),
        selection_mode: policy.mode,
        pinned_account_id: policy.pinned_account_id.clone(),
        auto_selected_account_id: auto_selected,
        accounts: rows,
        totals_by_unit: totals,
        warnings,
        provider_reset_override: reset_overrides
            .iter()
            .find(|entry| entry.account_id.is_none())
            .cloned(),
        reset_overrides,
    }
}

fn limits_of(
    store: &AccountLimitsStore,
    provider_id: &str,
    account: &StoredAccountMetadata,
) -> AccountLimits {
    store.limits_for(provider_id, &account.id, &account.account_incarnation)
}

/// Operator limits for relay startup (fails closed on a malformed document).
pub(crate) fn load_account_limits() -> Result<AccountLimitsStore> {
    AccountLimitsStore::load(&data_dir()?)
}

/// Persist (or clear, when all three are `None`) the soft/hard thresholds and
/// reserve floor of one complete account.
pub(crate) fn set_limits_with(
    registry: &StoredAccountRegistry,
    data_dir: &Path,
    provider_id: &str,
    account_id: &str,
    limits: AccountLimits,
) -> Result<AccountLimits> {
    adapter_for(provider_id)?;
    let account = registry.complete(provider_id, account_id)?;
    let mut store = AccountLimitsStore::load(data_dir)?;
    store.set(
        provider_id,
        account_id,
        &account.account_incarnation,
        limits,
    )?;
    Ok(limits)
}

fn adapters_for(provider_id: Option<&str>) -> Result<Vec<Box<dyn ProviderAdapter>>> {
    match provider_id {
        Some(id) => Ok(vec![adapter_for(id)?]),
        None => Ok(providers::registry()),
    }
}

/// Usage summaries for the requested providers using only cached verified data.
pub(crate) fn list_usage_with(
    registry: &StoredAccountRegistry,
    data_dir: &Path,
    cache: &ObservedQuotaCache,
    provider_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<Vec<ProviderAccountUsage>> {
    let policies = SelectionPolicyStore::load(data_dir)?;
    let usage = AccountUsageLedger::load(&paths::account_usage_path(data_dir), now)?;
    let limits = AccountLimitsStore::load(data_dir)?;
    let overrides = ResetOverrideStore::load(data_dir)?;
    cache.apply_reset_overrides(&overrides, now);
    adapters_for(provider_id)?
        .iter()
        .map(|adapter| {
            let accounts = registry.list_complete_accounts(adapter.id())?;
            let policy = policies.policy_for(adapter.id());
            Ok(provider_usage_with_accounting(
                adapter.id(),
                &accounts,
                &policy,
                cache,
                &usage,
                &|account| limits_of(&limits, adapter.id(), account),
                &overrides,
                &[],
                now,
            ))
        })
        .collect()
}

/// Probe every complete account of the requested providers, record verified
/// results into `cache` and return the refreshed summaries.
pub(crate) fn refresh_usage_with(
    registry: &StoredAccountRegistry,
    data_dir: &Path,
    cache: &ObservedQuotaCache,
    provider_id: Option<&str>,
    store: Option<&dyn storage::CredentialStore>,
    deadline_budget: Duration,
) -> Result<Vec<ProviderAccountUsage>> {
    let policies = SelectionPolicyStore::load(data_dir)?;
    let limits = AccountLimitsStore::load(data_dir)?;
    let overrides = ResetOverrideStore::load(data_dir)?;
    cache.apply_reset_overrides(&overrides, OffsetDateTime::now_utc());
    let mut summaries = Vec::new();
    for adapter in adapters_for(provider_id)? {
        let accounts = registry.list_complete_accounts(adapter.id())?;
        let mut failed: Vec<String> = Vec::new();
        if !accounts.is_empty() {
            let deadline = Instant::now() + deadline_budget;
            let outcomes = observe_all_accounts_with_deadline(
                registry,
                adapter.as_ref(),
                &[ObserveCategory::Quota],
                store,
                Some(deadline),
            );
            match outcomes {
                Ok(outcomes) => {
                    for outcome in outcomes {
                        match outcome.result {
                            Ok(result) => {
                                if !record_verified_quota(
                                    cache,
                                    adapter.id(),
                                    &outcome.account_id,
                                    &outcome.account_incarnation,
                                    result.quota,
                                ) {
                                    failed.push(outcome.account_id);
                                }
                            }
                            Err(_) => failed.push(outcome.account_id),
                        }
                    }
                }
                Err(_) => failed.extend(accounts.iter().map(|account| account.id.clone())),
            }
            // Re-read the registry so replaced or deleted accounts do not keep
            // predecessor observations.
            let live = live_incarnations(&registry.list_complete_accounts(adapter.id())?);
            cache.prune_stale_incarnations(adapter.id(), &live);
        }
        let accounts = registry.list_complete_accounts(adapter.id())?;
        let policy = policies.policy_for(adapter.id());
        // A reset may have passed, or its announcement may have changed, during the probe.
        let now = OffsetDateTime::now_utc();
        let usage = AccountUsageLedger::load(&paths::account_usage_path(data_dir), now)?;
        let overrides = ResetOverrideStore::load(data_dir)?;
        cache.apply_reset_overrides(&overrides, now);
        summaries.push(provider_usage_with_accounting(
            adapter.id(),
            &accounts,
            &policy,
            cache,
            &usage,
            &|account| limits_of(&limits, adapter.id(), account),
            &overrides,
            &failed,
            now,
        ));
    }
    Ok(summaries)
}

/// Record only quota that the adapter verified for exactly this account. Returns
/// `false` when the probe failed; an empty verified result is "no signal", not a
/// failure, and nothing is invented for it.
fn record_verified_quota(
    cache: &ObservedQuotaCache,
    provider_id: &str,
    account_id: &str,
    account_incarnation: &str,
    quota: Option<
        crate::account_authority::CategoryObservation<crate::account_authority::QuotaObservation>,
    >,
) -> bool {
    let Some(observation) = quota else {
        return true;
    };
    match observation.outcome {
        ObservationOutcome::Observed => {
            let snapshots: Vec<QuotaSnapshot> = observation
                .content
                .map(|content| content.snapshots)
                .unwrap_or_default()
                .into_iter()
                .filter(|snapshot| snapshot.account_id == account_id)
                .map(|mut snapshot| {
                    snapshot.account_incarnation = Some(account_incarnation.to_owned());
                    snapshot
                })
                .collect();
            if !snapshots.is_empty() {
                cache.record_all_for_incarnation(provider_id, Some(account_incarnation), snapshots);
            }
            true
        }
        ObservationOutcome::Failed { .. } => false,
        ObservationOutcome::Unknown
        | ObservationOutcome::Stale
        | ObservationOutcome::Unavailable => true,
    }
}

/// Current policies; providers without a stored preference are `Auto`.
pub(crate) fn get_policies_with(
    data_dir: &Path,
    provider_id: Option<&str>,
) -> Result<Vec<ProviderSelectionPolicy>> {
    let policies = SelectionPolicyStore::load(data_dir)?;
    Ok(adapters_for(provider_id)?
        .iter()
        .map(|adapter| policies.policy_for(adapter.id()))
        .collect())
}

fn invalid_policy(provider_id: &str, reason: &str) -> Error {
    Error::ConfigRead {
        provider: provider_id.to_owned(),
        reason: reason.to_owned(),
    }
}

/// Persist a provider's selection policy. Pinning first fences the launch
/// selection on the exact validated account incarnation, then records the pin.
pub(crate) fn set_policy_with(
    registry: &StoredAccountRegistry,
    data_dir: &Path,
    provider_id: &str,
    mode: AccountSelectionMode,
    pinned_account_id: Option<&str>,
) -> Result<ProviderSelectionPolicy> {
    adapter_for(provider_id)?;
    let mut store = SelectionPolicyStore::load(data_dir)?;
    match (mode, pinned_account_id) {
        (AccountSelectionMode::Auto, None) => store.set_auto(provider_id),
        (AccountSelectionMode::Auto, Some(_)) => Err(invalid_policy(
            provider_id,
            "an auto policy must not name a pinned account",
        )),
        (AccountSelectionMode::Pinned, None) => Err(invalid_policy(
            provider_id,
            "a pinned policy must name an account",
        )),
        (AccountSelectionMode::Pinned, Some(account_id)) => {
            let account = registry.complete(provider_id, account_id)?;
            registry.select_complete_fenced(
                provider_id,
                account_id,
                Some(account.account_incarnation.as_str()),
                None,
            )?;
            store.set_pinned(provider_id, account_id)
        }
    }
}

fn in_process_authority() -> Result<AccountAuthority> {
    let authority = account_authority()?;
    // Fail closed: a remote authority's accounts are neither probed nor relayed here.
    authority.in_process_registry()?;
    Ok(authority)
}

/// Per-provider multi-account usage from verified observations only.
#[tauri::command]
pub async fn list_account_usage(provider_id: Option<String>) -> Result<Vec<ProviderAccountUsage>> {
    tauri::async_runtime::spawn_blocking(move || {
        let authority = in_process_authority()?;
        let registry = authority.in_process_registry()?;
        let dir = data_dir()?;
        apply_desktop_reset_overrides(OffsetDateTime::now_utc())?;
        for adapter in adapters_for(provider_id.as_deref())? {
            absorb_relay_for_provider(registry, adapter.id());
        }
        list_usage_with(
            registry,
            &dir,
            desktop_usage_cache().as_ref(),
            provider_id.as_deref(),
            OffsetDateTime::now_utc(),
        )
    })
    .await
    .map_err(|_| worker_failed("list account usage"))?
}

/// Probe every complete account (of one provider, or all) and return the result.
#[tauri::command]
pub async fn refresh_account_usage(
    provider_id: Option<String>,
) -> Result<Vec<ProviderAccountUsage>> {
    tauri::async_runtime::spawn_blocking(move || {
        let authority = in_process_authority()?;
        let registry = authority.in_process_registry()?;
        let dir = data_dir()?;
        apply_desktop_reset_overrides(OffsetDateTime::now_utc())?;
        let needs_store = registry.load().ok().is_some_and(|accounts| {
            accounts.iter().any(|account| {
                account.state == StoredAccountState::Complete
                    && account.material == StoredAccountMaterial::CredentialStore
                    && provider_id
                        .as_deref()
                        .is_none_or(|pid| account.provider_id == pid)
            })
        });
        let store = needs_store.then(|| storage::default_store().ok()).flatten();
        refresh_usage_with(
            registry,
            &dir,
            desktop_usage_cache().as_ref(),
            provider_id.as_deref(),
            store.as_deref(),
            REFRESH_DEADLINE,
        )
    })
    .await
    .map_err(|_| worker_failed("refresh account usage"))?
}

fn active_reset_overrides_with(
    dir: &Path,
    provider_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<Vec<ManualResetOverrideWire>> {
    if let Some(id) = provider_id {
        adapter_for(id)?;
    }
    Ok(ResetOverrideStore::load(dir)?
        .list_active(provider_id, now)
        .into_iter()
        .map(Into::into)
        .collect())
}

fn set_reset_override_with(
    registry: &StoredAccountRegistry,
    dir: &Path,
    cache: &ObservedQuotaCache,
    entry: ManualResetOverride,
    now: OffsetDateTime,
) -> Result<ManualResetOverrideWire> {
    adapter_for(&entry.provider_id)?;
    if let Some(account_id) = entry.account_id.as_deref() {
        registry.complete(&entry.provider_id, account_id)?;
    }
    let mut overrides = ResetOverrideStore::load(dir)?;
    // Apply a passed reset before replacing its entry.
    apply_shared_reset_overrides(cache, &overrides, now);
    let entry = overrides.set_override(entry, now)?;
    apply_shared_reset_overrides(cache, &overrides, now);
    Ok(entry.into())
}

fn clear_reset_override_with(
    dir: &Path,
    cache: &ObservedQuotaCache,
    provider_id: &str,
    account_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<bool> {
    adapter_for(provider_id)?;
    let mut overrides = ResetOverrideStore::load(dir)?;
    apply_shared_reset_overrides(cache, &overrides, now);
    overrides.clear_override(provider_id, account_id)
}

#[tauri::command]
pub async fn list_reset_overrides(
    provider_id: Option<String>,
) -> Result<Vec<ManualResetOverrideWire>> {
    tauri::async_runtime::spawn_blocking(move || {
        active_reset_overrides_with(
            &data_dir()?,
            provider_id.as_deref(),
            OffsetDateTime::now_utc(),
        )
    })
    .await
    .map_err(|_| worker_failed("list reset overrides"))?
}

#[tauri::command]
pub async fn set_reset_override(
    provider_id: String,
    account_id: Option<String>,
    resets_at: String,
    note: Option<String>,
) -> Result<ManualResetOverrideWire> {
    tauri::async_runtime::spawn_blocking(move || {
        let now = OffsetDateTime::now_utc();
        let created_at = format_rfc3339(now).ok_or_else(|| {
            invalid_policy("reset-overrides", "could not format the current time")
        })?;
        let authority = in_process_authority()?;
        set_reset_override_with(
            authority.in_process_registry()?,
            &data_dir()?,
            &desktop_usage_cache(),
            ManualResetOverride {
                provider_id,
                account_id,
                resets_at,
                created_at,
                source: ResetOverrideSource::Manual,
                note,
            },
            now,
        )
    })
    .await
    .map_err(|_| worker_failed("set reset override"))?
}

#[tauri::command]
pub async fn clear_reset_override(provider_id: String, account_id: Option<String>) -> Result<bool> {
    tauri::async_runtime::spawn_blocking(move || {
        clear_reset_override_with(
            &data_dir()?,
            &desktop_usage_cache(),
            &provider_id,
            account_id.as_deref(),
            OffsetDateTime::now_utc(),
        )
    })
    .await
    .map_err(|_| worker_failed("clear reset override"))?
}

/// Current selection policies (default `auto`) for one provider or all.
#[tauri::command]
pub async fn get_selection_policy(
    provider_id: Option<String>,
) -> Result<Vec<ProviderSelectionPolicy>> {
    tauri::async_runtime::spawn_blocking(move || {
        get_policies_with(&data_dir()?, provider_id.as_deref())
    })
    .await
    .map_err(|_| worker_failed("get selection policy"))?
}

/// Switch a provider between automatic selection and a manual pin.
#[tauri::command]
pub async fn set_selection_policy(
    provider_id: String,
    mode: AccountSelectionMode,
    pinned_account_id: Option<String>,
) -> Result<ProviderSelectionPolicy> {
    tauri::async_runtime::spawn_blocking(move || {
        let authority = in_process_authority()?;
        let registry = authority.in_process_registry()?;
        set_policy_with(
            registry,
            &data_dir()?,
            &provider_id,
            mode,
            pinned_account_id.as_deref(),
        )
    })
    .await
    .map_err(|_| worker_failed("set selection policy"))?
}

/// Configure per-account soft/hard thresholds and a reserve floor (fractions of
/// a provider window, `0.0..=1.0`). All `None` clears the account's limits. A
/// running routed relay is updated in place, so a lowered ceiling applies to the
/// very next request rather than after a relay restart.
#[tauri::command]
pub async fn set_account_limits(
    provider_id: String,
    account_id: String,
    soft_threshold: Option<f64>,
    hard_threshold: Option<f64>,
    reserve_floor: Option<f64>,
) -> Result<AccountLimits> {
    let (limits, limits_dir) = tauri::async_runtime::spawn_blocking(move || {
        let authority = in_process_authority()?;
        let registry = authority.in_process_registry()?;
        let data_dir = data_dir()?;
        let limits = set_limits_with(
            registry,
            &data_dir,
            &provider_id,
            &account_id,
            AccountLimits {
                soft_threshold,
                hard_threshold,
                reserve_floor,
            },
        )?;
        Ok::<_, Error>((limits, data_dir))
    })
    .await
    .map_err(|_| worker_failed("set account limits"))??;
    crate::relay::refresh_relay_account_limits(&limits_dir).await?;
    Ok(limits)
}

fn worker_failed(what: &str) -> Error {
    Error::ConfigRead {
        provider: "selection-policy".to_owned(),
        reason: format!("{what} worker failed"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use crate::account_authority::{CategoryObservation, QuotaObservation};
    use crate::model::{AuthKind, QuotaSource, RelaySettings, RouteRule};
    use crate::relay;
    use crate::storage::{CredentialStore, Secret, SecretRef};

    use super::*;

    struct MapStore(Mutex<HashMap<SecretRef, Vec<u8>>>);

    impl MapStore {
        fn new() -> Self {
            Self(Mutex::new(HashMap::new()))
        }
    }

    impl CredentialStore for MapStore {
        fn id(&self) -> &'static str {
            "usage-test-store"
        }
        fn is_available(&self) -> bool {
            true
        }
        fn put(&self, key: &SecretRef, secret: &Secret) -> Result<()> {
            if let Ok(mut map) = self.0.lock() {
                map.insert(key.clone(), secret.expose().to_vec());
            }
            Ok(())
        }
        fn get(&self, key: &SecretRef) -> Result<Option<Secret>> {
            Ok(self
                .0
                .lock()
                .ok()
                .and_then(|map| map.get(key).cloned())
                .map(Secret::new))
        }
        fn delete(&self, key: &SecretRef) -> Result<()> {
            if let Ok(mut map) = self.0.lock() {
                map.remove(key);
            }
            Ok(())
        }
    }

    struct Fixture {
        dir: tempfile::TempDir,
        registry: StoredAccountRegistry,
        store: MapStore,
    }

    fn fixture(account_ids: &[&str]) -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(dir.path()));
        let store = MapStore::new();
        for id in account_ids {
            registry
                .add_with_secret(
                    "gemini-cli",
                    id,
                    &format!("Label {id}"),
                    AuthKind::ApiKey,
                    &Secret::new(format!("FAKE-KEY-{id}").into_bytes()),
                    &store,
                )
                .expect("add account");
        }
        Fixture {
            dir,
            registry,
            store,
        }
    }

    fn incarnation(fixture: &Fixture, id: &str) -> String {
        fixture
            .registry
            .complete("gemini-cli", id)
            .expect("complete account")
            .account_incarnation
    }

    fn snapshot(
        id: &str,
        incarnation: &str,
        utilization: f32,
        resets_in: Duration,
    ) -> QuotaSnapshot {
        let now = OffsetDateTime::now_utc();
        QuotaSnapshot {
            account_id: id.to_owned(),
            model: None,
            utilization,
            window_label: Some("5h".to_owned()),
            resets_at: format_rfc3339(now + time::Duration::seconds(resets_in.as_secs() as i64)),
            captured_at: format_rfc3339(now).expect("captured"),
            source: QuotaSource::Api,
            account_incarnation: Some(incarnation.to_owned()),
        }
    }

    fn gemini_usage(usages: Vec<ProviderAccountUsage>) -> ProviderAccountUsage {
        usages
            .into_iter()
            .find(|usage| usage.provider_id == "gemini-cli")
            .expect("gemini usage row")
    }

    fn reset_entry(
        account_id: Option<&str>,
        now: OffsetDateTime,
        reset: OffsetDateTime,
    ) -> ManualResetOverride {
        ManualResetOverride {
            provider_id: "gemini-cli".to_owned(),
            account_id: account_id.map(str::to_owned),
            resets_at: format_rfc3339(reset).expect("reset time"),
            created_at: format_rfc3339(now).expect("creation time"),
            source: ResetOverrideSource::Manual,
            note: Some("Published reset".to_owned()),
        }
    }

    #[test]
    fn reset_override_crud_validates_and_serializes_both_scopes() {
        let fx = fixture(&["a"]);
        let dir = fx.dir.path();
        let cache = ObservedQuotaCache::new();
        let now = OffsetDateTime::now_utc();
        let reset = now + time::Duration::hours(1);
        let set = |entry| set_reset_override_with(&fx.registry, dir, &cache, entry, now);
        assert!(set(reset_entry(None, now, now)).is_err());
        assert!(set(reset_entry(Some("missing"), now, reset)).is_err());
        let mut invalid = reset_entry(None, now, reset);
        invalid.resets_at = "tomorrow".to_owned();
        assert!(set(invalid).is_err());
        assert!(active_reset_overrides_with(dir, None, now)
            .expect("list")
            .is_empty());

        let provider = set(reset_entry(None, now, reset)).expect("provider override");
        let account = set(reset_entry(Some("a"), now, reset)).expect("account override");
        assert_eq!(
            serde_json::to_value(&provider).expect("wire format"),
            serde_json::json!({
                "providerId": "gemini-cli",
                "accountId": null,
                "resetsAt": provider.resets_at,
                "createdAt": provider.created_at,
                "source": "manual",
                "note": "Published reset",
            }),
        );
        assert_eq!(
            active_reset_overrides_with(dir, Some("gemini-cli"), now).expect("list"),
            [provider, account.clone()],
        );
        assert!(active_reset_overrides_with(dir, None, reset)
            .expect("expired list")
            .is_empty());
        assert!(clear_reset_override_with(dir, &cache, "gemini-cli", None, now).expect("clear"));
        assert!(
            !clear_reset_override_with(dir, &cache, "gemini-cli", None, now)
                .expect("already cleared")
        );
        assert_eq!(
            active_reset_overrides_with(dir, None, now).expect("list"),
            [account]
        );
        assert!(
            clear_reset_override_with(dir, &cache, "gemini-cli", Some("a"), now)
                .expect("clear account")
        );
        assert!(active_reset_overrides_with(dir, None, now)
            .expect("empty list")
            .is_empty());
    }

    #[test]
    fn manual_reset_and_learned_burn_velocity_feed_ranking() {
        let fx = fixture(&["a", "b"]);
        let cache = ObservedQuotaCache::new();
        let now = OffsetDateTime::now_utc();
        let observed_reset = now + time::Duration::hours(3);
        for id in ["a", "b"] {
            let incarnation = incarnation(&fx, id);
            for (captured, utilization) in [(now - time::Duration::hours(1), 0.20), (now, 0.30)] {
                cache.record_all_for_incarnation(
                    "gemini-cli",
                    Some(&incarnation),
                    [QuotaSnapshot {
                        captured_at: format_rfc3339(captured).expect("captured"),
                        resets_at: format_rfc3339(observed_reset),
                        ..snapshot(id, &incarnation, utilization, Duration::from_secs(1))
                    }],
                );
            }
        }
        let provider_reset = now + time::Duration::hours(4);
        let account_reset = now + time::Duration::minutes(5);
        let set = |account, reset| {
            set_reset_override_with(
                &fx.registry,
                fx.dir.path(),
                &cache,
                reset_entry(account, now, reset),
                now,
            )
            .expect("set reset")
        };
        let provider_override = set(None, provider_reset);
        let account_override = set(Some("b"), account_reset);
        let usage = gemini_usage(
            list_usage_with(&fx.registry, fx.dir.path(), &cache, Some("gemini-cli"), now)
                .expect("usage"),
        );
        assert_eq!(
            usage.provider_reset_override.as_ref(),
            Some(&provider_override)
        );
        let [boosted, other] = usage.accounts.as_slice() else {
            panic!("expected two accounts")
        };
        assert_eq!(usage.auto_selected_account_id.as_deref(), Some("b"));
        assert_eq!(boosted.account_id, "b");
        assert_eq!(boosted.effective_resets_at, format_rfc3339(account_reset));
        assert_eq!(
            boosted.manual_reset_override.as_ref(),
            Some(&account_override)
        );
        assert_eq!(boosted.burn_rate_samples, 1);
        let rate = boosted.learned_burn_rate_per_hour.expect("learned rate");
        assert!((rate - 0.10).abs() < 1e-6);
        assert!(boosted.burn_down_boost > 0.05);
        assert!(other.burn_down_boost < boosted.burn_down_boost);
        assert_eq!(other.effective_resets_at, format_rfc3339(observed_reset));
        assert_eq!(
            other.manual_reset_override.as_ref(),
            Some(&provider_override)
        );
    }

    #[test]
    fn passed_resets_evict_pre_reset_usage_and_cooldowns_at_the_boundary() {
        let fx = fixture(&["a", "b"]);
        let now = OffsetDateTime::now_utc();
        let resets_at = now + time::Duration::minutes(5);
        let cache = ObservedQuotaCache::new();
        let directory = fx.dir.path();
        let account_incarnation = incarnation(&fx, "a");
        for id in ["a", "b"] {
            let inc = incarnation(&fx, id);
            cache.record_all_for_incarnation(
                "gemini-cli",
                Some(&inc),
                [snapshot(id, &inc, 1.0, Duration::from_secs(3_600))],
            );
            cache.record_throttle_until_for_incarnation(
                "gemini-cli",
                id,
                Some(&inc),
                now + time::Duration::hours(1),
            );
        }
        set_reset_override_with(
            &fx.registry,
            directory,
            &cache,
            reset_entry(Some("a"), now, resets_at),
            now,
        )
        .expect("set reset");
        let list = |when| {
            gemini_usage(
                list_usage_with(&fx.registry, directory, &cache, Some("gemini-cli"), when)
                    .expect("usage"),
            )
        };
        assert!(list(resets_at - time::Duration::seconds(1))
            .accounts
            .iter()
            .all(|row| {
                row.eligibility == AccountEligibilityWire::Throttled && row.quota.len() == 1
            }));
        let after = list(resets_at);
        assert_eq!(after.accounts[0].account_id, "a");
        assert_eq!(
            after.accounts[0].eligibility,
            AccountEligibilityWire::Eligible
        );
        assert!(after.accounts[0].manual_reset_override.is_none());
        assert!(after.accounts[0].quota.is_empty());
        assert!(after.accounts[0].throttled_until.is_none());
        assert_eq!(
            after.accounts[1].eligibility,
            AccountEligibilityWire::Throttled
        );
        assert_eq!(after.accounts[1].quota.len(), 1);

        cache.record_all_for_incarnation(
            "gemini-cli",
            Some(&account_incarnation),
            [QuotaSnapshot {
                captured_at: format_rfc3339(resets_at).expect("post-reset capture"),
                ..snapshot("a", &account_incarnation, 0.1, Duration::from_secs(3_600))
            }],
        );
        assert_eq!(list(resets_at).accounts[0].quota.len(), 1);
    }

    #[test]
    fn list_usage_ranks_all_accounts_and_never_fabricates_signal() {
        let fx = fixture(&["a", "b", "c", "d"]);
        let cache = ObservedQuotaCache::new();
        let (inc_a, inc_b, inc_d) = (
            incarnation(&fx, "a"),
            incarnation(&fx, "b"),
            incarnation(&fx, "d"),
        );
        cache.record_all_for_incarnation(
            "gemini-cli",
            Some(&inc_a),
            [snapshot("a", &inc_a, 0.95, Duration::from_secs(3_600))],
        );
        cache.record_all_for_incarnation(
            "gemini-cli",
            Some(&inc_b),
            [snapshot("b", &inc_b, 0.20, Duration::from_secs(3_600))],
        );
        cache.record_throttle_until_for_incarnation(
            "gemini-cli",
            "d",
            Some(&inc_d),
            OffsetDateTime::now_utc() + time::Duration::minutes(10),
        );

        let usages = list_usage_with(
            &fx.registry,
            fx.dir.path(),
            &cache,
            None,
            OffsetDateTime::now_utc(),
        )
        .expect("list usage");
        assert_eq!(usages.len(), providers::registry().len());
        let gemini = gemini_usage(usages);
        assert_eq!(gemini.selection_mode, AccountSelectionMode::Auto);
        assert_eq!(gemini.pinned_account_id, None);
        assert_eq!(gemini.accounts.len(), 4);
        let order: Vec<&str> = gemini
            .accounts
            .iter()
            .map(|account| account.account_id.as_str())
            .collect();
        // Healthy known first, unknown next, near-limit after, throttled last.
        assert_eq!(order, ["b", "c", "a", "d"]);
        assert_eq!(gemini.auto_selected_account_id.as_deref(), Some("b"));
        let ranks: Vec<u32> = gemini.accounts.iter().map(|account| account.rank).collect();
        assert_eq!(ranks, [1, 2, 3, 4]);
        assert!(gemini.accounts[0].is_auto_selected);
        assert!(gemini.accounts.iter().skip(1).all(|a| !a.is_auto_selected));
        let unknown = &gemini.accounts[1];
        assert!(unknown.quota.is_empty(), "no signal must stay empty");
        assert_eq!(unknown.eligibility, AccountEligibilityWire::Eligible);
        assert!(gemini.accounts[2].near_exhaustion);
        let throttled = &gemini.accounts[3];
        assert_eq!(throttled.eligibility, AccountEligibilityWire::Throttled);
        assert!(throttled.throttled_until.is_some());
    }

    #[test]
    fn list_usage_enforces_limits_and_reports_local_usage_totals_by_unit() {
        use coding_agent_manager_core::account_usage::{
            Measurement, UsageRecorder, UsageUnit, WindowRef,
        };

        let fx = fixture(&["a", "b", "c"]);
        let cache = ObservedQuotaCache::new();
        let (inc_a, inc_b) = (incarnation(&fx, "a"), incarnation(&fx, "b"));
        cache.record_all_for_incarnation(
            "gemini-cli",
            Some(&inc_a),
            [snapshot("a", &inc_a, 0.92, Duration::from_secs(3_600))],
        );
        cache.record_all_for_incarnation(
            "gemini-cli",
            Some(&inc_b),
            [snapshot("b", &inc_b, 0.40, Duration::from_secs(3_600))],
        );

        // Operator limits: account `a` keeps a 10% reserve floor.
        set_limits_with(
            &fx.registry,
            fx.dir.path(),
            "gemini-cli",
            "a",
            AccountLimits {
                soft_threshold: Some(0.5),
                hard_threshold: None,
                reserve_floor: Some(0.1),
            },
        )
        .expect("set limits");
        assert!(set_limits_with(
            &fx.registry,
            fx.dir.path(),
            "gemini-cli",
            "ghost",
            AccountLimits::default(),
        )
        .is_err());

        // Durable local consumption in different units, plus an active hold.
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let recorder = UsageRecorder::new(fx.dir.path());
        let window = |account: &'static str, inc: &'static str| WindowRef {
            provider_id: "gemini-cli",
            account_id: account,
            account_incarnation: inc,
            window_label: "5h",
            resets_at_unix: Some(now_unix + 3_600),
        };
        let inc_a_static: &'static str = Box::leak(inc_a.clone().into_boxed_str());
        let inc_b_static: &'static str = Box::leak(inc_b.clone().into_boxed_str());
        let observed = |window: &WindowRef<'_>, unit, amount, requests| {
            recorder
                .record_attributed(
                    window,
                    unit,
                    "ws-test",
                    amount,
                    requests,
                    Measurement::Observed,
                    now_unix,
                )
                .expect("record usage")
        };
        observed(&window("a", inc_a_static), UsageUnit::Tokens, 900.0, 3);
        observed(&window("b", inc_b_static), UsageUnit::Tokens, 100.0, 1);
        observed(&window("b", inc_b_static), UsageUnit::Usd, 0.5, 1);
        recorder
            .reserve(
                &[window("b", inc_b_static)],
                UsageUnit::Tokens,
                "run-1",
                50.0,
                now_unix,
                600,
            )
            .expect("reserve");

        let usages = list_usage_with(
            &fx.registry,
            fx.dir.path(),
            &cache,
            Some("gemini-cli"),
            OffsetDateTime::now_utc(),
        )
        .expect("list usage");
        let gemini = gemini_usage(usages);
        assert_eq!(gemini.auto_selected_account_id.as_deref(), Some("b"));

        let capped = gemini
            .accounts
            .iter()
            .find(|account| account.account_id == "a")
            .expect("a");
        assert_eq!(capped.eligibility, AccountEligibilityWire::LimitReached);
        assert_eq!(
            capped.detail.limit_state,
            coding_agent_manager_core::account_limits::LimitState::ReserveFloorReached
        );
        let warning = capped.detail.warnings.first().expect("warning");
        assert!(
            warning.message.contains("gemini-cli")
                && warning.message.contains("`a`")
                && warning.message.contains("5h")
                && warning.resets_at.is_some(),
            "{}",
            warning.message
        );
        assert_eq!(gemini.warnings.len(), 1);

        let silent = gemini
            .accounts
            .iter()
            .find(|account| account.account_id == "c")
            .expect("c");
        assert!(silent.detail.windows.is_empty(), "no signal, no numbers");

        let totals = &gemini.totals_by_unit;
        let total = |unit| totals.iter().find(|t| t.unit == unit).expect("unit");
        assert_eq!(total(UsageUnit::Tokens).consumed, Some(1_000.0));
        assert_eq!(total(UsageUnit::Tokens).reserved, Some(50.0));
        assert_eq!(total(UsageUnit::Usd).consumed, Some(0.5));
        assert_eq!(total(UsageUnit::BasisPoints).consumed, Some(13_200.0));
        // The account with no usage rows is an explicit unknown group, never
        // omitted and never folded into a numeric bucket.
        assert_eq!(total(UsageUnit::Unknown).accounts, 1);
        assert_eq!(total(UsageUnit::Unknown).consumed, None);
        assert_eq!(totals.len(), 4);

        // Wire shape consumed by the UI.
        let wire = serde_json::to_value(&gemini).expect("wire");
        assert_eq!(wire["accounts"][0]["detail"]["limitState"], "unconfigured");
        assert!(wire["totalsByUnit"].is_array());
        assert_eq!(
            serde_json::to_value(capped.eligibility).expect("eligibility"),
            "limit-reached"
        );
    }

    #[test]
    fn a_hold_on_the_lower_window_makes_it_govern_before_the_governing_window_is_chosen() {
        use coding_agent_manager_core::account_limits::LimitState;
        use coding_agent_manager_core::account_usage::{UsageRecorder, UsageUnit, WindowRef};

        let fx = fixture(&["a"]);
        let cache = ObservedQuotaCache::new();
        let inc = incarnation(&fx, "a");
        // 83% daily window and 80% weekly window, no cooldown, 90% hard ceiling.
        let with_label = |label: &str, utilization: f32| QuotaSnapshot {
            window_label: Some(label.to_owned()),
            ..snapshot("a", &inc, utilization, Duration::from_secs(3_600))
        };
        cache.record_all_for_incarnation(
            "gemini-cli",
            Some(&inc),
            [with_label("1d", 0.83), with_label("7d", 0.80)],
        );
        set_limits_with(
            &fx.registry,
            fx.dir.path(),
            "gemini-cli",
            "a",
            AccountLimits {
                soft_threshold: None,
                hard_threshold: Some(0.9),
                reserve_floor: None,
            },
        )
        .expect("set limits");
        let state = |_: ()| {
            let gemini = gemini_usage(
                list_usage_with(
                    &fx.registry,
                    fx.dir.path(),
                    &cache,
                    Some("gemini-cli"),
                    OffsetDateTime::now_utc(),
                )
                .expect("list usage"),
            );
            assert_eq!(gemini.accounts.len(), 1);
            let row = gemini.accounts.into_iter().next().expect("row");
            assert!(row.throttled_until.is_none(), "no cooldown is active");
            row
        };
        let before = state(());
        assert_eq!(before.eligibility, AccountEligibilityWire::Eligible);
        assert_eq!(before.detail.limit_state, LimitState::Within);

        // A 15-point hold on the weekly window: 80% + 15 points = 95% >= 90%,
        // although the raw governing (daily) window is only 83%.
        let now_unix = OffsetDateTime::now_utc().unix_timestamp();
        let weekly = WindowRef {
            provider_id: "gemini-cli",
            account_id: "a",
            account_incarnation: &inc,
            window_label: "7d",
            resets_at_unix: Some(now_unix + 3_600),
        };
        assert_eq!(
            UsageRecorder::new(fx.dir.path())
                .reserve(
                    std::slice::from_ref(&weekly),
                    UsageUnit::BasisPoints,
                    "run-weekly",
                    1_500.0,
                    now_unix,
                    600,
                )
                .expect("reserve"),
            1
        );
        let after = state(());
        assert_eq!(after.eligibility, AccountEligibilityWire::LimitReached);
        assert_eq!(after.detail.limit_state, LimitState::HardReached);
        let governing = after.detail.warnings.first().expect("warning");
        assert!(governing.message.contains("7d"), "{}", governing.message);
    }

    #[test]
    fn list_usage_ignores_observations_of_a_replaced_incarnation() {
        let fx = fixture(&["a"]);
        let cache = ObservedQuotaCache::new();
        cache.record_all_for_incarnation(
            "gemini-cli",
            Some("predecessor-incarnation"),
            [snapshot(
                "a",
                "predecessor-incarnation",
                0.99,
                Duration::from_secs(60),
            )],
        );
        let gemini = gemini_usage(
            list_usage_with(
                &fx.registry,
                fx.dir.path(),
                &cache,
                Some("gemini-cli"),
                OffsetDateTime::now_utc(),
            )
            .expect("list"),
        );
        assert!(gemini.accounts[0].quota.is_empty());
    }

    #[test]
    fn selection_policy_defaults_to_auto_pins_and_returns_to_auto() {
        let fx = fixture(&["a", "b"]);
        let dir = fx.dir.path();

        let defaults = get_policies_with(dir, None).expect("defaults");
        assert_eq!(defaults.len(), providers::registry().len());
        assert!(defaults
            .iter()
            .all(|policy| policy.mode == AccountSelectionMode::Auto
                && policy.pinned_account_id.is_none()));

        let pinned = set_policy_with(
            &fx.registry,
            dir,
            "gemini-cli",
            AccountSelectionMode::Pinned,
            Some("b"),
        )
        .expect("pin");
        assert_eq!(pinned.mode, AccountSelectionMode::Pinned);
        assert_eq!(pinned.pinned_account_id.as_deref(), Some("b"));
        assert_eq!(
            fx.registry
                .selected("gemini-cli")
                .expect("selected")
                .map(|account| account.id),
            Some("b".to_owned()),
            "pinning also fences the launch selection"
        );
        let stored = get_policies_with(dir, Some("gemini-cli")).expect("stored");
        assert_eq!(stored, vec![pinned.clone()]);

        let cache = ObservedQuotaCache::new();
        let gemini = gemini_usage(
            list_usage_with(&fx.registry, dir, &cache, None, OffsetDateTime::now_utc())
                .expect("list"),
        );
        assert_eq!(gemini.selection_mode, AccountSelectionMode::Pinned);
        assert_eq!(gemini.pinned_account_id.as_deref(), Some("b"));
        assert_eq!(gemini.auto_selected_account_id, None);
        assert!(gemini
            .accounts
            .iter()
            .all(|account| !account.is_auto_selected));
        assert!(gemini
            .accounts
            .iter()
            .any(|account| account.account_id == "b" && account.is_pinned));
        assert!(gemini
            .accounts
            .iter()
            .any(|account| account.account_id == "a" && !account.is_pinned));

        let auto = set_policy_with(
            &fx.registry,
            dir,
            "gemini-cli",
            AccountSelectionMode::Auto,
            None,
        )
        .expect("back to auto");
        assert_eq!(auto, ProviderSelectionPolicy::auto("gemini-cli"));
        let after = get_policies_with(dir, Some("gemini-cli")).expect("after");
        assert_eq!(after, vec![auto]);
    }

    #[test]
    fn selection_policy_rejects_inconsistent_or_unknown_requests() {
        let fx = fixture(&["a"]);
        let dir = fx.dir.path();
        let reject = |provider: &str, mode, pinned: Option<&str>| {
            set_policy_with(&fx.registry, dir, provider, mode, pinned)
                .expect_err("request must be rejected")
        };
        reject("gemini-cli", AccountSelectionMode::Pinned, None);
        reject("gemini-cli", AccountSelectionMode::Pinned, Some("missing"));
        reject("gemini-cli", AccountSelectionMode::Auto, Some("a"));
        assert!(matches!(
            reject("not-a-provider", AccountSelectionMode::Auto, None),
            Error::UnknownProvider(_)
        ));
        assert!(matches!(
            get_policies_with(dir, Some("not-a-provider")),
            Err(Error::UnknownProvider(_))
        ));
        // Nothing was persisted by the rejected requests.
        assert!(!paths::selection_policy_path(dir).exists());
    }

    #[test]
    fn desktop_cache_persists_through_the_secret_free_ledger() {
        let fx = fixture(&["a"]);
        let inc = incarnation(&fx, "a");
        let ledger = paths::usage_ledger_path(fx.dir.path());
        let until = OffsetDateTime::now_utc() + time::Duration::minutes(30);
        {
            let cache = ObservedQuotaCache::with_persistence(ledger.clone());
            cache.record_all_for_incarnation(
                "gemini-cli",
                Some(&inc),
                [snapshot("a", &inc, 0.40, Duration::from_secs(1_800))],
            );
            cache.record_throttle_until_for_incarnation("gemini-cli", "a", Some(&inc), until);
        }
        let restored = ObservedQuotaCache::with_persistence(ledger.clone());
        let gemini = gemini_usage(
            list_usage_with(
                &fx.registry,
                fx.dir.path(),
                &restored,
                Some("gemini-cli"),
                OffsetDateTime::now_utc(),
            )
            .expect("list"),
        );
        let account = &gemini.accounts[0];
        assert_eq!(account.quota.len(), 1);
        assert_eq!(account.eligibility, AccountEligibilityWire::Throttled);
        let raw = std::fs::read_to_string(&ledger).expect("ledger file");
        assert!(!raw.contains("FAKE-KEY"), "ledger must stay secret-free");
    }

    #[test]
    fn verified_quota_is_recorded_only_for_the_probed_account() {
        let cache = ObservedQuotaCache::new();
        let observed = |snapshots| {
            Some(CategoryObservation {
                outcome: ObservationOutcome::Observed,
                content: Some(QuotaObservation {
                    snapshots,
                    plan_label: None,
                }),
            })
        };
        assert!(record_verified_quota(
            &cache,
            "gemini-cli",
            "a",
            "inc-a",
            observed(vec![
                snapshot("a", "other", 0.30, Duration::from_secs(600)),
                snapshot("intruder", "inc-a", 0.99, Duration::from_secs(600)),
            ]),
        ));
        let recorded = cache.snapshots_for_account_incarnation_at(
            "gemini-cli",
            "a",
            Some("inc-a"),
            OffsetDateTime::now_utc(),
        );
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].account_incarnation.as_deref(), Some("inc-a"));
        assert!(cache
            .snapshots_for_provider("gemini-cli")
            .iter()
            .all(|snapshot| snapshot.account_id == "a"));

        // An observed-but-empty result is "no signal", not a failure.
        assert!(record_verified_quota(
            &cache,
            "gemini-cli",
            "b",
            "inc-b",
            observed(vec![])
        ));
        // Failed probes are reported and record nothing.
        let failed = Some(CategoryObservation {
            outcome: ObservationOutcome::Failed {
                error: crate::account_authority::ObservationError {
                    kind: crate::account_authority::ObservationErrorKind::Other,
                    message: "probe failed".to_owned(),
                },
            },
            content: None,
        });
        assert!(!record_verified_quota(
            &cache,
            "gemini-cli",
            "c",
            "inc-c",
            failed
        ));
        assert!(cache
            .snapshots_for_account_incarnation_at(
                "gemini-cli",
                "c",
                Some("inc-c"),
                OffsetDateTime::now_utc()
            )
            .is_empty());
    }

    #[test]
    fn refresh_without_accounts_probes_nothing_and_reports_no_signal() {
        let fx = fixture(&[]);
        let cache = ObservedQuotaCache::new();
        let usages = refresh_usage_with(
            &fx.registry,
            fx.dir.path(),
            &cache,
            Some("gemini-cli"),
            Some(&fx.store),
            Duration::from_secs(1),
        )
        .expect("refresh");
        let gemini = gemini_usage(usages);
        assert!(gemini.accounts.is_empty());
        assert_eq!(gemini.selection_mode, AccountSelectionMode::Auto);
        assert!(cache.provider_ids().is_empty());
    }

    #[test]
    fn relay_observations_are_absorbed_and_seeded_per_registered_incarnation() {
        let fx = fixture(&["a"]);
        let inc = incarnation(&fx, "a");
        let accounts = fx
            .registry
            .list_complete_accounts("gemini-cli")
            .expect("accounts");
        let relay_cache = ObservedQuotaCache::new();
        let desktop = ObservedQuotaCache::new();
        let now = OffsetDateTime::now_utc();
        let until = now + time::Duration::minutes(5);
        relay_cache.record_all_for_incarnation(
            "gemini-cli",
            Some(&inc),
            [snapshot("a", &inc, 0.50, Duration::from_secs(600))],
        );
        relay_cache.record_throttle_until_for_incarnation("gemini-cli", "a", Some(&inc), until);
        // An unregistered target observation must not be copied.
        relay_cache.record_all(
            "gemini-cli",
            [snapshot(
                "env-target",
                "unused",
                0.10,
                Duration::from_secs(600),
            )],
        );

        absorb_relay_observations(&relay_cache, &desktop, "gemini-cli", &accounts, now);
        assert_eq!(desktop.snapshots_for_provider("gemini-cli").len(), 1);
        assert!(desktop.is_throttled_for_incarnation_at("gemini-cli", "a", Some(&inc), now));

        let restarted_relay = ObservedQuotaCache::new();
        seed_relay_cache(&desktop, &restarted_relay, "gemini-cli", &accounts, now);
        assert!(restarted_relay.is_throttled_for_incarnation_at(
            "gemini-cli",
            "a",
            Some(&inc),
            now
        ));
    }

    #[test]
    fn relay_restart_preserves_throttle_observation_time_and_honors_passed_reset() {
        let fx = fixture(&["a", "b"]);
        let inc_a = incarnation(&fx, "a");
        let inc_b = incarnation(&fx, "b");
        let accounts = fx
            .registry
            .list_complete_accounts("gemini-cli")
            .expect("accounts");
        let seed_at = OffsetDateTime::now_utc();
        let reset_at = seed_at - time::Duration::minutes(1);
        let recorded_at = reset_at - time::Duration::minutes(1);
        let until = seed_at + time::Duration::minutes(5);
        let mut overrides = ResetOverrideStore::load(fx.dir.path()).expect("load overrides");
        overrides
            .set_override(reset_entry(None, recorded_at, reset_at), recorded_at)
            .expect("set override");

        let ledger_path = paths::usage_ledger_path(fx.dir.path());
        let desktop = ObservedQuotaCache::with_persistence(ledger_path.clone());
        desktop.record_throttle_observation_for_incarnation(
            "gemini-cli",
            "a",
            Some(&inc_a),
            until,
            Some(recorded_at),
        );
        desktop.record_throttle_observation_for_incarnation(
            "gemini-cli",
            "b",
            Some(&inc_b),
            until,
            Some(seed_at),
        );
        drop(desktop);
        let desktop = ObservedQuotaCache::with_persistence(ledger_path);
        let relay_cache = ObservedQuotaCache::new();
        let observation = |cache: &ObservedQuotaCache, account, inc: &str| {
            cache
                .throttle_observation_for_incarnation_at("gemini-cli", account, Some(inc), seed_at)
                .map(|observation| (observation.until, observation.recorded_at))
        };

        seed_relay_cache(&desktop, &relay_cache, "gemini-cli", &accounts, seed_at);
        assert_eq!(
            observation(&relay_cache, "a", &inc_a),
            Some((until, Some(recorded_at)))
        );
        // The same deadline in the destination may already carry a later timestamp.
        relay_cache.record_throttle_until_for_incarnation_at(
            "gemini-cli",
            "a",
            Some(&inc_a),
            until,
            seed_at,
        );
        assert_eq!(
            observation(&relay_cache, "a", &inc_a),
            Some((until, Some(recorded_at)))
        );
        relay_cache.apply_reset_overrides(&overrides, seed_at);
        assert_eq!(observation(&relay_cache, "a", &inc_a), None);

        let restarted_relay = ObservedQuotaCache::new();
        seed_relay_for_provider_with(
            &fx.registry,
            "gemini-cli",
            &desktop,
            &restarted_relay,
            Some(&overrides),
            seed_at,
        );
        assert_eq!(observation(&desktop, "a", &inc_a), None);
        assert_eq!(observation(&restarted_relay, "a", &inc_a), None);
        assert_eq!(
            observation(&restarted_relay, "b", &inc_b),
            Some((until, Some(seed_at)))
        );
    }

    fn gemini_rules() -> Vec<RouteRule> {
        vec![RouteRule {
            match_model: "gemini-*".to_owned(),
            provider_id: "gemini-cli".to_owned(),
            target_model: "gemini-2.5-pro".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        }]
    }

    fn resolve_for(fx: &Fixture) -> Result<Vec<relay::RoutedRelayTarget>> {
        let metadata_path = paths::stored_accounts_path(fx.dir.path());
        let opt_in = RelaySettings {
            allow_managed_api_key_targets: true,
            ..RelaySettings::default()
        };
        let copied: HashMap<SecretRef, Vec<u8>> =
            fx.store.0.lock().map(|map| map.clone()).unwrap_or_default();
        super::super::resolve_desktop_routed_targets(
            &gemini_rules(),
            &opt_in,
            || {
                Ok(AccountAuthority::InProcess(StoredAccountRegistry::new(
                    metadata_path,
                )))
            },
            || Ok(Box::new(MapStore(Mutex::new(copied)))),
            || SelectionPolicyStore::load(fx.dir.path()),
            &relay::ManagedRelayEndpointPolicy::new(),
        )
    }

    #[test]
    fn managed_relay_targets_follow_the_selection_policy() {
        let fx = fixture(&["a", "b"]);

        // Default `Auto`: every complete account is a relay candidate.
        let auto = resolve_for(&fx).expect("auto targets");
        let mut ids: Vec<&str> = auto.iter().map(|target| target.account_id()).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["a", "b"]);
        assert!(auto
            .iter()
            .all(|target| target.account_incarnation().is_some()));
        drop(auto);

        // `Pinned`: only the pinned account is relayed.
        set_policy_with(
            &fx.registry,
            fx.dir.path(),
            "gemini-cli",
            AccountSelectionMode::Pinned,
            Some("b"),
        )
        .expect("pin");
        let pinned = resolve_for(&fx).expect("pinned targets");
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].account_id(), "b");
        drop(pinned);

        // Back to `Auto` restores sibling failover candidates.
        set_policy_with(
            &fx.registry,
            fx.dir.path(),
            "gemini-cli",
            AccountSelectionMode::Auto,
            None,
        )
        .expect("auto");
        assert_eq!(resolve_for(&fx).expect("auto again").len(), 2);
    }

    #[test]
    fn a_corrupt_policy_document_fails_closed_for_relay_and_ipc() {
        let fx = fixture(&["a"]);
        std::fs::write(paths::selection_policy_path(fx.dir.path()), b"{not json")
            .expect("corrupt policy");
        assert!(resolve_for(&fx).is_err());
        assert!(get_policies_with(fx.dir.path(), None).is_err());
        assert!(list_usage_with(
            &fx.registry,
            fx.dir.path(),
            &ObservedQuotaCache::new(),
            None,
            OffsetDateTime::now_utc()
        )
        .is_err());
    }
}
