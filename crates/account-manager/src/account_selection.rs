//! Multi-account selection policy and pure usage-aware ranking.
//!
//! Owner policy: by default (`Auto`) every complete registered account of a
//! provider is a selection candidate and the best one is chosen from live usage
//! and reset timing (burn down quota that is about to expire, avoid exhausted,
//! throttled and nearly exhausted accounts). A provider may instead be pinned
//! to one explicit account (`Pinned`).
//!
//! [`rank_accounts`] performs no I/O and never fabricates quota numbers: an
//! account without a verified observation is ranked as unknown, behind healthy
//! known accounts. [`SelectionPolicyStore`] persists only non-secret provider
//! and account identifiers in `selection-policy.json`.
//!
//! Lock order (strict, deadlock-free): in-process registry guard → registry
//! file lock → selection-policy file lock. A launch lease holds the policy
//! lock (see [`locked_policy_for`]) across its policy check and the lease
//! acquisition, so a policy write is serialized with every launch lease.
//! Policy writers take only the policy lock and never acquire the registry
//! lock while holding it.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::account_authority::lock::RegistryFileLock;
use crate::error::{Error, Result};
use crate::{fsx, paths};

/// Persisted schema version of `selection-policy.json`.
pub const SELECTION_POLICY_SCHEMA_VERSION: u32 = 1;

/// Utilization at or above which an account is considered nearly exhausted and
/// is avoided while a healthier known account exists.
pub const NEAR_EXHAUSTION_UTILIZATION: f32 = 0.90;

/// Window length assumed when a quota label carries no recognizable duration.
const DEFAULT_WINDOW: Duration = Duration::hours(1);

/// Weight of the expiring-quota burn-down boost relative to remaining quota.
const BURN_DOWN_WEIGHT: f64 = 2.0;

/// Scores closer than this are treated as equal so tie-breakers stay stable.
const SCORE_QUANTUM: f64 = 1_000_000.0;

const MAX_IDENTIFIER_BYTES: usize = 256;

/// How a provider's account is chosen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountSelectionMode {
    /// Select and switch automatically across all complete accounts.
    #[default]
    Auto,
    /// Use only the explicitly pinned account.
    Pinned,
}

/// Non-secret per-provider selection policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProviderSelectionPolicy {
    pub provider_id: String,
    pub mode: AccountSelectionMode,
    /// Present exactly when `mode` is [`AccountSelectionMode::Pinned`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_account_id: Option<String>,
}

impl ProviderSelectionPolicy {
    /// Default policy for a provider with no stored preference.
    pub fn auto(provider_id: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
            mode: AccountSelectionMode::Auto,
            pinned_account_id: None,
        }
    }

    fn validate(&self) -> Result<()> {
        validate_identifier(&self.provider_id, "provider id")?;
        match (self.mode, self.pinned_account_id.as_deref()) {
            (AccountSelectionMode::Auto, None) => Ok(()),
            (AccountSelectionMode::Pinned, Some(account_id)) => {
                validate_identifier(account_id, "pinned account id")
            }
            (AccountSelectionMode::Auto, Some(_)) => Err(policy_read_error(
                "an auto policy must not name a pinned account",
            )),
            (AccountSelectionMode::Pinned, None) => {
                Err(policy_read_error("a pinned policy must name an account"))
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SelectionPolicyDocument {
    schema_version: u32,
    policies: Vec<ProviderSelectionPolicy>,
}

fn policy_read_error(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: "selection-policy".to_owned(),
        reason: reason.into(),
    }
}

fn validate_identifier(value: &str, what: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.trim() != value
        || value.len() > MAX_IDENTIFIER_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(policy_read_error(format!("{what} is empty or malformed")));
    }
    Ok(())
}

/// Durable, atomic, secret-free store of per-provider selection policies.
#[derive(Debug, Clone)]
pub struct SelectionPolicyStore {
    path: PathBuf,
    policies: BTreeMap<String, ProviderSelectionPolicy>,
}

impl SelectionPolicyStore {
    /// Load the policy document under `data_dir`. A missing file yields the
    /// all-`Auto` default; a malformed, unknown-field or future-version
    /// document is rejected rather than guessed at.
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = paths::selection_policy_path(data_dir);
        let policies = read_policies(&path)?;
        Ok(Self { path, policies })
    }

    /// Effective policy for `provider_id`; providers without a stored
    /// preference are [`AccountSelectionMode::Auto`].
    pub fn policy_for(&self, provider_id: &str) -> ProviderSelectionPolicy {
        self.policies
            .get(provider_id)
            .cloned()
            .unwrap_or_else(|| ProviderSelectionPolicy::auto(provider_id))
    }

    /// Persist automatic selection across all complete accounts.
    pub fn set_auto(&mut self, provider_id: &str) -> Result<ProviderSelectionPolicy> {
        self.set(ProviderSelectionPolicy::auto(provider_id))
    }

    /// Persist a manual pin to one account.
    pub fn set_pinned(
        &mut self,
        provider_id: &str,
        account_id: &str,
    ) -> Result<ProviderSelectionPolicy> {
        self.set(ProviderSelectionPolicy {
            provider_id: provider_id.to_owned(),
            mode: AccountSelectionMode::Pinned,
            pinned_account_id: Some(account_id.to_owned()),
        })
    }

    /// Remove a pin to `account_id` (reverting the provider to automatic
    /// selection) only when that exact pin is currently stored; returns whether
    /// a pin was cleared. The check and the write happen under one lock, so a
    /// concurrent re-pin to another account is never clobbered.
    pub fn clear_pin_if_matches(&mut self, provider_id: &str, account_id: &str) -> Result<bool> {
        let _lock = RegistryFileLock::acquire(&self.path)?;
        let mut latest = read_policies(&self.path)?;
        let matches = latest.get(provider_id).is_some_and(|policy| {
            policy.mode == AccountSelectionMode::Pinned
                && policy.pinned_account_id.as_deref() == Some(account_id)
        });
        if matches {
            latest.insert(
                provider_id.to_owned(),
                ProviderSelectionPolicy::auto(provider_id),
            );
            write_policies(&self.path, &latest)?;
        }
        self.policies = latest;
        Ok(matches)
    }

    fn set(&mut self, policy: ProviderSelectionPolicy) -> Result<ProviderSelectionPolicy> {
        policy.validate()?;
        // Serialize against other processes (CLI, Desktop), then re-read so a
        // concurrent writer's other providers are not lost.
        let _lock = RegistryFileLock::acquire(&self.path)?;
        let mut latest = read_policies(&self.path)?;
        latest.insert(policy.provider_id.clone(), policy.clone());
        write_policies(&self.path, &latest)?;
        self.policies = latest;
        Ok(policy)
    }
}

/// Read `provider_id`'s effective policy while holding the selection-policy
/// lock; no policy write lands until the returned guard is dropped. Callers
/// may already hold the registry lock (registry → policy is the only allowed
/// order) and must not acquire it while holding the returned guard.
pub(crate) fn locked_policy_for(
    data_dir: &Path,
    provider_id: &str,
) -> Result<(RegistryFileLock, ProviderSelectionPolicy)> {
    let path = paths::selection_policy_path(data_dir);
    let lock = RegistryFileLock::acquire(&path)?;
    let policy = read_policies(&path)?
        .remove(provider_id)
        .unwrap_or_else(|| ProviderSelectionPolicy::auto(provider_id));
    Ok((lock, policy))
}

fn read_policies(path: &Path) -> Result<BTreeMap<String, ProviderSelectionPolicy>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BTreeMap::new());
        }
        Err(error) => return Err(fsx::io_at(path, error)),
    };
    let document: SelectionPolicyDocument = serde_json::from_slice(&bytes)
        .map_err(|error| policy_read_error(format!("policy document is malformed: {error}")))?;
    if document.schema_version != SELECTION_POLICY_SCHEMA_VERSION {
        return Err(policy_read_error(format!(
            "unsupported policy schema version {}",
            document.schema_version
        )));
    }
    let mut policies = BTreeMap::new();
    for policy in document.policies {
        policy.validate()?;
        if policies
            .insert(policy.provider_id.clone(), policy)
            .is_some()
        {
            return Err(policy_read_error("a provider has more than one policy"));
        }
    }
    Ok(policies)
}

fn write_policies(path: &Path, policies: &BTreeMap<String, ProviderSelectionPolicy>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fsx::create_dir_all_private(parent)?;
    }
    let document = SelectionPolicyDocument {
        schema_version: SELECTION_POLICY_SCHEMA_VERSION,
        policies: policies.values().cloned().collect(),
    };
    let bytes = serde_json::to_vec_pretty(&document)?;
    fsx::write_atomic(path, &bytes)
}

/// Why an account can or cannot be selected right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountEligibility {
    Eligible,
    /// An observed rate-limit deadline lies in the future.
    Throttled,
    /// Verified utilization is at or above 100% and no overage is available.
    Exhausted,
    /// Verified utilization reached the operator-configured hard threshold or
    /// reserve floor. Paid overage never overrides it, and the account is never
    /// auto-selected.
    LimitReached,
    /// A hard threshold or reserve floor is configured but the account has no
    /// verified, unexpired utilization to check it against. The ceiling cannot
    /// be enforced, so the account is never auto-selected.
    LimitUnverifiable,
}

/// Verified, secret-free usage input for one candidate account.
///
/// `utilization` is `None` when there is no verified observation; the ranker
/// never substitutes a number for it.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountCandidateUsage {
    pub account_id: String,
    pub is_selected: bool,
    pub utilization: Option<f32>,
    /// Provider-published window label (for example `5h`, `7d`, `1m`, `30d`).
    pub window_label: Option<String>,
    pub resets_at: Option<OffsetDateTime>,
    pub manual_resets_at: Option<OffsetDateTime>,
    pub learned_burn_rate_per_hour: Option<f64>,
    pub burn_rate_samples: u32,
    pub throttled_until: Option<OffsetDateTime>,
    /// Whether usage beyond 100% remains available (paid overage).
    pub has_overage: bool,
    /// Operator soft threshold: at or above it the account is deprioritized.
    pub soft_threshold: Option<f64>,
    /// Effective operator hard ceiling (hard threshold or `1 - reserve floor`):
    /// at or above it the account is never auto-selected.
    pub hard_ceiling: Option<f64>,
}

impl AccountCandidateUsage {
    /// Candidate with no verified observation.
    pub fn unknown(account_id: impl Into<String>) -> Self {
        Self {
            account_id: account_id.into(),
            is_selected: false,
            utilization: None,
            window_label: None,
            resets_at: None,
            manual_resets_at: None,
            learned_burn_rate_per_hour: None,
            burn_rate_samples: 0,
            throttled_until: None,
            has_overage: false,
            soft_threshold: None,
            hard_ceiling: None,
        }
    }

    /// Attach operator limits (verified-utilization thresholds only).
    pub fn with_limits(mut self, limits: &crate::account_limits::AccountLimits) -> Self {
        self.soft_threshold = limits.soft_threshold;
        self.hard_ceiling = limits.hard_ceiling();
        self
    }
}

/// One candidate with its eligibility and rank inputs, best first in the list
/// returned by [`rank_accounts`].
#[derive(Debug, Clone, PartialEq)]
pub struct RankedAccount {
    pub account_id: String,
    pub eligibility: AccountEligibility,
    pub is_selected: bool,
    pub utilization: Option<f32>,
    /// Earliest upcoming reset, or the reported reset for blocked recovery sorting.
    pub resets_at: Option<OffsetDateTime>,
    pub manual_resets_at: Option<OffsetDateTime>,
    pub throttled_until: Option<OffsetDateTime>,
    /// Burn-down boost applied for surplus quota about to expire (0 when none).
    pub burn_down_boost: f64,
    /// Whether the account is at or above [`NEAR_EXHAUSTION_UTILIZATION`].
    pub near_exhaustion: bool,
    score: f64,
}

impl RankedAccount {
    pub fn is_eligible(&self) -> bool {
        self.eligibility == AccountEligibility::Eligible
    }
}

/// Window length encoded in a provider label such as `5h`, `7d`, `90m`, `3mo`,
/// `monthly`, `weekly`, `codex:5h` or `5 hours`; falls back to a one-hour window
/// only when the label is absent or unrecognized.
pub fn window_duration_from_label(label: Option<&str>) -> Duration {
    label
        .and_then(parse_window_duration_seconds)
        .map(Duration::seconds)
        .unwrap_or(DEFAULT_WINDOW)
}

/// Pure parser shared by every selection path: the length in seconds of a
/// quota-window label, or `None` when the label is not recognized.
///
/// Accepts an optional non-empty `<id>:` prefix (`codex:5h`, `primary:weekly`),
/// named windows (`hourly`, `daily`, `weekly`, `monthly` and their singular
/// spellings) and `<N><unit>` forms where `m` means minutes and `mo` months
/// (30 days).
pub fn parse_window_duration_seconds(label: &str) -> Option<i64> {
    const MINUTE: i64 = 60;
    const HOUR: i64 = 3_600;
    const DAY: i64 = 86_400;
    const WEEK: i64 = 7 * DAY;
    const MONTH: i64 = 30 * DAY;

    let lowered = label.trim().to_ascii_lowercase();
    let body = match lowered.rsplit_once(':') {
        Some((prefix, suffix)) => {
            if prefix.trim().is_empty() {
                return None;
            }
            suffix.trim()
        }
        None => lowered.as_str(),
    };
    let named = match body {
        "hourly" | "hour" => Some(HOUR),
        "daily" | "day" => Some(DAY),
        "weekly" | "week" => Some(WEEK),
        "monthly" | "month" => Some(MONTH),
        _ => None,
    };
    if named.is_some() {
        return named;
    }
    let split = body.find(|c: char| !c.is_ascii_digit())?;
    let (digits, unit) = body.split_at(split);
    let count: i64 = digits.parse().ok().filter(|count| *count > 0)?;
    let unit_seconds = match unit.trim() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => MINUTE,
        "h" | "hr" | "hrs" | "hour" | "hours" => HOUR,
        "d" | "day" | "days" => DAY,
        "w" | "wk" | "wks" | "week" | "weeks" => WEEK,
        "mo" | "mon" | "month" | "months" => MONTH,
        _ => return None,
    };
    count.checked_mul(unit_seconds)
}

fn burn_down_boost(
    candidate: &AccountCandidateUsage,
    remaining: f64,
    resets_at: OffsetDateTime,
    now: OffsetDateTime,
) -> f64 {
    let window = window_duration_from_label(candidate.window_label.as_deref());
    let remaining_secs = (resets_at - now).as_seconds_f64().max(0.0);
    let reset_remaining = (remaining_secs / window.as_seconds_f64()).clamp(0.0, 1.0);
    let mut expected_burn = reset_remaining;
    if let Some(rate) = candidate
        .learned_burn_rate_per_hour
        .filter(|rate| rate.is_finite() && *rate >= 0.0 && candidate.burn_rate_samples > 0)
    {
        let samples = f64::from(candidate.burn_rate_samples);
        let weight = samples / (samples + 3.0);
        let learned_expected_burn = (rate * (remaining_secs / 3600.0)).clamp(0.0, 1.0);
        expected_burn = (1.0 - weight) * reset_remaining + weight * learned_expected_burn;
    }
    let waste = (remaining - expected_burn).max(0.0);
    let urgency = -(-2.5 * waste / reset_remaining.max(0.01)).exp_m1();
    (BURN_DOWN_WEIGHT * waste * urgency).clamp(0.0, BURN_DOWN_WEIGHT)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    /// Known utilization below the near-exhaustion threshold.
    Healthy,
    /// No verified observation.
    Unknown,
    /// Known utilization at or above the threshold (or overage-only).
    NearExhaustion,
}

/// Rank every candidate. The returned list holds all candidates: eligible ones
/// first, best first, then throttled and exhausted ones (soonest recovery
/// first) so callers can display why an account is not usable.
///
/// Eligible order:
/// 1. healthy known accounts, 2. unknown-quota accounts, 3. accounts at or
///    above 90% utilization (used only when nothing healthier is eligible).
///
/// Within the healthy tier the score is remaining quota plus an expiring-quota
/// burn-down boost for quota projected to go unused before the next reset.
/// Expected usage blends the fraction of the window left with observed burn
/// velocity when samples are available. The boost grows with projected waste
/// and with how imminent the reset is. Ties break by
/// sooner reset, lower utilization, the currently selected account, then
/// account id.
pub fn rank_accounts(
    candidates: &[AccountCandidateUsage],
    now: OffsetDateTime,
) -> Vec<RankedAccount> {
    let mut eligible: Vec<(Tier, RankedAccount)> = Vec::new();
    let mut blocked: Vec<RankedAccount> = Vec::new();

    for candidate in candidates {
        let utilization = candidate
            .utilization
            .filter(|value| value.is_finite())
            .map(|value| value.max(0.0));
        let throttled_until = candidate.throttled_until.filter(|until| *until > now);
        let future_manual_reset = candidate.manual_resets_at.filter(|reset| *reset > now);
        let effective_reset = candidate
            .resets_at
            .filter(|reset| *reset > now)
            .into_iter()
            .chain(future_manual_reset)
            .min();
        let mut ranked = RankedAccount {
            account_id: candidate.account_id.clone(),
            eligibility: AccountEligibility::Eligible,
            is_selected: candidate.is_selected,
            utilization,
            resets_at: effective_reset.or(candidate.resets_at),
            manual_resets_at: candidate.manual_resets_at,
            throttled_until,
            burn_down_boost: 0.0,
            near_exhaustion: false,
            score: 0.0,
        };

        if throttled_until.is_some() {
            ranked.eligibility = AccountEligibility::Throttled;
            blocked.push(ranked);
            continue;
        }
        if utilization.is_some_and(|value| value >= 1.0) && !candidate.has_overage {
            ranked.eligibility = AccountEligibility::Exhausted;
            blocked.push(ranked);
            continue;
        }

        if let Some(ceiling) = candidate.hard_ceiling {
            match utilization {
                Some(value) if crate::account_limits::widen_utilization(value) >= ceiling => {
                    ranked.eligibility = AccountEligibility::LimitReached;
                    blocked.push(ranked);
                    continue;
                }
                // Missing or expired evidence must not leave a hard-limited
                // account eligible: with a hard ceiling or reserve floor
                // configured and no verified, unexpired signal, selection fails
                // closed (`LimitUnverifiable`), never "unenforced".
                None => {
                    ranked.eligibility = AccountEligibility::LimitUnverifiable;
                    blocked.push(ranked);
                    continue;
                }
                Some(_) => {}
            }
        }
        let near_threshold = candidate
            .soft_threshold
            .map_or(f64::from(NEAR_EXHAUSTION_UTILIZATION), |soft| {
                soft.min(f64::from(NEAR_EXHAUSTION_UTILIZATION))
            });
        ranked.resets_at = effective_reset;
        let tier = match utilization {
            None => Tier::Unknown,
            Some(value) if crate::account_limits::widen_utilization(value) >= near_threshold => {
                Tier::NearExhaustion
            }
            Some(_) => Tier::Healthy,
        };
        ranked.near_exhaustion = tier == Tier::NearExhaustion;
        if let Some(value) = utilization {
            let remaining = f64::from((1.0 - value).clamp(0.0, 1.0));
            let boost = effective_reset.map_or(0.0, |reset| {
                burn_down_boost(candidate, remaining, reset, now)
            });
            ranked.burn_down_boost = boost;
            ranked.score = remaining + boost;
        }
        eligible.push((tier, ranked));
    }

    eligible.sort_by(|(tier_a, a), (tier_b, b)| {
        tier_a
            .cmp(tier_b)
            .then_with(|| quantized(b.score).cmp(&quantized(a.score)))
            .then_with(|| compare_reset(a.resets_at, b.resets_at))
            .then_with(|| compare_utilization(a.utilization, b.utilization))
            .then_with(|| b.is_selected.cmp(&a.is_selected))
            .then_with(|| a.account_id.cmp(&b.account_id))
    });
    blocked.sort_by(|a, b| {
        compare_reset(recovery_at(a), recovery_at(b)).then_with(|| a.account_id.cmp(&b.account_id))
    });

    eligible
        .into_iter()
        .map(|(_, ranked)| ranked)
        .chain(blocked)
        .collect()
}

/// Best eligible account from a [`rank_accounts`] result, if any.
pub fn best_eligible(ranked: &[RankedAccount]) -> Option<&RankedAccount> {
    ranked.first().filter(|account| account.is_eligible())
}

fn recovery_at(account: &RankedAccount) -> Option<OffsetDateTime> {
    account.throttled_until.or(account.resets_at)
}

fn quantized(score: f64) -> i64 {
    // Saturating float-to-int cast; scores are small and finite.
    (score * SCORE_QUANTUM).round() as i64
}

/// Sooner reset first; an unknown reset sorts last.
fn compare_reset(a: Option<OffsetDateTime>, b: Option<OffsetDateTime>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Lower utilization first; unknown sorts last.
fn compare_utilization(a: Option<f32>, b: Option<f32>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.total_cmp(&b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}
