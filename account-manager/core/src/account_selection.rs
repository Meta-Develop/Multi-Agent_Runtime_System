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

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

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

    fn set(&mut self, policy: ProviderSelectionPolicy) -> Result<ProviderSelectionPolicy> {
        policy.validate()?;
        // Re-read so a concurrent writer's other providers are not lost.
        let mut latest = read_policies(&self.path)?;
        latest.insert(policy.provider_id.clone(), policy.clone());
        write_policies(&self.path, &latest)?;
        self.policies = latest;
        Ok(policy)
    }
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
    pub throttled_until: Option<OffsetDateTime>,
    /// Whether usage beyond 100% remains available (paid overage).
    pub has_overage: bool,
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
            throttled_until: None,
            has_overage: false,
        }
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
    pub resets_at: Option<OffsetDateTime>,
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

/// Window length encoded in a label such as `5h`, `7d`, `1m` (one month),
/// `30d` or `5 hours`; falls back to a one-hour window for unrecognized labels.
pub fn window_duration_from_label(label: Option<&str>) -> Duration {
    parse_window_label(label).unwrap_or(DEFAULT_WINDOW)
}

fn parse_window_label(label: Option<&str>) -> Option<Duration> {
    let text = label?.trim().to_ascii_lowercase();
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    let (digits, unit) = text.split_at(split);
    let count: i64 = digits.parse().ok().filter(|count| *count > 0)?;
    let unit_seconds: i64 = match unit.trim() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600,
        "d" | "day" | "days" => 86_400,
        "w" | "wk" | "week" | "weeks" => 7 * 86_400,
        "m" | "mo" | "month" | "months" => 30 * 86_400,
        _ => return None,
    };
    count.checked_mul(unit_seconds).map(Duration::seconds)
}

/// Fraction of the window that remains until `resets_at`, clamped to
/// `0.0..=1.0`, or `None` when the reset time is unknown.
fn reset_remaining_fraction(
    resets_at: Option<OffsetDateTime>,
    window: Duration,
    now: OffsetDateTime,
) -> Option<f64> {
    let remaining = (resets_at? - now).as_seconds_f64();
    let total = window.as_seconds_f64();
    if total <= 0.0 {
        return None;
    }
    Some((remaining / total).clamp(0.0, 1.0))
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
/// burn-down boost: when the remaining fraction exceeds the fraction of the
/// window left until reset, the surplus will be lost at reset, so the boost
/// grows with that surplus and with how imminent the reset is. Ties break by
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
        let mut ranked = RankedAccount {
            account_id: candidate.account_id.clone(),
            eligibility: AccountEligibility::Eligible,
            is_selected: candidate.is_selected,
            utilization,
            resets_at: candidate.resets_at,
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

        let tier = match utilization {
            None => Tier::Unknown,
            Some(value) if value >= NEAR_EXHAUSTION_UTILIZATION => Tier::NearExhaustion,
            Some(_) => Tier::Healthy,
        };
        ranked.near_exhaustion = tier == Tier::NearExhaustion;
        if let Some(value) = utilization {
            let remaining = f64::from((1.0 - value).clamp(0.0, 1.0));
            let reset_remaining = reset_remaining_fraction(
                candidate.resets_at,
                window_duration_from_label(candidate.window_label.as_deref()),
                now,
            );
            let boost = match reset_remaining {
                Some(reset_remaining) if remaining > reset_remaining => {
                    (remaining - reset_remaining) * (1.0 - reset_remaining) * BURN_DOWN_WEIGHT
                }
                _ => 0.0,
            };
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
