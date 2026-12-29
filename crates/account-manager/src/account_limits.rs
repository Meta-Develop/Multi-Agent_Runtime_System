//! Operator-configured per-account soft/hard usage thresholds, mandatory
//! reserve floors and actionable exhaustion warnings.
//!
//! Limits are non-secret and bound to one exact account incarnation, so a
//! replaced account never silently inherits its predecessor's configuration.
//! All thresholds are fractions of a provider window in `0.0..=1.0` and are
//! evaluated only against verified utilization: when no verified signal
//! exists the evaluation reports [`LimitState::Unverifiable`] instead of
//! guessing a number.
//!
//! * `soft_threshold` — at or above it the account is deprioritized by the
//!   automatic ranking and a warning is raised.
//! * `hard_threshold` — at or above it the account is never auto-selected.
//! * `reserve_floor` — fraction of the window that must always stay unspent;
//!   it lowers the effective hard ceiling to `1.0 - reserve_floor`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::account_authority::lock::RegistryFileLock;
use crate::account_usage::is_registered_account;
use crate::error::{Error, Result};
use crate::state_integrity::{seal_document, verify_document};
use crate::usage_redaction::{is_account_id, is_account_incarnation, is_provider_id};
use crate::{fsx, paths};

const LIMITS_INTEGRITY_DOMAIN: &str = "account-limits-v1";

/// Persisted schema version of `account-limits.json`.
pub const ACCOUNT_LIMITS_SCHEMA_VERSION: u32 = 1;

/// Upper bound on persisted limit entries.
pub const MAX_LIMIT_ENTRIES: usize = 256;

fn limits_error(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: "account-limits".to_owned(),
        reason: reason.into(),
    }
}

/// Soft/hard thresholds and reserve floor of one account (fractions of a window).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccountLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_threshold: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_threshold: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_floor: Option<f64>,
}

/// Widen an `f32` utilization through its shortest decimal form so `0.9f32`
/// compares equal to the `f64` threshold `0.9` instead of falling just below it.
pub fn widen_utilization(value: f32) -> f64 {
    value
        .to_string()
        .parse::<f64>()
        .unwrap_or_else(|_| f64::from(value))
}

/// Decimal digits kept when comparing fractions exactly; anything finer is
/// rounded up to one unit of this scale (conservative for reserve checks).
const DECIMAL_SCALE_CAP: u32 = 30;

/// Exact base-10 `(mantissa, scale)` of a fraction in `0.0..=1.0` (value is
/// `mantissa / 10^scale`), derived from the shortest round-trip decimal form
/// so no floating-point arithmetic is involved.
fn decimal_parts(value: f64) -> Option<(u128, u32)> {
    let text = format!("{value:e}");
    let (mantissa, exponent) = text.split_once('e')?;
    let exponent: i32 = exponent.parse().ok()?;
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let fraction_digits =
        i32::try_from(mantissa.split_once('.').map_or(0, |(_, f)| f.len())).ok()?;
    let digits: u128 = digits.parse().ok()?;
    let shift = exponent.checked_sub(fraction_digits)?;
    if digits == 0 {
        return Some((0, 0));
    }
    if shift >= 0 {
        let factor = 10u128.checked_pow(u32::try_from(shift).ok()?)?;
        return Some((digits.checked_mul(factor)?, 0));
    }
    let scale = shift.unsigned_abs();
    if scale > DECIMAL_SCALE_CAP {
        return Some((1, DECIMAL_SCALE_CAP));
    }
    Some((digits, scale))
}

/// Compare the exact decimal sum `a + b` against `1`.
fn sum_cmp_one(a: f64, b: f64) -> std::cmp::Ordering {
    let (Some((ma, sa)), Some((mb, sb))) = (decimal_parts(a), decimal_parts(b)) else {
        return std::cmp::Ordering::Greater;
    };
    let scale = sa.max(sb);
    let lift = |mantissa: u128, from: u32| {
        10u128
            .checked_pow(scale - from)
            .and_then(|factor| mantissa.checked_mul(factor))
    };
    let (Some(a), Some(b), Some(one)) = (lift(ma, sa), lift(mb, sb), lift(1, 0)) else {
        return std::cmp::Ordering::Greater;
    };
    a.saturating_add(b).cmp(&one)
}

/// `1 - value` computed in exact decimal and rounded once to the nearest `f64`.
fn exact_complement(value: f64) -> f64 {
    let Some((mantissa, scale)) = decimal_parts(value) else {
        return 0.0;
    };
    let Some(one) = 10u128.checked_pow(scale) else {
        return 0.0;
    };
    one.checked_sub(mantissa)
        .and_then(|rest| format!("{rest}e-{scale}").parse::<f64>().ok())
        .unwrap_or(0.0)
}

fn valid_fraction(value: f64) -> bool {
    value.is_finite() && (0.0..=1.0).contains(&value)
}

impl AccountLimits {
    /// `true` when no limit is configured.
    pub fn is_empty(&self) -> bool {
        self.soft_threshold.is_none()
            && self.hard_threshold.is_none()
            && self.reserve_floor.is_none()
    }

    /// Reject out-of-range or inconsistent configuration.
    pub fn validate(&self) -> Result<()> {
        for (value, name) in [
            (self.soft_threshold, "soft threshold"),
            (self.hard_threshold, "hard threshold"),
            (self.reserve_floor, "reserve floor"),
        ] {
            if value.is_some_and(|value| !valid_fraction(value)) {
                return Err(limits_error(format!(
                    "{name} must be a fraction between 0.0 and 1.0"
                )));
            }
        }
        if self.soft_threshold.is_some_and(|soft| soft <= 0.0)
            || self.hard_threshold.is_some_and(|hard| hard <= 0.0)
        {
            return Err(limits_error("thresholds must be greater than 0.0"));
        }
        if self.reserve_floor.is_some_and(|reserve| reserve >= 1.0) {
            return Err(limits_error("reserve floor must be below 1.0"));
        }
        if let (Some(soft), Some(hard)) = (self.soft_threshold, self.hard_threshold) {
            if soft > hard {
                return Err(limits_error(
                    "soft threshold must not exceed the hard threshold",
                ));
            }
        }
        if let (Some(soft), Some(reserve)) = (self.soft_threshold, self.reserve_floor) {
            if sum_cmp_one(soft, reserve) == std::cmp::Ordering::Greater {
                return Err(limits_error(
                    "soft threshold must not exceed the ceiling left by the reserve floor",
                ));
            }
        }
        Ok(())
    }

    /// Effective hard ceiling: the lower of the hard threshold and
    /// `1.0 - reserve_floor`; `None` when neither is configured.
    pub fn hard_ceiling(&self) -> Option<f64> {
        let reserve_ceiling = self.reserve_floor.map(exact_complement);
        match (self.hard_threshold, reserve_ceiling) {
            (Some(hard), Some(reserve)) => Some(hard.min(reserve)),
            (Some(hard), None) => Some(hard),
            (None, Some(reserve)) => Some(reserve),
            (None, None) => None,
        }
    }

    /// Whether the effective ceiling is set by the reserve floor.
    fn reserve_binds(&self) -> bool {
        match (self.hard_threshold, self.reserve_floor) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(hard), Some(reserve)) => {
                sum_cmp_one(hard, reserve) == std::cmp::Ordering::Greater
            }
        }
    }

    /// Evaluate verified utilization (`None` = no verified signal).
    pub fn evaluate(&self, utilization: Option<f32>) -> LimitState {
        if self.is_empty() {
            return LimitState::Unconfigured;
        }
        let Some(utilization) = utilization.filter(|value| value.is_finite()) else {
            return LimitState::Unverifiable;
        };
        let utilization = widen_utilization(utilization);
        let hard_reached = self.hard_threshold.is_some_and(|hard| utilization >= hard);
        let reserve_reached = self
            .reserve_floor
            .is_some_and(|reserve| sum_cmp_one(utilization, reserve) != std::cmp::Ordering::Less);
        {
            if hard_reached || reserve_reached {
                return if self.reserve_binds() {
                    LimitState::ReserveFloorReached
                } else {
                    LimitState::HardReached
                };
            }
        }
        if self.soft_threshold.is_some_and(|soft| utilization >= soft) {
            return LimitState::SoftReached;
        }
        LimitState::Within
    }
}

/// Result of checking verified utilization against configured limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitState {
    /// No limits are configured for the account.
    Unconfigured,
    /// Limits are configured but there is no verified utilization to check.
    Unverifiable,
    Within,
    SoftReached,
    HardReached,
    ReserveFloorReached,
}

/// Severity of an exhaustion warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarningLevel {
    /// A limit is configured but no verified signal can confirm it.
    Unverifiable,
    Soft,
    Hard,
    ReserveFloor,
    Exhausted,
    Throttled,
}

/// Structured, secret-free warning naming the exact account, provider,
/// window and (when known) reset time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExhaustionWarning {
    pub provider_id: String,
    pub account_id: String,
    pub level: WarningLevel,
    pub window_label: Option<String>,
    pub resets_at: Option<String>,
    pub utilization: Option<f32>,
    pub threshold: Option<f64>,
    pub message: String,
}

/// Verified inputs needed to derive a warning for one account.
#[derive(Debug, Clone, PartialEq)]
pub struct WarningInput<'a> {
    pub provider_id: &'a str,
    pub account_id: &'a str,
    pub limits: &'a AccountLimits,
    pub utilization: Option<f32>,
    pub window_label: Option<&'a str>,
    pub resets_at: Option<&'a str>,
    /// RFC 3339 end of an observed 429 cooldown.
    pub throttled_until: Option<&'a str>,
}

fn percent(value: f64) -> String {
    format!("{:.0}%", value * 100.0)
}

/// Derive every applicable warning (most severe first).
pub fn warnings_for(input: &WarningInput<'_>) -> Vec<ExhaustionWarning> {
    let window = input.window_label.unwrap_or("unlabeled window");
    let reset = input.resets_at.map_or_else(
        || "reset time unknown".to_owned(),
        |at| format!("resets {at}"),
    );
    let place = format!(
        "{} account `{}` ({window}, {reset})",
        input.provider_id, input.account_id
    );
    let make = |level, threshold: Option<f64>, message: String| ExhaustionWarning {
        provider_id: input.provider_id.to_owned(),
        account_id: input.account_id.to_owned(),
        level,
        window_label: input.window_label.map(str::to_owned),
        resets_at: input.resets_at.map(str::to_owned),
        utilization: input.utilization,
        threshold,
        message,
    };
    let mut warnings = Vec::new();
    if let Some(until) = input.throttled_until {
        warnings.push(make(
            WarningLevel::Throttled,
            None,
            format!("{place}: rate limited, retry after {until}"),
        ));
    }
    let utilization = input.utilization.filter(|value| value.is_finite());
    if utilization.is_some_and(|value| value >= 1.0) {
        warnings.push(make(
            WarningLevel::Exhausted,
            Some(1.0),
            format!("{place}: quota exhausted"),
        ));
    }
    let used = utilization.map_or_else(String::new, |value| {
        format!(" at {}", percent(f64::from(value)))
    });
    match input.limits.evaluate(input.utilization) {
        LimitState::ReserveFloorReached => warnings.push(make(
            WarningLevel::ReserveFloor,
            input.limits.hard_ceiling(),
            format!(
                "{place}: reserve floor reached{used}; the remaining {} is protected and the account is not auto-selected",
                percent(input.limits.reserve_floor.unwrap_or(0.0))
            ),
        )),
        LimitState::HardReached => warnings.push(make(
            WarningLevel::Hard,
            input.limits.hard_ceiling(),
            format!("{place}: hard threshold reached{used}; the account is not auto-selected"),
        )),
        LimitState::SoftReached => warnings.push(make(
            WarningLevel::Soft,
            input.limits.soft_threshold,
            format!("{place}: soft threshold reached{used}; the account is deprioritized"),
        )),
        LimitState::Unverifiable => warnings.push(make(
            WarningLevel::Unverifiable,
            None,
            format!(
                "{place}: limits are configured but the provider publishes no verified usage signal"
            ),
        )),
        LimitState::Unconfigured | LimitState::Within => {}
    }
    warnings
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LimitRecord {
    provider_id: String,
    account_id: String,
    account_incarnation: String,
    #[serde(flatten)]
    limits: AccountLimits,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LimitsDocument {
    schema_version: u32,
    #[serde(default)]
    limits: Vec<LimitRecord>,
    /// Keyed authentication tag over the document without this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    integrity: Option<String>,
}

type LimitKey = (String, String, String);

/// What to do with one limit field when updating a subset of limits.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum LimitUpdate {
    /// Leave the stored value untouched.
    #[default]
    Keep,
    /// Remove the stored value.
    Clear,
    /// Replace the stored value.
    Set(f64),
}

impl LimitUpdate {
    fn apply(self, current: Option<f64>) -> Option<f64> {
        match self {
            Self::Keep => current,
            Self::Clear => None,
            Self::Set(value) => Some(value),
        }
    }
}

/// A partial change to one account's limits.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LimitsPatch {
    pub soft_threshold: LimitUpdate,
    pub hard_threshold: LimitUpdate,
    pub reserve_floor: LimitUpdate,
}

impl LimitsPatch {
    /// `true` when the patch changes nothing.
    pub fn is_noop(&self) -> bool {
        *self == Self::default()
    }

    fn apply_to(self, current: AccountLimits) -> AccountLimits {
        AccountLimits {
            soft_threshold: self.soft_threshold.apply(current.soft_threshold),
            hard_threshold: self.hard_threshold.apply(current.hard_threshold),
            reserve_floor: self.reserve_floor.apply(current.reserve_floor),
        }
    }
}

/// Durable, atomic, secret-free store of per-account limits.
#[derive(Debug, Clone)]
pub struct AccountLimitsStore {
    path: PathBuf,
    /// Stored-account registry whose complete accounts are the only ones limits
    /// may be persisted for.
    registry_path: PathBuf,
    limits: BTreeMap<LimitKey, AccountLimits>,
}

impl AccountLimitsStore {
    /// Load `account-limits.json` under `data_dir`; a missing file is empty and
    /// a malformed or future-version document is rejected.
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = paths::account_limits_path(data_dir);
        let limits = read_limits(&path)?;
        Ok(Self {
            path,
            registry_path: paths::stored_accounts_path(data_dir),
            limits,
        })
    }

    /// Re-read and re-authenticate the same limits document.
    pub fn reload(&self) -> Result<Self> {
        Ok(Self {
            path: self.path.clone(),
            registry_path: self.registry_path.clone(),
            limits: read_limits(&self.path)?,
        })
    }

    /// Location of the durable limits document, for change detection.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Limits for one exact account incarnation (empty when unconfigured).
    pub fn limits_for(
        &self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
    ) -> AccountLimits {
        self.limits
            .get(&(
                provider_id.to_owned(),
                account_id.to_owned(),
                account_incarnation.to_owned(),
            ))
            .copied()
            .unwrap_or_default()
    }

    /// Persist (or, for empty limits, clear) the limits of one account.
    pub fn set(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        limits: AccountLimits,
    ) -> Result<()> {
        limits.validate()?;
        self.apply(provider_id, account_id, account_incarnation, |_| Ok(limits))
            .map(|_| ())
    }

    /// Change only the limits named by `patch`; every omitted field keeps its
    /// stored value. The read-modify-write is atomic under the file lock, and the
    /// merged result is validated (for example a reserve floor that would leave
    /// no spendable share is rejected). Returns the limits now in force.
    pub fn update(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        patch: LimitsPatch,
    ) -> Result<AccountLimits> {
        self.apply(provider_id, account_id, account_incarnation, |current| {
            let merged = patch.apply_to(current);
            merged.validate()?;
            Ok(merged)
        })
    }

    fn apply(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
        next: impl FnOnce(AccountLimits) -> Result<AccountLimits>,
    ) -> Result<AccountLimits> {
        for (ok, what) in [
            (is_provider_id(provider_id), "provider id"),
            (is_account_id(account_id), "account id"),
            (
                is_account_incarnation(account_incarnation),
                "account incarnation",
            ),
        ] {
            if !ok {
                return Err(limits_error(format!("{what} is empty or malformed")));
            }
        }
        let _lock = RegistryFileLock::acquire(&self.path)?;
        let mut latest = read_limits(&self.path)?;
        let key = (
            provider_id.to_owned(),
            account_id.to_owned(),
            account_incarnation.to_owned(),
        );
        let current = latest.get(&key).copied().unwrap_or_default();
        let limits = next(current)?;
        if limits.is_empty() {
            latest.remove(&key);
        } else {
            // The document may only name application-assigned opaque ids: the
            // account must be a complete, registered account of this exact
            // incarnation, never a caller-supplied string.
            if !is_registered_account(
                &self.registry_path,
                provider_id,
                account_id,
                account_incarnation,
            ) {
                return Err(limits_error(
                    "limits can only be configured for a registered account incarnation",
                ));
            }
            if !latest.contains_key(&key) && latest.len() >= MAX_LIMIT_ENTRIES {
                return Err(limits_error("too many configured account limits"));
            }
            latest.insert(key, limits);
        }
        write_limits(&self.path, &latest)?;
        self.limits = latest;
        Ok(limits)
    }

    /// Drop the limits of exactly one account incarnation (used on removal).
    ///
    /// Scoped to `(provider, account, incarnation)` so a concurrently
    /// re-enrolled account with the same id keeps its own limits.
    pub fn clear_account_incarnation(
        &mut self,
        provider_id: &str,
        account_id: &str,
        account_incarnation: &str,
    ) -> Result<()> {
        let _lock = RegistryFileLock::acquire(&self.path)?;
        let mut latest = read_limits(&self.path)?;
        let key = (
            provider_id.to_owned(),
            account_id.to_owned(),
            account_incarnation.to_owned(),
        );
        if latest.remove(&key).is_some() {
            write_limits(&self.path, &latest)?;
        }
        self.limits = latest;
        Ok(())
    }
}

fn read_limits(path: &Path) -> Result<BTreeMap<LimitKey, AccountLimits>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BTreeMap::new());
        }
        Err(error) => return Err(fsx::io_at(path, error)),
    };
    let mut document: LimitsDocument = serde_json::from_slice(&bytes)
        .map_err(|error| limits_error(format!("limits document is malformed: {error}")))?;
    if document.schema_version != ACCOUNT_LIMITS_SCHEMA_VERSION {
        return Err(limits_error(format!(
            "unsupported limits schema version {}",
            document.schema_version
        )));
    }
    let tag = document.integrity.take();
    verify_document(
        path,
        LIMITS_INTEGRITY_DOMAIN,
        &serde_json::to_vec(&document)?,
        tag.as_deref(),
    )?;
    let mut limits = BTreeMap::new();
    for record in document.limits {
        record.limits.validate()?;
        if !is_provider_id(&record.provider_id)
            || !is_account_id(&record.account_id)
            || !is_account_incarnation(&record.account_incarnation)
        {
            return Err(limits_error("limits document names a malformed identifier"));
        }
        let key = (
            record.provider_id,
            record.account_id,
            record.account_incarnation,
        );
        if limits.insert(key, record.limits).is_some() {
            return Err(limits_error("an account has more than one limits entry"));
        }
    }
    Ok(limits)
}

fn write_limits(path: &Path, limits: &BTreeMap<LimitKey, AccountLimits>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fsx::create_dir_all_private(parent)?;
    }
    let document = LimitsDocument {
        schema_version: ACCOUNT_LIMITS_SCHEMA_VERSION,
        limits: limits
            .iter()
            .map(|((provider, account, incarnation), limits)| LimitRecord {
                provider_id: provider.clone(),
                account_id: account.clone(),
                account_incarnation: incarnation.clone(),
                limits: *limits,
            })
            .collect(),
        integrity: None,
    };
    // `serde_json` runs with `float_roundtrip`, so every finite `f64` parses
    // back bit-identically and the signed bytes equal a later re-serialization.
    let mut document = document;
    for record in &document.limits {
        record.limits.validate()?;
    }
    document.integrity = Some(seal_document(
        path,
        LIMITS_INTEGRITY_DOMAIN,
        &serde_json::to_vec(&document)?,
    )?);
    fsx::write_atomic(path, &serde_json::to_vec_pretty(&document)?)
}

/// Add `reserved_basis_points` of same-unit active reservations to verified
/// utilization (clamped to `0.0..=1.0` upstream by the caller's evaluation).
pub fn utilization_with_reservations(
    utilization: Option<f32>,
    reserved_basis_points: f64,
) -> Option<f32> {
    let utilization = utilization.filter(|value| value.is_finite())?;
    let extra = (reserved_basis_points / 10_000.0).max(0.0);
    Some(utilization + extra as f32)
}

/// Timestamp helper kept here so callers format warning deadlines uniformly.
pub fn format_deadline(value: OffsetDateTime) -> Option<String> {
    value
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

#[cfg(test)]
mod exact_tests {
    use super::*;

    #[test]
    fn soft_019_reserve_081_is_accepted() {
        let limits = AccountLimits {
            soft_threshold: Some(0.19),
            hard_threshold: None,
            reserve_floor: Some(0.81),
        };
        assert!(limits.validate().is_ok());
        let over = AccountLimits {
            soft_threshold: Some(0.2),
            ..limits
        };
        assert!(over.validate().is_err());
    }

    #[test]
    fn reserve_085_with_utilization_015_is_limit_reached() {
        let limits = AccountLimits {
            soft_threshold: None,
            hard_threshold: None,
            reserve_floor: Some(0.85),
        };
        assert_eq!(limits.evaluate(Some(0.15)), LimitState::ReserveFloorReached);
        assert_eq!(limits.evaluate(Some(0.14)), LimitState::Within);
        assert_eq!(limits.hard_ceiling(), Some(0.15));
    }

    #[test]
    fn awkward_hard_threshold_round_trips_with_integrity() {
        let dir = std::env::temp_dir().join(format!(
            "limits-roundtrip-{}-{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        let path = dir.join("account-limits.json");
        let mut limits = BTreeMap::new();
        limits.insert(
            (
                "codex".to_owned(),
                "acct".to_owned(),
                "0123456789abcdef0123456789abcdef".to_owned(),
            ),
            AccountLimits {
                soft_threshold: None,
                hard_threshold: Some(0.20737286309121405),
                reserve_floor: None,
            },
        );
        let written = write_limits(&path, &limits).is_ok();
        let loaded = read_limits(&path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(written);
        assert!(
            loaded.is_ok(),
            "integrity verification must pass: {loaded:?}"
        );
    }
}

#[cfg(test)]
mod boundary_write_tests {
    use super::*;

    #[test]
    fn boundary_pair_writes_and_reloads_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "limits-boundary-{}-{}",
            std::process::id(),
            OffsetDateTime::now_utc().unix_timestamp_nanos()
        ));
        let path = dir.join("account-limits.json");
        let mut limits = BTreeMap::new();
        limits.insert(
            (
                "codex".to_owned(),
                "acct".to_owned(),
                "0123456789abcdef0123456789abcdef".to_owned(),
            ),
            AccountLimits {
                soft_threshold: Some(0.08891462216502363),
                hard_threshold: None,
                reserve_floor: Some(0.9110853778349763),
            },
        );
        let written = write_limits(&path, &limits);
        let loaded = read_limits(&path);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(written.is_ok(), "{written:?}");
        let loaded = loaded.expect("integrity verification must pass");
        assert_eq!(loaded.values().next(), limits.values().next());
    }
}
