//! Pure helpers for the Vibe CLI runtime adapter.
//!
//! This module owns only the immutable launch contract, the generated config
//! document, and the two bounded parsers the supervisor needs: the export
//! `usage` block and the final assistant message from the NDJSON stream. It
//! deliberately contains no process spawning, no environment access, and no
//! runtime selection; those live with the adapter that owns the enum.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// Maximum accepted size of the export root document (4 MiB).
const MAX_USAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted size of the NDJSON stream (8 MiB).
const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted number of NDJSON lines.
const MAX_STREAM_LINES: usize = 100_000;
/// Maximum accepted size of the joined final assistant text (256 KiB).
const MAX_FINAL_TEXT_BYTES: usize = 256 * 1024;
/// Maximum accepted length of a provider model id.
const MAX_MODEL_ID_LEN: usize = 256;
/// Maximum accepted length of the export `outcome` string.
const MAX_OUTCOME_BYTES: usize = 64;
/// Maximum accepted size of Vibe's local `model_catalog_cache.json` (4 MiB).
const MAX_MODEL_CATALOG_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted number of models in a single Vibe catalog snapshot.
const MAX_MODEL_CATALOG_MODELS: usize = 512;

/// One model entry scanned from Vibe's local `model_catalog_cache.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VibeCatalogModel {
    pub id: String,
    pub publisher: Option<String>,
    pub max_context_length: Option<u64>,
    pub supported_efforts: Vec<String>,
}

/// Immutable snapshot of one bounded Vibe model catalog cache observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VibeAdvertisedCatalogObservation {
    models: Vec<VibeCatalogModel>,
    stored_at_timestamp: Option<i64>,
    source_sha256: String,
    observed_at_unix_millis: u64,
}

impl VibeAdvertisedCatalogObservation {
    pub fn models(&self) -> &[VibeCatalogModel] {
        &self.models
    }

    #[cfg(test)]
    pub fn slugs(&self) -> impl Iterator<Item = &str> {
        self.models.iter().map(|model| model.id.as_str())
    }

    pub const fn stored_at_timestamp(&self) -> Option<i64> {
        self.stored_at_timestamp
    }

    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }

    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }
}

fn is_known_reasoning_effort(value: &str) -> bool {
    matches!(
        value,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
    )
}

/// Parse Vibe's bounded `model_catalog_cache.json` payload without exposing
/// opaque account cache keys or auth metadata.
pub fn parse_vibe_model_catalog_cache(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> Result<VibeAdvertisedCatalogObservation> {
    if observed_at_unix_millis == 0 {
        bail!("Vibe model catalog observation requires a non-zero timestamp");
    }
    if bytes.is_empty() {
        bail!("Vibe model catalog cache is empty");
    }
    if bytes.len() > MAX_MODEL_CATALOG_BYTES {
        bail!(
            "Vibe model catalog cache exceeds {MAX_MODEL_CATALOG_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    let root: serde_json::Value =
        serde_json::from_slice(bytes).context("parse Vibe model_catalog_cache.json")?;
    let map = root
        .as_object()
        .context("Vibe model_catalog_cache.json root must be a JSON object")?;

    // Select the newest cached account catalog deterministically without
    // surfacing any opaque OIDC/account key string in errors or outputs.
    let mut selected_entry: Option<(Option<i64>, &str, &Vec<serde_json::Value>)> = None;
    for (key, value) in map {
        let Some(entry) = value.as_object() else {
            continue;
        };
        let Some(raw_models) = entry
            .get("payload")
            .and_then(serde_json::Value::as_object)
            .and_then(|payload| payload.get("models"))
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };
        let stored_at = entry
            .get("stored_at_timestamp")
            .and_then(serde_json::Value::as_i64);
        let replace = match &selected_entry {
            None => true,
            Some((best_ts, best_key, _)) => {
                (stored_at.unwrap_or(i64::MIN), key.as_str())
                    > (best_ts.unwrap_or(i64::MIN), *best_key)
            }
        };
        if replace {
            selected_entry = Some((stored_at, key.as_str(), raw_models));
        }
    }

    let Some((stored_at_timestamp, _, raw_models)) = selected_entry else {
        bail!("Vibe model_catalog_cache.json contains no payload.models array");
    };
    if raw_models.is_empty() {
        bail!("Vibe model_catalog_cache.json payload.models is empty");
    }
    if raw_models.len() > MAX_MODEL_CATALOG_MODELS {
        bail!(
            "Vibe model_catalog_cache.json exceeds {MAX_MODEL_CATALOG_MODELS} models: {}",
            raw_models.len()
        );
    }

    let mut seen_ids = std::collections::BTreeSet::new();
    let mut models = Vec::with_capacity(raw_models.len());
    for raw_model in raw_models {
        let object = raw_model
            .as_object()
            .context("Vibe model catalog entry must be a JSON object")?;
        let raw_id = object
            .get("id")
            .and_then(serde_json::Value::as_str)
            .context("Vibe model catalog entry is missing string id")?;
        let id = validate_model(Some(raw_id))?.to_string();
        if !seen_ids.insert(id.clone()) {
            bail!("Vibe model catalog cache repeats model id '{id}'");
        }
        let publisher = object
            .get("publisher")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty() && value.len() <= 64)
            .map(str::to_string);
        let max_context_length = object
            .get("max_context_length")
            .and_then(serde_json::Value::as_u64);
        let mut supported_efforts = Vec::new();
        if let Some(raw_efforts) = object
            .get("parameters")
            .and_then(serde_json::Value::as_object)
            .and_then(|params| params.get("reasoning"))
            .and_then(serde_json::Value::as_array)
        {
            for item in raw_efforts {
                if let Some(raw_effort) = item.as_str() {
                    let normalized = raw_effort.trim().to_ascii_lowercase();
                    if is_known_reasoning_effort(&normalized)
                        && !supported_efforts.contains(&normalized)
                    {
                        supported_efforts.push(normalized);
                    }
                }
            }
        }
        models.push(VibeCatalogModel {
            id,
            publisher,
            max_context_length,
            supported_efforts,
        });
    }
    models.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(VibeAdvertisedCatalogObservation {
        models,
        stored_at_timestamp,
        source_sha256: crate::artifacts::state_auth::sha256_hex(bytes),
        observed_at_unix_millis,
    })
}

/// Resolve the local Vibe home directory (`VIBE_HOME`, else `$HOME/.vibe`).
#[cfg_attr(test, allow(dead_code))]
pub fn resolve_vibe_home() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("VIBE_HOME").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(explicit));
    }
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(|home| PathBuf::from(home).join(".vibe"))
}

/// Read and parse `$VIBE_HOME/model_catalog_cache.json` via bounded no-follow I/O.
///
/// Returns `Ok(None)` when the cache file is absent; fails closed on symlinks,
/// non-regular files, oversized payloads, or malformed catalog JSON.
pub fn discover_vibe_model_catalog_from_home(
    vibe_home: &Path,
    observed_at_unix_millis: u64,
) -> Result<Option<VibeAdvertisedCatalogObservation>> {
    use std::io::Read;

    let path = vibe_home.join("model_catalog_cache.json");
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect Vibe model catalog cache {}",
                    path.display()
                )
            });
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!(
            "Vibe model catalog cache {} must be a regular non-symlink file",
            path.display()
        );
    }
    if metadata.len() as usize > MAX_MODEL_CATALOG_BYTES {
        bail!(
            "Vibe model catalog cache {} exceeds {MAX_MODEL_CATALOG_BYTES} bytes",
            path.display()
        );
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options
        .open(&path)
        .with_context(|| format!("failed to open Vibe model catalog cache {}", path.display()))?;
    let opened_meta = file.metadata().with_context(|| {
        format!(
            "failed to stat opened Vibe model catalog cache {}",
            path.display()
        )
    })?;
    if !opened_meta.is_file() {
        bail!(
            "Vibe model catalog cache {} is not a regular file",
            path.display()
        );
    }
    let mut bytes = Vec::new();
    file.take((MAX_MODEL_CATALOG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read Vibe model catalog cache {}", path.display()))?;
    parse_vibe_model_catalog_cache(&bytes, observed_at_unix_millis).map(Some)
}

/// Maximum accepted size of a live billing response or local auth/whoami file.
const MAX_LIVE_USAGE_BYTES: usize = 64 * 1024;
/// Default Vibe API base when `whoami_cache.json` does not advertise one.
#[cfg(unix)]
const DEFAULT_VIBE_API_BASE: &str = "https://api.mistral.ai";
/// Total wall-clock budget for the live billing probe.
#[cfg(unix)]
const VIBE_USAGE_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);
/// Fallback monthly window when `reset_at` is absent or unparseable.
const DEFAULT_VIBE_WINDOW_SECONDS: i64 = 30 * 86_400;
/// Vibe's OIDC token entry key inside `oidc_tokens.json` envelopes.
#[cfg(unix)]
const VIBE_OIDC_TOKENS_ENTRY: &str = "cli-oidc:v1:tokens";

/// Immutable snapshot of one live Vibe monthly subscription budget observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VibeUsageObservation {
    /// Remaining monthly budget in basis points (`0..=10_000`).
    pub remaining_basis_points: u16,
    /// RFC3339 instant at which the monthly budget resets.
    pub reset_time: Option<String>,
    /// Exact calendar-month duration ending at `reset_time` (fallback 30 days).
    pub window_seconds: i64,
    /// Whether pay-as-you-go overage is enabled for the account.
    pub payg_enabled: bool,
    pub plan_name: Option<String>,
    pub source_sha256: String,
    pub observed_at_unix_millis: u64,
}

/// Selection-facing summary of a live Vibe monthly budget at an instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VibeQuotaSummary {
    pub remaining_basis_points: u16,
    pub pressure_basis_points: u16,
    pub reset_remaining_basis_points: Option<u16>,
    pub exhausted: bool,
}

impl VibeUsageObservation {
    /// Summarize the observation at `now_unix_secs`.
    ///
    /// Returns `None` once the advertised reset instant has passed, so an
    /// expired snapshot reverts to the neutral pool instead of being trusted.
    pub fn summary_at(&self, now_unix_secs: i64) -> Option<VibeQuotaSummary> {
        let mut reset_remaining_basis_points = None;
        if let Some(reset_secs) = self
            .reset_time
            .as_deref()
            .and_then(|reset| crate::live_claim::parse_timestamp_seconds(reset).ok())
        {
            if reset_secs <= now_unix_secs {
                return None;
            }
            if self.window_seconds > 0 {
                let remaining = i128::from(reset_secs - now_unix_secs);
                let scaled = remaining * 10_000 / i128::from(self.window_seconds);
                reset_remaining_basis_points =
                    Some(u16::try_from(scaled.clamp(0, 10_000)).unwrap_or(10_000));
            }
        }
        if self.remaining_basis_points == 0 && !self.payg_enabled {
            return Some(VibeQuotaSummary {
                remaining_basis_points: 0,
                pressure_basis_points: 10_000,
                reset_remaining_basis_points,
                exhausted: true,
            });
        }
        Some(VibeQuotaSummary {
            remaining_basis_points: self.remaining_basis_points,
            pressure_basis_points: 10_000_u16.saturating_sub(self.remaining_basis_points),
            reset_remaining_basis_points,
            exhausted: false,
        })
    }
}

fn parse_bounded_json_object(
    bytes: &[u8],
    label: &str,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    if bytes.is_empty() {
        bail!("{label} is empty");
    }
    if bytes.len() > MAX_LIVE_USAGE_BYTES {
        bail!(
            "{label} exceeds {MAX_LIVE_USAGE_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        bail!("{label} must be a JSON object");
    }
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(serde_json::Value::Object(map)) => Ok(map),
        Ok(_) => bail!("{label} must be a JSON object"),
        Err(_) => bail!("{label} is not valid JSON"),
    }
}

fn finite_number(value: Option<&serde_json::Value>, label: &str) -> Result<f64> {
    let number = value
        .and_then(serde_json::Value::as_f64)
        .with_context(|| format!("{label} is missing or not a number"))?;
    if !number.is_finite() {
        bail!("{label} must be finite");
    }
    Ok(number)
}

fn gregorian_month_days(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 30,
    }
}

/// Exact length in seconds of the calendar month preceding `reset_at`'s month.
fn previous_calendar_month_seconds(reset_at: &str) -> Option<i64> {
    crate::live_claim::parse_timestamp_seconds(reset_at).ok()?;
    let bytes = reset_at.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let year: i64 = reset_at.get(0..4)?.parse().ok()?;
    let month: i64 = reset_at.get(5..7)?.parse().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let (prev_year, prev_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    Some(gregorian_month_days(prev_year, prev_month) * 86_400)
}

/// Parse Vibe's `/v1/billing/budget` (and optional `/v1/billing/subscription`)
/// responses into a bounded monthly-budget observation.
///
/// Returns `Ok(None)` when the account has no monthly Vibe budget.
pub fn parse_vibe_billing_budget_response(
    budget_bytes: &[u8],
    subscription_bytes: Option<&[u8]>,
    observed_at_unix_millis: u64,
) -> Result<Option<VibeUsageObservation>> {
    if observed_at_unix_millis == 0 {
        bail!("Vibe billing observation requires a non-zero timestamp");
    }
    let root = parse_bounded_json_object(budget_bytes, "Vibe billing budget response")?;
    let budget = match root.get("vibe_budget") {
        None | Some(serde_json::Value::Null) => return Ok(None),
        Some(serde_json::Value::Object(budget)) => budget,
        Some(_) => bail!("Vibe billing vibe_budget must be a JSON object"),
    };
    let initial_budget =
        finite_number(budget.get("initial_budget"), "Vibe billing initial_budget")?;
    if initial_budget <= 0.0 {
        return Ok(None);
    }
    let usage_percentage = finite_number(
        budget.get("usage_percentage"),
        "Vibe billing usage_percentage",
    )?;
    if usage_percentage < 0.0 {
        bail!("Vibe billing usage_percentage must not be negative");
    }
    let used_basis_points = (usage_percentage.clamp(0.0, 100.0) * 100.0).round() as u16;
    let remaining_basis_points = 10_000_u16.saturating_sub(used_basis_points);

    let reset_time = budget
        .get("reset_at")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .map(str::to_string);
    let window_seconds = reset_time
        .as_deref()
        .and_then(previous_calendar_month_seconds)
        .unwrap_or(DEFAULT_VIBE_WINDOW_SECONDS);

    let detail_payg = budget
        .get("payg_enabled")
        .and_then(serde_json::Value::as_bool);
    let mut plan_name = None;
    let mut subscription_payg = None;
    if let Some(subscription_bytes) = subscription_bytes {
        let subscription =
            parse_bounded_json_object(subscription_bytes, "Vibe billing subscription response")?;
        plan_name = subscription
            .get("plan_name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty() && value.len() <= 64)
            .map(str::to_string);
        subscription_payg = subscription
            .get("vibe_payg_enabled")
            .and_then(serde_json::Value::as_bool);
    }

    Ok(Some(VibeUsageObservation {
        remaining_basis_points,
        reset_time,
        window_seconds,
        payg_enabled: detail_payg.or(subscription_payg).unwrap_or(false),
        plan_name,
        source_sha256: crate::artifacts::state_auth::sha256_hex(budget_bytes),
        observed_at_unix_millis,
    }))
}

/// Read a bounded regular non-symlink file, returning `None` when absent.
/// The buffer is zeroized on drop because it may hold bearer tokens.
#[cfg(unix)]
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
    use std::io::Read;

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect {label} {}", path.display()));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        );
    }
    if usize::try_from(metadata.len()).map_or(true, |len| len > max_bytes) {
        bail!("{label} {} exceeds {max_bytes} bytes", path.display());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("failed to open {label} {}", path.display()))?;
    let opened = file
        .metadata()
        .with_context(|| format!("failed to stat opened {label} {}", path.display()))?;
    if !opened.is_file() {
        bail!("{label} {} is not a regular file", path.display());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {label} {}", path.display()))?;
    if bytes.len() > max_bytes {
        bail!("{label} {} exceeds {max_bytes} bytes", path.display());
    }
    Ok(Some(bytes))
}

/// Canonical Mistral API origins the live billing probe may contact.
const VIBE_ALLOWED_API_ORIGINS: [&str; 3] = [
    "https://api.mistral.ai",
    "https://api.eu.mistral.ai",
    "https://api.us.mistral.ai",
];

/// Validate an advertised API base against the canonical Mistral API origins.
///
/// Only the exact origins in [`VIBE_ALLOWED_API_ORIGINS`] are accepted (host
/// and scheme case-insensitive, optional trailing `/`, `/v1`, or `/v1/`), so a
/// tampered `whoami_cache.json` can never redirect the bearer token to another
/// host, port, or path. Returns the canonical origin without a trailing slash.
#[cfg_attr(not(unix), allow(dead_code))]
fn validate_vibe_api_base(raw: &str) -> Result<String> {
    const SCHEME: &str = "https://";
    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_at_checked(SCHEME.len()) {
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if scheme.eq_ignore_ascii_case(SCHEME) && matches!(path, "" | "/" | "/v1" | "/v1/") {
            if let Some(origin) = VIBE_ALLOWED_API_ORIGINS
                .iter()
                .find(|origin| origin[SCHEME.len()..].eq_ignore_ascii_case(host))
            {
                return Ok((*origin).to_string());
            }
        }
    }
    bail!("Vibe whoami api_base must be an official Mistral API origin")
}

#[cfg(unix)]
fn whoami_api_base(root: &serde_json::Value) -> Option<&str> {
    if let Some(base) = root
        .get("payload")
        .and_then(|payload| payload.get("api_base"))
        .and_then(serde_json::Value::as_str)
    {
        return Some(base);
    }
    // Account-keyed cache layout: pick the newest entry deterministically.
    root.as_object()?
        .iter()
        .filter_map(|(key, entry)| {
            let base = entry.get("payload")?.get("api_base")?.as_str()?;
            let stored_at = entry
                .get("stored_at_timestamp")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(i64::MIN);
            Some((stored_at, key.as_str(), base))
        })
        .max()
        .map(|(_, _, base)| base)
}

/// Bearer token plus optional expiry (seconds) read from `oidc_tokens.json`.
#[cfg(unix)]
struct VibeBearer {
    token: zeroize::Zeroizing<String>,
    expires_at_secs: Option<f64>,
}

#[cfg(unix)]
fn bearer_from_token_object(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Option<VibeBearer> {
    let token = object
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let expires_at_secs = object
        .get("expires_at")
        .and_then(serde_json::Value::as_f64)
        .filter(|value| value.is_finite())
        // Tolerate millisecond epochs.
        .map(|value| {
            if value > 1.0e11 {
                value / 1000.0
            } else {
                value
            }
        });
    Some(VibeBearer {
        token: zeroize::Zeroizing::new(token.to_string()),
        expires_at_secs,
    })
}

#[cfg(unix)]
fn bearer_from_candidate(value: &serde_json::Value) -> Option<VibeBearer> {
    match value {
        serde_json::Value::Object(object) => bearer_from_token_object(object),
        serde_json::Value::String(text) => {
            let text = zeroize::Zeroizing::new(text.clone());
            match serde_json::from_str::<serde_json::Value>(&text).ok()? {
                serde_json::Value::Object(object) => bearer_from_token_object(&object),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Extract the bearer token from a flat document or a Vibe envelope. Never
/// logs or returns token text in errors.
#[cfg(unix)]
fn extract_vibe_bearer(root: &serde_json::Value) -> Option<VibeBearer> {
    if let Some(bearer) = root.as_object().and_then(bearer_from_token_object) {
        return Some(bearer);
    }
    root.get(VIBE_OIDC_TOKENS_ENTRY)
        .and_then(bearer_from_candidate)
        .or_else(|| {
            root.get("entries")
                .and_then(|entries| entries.get(VIBE_OIDC_TOKENS_ENTRY))
                .and_then(bearer_from_candidate)
        })
}

#[cfg(unix)]
fn http_get_bounded(
    client: &reqwest::blocking::Client,
    url: &str,
    authorization: &reqwest::header::HeaderValue,
    deadline: std::time::Instant,
) -> Option<Vec<u8>> {
    use std::io::Read;

    let remaining = deadline.checked_duration_since(std::time::Instant::now())?;
    let response = client
        .get(url)
        .timeout(remaining)
        .header(reqwest::header::AUTHORIZATION, authorization.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let mut body = Vec::new();
    response
        .take(MAX_LIVE_USAGE_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .ok()?;
    (body.len() <= MAX_LIVE_USAGE_BYTES).then_some(body)
}

/// Fetch the budget (and, best effort, subscription) bodies on a dedicated
/// thread so blocking reqwest never runs inside a Tokio runtime. Every failure
/// is reported as `None`.
#[cfg(unix)]
fn fetch_vibe_billing(
    api_base: String,
    token: zeroize::Zeroizing<String>,
) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let deadline = std::time::Instant::now() + VIBE_USAGE_PROBE_TIMEOUT;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("vibe-usage-probe".into())
        .spawn(move || {
            let result = (|| {
                let header = zeroize::Zeroizing::new(format!("Bearer {}", token.as_str()));
                let mut authorization = reqwest::header::HeaderValue::from_str(&header).ok()?;
                authorization.set_sensitive(true);
                let client = reqwest::blocking::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .build()
                    .ok()?;
                let budget = http_get_bounded(
                    &client,
                    &format!("{api_base}/v1/billing/budget"),
                    &authorization,
                    deadline,
                )?;
                let subscription = http_get_bounded(
                    &client,
                    &format!("{api_base}/v1/billing/subscription"),
                    &authorization,
                    deadline,
                );
                Some((budget, subscription))
            })();
            let _ = tx.send(result);
        })
        .ok()?;
    rx.recv_timeout(VIBE_USAGE_PROBE_TIMEOUT + std::time::Duration::from_millis(500))
        .ok()
        .flatten()
}

/// Observe live Vibe monthly subscription usage from `vibe_home`.
///
/// Read-only with respect to `oidc_tokens.json`: the token is never refreshed,
/// rewritten, or deleted. Returns `Ok(None)` when no usable unexpired token is
/// present or when the network probe fails, times out, or is rejected.
///
/// Live observation needs the Unix-only HTTPS stack; other platforms validate
/// the timestamp and report no observation.
#[cfg(unix)]
pub fn discover_vibe_live_usage_from_home(
    vibe_home: &Path,
    observed_at_unix_millis: u64,
) -> Result<Option<VibeUsageObservation>> {
    if observed_at_unix_millis == 0 {
        bail!("Vibe live usage observation requires a non-zero timestamp");
    }
    let Some(token_bytes) = read_bounded_regular_file(
        &vibe_home.join("oidc_tokens.json"),
        MAX_LIVE_USAGE_BYTES,
        "Vibe OIDC token file",
    )?
    else {
        return Ok(None);
    };
    let Ok(token_root) = serde_json::from_slice::<serde_json::Value>(&token_bytes) else {
        return Ok(None);
    };
    drop(token_bytes);
    let Some(bearer) = extract_vibe_bearer(&token_root) else {
        return Ok(None);
    };
    drop(token_root);
    if let Some(expires_at) = bearer.expires_at_secs {
        if expires_at <= (observed_at_unix_millis / 1000) as f64 {
            return Ok(None);
        }
    }

    let api_base = match read_bounded_regular_file(
        &vibe_home.join("whoami_cache.json"),
        MAX_LIVE_USAGE_BYTES,
        "Vibe whoami cache",
    )? {
        Some(bytes) => {
            let root: serde_json::Value =
                serde_json::from_slice(&bytes).context("parse Vibe whoami_cache.json")?;
            match whoami_api_base(&root) {
                Some(raw) => validate_vibe_api_base(raw)?,
                None => DEFAULT_VIBE_API_BASE.to_string(),
            }
        }
        None => DEFAULT_VIBE_API_BASE.to_string(),
    };

    let Some((budget, subscription)) = fetch_vibe_billing(api_base, bearer.token) else {
        return Ok(None);
    };
    // A malformed optional subscription body must not discard a valid budget.
    match parse_vibe_billing_budget_response(
        &budget,
        subscription.as_deref(),
        observed_at_unix_millis,
    ) {
        Ok(observation) => Ok(observation),
        Err(_) if subscription.is_some() => {
            parse_vibe_billing_budget_response(&budget, None, observed_at_unix_millis)
        }
        Err(error) => Err(error),
    }
}

/// Non-Unix builds have no live billing probe and never observe usage.
#[cfg(not(unix))]
pub fn discover_vibe_live_usage_from_home(
    _vibe_home: &Path,
    observed_at_unix_millis: u64,
) -> Result<Option<VibeUsageObservation>> {
    if observed_at_unix_millis == 0 {
        bail!("Vibe live usage observation requires a non-zero timestamp");
    }
    Ok(None)
}

/// Tools explicitly permitted during read-only Vibe runs.
///
/// Vibe CLI `--enabled-tools` accepts `read_file`, while Vibe 3.2.4 streaming
/// `effect` and tool events emit the namespaced `file_system.read_file`
/// identifier.
pub(crate) const VIBE_READ_ONLY_TOOLS: [&str; 2] = ["read_file", "file_system.read_file"];

fn is_read_only_tool(name: &str) -> bool {
    VIBE_READ_ONLY_TOOLS.contains(&name)
}

/// Immutable read-only argv template for Vibe (`Researcher`, `Auditor`,
/// `GateClassifier`, and `ChildOrchestrator`). Passing `--enabled-tools read_file`
/// disables every other tool (`bash`, `write_file`, `edit`, and subagents) in
/// Vibe headless mode.
pub(crate) fn read_only_argument_template() -> Vec<String> {
    [
        "--workdir",
        "{cwd}",
        "--trust",
        "--model",
        "{model}",
        "--agent",
        "auto-approve",
        "--auto-approve",
        "--enabled-tools",
        "read_file",
        "--max-turns",
        "200",
        "--max-tokens",
        "10000000",
        "--time-limit",
        "3600",
        "--output",
        "streaming",
        "--output-dir",
        "{vibe_output_dir}",
        "--prompt-file",
        "{prompt}",
    ]
    .iter()
    .map(|argument| (*argument).to_string())
    .collect()
}

/// Immutable argv template for a managed Vibe turn.
///
/// Placeholders are substituted by the caller: `{cwd}`, `{model}`,
/// `{vibe_output_dir}`, and `{prompt}`. Every `--enabled-tools` flag is
/// repeated once per tool because the CLI accumulates them.
pub(crate) fn immutable_argument_template() -> Vec<String> {
    [
        "--workdir",
        "{cwd}",
        "--trust",
        "--model",
        "{model}",
        "--agent",
        "auto-approve",
        "--auto-approve",
        "--enabled-tools",
        "bash",
        "--enabled-tools",
        "read_file",
        "--enabled-tools",
        "write_file",
        "--enabled-tools",
        "edit",
        "--max-turns",
        "200",
        "--max-tokens",
        "10000000",
        "--time-limit",
        "3600",
        "--output",
        "streaming",
        "--output-dir",
        "{vibe_output_dir}",
        "--prompt-file",
        "{prompt}",
    ]
    .iter()
    .map(|argument| (*argument).to_string())
    .collect()
}

/// Restrict already authenticated native argv for an automatic journal Worker.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn journaled_worker_arguments(arguments: &mut Vec<std::ffi::OsString>) {
    let mut index = 0;
    while index + 1 < arguments.len() {
        if arguments[index] == "--enabled-tools"
            && matches!(arguments[index + 1].to_str(), Some("write_file" | "edit"))
        {
            arguments.drain(index..index + 2);
        } else {
            index += 1;
        }
    }
}

/// The maximum equals the existing --time-limit 3600 of the Vibe argv template;
/// Vibe accepts a default above 300 only when both keys are set.
#[cfg(any(target_os = "linux", test))]
pub(crate) const JOURNALED_BASH_DEFAULT_TIMEOUT_SECONDS: u32 = 1800;
#[cfg(any(target_os = "linux", test))]
pub(crate) const JOURNALED_BASH_MAX_TIMEOUT_SECONDS: u32 = 3600;

/// Encode the held per-attempt shell path as TOML data, never shell source.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn journaled_config_document(model: &str, shell: &Path) -> Result<String> {
    let shell = shell
        .to_str()
        .context("Vibe journal shell requires a UTF-8 path")?;
    let quoted = serde_json::to_string(shell)?;
    Ok(format!(
        "{}
[tools.bash]
default_timeout = {}
max_timeout_seconds = {}
shell = {quoted}
",
        config_document(model)?,
        JOURNALED_BASH_DEFAULT_TIMEOUT_SECONDS,
        JOURNALED_BASH_MAX_TIMEOUT_SECONDS,
    ))
}

/// Directory the CLI writes its export into for a given output directory.
///
/// The export is a sibling of the output directory, named after it with a
/// `.vibe-export` suffix, so the parent is preserved.
pub(crate) fn export_directory(output: &Path) -> PathBuf {
    let mut name = output.file_name().unwrap_or_default().to_os_string();
    name.push(".vibe-export");
    match output.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

/// Validate a provider model id before it is placed in argv or the config.
///
/// The id must be a non-empty, bounded, plain provider identifier: ASCII
/// alphanumerics plus `-`, `_`, `.`, and `/`. Traversal segments, wildcards,
/// and regex prefixes are rejected. Availability is not inferred here.
pub(crate) fn validate_model(model: Option<&str>) -> Result<&str> {
    let Some(model) = model else {
        bail!("vibe model id is required");
    };
    if model.is_empty() {
        bail!("vibe model id must not be empty");
    }
    if model.len() > MAX_MODEL_ID_LEN {
        bail!("vibe model id exceeds {MAX_MODEL_ID_LEN} bytes");
    }
    if !model
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/'))
    {
        bail!("vibe model id contains unsupported characters: {model:?}");
    }
    if model.split('/').any(|segment| segment == "..") || model.contains("..") {
        bail!("vibe model id must not contain path traversal: {model:?}");
    }
    if model.starts_with('.') || model.starts_with('/') || model.ends_with('/') {
        bail!("vibe model id must be a relative identifier: {model:?}");
    }
    Ok(model)
}

/// Generated Vibe config document for a single managed model, optionally
/// routing inference through an attached Lima host relay.
pub(crate) fn config_document_with_relay_api_base(
    model: &str,
    relay_api_base: Option<&str>,
) -> Result<String> {
    let model = validate_model(Some(model))?;
    let quoted = serde_json::to_string(model).context("quote vibe model id")?;
    let mut document = format!(
        "\
active_model = {quoted}
allowed_models = [{quoted}]
enable_subagents = false
enable_mcp = false
enable_connectors = false
enable_telemetry = false
enable_otel = false
enable_update_checks = false
enable_auto_update = false
enable_background_processes = false
mcp_servers = []
connectors = []

[session_logging]
generate_titles = false

[utility_models]
title = \"active\"
smart_approve = \"active\"

[[models]]
name = {quoted}
alias = {quoted}
provider = \"mistral\"
"
    );
    if let Some(api_base) = relay_api_base {
        let quoted_api_base =
            serde_json::to_string(api_base).context("quote vibe relay api_base")?;
        document.push_str(&format!(
            "\n[[providers]]\nname = \"mistral\"\napi_base = {quoted_api_base}\napi_key_env_var = \"MISTRAL_API_KEY\"\npreserve_api_base = true\n"
        ));
    }
    Ok(document)
}

#[cfg(target_os = "linux")]
fn active_host_relay_api_base() -> Result<Option<String>> {
    let Some(relay) = crate::macos_vm_cam::active_relay_for("vibe-cli") else {
        return Ok(None);
    };
    relay.verify_ready()?;
    Ok(Some(format!("http://{}/v1", relay.address)))
}

/// Apply the ephemeral Lima host relay token to a Vibe child environment,
/// disabling keyring/OIDC token stores so Vibe uses `MISTRAL_API_KEY` cleanly
/// while `VIBE_HOME` stays isolated with zero guest credentials on disk.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn apply_host_relay_token_environment(
    environment: &mut std::collections::BTreeMap<String, String>,
    token: &str,
) {
    environment.insert("MISTRAL_API_KEY".to_string(), token.to_string());
    environment.insert("VIBE_TEST_DISABLE_KEYRING".to_string(), "1".to_string());
    environment.remove("VIBE_TOKEN_STORE");
}

/// Check for an active Lima host relay for `vibe-cli` on Linux, verify its
/// readiness fail-closed, and inject its ephemeral bearer token into `environment`.
#[cfg(target_os = "linux")]
pub(crate) fn apply_host_relay_environment(
    environment: &mut std::collections::BTreeMap<String, String>,
) -> Result<bool> {
    let Some(relay) = crate::macos_vm_cam::active_relay_for("vibe-cli") else {
        return Ok(false);
    };
    relay.verify_ready()?;
    let token = std::str::from_utf8(relay.token.expose())
        .context("Lima host Vibe relay token is not valid UTF-8")?;
    apply_host_relay_token_environment(environment, token);
    Ok(true)
}

/// Generated Vibe config document for a single managed model.
///
/// The document pins one model, disables every optional subsystem that could
/// reach the network or spawn background work, and routes utility models back
/// to the active model. On Linux with an active Lima `vibe-cli` host relay,
/// verifies relay readiness fail-closed and points the `mistral` provider at
/// the host relay. It carries no credential and no cost field.
pub(crate) fn config_document(model: &str) -> Result<String> {
    #[cfg(target_os = "linux")]
    let relay_api_base = active_host_relay_api_base()?;
    #[cfg(not(target_os = "linux"))]
    let relay_api_base: Option<String> = None;
    config_document_with_relay_api_base(model, relay_api_base.as_deref())
}

/// Token counters reported by the Vibe export.
///
/// `cached_input_tokens` is a subset of `input_tokens`; it is never added to
/// the totals. Export prices do not establish actual cost, which stays unknown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VibeUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Deserialize)]
struct UsageBlock {
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: u64,
    total_tokens: u64,
}

#[derive(Deserialize)]
struct ExportRoot {
    usage: UsageBlock,
}

/// Parse the `usage` block out of the bounded export root document.
///
/// All four counters are required and must be non-negative integers. The
/// cached count must be a subset of the input count, and input plus output
/// must equal the reported total. Any `cost_usd` field is ignored: the value
/// is unknown to this adapter even when it is zero.
pub(crate) fn parse_usage(bytes: &[u8]) -> Result<VibeUsage> {
    if bytes.len() > MAX_USAGE_BYTES {
        bail!(
            "vibe export exceeds {MAX_USAGE_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    let root: ExportRoot =
        serde_json::from_slice(bytes).context("parse vibe export root document")?;
    let usage = root.usage;
    if usage.cached_input_tokens > usage.input_tokens {
        bail!(
            "vibe export cached_input_tokens {} exceeds input_tokens {}",
            usage.cached_input_tokens,
            usage.input_tokens
        );
    }
    let expected_total = usage
        .input_tokens
        .checked_add(usage.output_tokens)
        .context("vibe export token counters overflow u64")?;
    if expected_total != usage.total_tokens {
        bail!(
            "vibe export total_tokens {} does not equal input_tokens {} + output_tokens {}",
            usage.total_tokens,
            usage.input_tokens,
            usage.output_tokens
        );
    }
    Ok(VibeUsage {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cached_input_tokens: usage.cached_input_tokens,
        total_tokens: usage.total_tokens,
    })
}

#[derive(Deserialize)]
struct OutcomeRoot {
    #[serde(default)]
    outcome: Option<String>,
}

/// Parse the top-level `outcome` string out of the bounded export root document.
///
/// Returns `Some` only when the document is within [`MAX_USAGE_BYTES`], parses,
/// and the outcome is a bounded string of ASCII lowercase letters and
/// underscores. Any other shape, including a missing or non-string outcome,
/// returns `None`; the caller then keeps its conservative handling.
pub(crate) fn parse_outcome(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAX_USAGE_BYTES {
        return None;
    }
    let root: OutcomeRoot = serde_json::from_slice(bytes).ok()?;
    let outcome = root.outcome?;
    if outcome.len() > MAX_OUTCOME_BYTES
        || !outcome
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
    {
        return None;
    }
    Some(outcome)
}

/// The value that follows `flag` in the immutable argv template, if present.
fn template_argument(flag: &str) -> Option<String> {
    let template = immutable_argument_template();
    template
        .iter()
        .position(|argument| argument == flag)
        .and_then(|index| template.get(index + 1))
        .cloned()
}

/// Name the Vibe limit stop for the attempt's error.
///
/// Vibe ends a headless run on one of its own limits with process exit status
/// 3 while still writing its export; the seven outcomes below are those
/// limits. The launch numbers come from the immutable argv template instead of
/// duplicated literals. Any other outcome returns `None`.
pub(crate) fn stop_message(outcome: &str) -> Option<String> {
    if !matches!(
        outcome,
        "turn_limit"
            | "token_limit"
            | "price_limit"
            | "deadline"
            | "terminated"
            | "length"
            | "refusal"
    ) {
        return None;
    }
    let max_turns = template_argument("--max-turns")?;
    let max_tokens = template_argument("--max-tokens")?;
    let time_limit = template_argument("--time-limit")?;
    Some(format!(
        "Vibe stopped without finishing: run outcome {outcome}; MARS launches Vibe with --max-turns {max_turns}, --max-tokens {max_tokens} and --time-limit {time_limit}"
    ))
}

/// Tag shared by every stream line. Other entry types reuse `message` field names
/// with different shapes (`agent_result` carries a bare-string `outcome`), so only
/// `message` lines are decoded as [`StreamEntry`].
#[derive(Deserialize)]
struct StreamEntryTag {
    #[serde(rename = "type")]
    entry_type: String,
}

#[derive(Deserialize)]
struct StreamEntry {
    #[serde(default)]
    role: Option<String>,
    #[serde(default, rename = "generationStatus")]
    generation_status: Option<String>,
    #[serde(default)]
    content: Option<Vec<ContentBlock>>,
    #[serde(default)]
    outcome: Option<Outcome>,
}

#[derive(Deserialize)]
struct ContentBlock {
    #[serde(rename = "type")]
    block_type: String,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize)]
struct Outcome {
    #[serde(rename = "type")]
    outcome_type: String,
}

/// Extract the last completed assistant message from the NDJSON stream.
///
/// The stream must be newline-terminated so a truncated tail is rejected
/// rather than silently dropped. Every non-empty line must be a JSON object.
/// Only public `message` entries with role `assistant` and status `completed`
/// are considered; discarded outcomes, user turns, tool calls, effects, and
/// reasoning entries are ignored. Text blocks are joined with two newlines.
pub(crate) fn final_assistant_text(bytes: &[u8]) -> Result<String> {
    if bytes.len() > MAX_STREAM_BYTES {
        bail!(
            "vibe stream exceeds {MAX_STREAM_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    if bytes.is_empty() {
        bail!("vibe stream is empty");
    }
    if !bytes.ends_with(b"\n") {
        bail!("vibe stream is not newline-terminated; output may be truncated");
    }

    let mut final_text: Option<String> = None;
    let mut line_count = 0usize;
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        if line_count > MAX_STREAM_LINES {
            bail!("vibe stream exceeds {MAX_STREAM_LINES} lines");
        }
        let tag: StreamEntryTag = serde_json::from_slice(line)
            .with_context(|| format!("parse vibe stream line {}", index + 1))?;
        if tag.entry_type != "message" {
            continue;
        }
        let entry: StreamEntry = serde_json::from_slice(line)
            .with_context(|| format!("parse vibe stream line {}", index + 1))?;
        if entry.role.as_deref() != Some("assistant") {
            continue;
        }
        if entry.generation_status.as_deref() != Some("completed") {
            continue;
        }
        if entry
            .outcome
            .as_ref()
            .is_some_and(|outcome| outcome.outcome_type == "discarded")
        {
            continue;
        }
        let Some(content) = entry.content else {
            continue;
        };
        let mut blocks: Vec<&str> = Vec::new();
        for block in &content {
            if block.block_type != "text" {
                continue;
            }
            let Some(text) = block.text.as_deref() else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            blocks.push(text);
        }
        if blocks.is_empty() {
            continue;
        }
        final_text = Some(blocks.join("\n\n"));
    }

    let Some(text) = final_text else {
        bail!("vibe stream contains no completed assistant message");
    };
    if text.len() > MAX_FINAL_TEXT_BYTES {
        bail!(
            "vibe final assistant text exceeds {MAX_FINAL_TEXT_BYTES} bytes: {} bytes",
            text.len()
        );
    }
    Ok(text)
}

const ALL_TOOL_KEYS: [&str; 3] = ["name", "tool_name", "toolName"];

fn validate_tool_aliases(
    map: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
    required: bool,
    context: &str,
) -> Result<()> {
    let mut saw_name = false;
    for key in keys {
        if let Some(value) = map.get(*key) {
            let tool_name = value
                .as_str()
                .with_context(|| format!("vibe read-only {context} refused non-string {key}"))?;
            if !is_read_only_tool(tool_name) {
                bail!("vibe read-only {context} refused disallowed tool '{tool_name}'");
            }
            saw_name = true;
        }
    }
    if required && !saw_name {
        bail!("vibe read-only {context} is missing tool name");
    }
    Ok(())
}

fn validate_read_only_effect(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<&serde_json::Map<String, serde_json::Value>> {
    validate_tool_aliases(object, &ALL_TOOL_KEYS, false, "effect")?;
    if let Some(kind_value) = object.get("kind") {
        if kind_value.as_str() != Some("file_read") {
            bail!("vibe read-only stream refused disallowed or non-string effect kind");
        }
    }
    let detail = object
        .get("detail")
        .and_then(serde_json::Value::as_object)
        .context("vibe read-only effect event is missing detail object")?;
    validate_tool_aliases(detail, &ALL_TOOL_KEYS, true, "effect detail")?;
    let kind = detail
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .context("vibe read-only effect detail is missing kind")?;
    if kind != "file_read" {
        bail!("vibe read-only stream refused disallowed effect kind '{kind}'");
    }
    Ok(detail)
}

/// Verify that a Vibe NDJSON stream executed strictly within read-only custody
/// (zero `bash`, `write_file`, `edit`, or unknown/subagent tool calls) and
/// return its final completed assistant text.
pub(crate) fn verify_read_only_stream(bytes: &[u8]) -> Result<String> {
    if bytes.len() > MAX_STREAM_BYTES {
        bail!(
            "vibe stream exceeds {MAX_STREAM_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    if bytes.is_empty() {
        bail!("vibe stream is empty");
    }
    if !bytes.ends_with(b"\n") {
        bail!("vibe stream is not newline-terminated; output may be truncated");
    }
    let mut line_count = 0usize;
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        if line_count > MAX_STREAM_LINES {
            bail!("vibe stream exceeds {MAX_STREAM_LINES} lines");
        }
        let value: serde_json::Value = super::claude::parse_unique_json_slice(line)
            .with_context(|| format!("parse vibe read-only stream line {}", index + 1))?;
        let Some(object) = value.as_object() else {
            bail!(
                "vibe read-only stream line {} is not a JSON object",
                index + 1
            );
        };
        validate_tool_aliases(object, &["tool_name", "toolName"], false, "stream")?;
        let event_type = object.get("type").and_then(serde_json::Value::as_str);
        if matches!(event_type, Some("tool_call" | "tool_use" | "function_call")) {
            validate_tool_aliases(object, &ALL_TOOL_KEYS, true, "tool_call")?;
        }
        if matches!(event_type, Some("tool_result" | "tool_output")) {
            validate_tool_aliases(object, &ALL_TOOL_KEYS, false, "tool_result")?;
        }
        if event_type == Some("effect") {
            validate_read_only_effect(object)?;
        }
        if let Some(content) = object.get("content").and_then(serde_json::Value::as_array) {
            for block in content {
                let block_type = block
                    .get("type")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                if matches!(block_type, "tool_use" | "tool_call" | "function_call") {
                    let block_map = block
                        .as_object()
                        .context("vibe read-only content tool block is not an object")?;
                    validate_tool_aliases(block_map, &ALL_TOOL_KEYS, true, "content tool")?;
                }
            }
        }
    }
    final_assistant_text(bytes)
}

/// Extracts workspace-contained file paths read via Vibe's `read_file` tool
/// in a verified read-only NDJSON stream, excluding any call whose result
/// reports an error.
pub(crate) fn extract_read_only_inspected_paths(
    bytes: &[u8],
    cwd: &Path,
) -> std::collections::BTreeSet<PathBuf> {
    let mut verified_reads = std::collections::BTreeSet::new();
    let mut pending_by_id: std::collections::BTreeMap<String, PathBuf> =
        std::collections::BTreeMap::new();
    let mut verified_by_id: std::collections::BTreeMap<String, PathBuf> =
        std::collections::BTreeMap::new();
    let mut seen_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut seen_result_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut ambiguous_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return verified_reads;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(serde_json::Value::Object(object)) =
            super::claude::parse_unique_json_slice(trimmed.as_bytes())
        else {
            continue;
        };
        fn collect_unique_call_ids(
            object: &serde_json::Map<String, serde_json::Value>,
        ) -> Vec<String> {
            let mut ids = Vec::new();
            for key in ["id", "call_id", "tool_call_id"] {
                if let Some(id) = object
                    .get(key)
                    .and_then(serde_json::Value::as_str)
                    .filter(|id| !id.is_empty())
                {
                    if !ids.iter().any(|existing| existing == id) {
                        ids.push(id.to_string());
                    }
                }
            }
            ids
        }

        fn extract_unique_path(
            container: &serde_json::Map<String, serde_json::Value>,
            keys: &[&str],
        ) -> Option<String> {
            let mut found: Option<&str> = None;
            for key in keys {
                if let Some(value) = container.get(*key) {
                    let s = value.as_str()?;
                    if let Some(prev) = found {
                        if prev != s {
                            return None;
                        }
                    } else {
                        found = Some(s);
                    }
                }
            }
            found.map(str::to_string)
        }

        fn extract_unique_container_path(
            parent: &serde_json::Map<String, serde_json::Value>,
        ) -> Option<String> {
            let mut container_paths = Vec::new();
            for container_key in ["arguments", "input"] {
                if let Some(map) = parent
                    .get(container_key)
                    .and_then(serde_json::Value::as_object)
                {
                    if let Some(path) = extract_unique_path(map, &["filePath", "file_path", "path"])
                    {
                        container_paths.push(path);
                    } else if map.contains_key("filePath")
                        || map.contains_key("file_path")
                        || map.contains_key("path")
                    {
                        return None;
                    }
                }
            }
            if container_paths.is_empty() {
                None
            } else if container_paths
                .iter()
                .all(|path| path == &container_paths[0])
            {
                Some(container_paths.swap_remove(0))
            } else {
                None
            }
        }

        let event_type = object.get("type").and_then(serde_json::Value::as_str);
        if event_type == Some("tool_call") {
            let ids = collect_unique_call_ids(&object);
            if ids.is_empty() {
                continue;
            }
            if ids.len() > 1 {
                for id in ids {
                    pending_by_id.remove(&id);
                    verified_by_id.remove(&id);
                    ambiguous_ids.insert(id);
                }
                continue;
            }
            let call_id = ids[0].as_str();
            if !seen_ids.insert(call_id.to_string()) {
                pending_by_id.remove(call_id);
                verified_by_id.remove(call_id);
                ambiguous_ids.insert(call_id.to_string());
                continue;
            }
            if validate_tool_aliases(&object, &ALL_TOOL_KEYS, true, "tool_call").is_ok() {
                if let Some(path_str) = extract_unique_container_path(&object) {
                    if let Ok(normalized) =
                        super::antigravity::verify_contained_source_path(Path::new(&path_str), cwd)
                    {
                        pending_by_id.insert(call_id.to_string(), normalized);
                    }
                }
            }
        } else if matches!(event_type, Some("tool_result" | "tool_output")) {
            let is_error_ok = match object.get("is_error") {
                None => true,
                Some(value) => value.as_bool() == Some(false),
            };
            let status_ok = match object.get("status") {
                None => true,
                Some(value) => matches!(value.as_str(), Some("completed" | "succeeded" | "ok")),
            };
            let name_ok =
                validate_tool_aliases(&object, &ALL_TOOL_KEYS, false, "tool_result").is_ok();
            let ids = collect_unique_call_ids(&object);
            if ids.len() > 1 {
                for id in ids {
                    pending_by_id.remove(&id);
                    verified_by_id.remove(&id);
                    ambiguous_ids.insert(id);
                }
                continue;
            }
            if let Some(call_id) = ids.first().map(String::as_str) {
                if !seen_result_ids.insert(call_id.to_string()) {
                    pending_by_id.remove(call_id);
                    verified_by_id.remove(call_id);
                    ambiguous_ids.insert(call_id.to_string());
                    continue;
                }
                if !ambiguous_ids.contains(call_id) {
                    if let Some(path) = pending_by_id.remove(call_id) {
                        if is_error_ok && status_ok && name_ok {
                            verified_by_id.insert(call_id.to_string(), path);
                        }
                    }
                }
            }
        } else if event_type == Some("effect") {
            let status = object
                .get("state")
                .and_then(|state| state.get("status"))
                .and_then(serde_json::Value::as_str);
            if status == Some("completed") {
                if let Ok(detail) = validate_read_only_effect(&object) {
                    if let Some(path_str) = extract_unique_container_path(detail) {
                        if let Ok(normalized) = super::antigravity::verify_contained_source_path(
                            Path::new(&path_str),
                            cwd,
                        ) {
                            verified_reads.insert(normalized);
                        }
                    }
                }
            }
        }
    }
    verified_reads.extend(
        verified_by_id
            .into_iter()
            .filter(|(id, _)| !ambiguous_ids.contains(id))
            .map(|(_, path)| path),
    );
    verified_reads
}

#[cfg(test)]
mod live_usage_tests {
    use super::*;

    const REAL_BUDGET: &str = r#"{
      "vibe_budget": {
        "usage_percentage": 89.706447284,
        "initial_budget": 150.0,
        "reset_at": "2027-01-01T00:00:00Z",
        "payg_enabled": false
      }
    }"#;
    const REAL_SUBSCRIPTION: &str = r#"{"plan_name": "EDU", "vibe_payg_enabled": false}"#;
    const OBSERVED_MS: u64 = 1_798_000_000_000;

    fn budget_json(usage: &str, reset_at: &str, payg: Option<bool>) -> String {
        let payg = payg.map_or(String::new(), |value| {
            format!(r#","payg_enabled": {value}"#)
        });
        format!(
            r#"{{"vibe_budget":{{"usage_percentage":{usage},"initial_budget":150.0,"reset_at":"{reset_at}"{payg}}}}}"#
        )
    }

    fn parse_budget(json: &str) -> Result<Option<VibeUsageObservation>> {
        parse_vibe_billing_budget_response(json.as_bytes(), None, OBSERVED_MS)
    }

    fn unix_secs(value: &str) -> Result<i64> {
        crate::live_claim::parse_timestamp_seconds(value)
    }

    #[test]
    fn real_observed_payload_maps_remaining_pressure_and_reset() -> Result<()> {
        let observation = parse_vibe_billing_budget_response(
            REAL_BUDGET.as_bytes(),
            Some(REAL_SUBSCRIPTION.as_bytes()),
            OBSERVED_MS,
        )?
        .context("monthly budget expected")?;
        assert_eq!(observation.remaining_basis_points, 1_029);
        assert_eq!(observation.window_seconds, 31 * 86_400);
        assert_eq!(observation.window_seconds, 2_678_400);
        assert_eq!(
            observation.reset_time.as_deref(),
            Some("2027-01-01T00:00:00Z")
        );
        assert_eq!(observation.plan_name.as_deref(), Some("EDU"));
        assert!(!observation.payg_enabled);
        assert_eq!(
            observation.source_sha256,
            crate::artifacts::state_auth::sha256_hex(REAL_BUDGET.as_bytes())
        );

        let summary = observation
            .summary_at(unix_secs("2026-12-27T15:00:00Z")?)
            .context("summary expected")?;
        assert_eq!(summary.remaining_basis_points, 1_029);
        assert_eq!(summary.pressure_basis_points, 8_971);
        // 4d 9h = 378_000s of 2_678_400s.
        assert_eq!(summary.reset_remaining_basis_points, Some(1_411));
        assert!(!summary.exhausted);
        Ok(())
    }

    #[test]
    fn fully_used_budget_is_exhausted_unless_payg_is_enabled() -> Result<()> {
        let now = unix_secs("2026-12-27T15:00:00Z")?;
        let exhausted = parse_budget(&budget_json("100.0", "2027-01-01T00:00:00Z", Some(false)))?
            .context("budget expected")?
            .summary_at(now)
            .context("summary expected")?;
        assert!(exhausted.exhausted);
        assert_eq!(exhausted.remaining_basis_points, 0);
        assert_eq!(exhausted.pressure_basis_points, 10_000);

        let payg = parse_budget(&budget_json("100.0", "2027-01-01T00:00:00Z", Some(true)))?
            .context("budget expected")?
            .summary_at(now)
            .context("summary expected")?;
        assert!(!payg.exhausted);
        assert_eq!(payg.pressure_basis_points, 10_000);

        let subscription = parse_vibe_billing_budget_response(
            budget_json("120.0", "2027-01-01T00:00:00Z", None).as_bytes(),
            Some(br#"{"plan_name":"  ","vibe_payg_enabled":true}"#),
            OBSERVED_MS,
        )?
        .context("budget expected")?;
        assert!(subscription.payg_enabled);
        assert_eq!(subscription.plan_name, None);
        assert_eq!(subscription.remaining_basis_points, 0);
        let summary = subscription.summary_at(now).context("summary expected")?;
        assert!(!summary.exhausted);

        // Budget-level payg_enabled wins over the subscription flag.
        let detail_wins = parse_vibe_billing_budget_response(
            budget_json("10.0", "2027-01-01T00:00:00Z", Some(false)).as_bytes(),
            Some(br#"{"vibe_payg_enabled":true}"#),
            OBSERVED_MS,
        )?
        .context("budget expected")?;
        assert!(!detail_wins.payg_enabled);
        Ok(())
    }

    #[test]
    fn absent_or_zero_budget_is_not_a_monthly_subscription() -> Result<()> {
        assert_eq!(parse_budget(r#"{"vibe_budget": null}"#)?, None);
        assert_eq!(parse_budget(r#"{}"#)?, None);
        assert_eq!(
            parse_budget(
                r#"{"vibe_budget":{"usage_percentage":0.0,"initial_budget":0.0,"reset_at":"2027-01-01T00:00:00Z"}}"#
            )?,
            None
        );
        Ok(())
    }

    #[test]
    fn window_is_the_exact_previous_calendar_month() -> Result<()> {
        for (reset_at, days) in [
            ("2027-01-01T00:00:00Z", 31),
            ("2026-03-01T00:00:00Z", 28),
            ("2028-03-01T00:00:00Z", 29),
            ("2026-05-01T00:00:00Z", 30),
        ] {
            let observation =
                parse_budget(&budget_json("10.0", reset_at, None))?.context("budget expected")?;
            assert_eq!(observation.window_seconds, days * 86_400, "{reset_at}");
        }
        let fallback =
            parse_budget(r#"{"vibe_budget":{"usage_percentage":10.0,"initial_budget":1.0}}"#)?
                .context("budget expected")?;
        assert_eq!(fallback.window_seconds, 30 * 86_400);
        assert_eq!(fallback.reset_time, None);
        let unparseable =
            parse_budget(&budget_json("10.0", "soon", None))?.context("budget expected")?;
        assert_eq!(unparseable.window_seconds, 30 * 86_400);
        let summary = unparseable.summary_at(1).context("summary expected")?;
        assert_eq!(summary.reset_remaining_basis_points, None);
        Ok(())
    }

    #[test]
    fn expired_reset_reverts_to_neutral() -> Result<()> {
        let observation = parse_budget(REAL_BUDGET)?.context("budget expected")?;
        let reset = unix_secs("2027-01-01T00:00:00Z")?;
        assert_eq!(observation.summary_at(reset), None);
        assert_eq!(observation.summary_at(reset + 1), None);
        assert!(observation.summary_at(reset - 1).is_some());
        Ok(())
    }

    #[test]
    fn malformed_negative_nan_and_oversized_payloads_are_rejected() {
        assert!(parse_vibe_billing_budget_response(b"", None, OBSERVED_MS).is_err());
        assert!(parse_vibe_billing_budget_response(REAL_BUDGET.as_bytes(), None, 0).is_err());
        assert!(parse_budget("[]").is_err());
        assert!(parse_budget("not json").is_err());
        assert!(parse_budget(r#"{"vibe_budget": 7}"#).is_err());
        assert!(parse_budget(
            r#"{"vibe_budget":{"usage_percentage":-1.0,"initial_budget":150.0}}"#
        )
        .is_err());
        assert!(
            parse_budget(r#"{"vibe_budget":{"usage_percentage":NaN,"initial_budget":150.0}}"#)
                .is_err()
        );
        assert!(parse_budget(
            r#"{"vibe_budget":{"usage_percentage":1e999,"initial_budget":150.0}}"#
        )
        .is_err());
        assert!(
            parse_budget(r#"{"vibe_budget":{"usage_percentage":"9","initial_budget":150.0}}"#)
                .is_err()
        );
        assert!(parse_budget(r#"{"vibe_budget":{"initial_budget":150.0}}"#).is_err());
        assert!(parse_vibe_billing_budget_response(
            REAL_BUDGET.as_bytes(),
            Some(b"[]"),
            OBSERVED_MS
        )
        .is_err());
        let oversized = format!(
            r#"{{"vibe_budget":null,"pad":"{}"}}"#,
            "x".repeat(MAX_LIVE_USAGE_BYTES)
        );
        assert!(parse_budget(&oversized).is_err());
        let oversized_subscription = vec![b' '; MAX_LIVE_USAGE_BYTES + 1];
        assert!(parse_vibe_billing_budget_response(
            REAL_BUDGET.as_bytes(),
            Some(&oversized_subscription),
            OBSERVED_MS
        )
        .is_err());
    }

    #[test]
    fn usage_over_one_hundred_percent_is_clamped() -> Result<()> {
        let observation = parse_budget(&budget_json("240.5", "2027-01-01T00:00:00Z", None))?
            .context("budget expected")?;
        assert_eq!(observation.remaining_basis_points, 0);
        Ok(())
    }

    #[test]
    fn api_base_accepts_only_canonical_mistral_origins() -> Result<()> {
        for (raw, canonical) in [
            ("https://api.mistral.ai", "https://api.mistral.ai"),
            ("https://api.mistral.ai/", "https://api.mistral.ai"),
            ("https://api.mistral.ai/v1", "https://api.mistral.ai"),
            ("https://API.Mistral.AI/v1/", "https://api.mistral.ai"),
            ("  https://api.eu.mistral.ai  ", "https://api.eu.mistral.ai"),
            ("https://api.eu.mistral.ai/v1", "https://api.eu.mistral.ai"),
            ("https://api.us.mistral.ai/", "https://api.us.mistral.ai"),
            ("https://api.us.mistral.ai/v1/", "https://api.us.mistral.ai"),
        ] {
            assert_eq!(validate_vibe_api_base(raw)?, canonical, "{raw}");
        }
        for rejected in [
            "http://api.mistral.ai",
            "https://user:pass@api.mistral.ai",
            "https://api.mistral.ai?x=1",
            "https://api.mistral.ai#frag",
            "https://api.mistral.ai/v1?x=1",
            "https://api.mistral.ai/v1/extra",
            "https://api.mistral.ai/other",
            "api.mistral.ai",
            "https://attacker.example",
            "https://127.0.0.1:9",
            "https://api.mistral.ai:8443",
            "https://api.mistral.ai.evil.com",
            "https://evil-api.mistral.ai",
            "https://api.mistral.ai@attacker.example",
            "https://attacker.example/api.mistral.ai",
            "",
        ] {
            assert!(validate_vibe_api_base(rejected).is_err(), "{rejected}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn bearer_extraction_supports_flat_and_envelope_layouts() -> Result<()> {
        let flat = serde_json::json!({"access_token": "tok-flat", "expires_at": 4_000_000_000_i64});
        let bearer = extract_vibe_bearer(&flat).context("flat bearer")?;
        assert_eq!(bearer.token.as_str(), "tok-flat");
        assert_eq!(bearer.expires_at_secs, Some(4_000_000_000.0));

        let inner = serde_json::json!({"access_token": "tok-env", "expires_at": 1.5}).to_string();
        let top_level = serde_json::json!({ "cli-oidc:v1:tokens": inner });
        assert_eq!(
            extract_vibe_bearer(&top_level)
                .context("envelope bearer")?
                .token
                .as_str(),
            "tok-env"
        );
        let entries = serde_json::json!({"version": 1, "entries": {"cli-oidc:v1:tokens": inner}});
        assert_eq!(
            extract_vibe_bearer(&entries)
                .context("entries bearer")?
                .token
                .as_str(),
            "tok-env"
        );
        let nested = serde_json::json!({"cli-oidc:v1:tokens": {"access_token": "tok-nested"}});
        assert_eq!(
            extract_vibe_bearer(&nested)
                .context("nested bearer")?
                .expires_at_secs,
            None
        );
        assert!(extract_vibe_bearer(&serde_json::json!({"access_token": "  "})).is_none());
        Ok(())
    }

    #[test]
    fn expired_oidc_tokens_return_none_offline_without_mutation() -> Result<()> {
        let observed_ms = 2_000_000_000_000_u64;
        let flat =
            serde_json::json!({"access_token": "expired-flat", "expires_at": 1_000}).to_string();
        let inner =
            serde_json::json!({"access_token": "expired-env", "expires_at": 1_000}).to_string();
        let envelope =
            serde_json::json!({"version": 1, "entries": {"cli-oidc:v1:tokens": inner}}).to_string();
        for contents in [flat, envelope] {
            let home = tempfile::tempdir()?;
            let path = home.path().join("oidc_tokens.json");
            std::fs::write(&path, &contents)?;
            // An unroutable api_base proves no request is attempted.
            std::fs::write(
                home.path().join("whoami_cache.json"),
                r#"{"payload":{"api_base":"https://127.0.0.1:9"}}"#,
            )?;
            assert_eq!(
                discover_vibe_live_usage_from_home(home.path(), observed_ms)?,
                None
            );
            assert_eq!(std::fs::read_to_string(&path)?, contents);
        }
        Ok(())
    }

    #[test]
    fn missing_tokens_or_zero_timestamp_are_handled_without_network() -> Result<()> {
        let home = tempfile::tempdir()?;
        assert_eq!(
            discover_vibe_live_usage_from_home(home.path(), OBSERVED_MS)?,
            None
        );
        assert!(discover_vibe_live_usage_from_home(home.path(), 0).is_err());
        std::fs::write(
            home.path().join("oidc_tokens.json"),
            "{\"unrelated\": true}",
        )?;
        assert_eq!(
            discover_vibe_live_usage_from_home(home.path(), OBSERVED_MS)?,
            None
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_or_oversized_token_files_fail_closed() -> Result<()> {
        let home = tempfile::tempdir()?;
        let target = home.path().join("real.json");
        std::fs::write(&target, r#"{"access_token":"x","expires_at":1}"#)?;
        std::os::unix::fs::symlink(&target, home.path().join("oidc_tokens.json"))?;
        assert!(discover_vibe_live_usage_from_home(home.path(), OBSERVED_MS).is_err());

        let big = tempfile::tempdir()?;
        std::fs::write(
            big.path().join("oidc_tokens.json"),
            vec![b' '; MAX_LIVE_USAGE_BYTES + 1],
        )?;
        assert!(discover_vibe_live_usage_from_home(big.path(), OBSERVED_MS).is_err());
        Ok(())
    }

    #[test]
    fn host_relay_config_and_env_route_via_ephemeral_api_key_without_oidc() -> Result<()> {
        let doc = config_document_with_relay_api_base(
            "devstral-latest",
            Some("http://10.0.2.2:41002/v1"),
        )?;
        assert!(doc.contains("[[providers]]"), "{doc}");
        assert!(doc.contains("name = \"mistral\""), "{doc}");
        assert!(
            doc.contains("api_base = \"http://10.0.2.2:41002/v1\""),
            "{doc}"
        );
        assert!(
            doc.contains("api_key_env_var = \"MISTRAL_API_KEY\""),
            "{doc}"
        );
        assert!(doc.contains("preserve_api_base = true"), "{doc}");

        let mut env = std::collections::BTreeMap::from([(
            "VIBE_TOKEN_STORE".to_string(),
            "/tmp/should-be-removed".to_string(),
        )]);
        apply_host_relay_token_environment(&mut env, "ephemeral-relay-token");
        assert_eq!(
            env.get("MISTRAL_API_KEY").map(String::as_str),
            Some("ephemeral-relay-token")
        );
        assert_eq!(
            env.get("VIBE_TEST_DISABLE_KEYRING").map(String::as_str),
            Some("1")
        );
        assert!(!env.contains_key("VIBE_TOKEN_STORE"));
        Ok(())
    }
}

#[cfg(test)]
#[path = "vibe_tests.rs"]
mod tests;
