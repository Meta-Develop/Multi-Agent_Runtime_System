//! Invocation-bound Claude Code managed-worker launch and raw stream custody.
//!
//! The static Claude capability row remains fail-closed.  This module proves
//! only one concrete, fresh launch and retains raw native message evidence for
//! the parent that actually held stdout. Bare API-key and managed OAuth
//! authorities remain distinct.

use super::{
    AdapterId, BlockingPreActionCallback, LaunchContext, ModelCatalogSource, OutputCaptureMode,
    RuntimeAdapterConfig, RuntimeCapabilities, SessionResume, SideEffectConfinement,
    UsageReporting, WorkspaceWritability,
};
use crate::llm::provider::Usage;
#[cfg(target_os = "linux")]
use coding_agent_manager_lib::relay::{
    CoreTranslator, RelayConfig, RelayServer, RelayTarget, RelayUpstreamAuth, WireFormat,
};
#[cfg(target_os = "linux")]
use coding_agent_manager_lib::storage::Secret;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::{
    ffi::OsStrExt,
    fs::PermissionsExt,
    net::{UnixListener, UnixStream},
};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{mpsc, Arc};
#[cfg(target_os = "linux")]
use std::thread::JoinHandle;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const CLAUDE_NATIVE_TOOLS: [&str; 6] = ["Read", "Glob", "Grep", "Edit", "Write", "Bash"];
pub(crate) const CLAUDE_READ_ONLY_TOOLS: [&str; 3] = ["Read", "Glob", "Grep"];
#[cfg(any(target_os = "linux", test))]
const CLAUDE_DEFERRED_TOOL_PLACEHOLDER_NAME: &str = "DeferredToolPlaceholder";
#[cfg(all(test, not(windows)))]
pub(crate) const CLAUDE_NATIVE_EXECUTABLE: &str =
    "/nix/store/00000000000000000000000000000000-claude-code-2.1.137/bin/.claude-wrapped";
#[cfg(all(test, windows))]
pub(crate) const CLAUDE_NATIVE_EXECUTABLE: &str =
    r"C:\mars-test\claude-code-2.1.137\bin\claude.exe";
#[cfg(test)]
pub(crate) const CLAUDE_NATIVE_SHA256: &str =
    "404ef447ddea09867ba29f6c5aecccafd3951b6fd6021f118a49295bbae90238";
const MAX_NATIVE_STREAM_BYTES: usize = 8 * 1024 * 1024;
const MAX_NATIVE_STREAM_LINES: usize = 100_000;
const MAX_NATIVE_MESSAGES: usize = 4_096;
const DUPLICATE_WIRE_KEY_ERROR: &str = "duplicate Claude native wire JSON object key";
const MAX_BROKER_HTTP_BYTES: usize = 8 * 1024 * 1024;
const MAX_BROKER_EXCHANGES: usize = 4_096;
const MAX_BROKER_SSE_EVENTS: usize = 100_000;
/// Test-only primary model fixture; production binds the selected model
/// explicitly through `ClaudeBrokerBinding::with_requested_model`.
#[cfg(test)]
pub(crate) const CLAUDE_MANAGED_PRIMARY_MODEL: &str = "claude-sonnet-4-6";
/// Test-only catalog-designated auxiliary model fixture.
#[cfg(test)]
pub(crate) const TEST_CLAUDE_AUXILIARY_MODEL: &str = "claude-test-aux";
#[cfg(any(target_os = "linux", test))]
const LOCAL_HEAD_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
#[cfg(target_os = "linux")]
const HELPER_REGISTRATION_PREFIX: &str = "MARS-CLAUDE-HELPER-V1";

const MAX_CLAUDE_MODEL_CATALOG_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLAUDE_MODEL_CATALOG_MODELS: usize = 512;
const MAX_CLAUDE_MODEL_CATALOG_FILES: usize = 64;

/// One model entry scanned from Claude Code's `cache/model-catalog/*.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeCatalogModel {
    pub id: String,
    pub section: Option<String>,
    pub max_input_tokens: Option<u64>,
    pub supported_efforts: Vec<String>,
}

/// Immutable snapshot of one bounded Claude Code model catalog cache observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaudeAdvertisedCatalogObservation {
    models: Vec<ClaudeCatalogModel>,
    fetched_at_unix_millis: Option<i64>,
    source_sha256: String,
    observed_at_unix_millis: u64,
}

impl ClaudeAdvertisedCatalogObservation {
    pub fn models(&self) -> &[ClaudeCatalogModel] {
        &self.models
    }

    #[cfg(test)]
    pub fn slugs(&self) -> impl Iterator<Item = &str> {
        self.models.iter().map(|model| model.id.as_str())
    }

    pub const fn fetched_at_unix_millis(&self) -> Option<i64> {
        self.fetched_at_unix_millis
    }

    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }

    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }
}

fn is_known_claude_reasoning_effort(value: &str) -> bool {
    matches!(
        value,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
    )
}

/// Parse one Claude Code `cache/model-catalog/*.json` payload via bounded validation.
pub fn parse_claude_model_catalog_cache(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> anyhow::Result<ClaudeAdvertisedCatalogObservation> {
    if observed_at_unix_millis == 0 {
        anyhow::bail!("Claude Code model catalog observation requires a non-zero timestamp");
    }
    if bytes.is_empty() {
        anyhow::bail!("Claude Code model catalog cache is empty");
    }
    if bytes.len() > MAX_CLAUDE_MODEL_CATALOG_BYTES {
        anyhow::bail!(
            "Claude Code model catalog cache exceeds {MAX_CLAUDE_MODEL_CATALOG_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    let root: Value = serde_json::from_slice(bytes).map_err(|error| {
        anyhow::anyhow!("failed to parse Claude Code model catalog JSON: {error}")
    })?;
    let object = root
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Claude Code model catalog root must be a JSON object"))?;
    let fetched_at_unix_millis = object.get("fetchedAt").and_then(Value::as_i64);
    let raw_models = object
        .get("catalog")
        .and_then(Value::as_object)
        .and_then(|catalog| catalog.get("config"))
        .and_then(Value::as_object)
        .and_then(|config| config.get("models"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            anyhow::anyhow!("Claude Code model catalog is missing catalog.config.models array")
        })?;
    if raw_models.is_empty() {
        anyhow::bail!("Claude Code model catalog catalog.config.models is empty");
    }
    if raw_models.len() > MAX_CLAUDE_MODEL_CATALOG_MODELS {
        anyhow::bail!(
            "Claude Code model catalog exceeds {MAX_CLAUDE_MODEL_CATALOG_MODELS} models: {}",
            raw_models.len()
        );
    }

    let mut seen_ids = BTreeSet::new();
    let mut models = Vec::with_capacity(raw_models.len());
    for raw_model in raw_models {
        let entry = raw_model.as_object().ok_or_else(|| {
            anyhow::anyhow!("Claude Code model catalog entry must be a JSON object")
        })?;
        let raw_id = entry.get("id").and_then(Value::as_str).ok_or_else(|| {
            anyhow::anyhow!("Claude Code model catalog entry is missing string id")
        })?;
        let id = validate_claude_model_id(Some(raw_id))
            .ok_or_else(|| {
                anyhow::anyhow!("Claude Code model catalog contains invalid model id '{raw_id}'")
            })?
            .to_string();
        if !seen_ids.insert(id.clone()) {
            anyhow::bail!("Claude Code model catalog repeats model id '{id}'");
        }
        let section = entry
            .get("section")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty() && value.len() <= 64)
            .map(str::to_string);
        let max_input_tokens = entry
            .get("runtime")
            .and_then(Value::as_object)
            .and_then(|runtime| runtime.get("max_input_tokens"))
            .and_then(Value::as_u64);
        let mut supported_efforts = Vec::new();
        if let Some(options) = entry
            .get("thinking")
            .and_then(Value::as_object)
            .and_then(|thinking| thinking.get("effort_options"))
            .and_then(Value::as_array)
        {
            for option in options {
                if let Some(raw_effort) = option
                    .as_object()
                    .and_then(|item| item.get("id"))
                    .and_then(Value::as_str)
                {
                    let normalized = raw_effort.trim().to_ascii_lowercase();
                    if is_known_claude_reasoning_effort(&normalized)
                        && !supported_efforts.contains(&normalized)
                    {
                        supported_efforts.push(normalized);
                    }
                }
            }
        }
        models.push(ClaudeCatalogModel {
            id,
            section,
            max_input_tokens,
            supported_efforts,
        });
    }
    models.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(ClaudeAdvertisedCatalogObservation {
        models,
        fetched_at_unix_millis,
        source_sha256: crate::artifacts::state_auth::sha256_hex(bytes),
        observed_at_unix_millis,
    })
}

/// Resolve the local Claude Code config directory (`CLAUDE_CONFIG_DIR`, else `$HOME/.claude`).
#[cfg_attr(test, allow(dead_code))]
pub fn resolve_claude_config_dir() -> Option<std::path::PathBuf> {
    if let Some(explicit) = std::env::var_os("CLAUDE_CONFIG_DIR").filter(|value| !value.is_empty())
    {
        return Some(std::path::PathBuf::from(explicit));
    }
    std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(|home| std::path::PathBuf::from(home).join(".claude"))
}

/// Scan `$CLAUDE_CONFIG_DIR/cache/model-catalog/*.json` via bounded no-follow I/O
/// and select the freshest valid catalog snapshot without surfacing cache filenames.
pub fn discover_claude_model_catalog_from_config_dir(
    config_dir: &Path,
    observed_at_unix_millis: u64,
) -> anyhow::Result<Option<ClaudeAdvertisedCatalogObservation>> {
    use std::io::Read;

    let cache_dir = config_dir.join("cache");
    let catalog_dir = cache_dir.join("model-catalog");
    for dir in [&cache_dir, &catalog_dir] {
        let metadata = match std::fs::symlink_metadata(dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "failed to inspect Claude Code model catalog directory ({})",
                    error.kind()
                ));
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            anyhow::bail!("Claude Code model catalog directory must be a non-symlink directory");
        }
    }

    let mut json_paths = Vec::new();
    for entry in std::fs::read_dir(&catalog_dir).map_err(|error| {
        anyhow::anyhow!(
            "failed to read Claude Code model catalog directory ({})",
            error.kind()
        )
    })? {
        let entry = entry.map_err(|error| {
            anyhow::anyhow!(
                "failed to enumerate Claude Code model catalog entry ({})",
                error.kind()
            )
        })?;
        let path = entry.path();
        if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
            continue;
        }
        json_paths.push(path);
        if json_paths.len() > MAX_CLAUDE_MODEL_CATALOG_FILES {
            anyhow::bail!(
                "Claude Code model catalog directory exceeds {MAX_CLAUDE_MODEL_CATALOG_FILES} JSON files"
            );
        }
    }
    json_paths.sort();

    let mut freshest: Option<ClaudeAdvertisedCatalogObservation> = None;
    for path in json_paths {
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            anyhow::anyhow!(
                "failed to inspect Claude Code model catalog cache file ({})",
                error.kind()
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            anyhow::bail!(
                "Claude Code model catalog cache entry must be a regular non-symlink file"
            );
        }
        if metadata.len() as usize > MAX_CLAUDE_MODEL_CATALOG_BYTES {
            anyhow::bail!(
                "Claude Code model catalog cache file exceeds {MAX_CLAUDE_MODEL_CATALOG_BYTES} bytes"
            );
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        }
        let file = options.open(&path).map_err(|error| {
            anyhow::anyhow!(
                "failed to open Claude Code model catalog cache file ({})",
                error.kind()
            )
        })?;
        if !file
            .metadata()
            .map_err(|error| {
                anyhow::anyhow!(
                    "failed to stat opened Claude Code model catalog cache file ({})",
                    error.kind()
                )
            })?
            .is_file()
        {
            anyhow::bail!("Claude Code model catalog cache entry is not a regular file");
        }
        let mut bytes = Vec::new();
        file.take((MAX_CLAUDE_MODEL_CATALOG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                anyhow::anyhow!(
                    "failed to read Claude Code model catalog cache file ({})",
                    error.kind()
                )
            })?;
        let candidate = parse_claude_model_catalog_cache(&bytes, observed_at_unix_millis)?;
        let replace = match &freshest {
            None => true,
            Some(best) => {
                (
                    candidate.fetched_at_unix_millis.unwrap_or(i64::MIN),
                    candidate.source_sha256.as_str(),
                ) > (
                    best.fetched_at_unix_millis.unwrap_or(i64::MIN),
                    best.source_sha256.as_str(),
                )
            }
        };
        if replace {
            freshest = Some(candidate);
        }
    }
    Ok(freshest)
}

const MAX_CLAUDE_USAGE_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const MAX_CLAUDE_CREDENTIALS_BYTES: usize = 64 * 1024;
const CLAUDE_USAGE_CRITICAL_REMAINING_BP: u16 = 1_000;
#[cfg(all(unix, not(test)))]
const CLAUDE_OAUTH_USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";
#[cfg(all(unix, not(test)))]
const CLAUDE_USAGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// One Claude Code subscription usage window (`five_hour` or `seven_day`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaudeUsageWindow {
    pub id: String,
    pub window_seconds: i64,
    pub remaining_basis_points: u16,
    pub reset_time: Option<String>,
}

/// Immutable snapshot of one successful `GET /api/oauth/usage` observation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaudeUsageObservation {
    pub windows: Vec<ClaudeUsageWindow>,
    pub extra_usage_enabled: bool,
    pub source_sha256: String,
    pub observed_at_unix_millis: u64,
}

/// Summarized active subscription quota state at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ClaudeQuotaSummary {
    pub remaining_basis_points: u16,
    pub pressure_basis_points: u16,
    pub reset_remaining_basis_points: Option<u16>,
    pub exhausted: bool,
}

fn parse_claude_usage_window(
    root: &Value,
    id: &str,
    window_seconds: i64,
) -> anyhow::Result<Option<ClaudeUsageWindow>> {
    let Some(raw) = root.get(id).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let object = raw
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("Claude Code usage window {id} must be a JSON object"))?;
    let utilization = object
        .get("utilization_precise")
        .and_then(Value::as_f64)
        .or_else(|| object.get("utilization").and_then(Value::as_f64))
        .ok_or_else(|| {
            anyhow::anyhow!("Claude Code usage window {id} has no numeric utilization")
        })?;
    if !utilization.is_finite() || utilization < 0.0 {
        anyhow::bail!("Claude Code usage window {id} utilization is out of range");
    }
    // An overspent window (> 100%) is exhausted, not malformed.
    let used_bp = (utilization.min(100.0) * 100.0).round() as u16;
    let reset_time = object
        .get("resets_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Ok(Some(ClaudeUsageWindow {
        id: id.to_owned(),
        window_seconds,
        remaining_basis_points: 10_000_u16.saturating_sub(used_bp),
        reset_time,
    }))
}

/// Parse one Claude Code `GET /api/oauth/usage` response body via bounded validation.
pub fn parse_claude_oauth_usage_response(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> anyhow::Result<ClaudeUsageObservation> {
    if observed_at_unix_millis == 0 {
        anyhow::bail!("Claude Code usage observation requires a non-zero timestamp");
    }
    if bytes.is_empty() {
        anyhow::bail!("Claude Code usage response is empty");
    }
    if bytes.len() > MAX_CLAUDE_USAGE_BYTES {
        anyhow::bail!("Claude Code usage response exceeds {MAX_CLAUDE_USAGE_BYTES} bytes");
    }
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        anyhow::bail!("Claude Code usage response must be a JSON object");
    }
    let root: Value = serde_json::from_slice(bytes)
        .map_err(|error| anyhow::anyhow!("failed to parse Claude Code usage JSON: {error}"))?;
    let mut windows = Vec::new();
    for (id, window_seconds) in [("five_hour", 18_000_i64), ("seven_day", 604_800_i64)] {
        if let Some(window) = parse_claude_usage_window(&root, id, window_seconds)? {
            windows.push(window);
        }
    }
    if windows.is_empty() {
        anyhow::bail!("Claude Code usage response contains no subscription windows");
    }
    let extra_usage_enabled = root
        .get("extra_usage")
        .and_then(|value| value.get("is_enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(ClaudeUsageObservation {
        windows,
        extra_usage_enabled,
        source_sha256: crate::artifacts::state_auth::sha256_hex(bytes),
        observed_at_unix_millis,
    })
}

impl ClaudeUsageObservation {
    /// Summarize the active subscription quota at `now_unix_secs`.
    pub fn summary_at(&self, now_unix_secs: i64) -> Option<ClaudeQuotaSummary> {
        use std::cmp::Reverse;

        struct Active<'a> {
            id: &'a str,
            window_seconds: i64,
            remaining_bp: u16,
            reset_secs: Option<i64>,
            reset_bp: Option<u16>,
        }

        let mut active = Vec::new();
        let mut max_expired_window_secs: Option<i64> = None;
        for window in &self.windows {
            let reset_secs = window
                .reset_time
                .as_deref()
                .and_then(super::antigravity::parse_rfc3339_unix_seconds);
            if reset_secs.is_some_and(|reset| reset <= now_unix_secs) {
                max_expired_window_secs = Some(
                    max_expired_window_secs
                        .map_or(window.window_seconds, |cur| cur.max(window.window_seconds)),
                );
                continue;
            }
            let reset_bp = reset_secs.and_then(|reset| {
                if window.window_seconds <= 0 {
                    return None;
                }
                let remaining = reset.saturating_sub(now_unix_secs).max(0);
                let ratio = (remaining as f64 / window.window_seconds as f64) * 10_000.0;
                ratio
                    .is_finite()
                    .then_some(ratio.round().clamp(0.0, 10_000.0) as u16)
            });
            active.push(Active {
                id: window.id.as_str(),
                window_seconds: window.window_seconds,
                remaining_bp: window.remaining_basis_points.min(10_000),
                reset_secs,
                reset_bp,
            });
        }
        if active.is_empty() {
            return None;
        }

        if !self.extra_usage_enabled {
            if let Some(latest_exhausted) = active
                .iter()
                .filter(|window| window.remaining_bp == 0)
                .max_by_key(|window| (window.reset_secs.unwrap_or(i64::MAX), window.id))
            {
                return Some(ClaudeQuotaSummary {
                    remaining_basis_points: 0,
                    pressure_basis_points: 10_000,
                    reset_remaining_basis_points: latest_exhausted.reset_bp,
                    exhausted: true,
                });
            }
        }

        let longest = active.iter().max_by_key(|window| {
            (
                window.window_seconds,
                window.reset_bp.unwrap_or(u16::MAX),
                window.id,
            )
        })?;
        let tightest = active.iter().min_by_key(|window| {
            (
                window.remaining_bp,
                Reverse(window.reset_bp.unwrap_or(u16::MAX)),
                Reverse(window.window_seconds),
                window.id,
            )
        })?;
        let longer_window_expired =
            max_expired_window_secs.is_some_and(|expired| expired > longest.window_seconds);
        let reset_bp = if longer_window_expired {
            // The renewed pace of an expired longer window is unknown; never let
            // the shorter window trigger burn-down against a freshly renewed week.
            None
        } else if tightest.remaining_bp < CLAUDE_USAGE_CRITICAL_REMAINING_BP {
            tightest
                .reset_bp
                .zip(longest.reset_bp)
                .map(|(tight, long)| tight.max(long))
        } else {
            longest.reset_bp
        };
        Some(ClaudeQuotaSummary {
            remaining_basis_points: tightest.remaining_bp,
            pressure_basis_points: 10_000_u16.saturating_sub(tightest.remaining_bp),
            reset_remaining_basis_points: reset_bp,
            exhausted: false,
        })
    }
}

/// Extract a non-expired OAuth access token from `.credentials.json` bytes.
/// Returns `None` on any parse problem or when `expiresAt` has already passed.
#[cfg(unix)]
fn claude_oauth_access_token_from_credentials(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> Option<zeroize::Zeroizing<String>> {
    #[derive(Deserialize)]
    struct Credentials {
        #[serde(rename = "claudeAiOauth")]
        oauth: Option<OAuth>,
    }
    #[derive(Deserialize)]
    struct OAuth {
        #[serde(rename = "accessToken")]
        access_token: Option<String>,
        #[serde(rename = "expiresAt")]
        expires_at: Option<Number>,
    }
    let credentials: Credentials = serde_json::from_slice(bytes).ok()?;
    let oauth = credentials.oauth?;
    let token = zeroize::Zeroizing::new(oauth.access_token?);
    if let Some(expires_at) = oauth.expires_at.and_then(|number| {
        number
            .as_u64()
            .or_else(|| number.as_f64().map(|f| f as u64))
    }) {
        if expires_at <= observed_at_unix_millis {
            return None;
        }
    }
    let trimmed = token.trim();
    if trimmed.is_empty()
        || trimmed.len() != token.len()
        || token.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    Some(token)
}

#[cfg(unix)]
fn read_claude_oauth_access_token(
    config_dir: &Path,
    observed_at_unix_millis: u64,
) -> Option<zeroize::Zeroizing<String>> {
    use std::io::Read;

    let path = config_dir.join(".credentials.json");
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() as usize > MAX_CLAUDE_CREDENTIALS_BYTES
    {
        return None;
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(&path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take((MAX_CLAUDE_CREDENTIALS_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_CLAUDE_CREDENTIALS_BYTES {
        return None;
    }
    claude_oauth_access_token_from_credentials(&bytes, observed_at_unix_millis)
}

/// Offline builds of the test harness never touch the network.
#[cfg(all(unix, test))]
fn fetch_claude_oauth_usage(_token: zeroize::Zeroizing<String>) -> Option<Vec<u8>> {
    None
}

#[cfg(all(unix, not(test)))]
fn fetch_claude_oauth_usage(token: zeroize::Zeroizing<String>) -> Option<Vec<u8>> {
    use std::io::Read;

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("claude-usage-probe".into())
        .spawn(move || {
            let result = (|| -> Option<Vec<u8>> {
                let client = reqwest::blocking::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .timeout(CLAUDE_USAGE_TIMEOUT)
                    .build()
                    .ok()?;
                let authorization = zeroize::Zeroizing::new(format!("Bearer {}", &*token));
                let mut header =
                    reqwest::header::HeaderValue::from_str(authorization.as_str()).ok()?;
                header.set_sensitive(true);
                let response = client
                    .get(CLAUDE_OAUTH_USAGE_URL)
                    .header(reqwest::header::AUTHORIZATION, header)
                    .header("anthropic-beta", "oauth-2025-04-20")
                    .header(reqwest::header::ACCEPT, "application/json")
                    .send()
                    .ok()?;
                if response.status() != reqwest::StatusCode::OK {
                    return None;
                }
                let mut body = Vec::new();
                response
                    .take((MAX_CLAUDE_USAGE_BYTES + 1) as u64)
                    .read_to_end(&mut body)
                    .ok()?;
                (body.len() <= MAX_CLAUDE_USAGE_BYTES).then_some(body)
            })();
            let _ = tx.send(result);
        })
        .ok()?;
    rx.recv_timeout(CLAUDE_USAGE_TIMEOUT + std::time::Duration::from_secs(1))
        .ok()
        .flatten()
}

/// Observe live Claude Code subscription usage using the local OAuth credentials.
/// Every failure (missing/expired credentials, network, HTTP, parse) is fail-safe `Ok(None)`.
#[cfg(unix)]
pub fn discover_claude_live_usage_from_config_dir(
    config_dir: &Path,
    observed_at_unix_millis: u64,
) -> anyhow::Result<Option<ClaudeUsageObservation>> {
    let Some(token) = read_claude_oauth_access_token(config_dir, observed_at_unix_millis) else {
        return Ok(None);
    };
    let Some(body) = fetch_claude_oauth_usage(token) else {
        return Ok(None);
    };
    Ok(parse_claude_oauth_usage_response(&body, observed_at_unix_millis).ok())
}

/// Non-Unix builds have no live usage probe and never observe usage.
#[cfg(not(unix))]
pub fn discover_claude_live_usage_from_config_dir(
    _config_dir: &Path,
    observed_at_unix_millis: u64,
) -> anyhow::Result<Option<ClaudeUsageObservation>> {
    if observed_at_unix_millis == 0 {
        anyhow::bail!("Claude Code usage observation requires a non-zero timestamp");
    }
    Ok(None)
}

/// Validates that a Claude model identifier is syntactically safe for argv
/// and broker binding without hardcoding a single model slug. Rejects
/// surrounding whitespace so argv and broker model identity match byte-for-byte.
pub(crate) fn validate_claude_model_id(model: Option<&str>) -> Option<&str> {
    let model = model?;
    if model.is_empty() || model.len() > 128 {
        return None;
    }
    let bytes = model.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'))
    {
        return None;
    }
    Some(model)
}

/// Resolves the configured Claude Code executable to a canonical absolute path
/// when installed on the host (via `MARS_CLAUDE_BIN` or `PATH`), returning a
/// `NotFound` error when no candidate exists in `PATH`.
pub(crate) fn resolve_configured_claude_executable(
    program_override: Option<&std::ffi::OsStr>,
) -> anyhow::Result<std::path::PathBuf> {
    let path_var = std::env::var_os("PATH");
    resolve_configured_claude_executable_with_path(program_override, path_var.as_deref())
}

fn resolve_configured_claude_executable_with_path(
    program_override: Option<&std::ffi::OsStr>,
    path_var: Option<&std::ffi::OsStr>,
) -> anyhow::Result<std::path::PathBuf> {
    if let Some(override_path) = program_override.filter(|value| !value.is_empty()) {
        let path = std::path::PathBuf::from(override_path);
        if path.is_absolute() {
            return Ok(std::fs::canonicalize(&path).unwrap_or(path));
        }
        if path.components().count() != 1 {
            anyhow::bail!(
                "MARS_CLAUDE_BIN must be an absolute path or bare binary name; relative path '{}' is refused",
                path.display()
            );
        }
        if let Some(path_var) = path_var {
            for dir in std::env::split_paths(path_var) {
                if !dir.is_absolute() {
                    continue;
                }
                let candidate = dir.join(&path);
                if let Ok(canonical) = std::fs::canonicalize(&candidate) {
                    if crate::external_agent::validate_external_program_identity(&canonical, false)
                        .is_ok()
                    {
                        return Ok(canonical);
                    }
                }
            }
        }
        anyhow::bail!(
            "MARS_CLAUDE_BIN '{}' was not found on any absolute PATH entry",
            path.display()
        );
    }
    #[cfg(windows)]
    const CLAUDE_PATH_CANDIDATES: &[&str] = &["claude.exe", "claude.cmd", "claude.bat", "claude"];
    #[cfg(not(windows))]
    const CLAUDE_PATH_CANDIDATES: &[&str] = &["claude"];

    let mut first_rejected = None;
    if let Some(path_var) = path_var {
        for dir in std::env::split_paths(path_var) {
            if !dir.is_absolute() {
                continue;
            }
            for binary_name in CLAUDE_PATH_CANDIDATES {
                let candidate = dir.join(binary_name);
                if let Ok(canonical) = std::fs::canonicalize(&candidate) {
                    if crate::external_agent::validate_external_program_identity(&canonical, false)
                        .is_ok()
                    {
                        return Ok(canonical);
                    }
                    if first_rejected.is_none() {
                        first_rejected = Some(canonical);
                    }
                }
            }
        }
    }
    if let Some(rejected) = first_rejected {
        return Ok(rejected);
    }
    Err(anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!(
            "executable '{}' not found in PATH",
            AdapterId::ClaudeCode.default_binary()
        ),
    )))
}

/// Validates portable Claude Code executable identity: canonical absolute path
/// without traversal components and a well-formed lowercase SHA-256 hex digest.
/// Exact byte identity is bound per-launch in `WritableRuntimeSelectionEvidence`
/// and re-verified before confinement release rather than pinning one Nix path.
pub(crate) fn admitted_native_executable(path: &Path, sha256: &str) -> bool {
    let valid_sha256 = sha256.len() == 64
        && sha256
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    let valid_path = path.is_absolute()
        && path.file_name().is_some()
        && !path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir));
    valid_path && valid_sha256
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaudeAuthMode {
    BareApiKey,
    ManagedOAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClaudeManagedLaunchContract {
    auth_mode: ClaudeAuthMode,
}

impl ClaudeManagedLaunchContract {
    pub(crate) const fn auth_mode(self) -> ClaudeAuthMode {
        self.auth_mode
    }

    pub(crate) const fn capabilities(self) -> RuntimeCapabilities {
        RuntimeCapabilities::CLAUDE_CODE_MANAGED
    }
}

pub(crate) fn immutable_argument_template() -> Vec<String> {
    vec![
        "-p".into(),
        "--output-format".into(),
        "stream-json".into(),
        "--verbose".into(),
        "--include-partial-messages".into(),
        "--bare".into(),
        "--setting-sources=".into(),
        "--strict-mcp-config".into(),
        "--disable-slash-commands".into(),
        "--tools".into(),
        CLAUDE_NATIVE_TOOLS.join(","),
        "--allowedTools".into(),
        CLAUDE_NATIVE_TOOLS.join(","),
        "--model".into(),
        "{model}".into(),
        "--effort".into(),
        "{effort}".into(),
    ]
}

/// Immutable read-only Claude Code argument template for Researcher, Auditor,
/// GateClassifier, and read-only ChildOrchestrator (`SupervisorCapturedEnvelope`).
/// Preventively removes `Edit`, `Write`, `Bash`, `WebFetch`, and `Agent`/subagent
/// tools at the CLI level (`--tools Read,Glob,Grep --allowedTools Read,Glob,Grep`).
pub(crate) fn read_only_argument_template() -> Vec<String> {
    vec![
        "-p".into(),
        "--output-format".into(),
        "stream-json".into(),
        "--verbose".into(),
        "--include-partial-messages".into(),
        "--bare".into(),
        "--setting-sources=".into(),
        "--strict-mcp-config".into(),
        "--disable-slash-commands".into(),
        "--tools".into(),
        CLAUDE_READ_ONLY_TOOLS.join(","),
        "--allowedTools".into(),
        CLAUDE_READ_ONLY_TOOLS.join(","),
        "--model".into(),
        "{model}".into(),
        "--effort".into(),
        "{effort}".into(),
    ]
}

/// Prove one exact read-only Claude Code launch contract (preventively
/// disabling write, shell, and native-delegation tools via `--tools Read,Glob,Grep`).
pub(crate) fn prove_read_only_launch(
    config: &RuntimeAdapterConfig,
    context: &LaunchContext<'_>,
) -> Option<RuntimeCapabilities> {
    if !context.cwd.is_absolute()
        || validate_claude_model_id(context.model).is_none()
        || !matches!(
            context.effort,
            Some("low" | "medium" | "high" | "xhigh" | "max")
        )
        || !config.env_passthrough.is_empty()
        || config.working_dir_flag.is_some()
        || config.output_capture != OutputCaptureMode::Stdout
        || !config.feed_prompt_on_stdin
        || config.argument_template != read_only_argument_template()
    {
        return None;
    }
    Some(RuntimeCapabilities {
        blocking_pre_action_callback: BlockingPreActionCallback::None,
        writable_workspace: WorkspaceWritability::Unsupported,
        side_effect_confinement: SideEffectConfinement::Verified,
        model_catalog: ModelCatalogSource::OperatorDeclared,
        usage_reporting: UsageReporting::PerTurn,
        session_resume: SessionResume::Unsupported,
    })
}

pub(crate) fn prove_managed_launch(
    config: &RuntimeAdapterConfig,
    context: &LaunchContext<'_>,
) -> Option<ClaudeManagedLaunchContract> {
    if !context.cwd.is_absolute()
        || validate_claude_model_id(context.model).is_none()
        || !matches!(
            context.effort,
            Some("low" | "medium" | "high" | "xhigh" | "max")
        )
        || !config.env_passthrough.is_empty()
        || config.working_dir_flag.is_some()
        || config.output_capture != OutputCaptureMode::Stdout
        || !config.feed_prompt_on_stdin
        || config.argument_template != immutable_argument_template()
        || config.binary.is_none()
    {
        return None;
    }
    let mut expected = RuntimeAdapterConfig::defaults_for(AdapterId::ClaudeCode);
    expected.binary = config.binary.clone();
    (config.render(context).ok()? == expected.render(context).ok()?).then_some(
        ClaudeManagedLaunchContract {
            auth_mode: ClaudeAuthMode::BareApiKey,
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ClaudeCoverageFailure {
    CaptureTruncated,
    StreamTooLarge,
    TooManyLines,
    TooManyMessages,
    EmptyLine,
    MalformedJson,
    MissingSessionId,
    ConflictingSessionId,
    MissingMessageId,
    DuplicateMessage,
    MissingObservedModel,
    ConflictingObservedModel,
    MissingUsage,
    MissingCounter,
    InvalidCounter,
    DuplicateCounter,
    DuplicateWireKey,
    ConflictingCacheBuckets,
    AggregateCounterConflict,
    CounterOverflow,
    MessageDeltaWithoutStart,
    MessageStopWithoutStart,
    MessageNotStopped,
    UnexpectedEventOrder,
    DelegationObserved,
    AssistantWithoutRawMessage,
    AssistantModelConflict,
    MissingInit,
    DuplicateInit,
    EffectiveToolsConflict,
    EffectiveMcpConfiguration,
    MissingResult,
    MissingResultText,
    DuplicateResult,
    UnsuccessfulResult,
    ResultSessionConflict,
    TurnCountMissing,
    TurnCountConflict,
    ModelCoverageMissing,
    FallbackOrAuxiliaryModel,
    FallbackObserved,
    CompactionObserved,
    UnknownStreamEvent,
    NativeCoverageWitnessMissing,
    BrokerBindingMismatch,
    BrokerRequestCoverage,
    BrokerResponseCoverage,
    BrokerUnknownTraffic,
    Interrupted,
}

struct UniqueJson(Value);

pub(super) fn parse_unique_json_slice(
    bytes: &[u8],
) -> std::result::Result<Value, serde_json::Error> {
    serde_json::from_slice::<UniqueJson>(bytes).map(|parsed| parsed.0)
}

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueJsonVisitor)
    }
}

struct UniqueJsonVisitor;

impl<'de> Visitor<'de> for UniqueJsonVisitor {
    type Value = UniqueJson;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::Number(Number::from(value))))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(Value::Number)
            .map(UniqueJson)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(UniqueJson(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::String(value)))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::Null))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueJson(Value::Null))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(UniqueJson(value)) = sequence.next_element::<UniqueJson>()? {
            values.push(value);
        }
        Ok(UniqueJson(Value::Array(values)))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut values = Map::new();
        while let Some(key) = object.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(<A::Error as de::Error>::custom(DUPLICATE_WIRE_KEY_ERROR));
            }
            let UniqueJson(value) = object.next_value::<UniqueJson>()?;
            values.insert(key, value);
        }
        Ok(UniqueJson(Value::Object(values)))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ClaudeCounterPresence {
    pub(crate) input_tokens: bool,
    pub(crate) cache_creation_input_tokens: bool,
    pub(crate) cache_read_input_tokens: bool,
    pub(crate) output_tokens: bool,
    pub(crate) cache_creation_5m_input_tokens: bool,
    pub(crate) cache_creation_1h_input_tokens: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ClaudeUsageCounters {
    pub(crate) input_tokens: u64,
    pub(crate) cache_creation_input_tokens: u64,
    pub(crate) cache_read_input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) cache_creation_5m_input_tokens: u64,
    pub(crate) cache_creation_1h_input_tokens: u64,
    pub(crate) presence: ClaudeCounterPresence,
}

impl ClaudeUsageCounters {
    fn has_observed_tokens(self) -> bool {
        self.presence.input_tokens
            || self.presence.cache_creation_input_tokens
            || self.presence.cache_read_input_tokens
            || self.presence.output_tokens
            || self.presence.cache_creation_5m_input_tokens
            || self.presence.cache_creation_1h_input_tokens
    }

    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            input_tokens: self.input_tokens.checked_add(other.input_tokens)?,
            cache_creation_input_tokens: self
                .cache_creation_input_tokens
                .checked_add(other.cache_creation_input_tokens)?,
            cache_read_input_tokens: self
                .cache_read_input_tokens
                .checked_add(other.cache_read_input_tokens)?,
            output_tokens: self.output_tokens.checked_add(other.output_tokens)?,
            cache_creation_5m_input_tokens: self
                .cache_creation_5m_input_tokens
                .checked_add(other.cache_creation_5m_input_tokens)?,
            cache_creation_1h_input_tokens: self
                .cache_creation_1h_input_tokens
                .checked_add(other.cache_creation_1h_input_tokens)?,
            presence: ClaudeCounterPresence {
                input_tokens: self.presence.input_tokens || other.presence.input_tokens,
                cache_creation_input_tokens: self.presence.cache_creation_input_tokens
                    || other.presence.cache_creation_input_tokens,
                cache_read_input_tokens: self.presence.cache_read_input_tokens
                    || other.presence.cache_read_input_tokens,
                output_tokens: self.presence.output_tokens || other.presence.output_tokens,
                cache_creation_5m_input_tokens: self.presence.cache_creation_5m_input_tokens
                    || other.presence.cache_creation_5m_input_tokens,
                cache_creation_1h_input_tokens: self.presence.cache_creation_1h_input_tokens
                    || other.presence.cache_creation_1h_input_tokens,
            },
        })
    }

    fn as_usage(self) -> Option<Usage> {
        let input_tokens = self
            .input_tokens
            .checked_add(self.cache_creation_input_tokens)?
            .checked_add(self.cache_read_input_tokens)?;
        let total_tokens = input_tokens.checked_add(self.output_tokens)?;
        Some(Usage {
            input_tokens: usize::try_from(input_tokens).ok()?,
            output_tokens: usize::try_from(self.output_tokens).ok()?,
            total_tokens: usize::try_from(total_tokens).ok()?,
        })
    }

    fn checked_componentwise_max(self, other: Self) -> (Self, bool) {
        let cache_creation_5m_input_tokens = self
            .cache_creation_5m_input_tokens
            .max(other.cache_creation_5m_input_tokens);
        let cache_creation_1h_input_tokens = self
            .cache_creation_1h_input_tokens
            .max(other.cache_creation_1h_input_tokens);
        let (cache_bucket_floor, overflowed) = cache_creation_5m_input_tokens
            .checked_add(cache_creation_1h_input_tokens)
            .map_or((u64::MAX, true), |floor| (floor, false));
        (
            Self {
                input_tokens: self.input_tokens.max(other.input_tokens),
                cache_creation_input_tokens: self
                    .cache_creation_input_tokens
                    .max(other.cache_creation_input_tokens)
                    .max(cache_bucket_floor),
                cache_read_input_tokens: self
                    .cache_read_input_tokens
                    .max(other.cache_read_input_tokens),
                output_tokens: self.output_tokens.max(other.output_tokens),
                cache_creation_5m_input_tokens,
                cache_creation_1h_input_tokens,
                presence: ClaudeCounterPresence {
                    input_tokens: self.presence.input_tokens || other.presence.input_tokens,
                    cache_creation_input_tokens: self.presence.cache_creation_input_tokens
                        || other.presence.cache_creation_input_tokens,
                    cache_read_input_tokens: self.presence.cache_read_input_tokens
                        || other.presence.cache_read_input_tokens,
                    output_tokens: self.presence.output_tokens || other.presence.output_tokens,
                    cache_creation_5m_input_tokens: self.presence.cache_creation_5m_input_tokens
                        || other.presence.cache_creation_5m_input_tokens,
                    cache_creation_1h_input_tokens: self.presence.cache_creation_1h_input_tokens
                        || other.presence.cache_creation_1h_input_tokens,
                },
            },
            overflowed,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaudeTransportAuthMode {
    #[cfg(test)]
    BareApiKey,
    // Keep the authentication discriminator in the shared evidence binding on unsupported hosts.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    OAuthBearer,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ClaudeBrokerBinding {
    parent_nonce: String,
    launch_digest: String,
    account_binding: String,
    reservation_id: u64,
    deadline_unix_millis: u64,
    auth_mode: ClaudeTransportAuthMode,
    read_only_tools_only: bool,
    requested_model: String,
    auxiliary_model: Option<String>,
}

impl fmt::Debug for ClaudeBrokerBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClaudeBrokerBinding")
            .field("parent_nonce", &"<redacted>")
            .field("launch_digest", &self.launch_digest)
            .field("account_binding", &"<redacted>")
            .field("reservation_id", &self.reservation_id)
            .field("deadline_unix_millis", &self.deadline_unix_millis)
            .field("auth_mode", &self.auth_mode)
            .field("read_only_tools_only", &self.read_only_tools_only)
            .field("requested_model", &self.requested_model)
            .field("auxiliary_model", &self.auxiliary_model)
            .finish()
    }
}

#[cfg(any(target_os = "linux", test))]
impl ClaudeBrokerBinding {
    pub(crate) fn new(
        parent_nonce: String,
        launch_digest: String,
        account_binding: String,
        reservation_id: u64,
        deadline_unix_millis: u64,
        auth_mode: ClaudeTransportAuthMode,
    ) -> Result<Self, String> {
        if parent_nonce.is_empty()
            || launch_digest.is_empty()
            || account_binding.is_empty()
            || reservation_id == 0
            || deadline_unix_millis == 0
        {
            return Err("Claude broker binding is incomplete".to_string());
        }
        Ok(Self {
            parent_nonce,
            launch_digest,
            account_binding,
            reservation_id,
            deadline_unix_millis,
            auth_mode,
            read_only_tools_only: false,
            // Unbound until `with_requested_model`; an empty model never
            // matches a request, so the broker fails closed.
            requested_model: String::new(),
            auxiliary_model: None,
        })
    }

    pub(crate) fn with_read_only_tools(mut self) -> Self {
        self.read_only_tools_only = true;
        self
    }

    pub(crate) fn with_requested_model(mut self, model: impl AsRef<str>) -> Result<Self, String> {
        let valid = validate_claude_model_id(Some(model.as_ref()))
            .ok_or_else(|| "Claude broker binding received an invalid model id".to_string())?;
        self.requested_model = valid.to_string();
        Ok(self)
    }

    /// Designates the catalog-selected auxiliary model. Auxiliary requests are
    /// admitted only for this exact model and only without declared tools.
    pub(crate) fn with_auxiliary_model(mut self, model: impl AsRef<str>) -> Result<Self, String> {
        let valid = validate_claude_model_id(Some(model.as_ref())).ok_or_else(|| {
            "Claude broker binding received an invalid auxiliary model id".to_string()
        })?;
        self.auxiliary_model = Some(valid.to_string());
        Ok(self)
    }
}

impl ClaudeBrokerBinding {
    pub(crate) fn requested_model(&self) -> &str {
        &self.requested_model
    }

    pub(crate) fn auxiliary_model(&self) -> Option<&str> {
        self.auxiliary_model.as_deref()
    }

    pub(crate) fn allowed_tools(&self) -> &'static [&'static str] {
        if self.read_only_tools_only {
            &CLAUDE_READ_ONLY_TOOLS
        } else {
            &CLAUDE_NATIVE_TOOLS
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) struct ClaudeTransportCredentialGrant {
    binding: ClaudeBrokerBinding,
    secret: Vec<u8>,
}

#[cfg(any(target_os = "linux", test))]
impl fmt::Debug for ClaudeTransportCredentialGrant {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClaudeTransportCredentialGrant")
            .field("binding", &self.binding)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[cfg(any(target_os = "linux", test))]
impl ClaudeTransportCredentialGrant {
    pub(crate) fn new(binding: ClaudeBrokerBinding, mut secret: Vec<u8>) -> Result<Self, String> {
        if secret.is_empty()
            || secret.contains(&0)
            || secret.contains(&b'\n')
            || secret.contains(&b'\r')
        {
            secret.fill(0);
            return Err("Claude transport credential grant is invalid".to_string());
        }
        let secret = match binding.auth_mode {
            #[cfg(test)]
            ClaudeTransportAuthMode::BareApiKey => secret,
            ClaudeTransportAuthMode::OAuthBearer => {
                let mut bearer = b"Bearer ".to_vec();
                bearer.extend_from_slice(&secret);
                secret.fill(0);
                bearer
            }
        };
        Ok(Self { binding, secret })
    }

    pub(crate) fn binding(&self) -> &ClaudeBrokerBinding {
        &self.binding
    }

    pub(crate) fn authorization_value(&self) -> &[u8] {
        &self.secret
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for ClaudeTransportCredentialGrant {
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaudeBrokerUpstreamResponse {
    pub(crate) status: u16,
    pub(crate) content_type: String,
    pub(crate) body: Vec<u8>,
    pub(crate) truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaudeBrokerRequest {
    method: String,
    path: String,
    body: Vec<u8>,
    model: Option<String>,
    declared_tools: BTreeSet<String>,
}

#[cfg(any(target_os = "linux", test))]
struct ClaudeRequestAuthorization(Vec<u8>);

#[cfg(any(target_os = "linux", test))]
impl ClaudeRequestAuthorization {
    fn expose(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for ClaudeRequestAuthorization {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

#[cfg(any(target_os = "linux", test))]
struct ParsedClaudeBrokerRequest {
    request: ClaudeBrokerRequest,
    authorization: Option<ClaudeRequestAuthorization>,
    anthropic_headers: Vec<(&'static str, String)>,
    beta_query: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaudeBrokerCapture {
    request: ClaudeBrokerRequest,
    forwarded: bool,
    response: Option<ClaudeBrokerUpstreamResponse>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClaudeBrokerTerminalSeal {
    pub(crate) child_exit_observed: bool,
    pub(crate) listener_closed: bool,
    pub(crate) upstream_quiescent: bool,
    pub(crate) interrupted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaudeWholeCallWitness {
    binding: ClaudeBrokerBinding,
    captures: Vec<ClaudeBrokerCapture>,
    unclassified_requests: usize,
    seal: ClaudeBrokerTerminalSeal,
}

#[cfg(target_os = "linux")]
impl ClaudeWholeCallWitness {
    pub(crate) fn mark_interrupted(&mut self) {
        self.seal.interrupted = true;
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) struct ClaudeParentBroker {
    grant: ClaudeTransportCredentialGrant,
    captures: Vec<ClaudeBrokerCapture>,
    unclassified_requests: usize,
}

#[cfg(any(target_os = "linux", test))]
impl fmt::Debug for ClaudeParentBroker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClaudeParentBroker")
            .field("binding", self.grant.binding())
            .field("captures", &self.captures.len())
            .field("unclassified_requests", &self.unclassified_requests)
            .finish()
    }
}

#[cfg(any(target_os = "linux", test))]
impl ClaudeParentBroker {
    pub(crate) fn new(grant: ClaudeTransportCredentialGrant) -> Self {
        Self {
            grant,
            captures: Vec::new(),
            unclassified_requests: 0,
        }
    }

    pub(crate) fn handle_http<F>(
        &mut self,
        request_bytes: &[u8],
        forward: F,
    ) -> Result<Vec<u8>, String>
    where
        F: FnOnce(&ClaudeBrokerUpstreamRequest<'_>) -> Result<ClaudeBrokerUpstreamResponse, String>,
    {
        if self.captures.len() >= MAX_BROKER_EXCHANGES {
            self.unclassified_requests = self.unclassified_requests.saturating_add(1);
            return Err("Claude broker exchange limit exceeded".to_string());
        }
        let parsed = match parse_broker_http_request(request_bytes) {
            Ok(request) => request,
            Err(error) => {
                self.unclassified_requests = self.unclassified_requests.saturating_add(1);
                return Err(error);
            }
        };
        let ParsedClaudeBrokerRequest {
            request,
            authorization,
            anthropic_headers,
            beta_query,
        } = parsed;
        if request.method == "HEAD"
            && matches!(request.path.as_str(), "/" | "/api/hello")
            && request.body.is_empty()
        {
            self.captures.push(ClaudeBrokerCapture {
                request,
                forwarded: false,
                response: None,
            });
            return Ok(LOCAL_HEAD_RESPONSE.to_vec());
        }
        if request.method != "POST"
            || !matches!(
                request.path.as_str(),
                "/v1/messages" | "/v1/messages/count_tokens"
            )
        {
            self.captures.push(ClaudeBrokerCapture {
                request,
                forwarded: false,
                response: None,
            });
            return Err("Claude broker refused unknown HTTP traffic".to_string());
        }
        let expected_authorization = self.grant.authorization_value();
        if !authorization
            .as_ref()
            .is_some_and(|actual| constant_time_equal(actual.expose(), expected_authorization))
        {
            self.unclassified_requests = self.unclassified_requests.saturating_add(1);
            self.captures.push(ClaudeBrokerCapture {
                request,
                forwarded: false,
                response: None,
            });
            return Err("Claude broker refused an unauthenticated local request".to_string());
        }
        let allowed_tools = self.grant.binding().allowed_tools();
        let primary_model = self.grant.binding().requested_model();
        let known_primary = !primary_model.is_empty()
            && request.model.as_deref() == Some(primary_model)
            && request
                .declared_tools
                .iter()
                .all(|tool| allowed_tools.contains(&tool.as_str()));
        let known_auxiliary =
            !primary_model.is_empty()
                && self.grant.binding().auxiliary_model().is_some_and(|aux| {
                    aux != primary_model && request.model.as_deref() == Some(aux)
                })
                && request.declared_tools.is_empty();
        if !known_primary && !known_auxiliary {
            self.captures.push(ClaudeBrokerCapture {
                request,
                forwarded: false,
                response: None,
            });
            return Err("Claude broker refused an unqualified model or tool set".to_string());
        }
        if request.path == "/v1/messages/count_tokens" {
            const COUNT_TOKENS_404_BODY: &[u8] = br#"{"type":"error","error":{"type":"not_found_error","message":"count_tokens is not proxied by the local capture broker"}}"#;
            let mut response = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                COUNT_TOKENS_404_BODY.len()
            )
            .into_bytes();
            response.extend_from_slice(COUNT_TOKENS_404_BODY);
            self.captures.push(ClaudeBrokerCapture {
                request,
                forwarded: false,
                response: None,
            });
            return Ok(response);
        }
        let upstream_request = ClaudeBrokerUpstreamRequest {
            request: &request,
            anthropic_headers: &anthropic_headers,
            beta_query,
            #[cfg(test)]
            grant: &self.grant,
        };
        let response = forward(&upstream_request);
        match response {
            Ok(response) => {
                let child_response = broker_child_response(&response);
                self.captures.push(ClaudeBrokerCapture {
                    request,
                    forwarded: true,
                    response: Some(response),
                });
                child_response
            }
            Err(error) => {
                self.captures.push(ClaudeBrokerCapture {
                    request,
                    forwarded: true,
                    response: None,
                });
                Err(error)
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn record_unclassified_request(&mut self) {
        self.unclassified_requests = self.unclassified_requests.saturating_add(1);
    }

    pub(crate) fn seal(self, seal: ClaudeBrokerTerminalSeal) -> ClaudeWholeCallWitness {
        ClaudeWholeCallWitness {
            binding: self.grant.binding.clone(),
            captures: self.captures,
            unclassified_requests: self.unclassified_requests,
            seal,
        }
    }
}

/// Live two-hop relay. The front listener is the only endpoint given to Claude;
/// the CAM relay owns TLS and substitutes the selected OAuth grant upstream.
#[cfg(target_os = "linux")]
pub(crate) enum ClaudeRelayUpstream {
    Local(Secret),
    Lima(Arc<crate::macos_vm_cam::GuestRelay>),
}

#[cfg(target_os = "linux")]
pub(crate) struct ClaudeManagedRelay {
    socket_path: PathBuf,
    binding: ClaudeBrokerBinding,
    shutdown: Arc<AtomicBool>,
    front: Option<JoinHandle<(ClaudeParentBroker, Option<String>)>>,
    rear_stop: Option<mpsc::Sender<()>>,
    rear: Option<JoinHandle<Result<(), String>>>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaudeRelayHelperIdentity {
    pid: u32,
    start_ticks: u64,
    cgroup: String,
    unit: String,
}

#[cfg(target_os = "linux")]
pub(crate) struct ClaudeManagedRelayFinish {
    pub(crate) witness: ClaudeWholeCallWitness,
    pub(crate) error: Option<String>,
}

#[cfg(target_os = "linux")]
struct ClaudeRearStartupGuard {
    stop: Option<mpsc::Sender<()>>,
    handle: Option<JoinHandle<Result<(), String>>>,
    join_deadline: Instant,
}

#[cfg(target_os = "linux")]
impl ClaudeRearStartupGuard {
    fn new(
        stop: mpsc::Sender<()>,
        handle: JoinHandle<Result<(), String>>,
        startup_timeout: Duration,
    ) -> Self {
        Self {
            stop: Some(stop),
            handle: Some(handle),
            join_deadline: Instant::now() + startup_timeout,
        }
    }

    fn stop_and_join(&mut self) -> Result<(), String> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(handle) = self.handle.take() else {
            return Ok(());
        };
        while !handle.is_finished() && Instant::now() < self.join_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        if !handle.is_finished() {
            eprintln!(
                "fatal: Claude credential relay remained live past its startup cleanup deadline; aborting rather than detaching"
            );
            std::process::abort();
        }
        handle.join().map_err(|_| {
            "Claude upstream relay thread panicked during startup cleanup".to_string()
        })?
    }

    fn fail(mut self, error: String) -> String {
        match self.stop_and_join() {
            Ok(()) => error,
            Err(cleanup) => format!("{error}; {cleanup}"),
        }
    }

    fn release(mut self) -> (mpsc::Sender<()>, JoinHandle<Result<(), String>>) {
        (
            self.stop.take().expect("rear stop owner"),
            self.handle.take().expect("rear thread owner"),
        )
    }
}

#[cfg(target_os = "linux")]
impl Drop for ClaudeRearStartupGuard {
    fn drop(&mut self) {
        if self.handle.is_some() && self.stop_and_join().is_err() {
            eprintln!("fatal: Claude credential relay startup cleanup failed closed");
            std::process::abort();
        }
    }
}

#[cfg(target_os = "linux")]
impl ClaudeManagedRelay {
    pub(crate) fn start(
        binding: ClaudeBrokerBinding,
        child_oauth_secret: Secret,
        upstream: ClaudeRelayUpstream,
        helper_registration_nonce: String,
        containment_owner: crate::process_runner::ClaudeContainmentOwnerBinding,
        parent_socket: &Path,
    ) -> Result<Self, String> {
        if binding.auth_mode != ClaudeTransportAuthMode::OAuthBearer {
            return Err("Claude managed relay requires an OAuth broker binding".to_string());
        }
        let startup_timeout = binding
            .deadline_unix_millis
            .checked_sub(unix_millis_now()?)
            .filter(|remaining| *remaining != 0)
            .map(|remaining| Duration::from_millis(remaining.min(5_000)))
            .ok_or_else(|| "Claude managed relay deadline expired before startup".to_string())?;
        let broker_grant = ClaudeTransportCredentialGrant::new(
            binding.clone(),
            child_oauth_secret.expose().to_vec(),
        )?;
        let (rear_address, relay_token, mut rear_guard) = match upstream {
            ClaudeRelayUpstream::Local(upstream_oauth_secret) => {
                let local_relay_token = binding.parent_nonce.clone();
                let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<u16, String>>(1);
                let (rear_stop_tx, rear_stop_rx) = mpsc::channel();
                let rear_token = local_relay_token.clone();
                let rear_deadline = binding.deadline_unix_millis;
                let rear = std::thread::Builder::new()
                    .name("mars-claude-upstream-relay".to_string())
                    .spawn(move || {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .map_err(|error| format!("Claude relay runtime failed: {error}"))?;
                        runtime.block_on(async move {
                            let target = RelayTarget::new(
                                "https://api.anthropic.com/",
                                WireFormat::AnthropicMessages,
                            )
                            .and_then(|target| {
                                target.with_auth(RelayUpstreamAuth::bearer(upstream_oauth_secret))
                            })
                            .map_err(|error| format!("Claude upstream target failed: {error}"))?;
                            let server = RelayServer::start(
                                RelayConfig {
                                    bind_address: "127.0.0.1".to_string(),
                                    port: 0,
                                    auth_token: Some(rear_token),
                                },
                                Some(target),
                                Arc::new(CoreTranslator),
                            )
                            .await
                            .map_err(|error| {
                                format!("Claude upstream relay failed to start: {error}")
                            })?;
                            let status = server.status();
                            if ready_tx.send(Ok(status.port)).is_err() {
                                let stop_timeout = rear_deadline
                                    .checked_sub(unix_millis_now()?)
                                    .filter(|remaining| *remaining != 0)
                                    .map(|remaining| Duration::from_millis(remaining.min(500)))
                                    .unwrap_or_else(|| Duration::from_millis(1));
                                tokio::time::timeout(stop_timeout, server.stop())
                                    .await
                                    .map_err(|_| {
                                        "Claude upstream relay stop timed out".to_string()
                                    })?
                                    .map_err(|error| {
                                        format!("Claude upstream relay failed to stop: {error}")
                                    })?;
                                return Err(
                                    "Claude relay owner disappeared during startup".to_string()
                                );
                            }
                            loop {
                                match rear_stop_rx.try_recv() {
                                    Ok(()) | Err(mpsc::TryRecvError::Disconnected) => break,
                                    Err(mpsc::TryRecvError::Empty) => {
                                        if unix_millis_now()? >= rear_deadline {
                                            break;
                                        }
                                        tokio::time::sleep(Duration::from_millis(20)).await;
                                    }
                                }
                            }
                            let stop_timeout = rear_deadline
                                .checked_sub(unix_millis_now()?)
                                .filter(|remaining| *remaining != 0)
                                .map(|remaining| Duration::from_millis(remaining.min(500)))
                                .unwrap_or_else(|| Duration::from_millis(1));
                            tokio::time::timeout(stop_timeout, server.stop())
                                .await
                                .map_err(|_| "Claude upstream relay stop timed out".to_string())?
                                .map(|_| ())
                                .map_err(|error| {
                                    format!("Claude upstream relay failed to stop: {error}")
                                })
                        })
                    })
                    .map_err(|error| format!("Claude upstream relay thread failed: {error}"))?;
                let rear_guard = ClaudeRearStartupGuard::new(rear_stop_tx, rear, startup_timeout);
                let rear_port = match ready_rx.recv_timeout(startup_timeout) {
                    Ok(Ok(port)) => port,
                    Ok(Err(error)) => return Err(rear_guard.fail(error)),
                    Err(_) => {
                        return Err(
                            rear_guard.fail("Claude upstream relay startup timed out".to_string())
                        )
                    }
                };
                (
                    SocketAddrV4::new(Ipv4Addr::LOCALHOST, rear_port).into(),
                    local_relay_token,
                    Some(rear_guard),
                )
            }
            ClaudeRelayUpstream::Lima(relay) => {
                let token = std::str::from_utf8(relay.token.expose())
                    .map_err(|_| "Lima Claude relay capability is invalid".to_string())?
                    .to_owned();
                (relay.address, token, None)
            }
        };
        let mut fail = |error: String| match rear_guard.take() {
            Some(guard) => guard.fail(error),
            None => error,
        };

        if !parent_socket.is_absolute() {
            return Err(fail(
                "Claude capture relay socket is not absolute".to_string(),
            ));
        }
        match std::fs::symlink_metadata(parent_socket) {
            Ok(_) => {
                return Err(fail(
                    "Claude capture relay socket path already existed".to_string(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(fail(format!(
                    "Claude capture relay socket path failed closed: {error}"
                )));
            }
        }
        let listener = (|| {
            let listener = UnixListener::bind(parent_socket)
                .map_err(|error| format!("Claude capture relay failed to bind: {error}"))?;
            std::fs::set_permissions(parent_socket, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| format!("Claude capture relay permissions failed: {error}"))?;
            listener.set_nonblocking(true).map_err(|error| {
                format!("Claude capture relay could not become nonblocking: {error}")
            })?;
            Ok::<_, String>(listener)
        })();
        let listener = match listener {
            Ok(listener) => listener,
            Err(error) => {
                let _ = std::fs::remove_file(parent_socket);
                return Err(fail(error));
            }
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let front_shutdown = Arc::clone(&shutdown);
        let front_containment_owner = containment_owner;
        let deadline = binding.deadline_unix_millis;
        let front = match std::thread::Builder::new()
            .name("mars-claude-capture-relay".to_string())
            .spawn(move || {
                let mut broker = ClaudeParentBroker::new(broker_grant);
                let mut helper_identity = None;
                while !front_shutdown.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if front_shutdown.load(Ordering::Acquire) {
                                break;
                            }
                            let peer = match unix_peer_credentials(&stream) {
                                Ok(peer) => peer,
                                Err(_) => {
                                    broker.record_unclassified_request();
                                    continue;
                                }
                            };
                            if let Some(identity) = helper_identity.as_ref() {
                                if let Err(_error) = verify_registered_helper_peer(peer, identity) {
                                    broker.record_unclassified_request();
                                    continue;
                                }
                            } else {
                                match register_helper_connection(
                                    &mut stream,
                                    peer,
                                    &helper_registration_nonce,
                                    &front_containment_owner,
                                    &front_shutdown,
                                    deadline,
                                ) {
                                    Ok(identity) => {
                                        helper_identity = Some(identity);
                                        continue;
                                    }
                                    Err(_error) => {
                                        broker.record_unclassified_request();
                                        continue;
                                    }
                                }
                            }
                            let response = match read_bounded_http_message(
                                &mut stream,
                                &front_shutdown,
                                deadline,
                            ) {
                                Ok(request) => broker.handle_http(&request, |request| {
                                    forward_to_cam_relay(
                                        request,
                                        rear_address,
                                        &relay_token,
                                        &front_shutdown,
                                        deadline,
                                    )
                                }),
                                Err(error) => {
                                    broker.record_unclassified_request();
                                    Err(error)
                                }
                            };
                            let bytes = response.unwrap_or_else(|_| {
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                            });
                            if stream
                                .set_write_timeout(Some(Duration::from_millis(100)))
                                .map_err(|error| error.to_string())
                                .and_then(|()| {
                                    write_with_shutdown(
                                        &mut stream,
                                        &bytes,
                                        &front_shutdown,
                                        deadline,
                                        "Claude local response",
                                    )
                                })
                                .is_err()
                            {
                                broker.record_unclassified_request();
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(error) => {
                            return (
                                broker,
                                Some(format!("Claude capture relay accept failed: {error}")),
                            );
                        }
                    }
                }
                if helper_identity.is_none() {
                    broker.record_unclassified_request();
                }
                (broker, None)
            }) {
            Ok(front) => front,
            Err(error) => {
                let _ = std::fs::remove_file(parent_socket);
                return Err(fail(format!(
                    "Claude capture relay thread failed: {error}"
                )));
            }
        };
        let (rear_stop_tx, rear) = rear_guard.map(ClaudeRearStartupGuard::release).unzip();
        Ok(Self {
            socket_path: parent_socket.to_path_buf(),
            binding,
            shutdown,
            front: Some(front),
            rear_stop: rear_stop_tx,
            rear,
        })
    }

    pub(crate) fn base_url(&self) -> &str {
        crate::process_runner::CLAUDE_CHILD_LOOPBACK_BASE_URL
    }

    pub(crate) fn binding(&self) -> &ClaudeBrokerBinding {
        &self.binding
    }

    pub(crate) fn finish(
        mut self,
        child_exit_observed: bool,
        interrupted: bool,
    ) -> Result<ClaudeManagedRelayFinish, String> {
        self.shutdown.store(true, Ordering::Release);
        if let Some(stop) = self.rear_stop.take() {
            let _ = stop.send(());
        }
        let _ = wake_unix_listener(&self.socket_path);
        let front = self
            .front
            .take()
            .ok_or_else(|| "Claude capture relay owner was missing".to_string())?;
        let front_result = front
            .join()
            .map_err(|_| "Claude capture relay thread panicked".to_string());
        let socket_cleanup = std::fs::remove_file(&self.socket_path)
            .map_err(|error| format!("Claude capture relay socket cleanup failed: {error}"));
        let rear_result = match self.rear.take() {
            Some(rear) => rear
                .join()
                .map_err(|_| "Claude upstream relay thread panicked".to_string())
                .and_then(|result| result),
            // The host owns this relay for the whole bridge session. Joining
            // the capture thread closes this launch's upstream connection.
            None => Ok(()),
        };
        let (broker, front_error) = front_result?;
        let rear_error = rear_result.err();
        let listener_closed = front_error.is_none();
        let upstream_quiescent = rear_error.is_none();
        let error = front_error.or(rear_error).or(socket_cleanup.err());
        Ok(ClaudeManagedRelayFinish {
            witness: broker.seal(ClaudeBrokerTerminalSeal {
                child_exit_observed,
                listener_closed,
                upstream_quiescent,
                interrupted,
            }),
            error,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for ClaudeManagedRelay {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(stop) = self.rear_stop.take() {
            let _ = stop.send(());
        }
        let _ = wake_unix_listener(&self.socket_path);
        if let Some(front) = self.front.take() {
            let _ = front.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
        if let Some(rear) = self.rear.take() {
            let _ = rear.join();
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct UnixPeerCredentials {
    pid: u32,
    uid: u32,
}

#[cfg(target_os = "linux")]
fn wake_unix_listener(path: &Path) -> Result<(), String> {
    let path_bytes = path.as_os_str().as_bytes();
    // SAFETY: zero is a valid initial representation before family/path initialization.
    let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_un>() };
    if path_bytes.is_empty()
        || path_bytes.contains(&0)
        || path_bytes.len() >= address.sun_path.len()
    {
        return Err("Claude capture relay wake path is invalid".to_string());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (target, source) in address.sun_path.iter_mut().zip(path_bytes) {
        *target = *source as libc::c_char;
    }
    // SAFETY: socket has no Rust memory preconditions. Ownership is transferred immediately.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(format!(
            "Claude capture relay wake socket failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: raw is a newly-created owned descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let address_length =
        (std::mem::size_of::<libc::sa_family_t>() + path_bytes.len() + 1) as libc::socklen_t;
    // SAFETY: address points to a fully initialized pathname sockaddr_un.
    let connected = unsafe {
        libc::connect(
            owned.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            address_length,
        )
    };
    if connected == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(code) if code == libc::EINPROGRESS || code == libc::EAGAIN)
    {
        return Err(format!("Claude capture relay wake failed: {error}"));
    }
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(500) {
        let mut descriptor = libc::pollfd {
            fd: owned.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: descriptor points to one initialized pollfd for the owned descriptor.
        let ready = unsafe { libc::poll(&mut descriptor, 1, 50) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("Claude capture relay wake poll failed: {error}"));
        }
        if ready == 0 {
            continue;
        }
        let mut socket_error = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: outputs are valid for SO_ERROR on this descriptor.
        if unsafe {
            libc::getsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut socket_error as *mut libc::c_int).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(format!(
                "Claude capture relay wake status failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        return if socket_error == 0 {
            Ok(())
        } else {
            Err(format!(
                "Claude capture relay wake failed: {}",
                std::io::Error::from_raw_os_error(socket_error)
            ))
        };
    }
    Err("Claude capture relay wake timed out".to_string())
}

#[cfg(target_os = "linux")]
fn unix_peer_credentials(stream: &UnixStream) -> Result<UnixPeerCredentials, String> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the descriptor belongs to `stream`; the output points to a valid `ucred` and
    // `length` describes exactly that allocation.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 || length as usize != std::mem::size_of::<libc::ucred>() {
        return Err("Claude relay peer credentials are unavailable".to_string());
    }
    let pid = u32::try_from(credentials.pid)
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(|| "Claude relay peer PID is invalid".to_string())?;
    Ok(UnixPeerCredentials {
        pid,
        uid: credentials.uid,
    })
}

#[cfg(target_os = "linux")]
fn register_helper_connection(
    stream: &mut UnixStream,
    peer: UnixPeerCredentials,
    expected_nonce: &str,
    containment_owner: &crate::process_runner::ClaudeContainmentOwnerBinding,
    shutdown: &AtomicBool,
    deadline_unix_millis: u64,
) -> Result<ClaudeRelayHelperIdentity, String> {
    stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_millis(100))))
        .map_err(|error| format!("Claude helper registration timeout failed: {error}"))?;
    let mut bytes = Vec::new();
    loop {
        if shutdown.load(Ordering::Acquire) || unix_millis_now()? >= deadline_unix_millis {
            return Err("Claude helper registration was interrupted".to_string());
        }
        let mut chunk = [0u8; 512];
        match stream.read(&mut chunk) {
            Ok(0) => return Err("Claude helper registration ended before newline".to_string()),
            Ok(read) => {
                if bytes.len().saturating_add(read) > 8192 {
                    return Err("Claude helper registration exceeded its bound".to_string());
                }
                bytes.extend_from_slice(&chunk[..read]);
                if bytes.last() == Some(&b'\n') {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("Claude helper registration read failed: {error}")),
        }
    }
    let line = std::str::from_utf8(&bytes)
        .map_err(|_| "Claude helper registration is not UTF-8".to_string())?
        .strip_suffix('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .ok_or_else(|| "Claude helper registration framing is invalid".to_string())?;
    let fields = line.split('\t').collect::<Vec<_>>();
    if fields.len() != 6
        || fields[0] != HELPER_REGISTRATION_PREFIX
        || !constant_time_equal(fields[1].as_bytes(), expected_nonce.as_bytes())
    {
        return Err("Claude helper registration binding is invalid".to_string());
    }
    let claimed_pid = fields[2]
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid != 0)
        .ok_or_else(|| "Claude helper registration PID is invalid".to_string())?;
    let claimed_start = fields[3]
        .parse::<u64>()
        .ok()
        .filter(|ticks| *ticks != 0)
        .ok_or_else(|| "Claude helper registration start time is invalid".to_string())?;
    let unit = fields[4];
    let cgroup = fields[5];
    let expected_owner = containment_owner
        .identity()
        .ok_or_else(|| "Claude containment owner was not bound before registration".to_string())?;
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    let effective_uid = unsafe { libc::geteuid() };
    if claimed_pid != peer.pid
        || peer.uid != effective_uid
        || unit.is_empty()
        || unit.len() > 255
        || unit.contains('/')
        || unit.chars().any(char::is_control)
        || cgroup.is_empty()
        || cgroup.len() > 4096
        || cgroup.chars().any(char::is_control)
        || unit != expected_owner.unit
        || cgroup != expected_owner.cgroup
    {
        return Err("Claude helper registration identity is malformed".to_string());
    }
    let identity = ClaudeRelayHelperIdentity {
        pid: peer.pid,
        start_ticks: claimed_start,
        cgroup: cgroup.to_string(),
        unit: unit.to_string(),
    };
    verify_registered_helper_peer(peer, &identity)?;
    write_with_shutdown(
        stream,
        b"MARS-CLAUDE-HELPER-ACK-V1\n",
        shutdown,
        deadline_unix_millis,
        "Claude helper registration acknowledgement",
    )?;
    Ok(identity)
}

#[cfg(target_os = "linux")]
fn verify_registered_helper_peer(
    peer: UnixPeerCredentials,
    expected: &ClaudeRelayHelperIdentity,
) -> Result<(), String> {
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    let effective_uid = unsafe { libc::geteuid() };
    if peer.uid != effective_uid || peer.pid != expected.pid {
        return Err("Claude relay connection did not come from the registered helper".to_string());
    }
    let start = process_start_ticks(peer.pid)?;
    let cgroup = process_cgroup(peer.pid)?;
    if start != expected.start_ticks || cgroup != expected.cgroup {
        return Err("Claude relay helper process identity changed".to_string());
    }
    let parent_program = std::fs::read_link("/proc/self/exe")
        .map_err(|error| format!("Claude parent executable is unavailable: {error}"))?;
    let helper_program = std::fs::read_link(format!("/proc/{}/exe", peer.pid))
        .map_err(|error| format!("Claude helper executable is unavailable: {error}"))?;
    if parent_program != helper_program {
        return Err("Claude relay helper executable differs from its parent".to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn process_start_ticks(pid: u32) -> Result<u64, String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .map_err(|error| format!("Claude helper process stat failed: {error}"))?;
    let close = stat
        .rfind(')')
        .ok_or_else(|| "Claude helper process stat is malformed".to_string())?;
    stat[close + 1..]
        .split_whitespace()
        .nth(19)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value != 0)
        .ok_or_else(|| "Claude helper process start time is unavailable".to_string())
}

#[cfg(target_os = "linux")]
fn process_cgroup(pid: u32) -> Result<String, String> {
    let value = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|error| format!("Claude helper cgroup failed: {error}"))?;
    let mut lines = value.lines();
    let line = lines
        .next()
        .filter(|line| line.starts_with("0::/"))
        .ok_or_else(|| "Claude helper cgroup is malformed".to_string())?;
    if lines.next().is_some() || line.len() > 4099 || line.chars().any(char::is_control) {
        return Err("Claude helper cgroup is malformed".to_string());
    }
    Ok(line[3..].to_string())
}

#[cfg(target_os = "linux")]
fn write_with_shutdown(
    stream: &mut impl Write,
    bytes: &[u8],
    shutdown: &AtomicBool,
    deadline_unix_millis: u64,
    label: &str,
) -> Result<(), String> {
    let mut written = 0usize;
    while written < bytes.len() {
        if shutdown.load(Ordering::Acquire) || unix_millis_now()? >= deadline_unix_millis {
            return Err(format!("{label} was interrupted"));
        }
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(format!("{label} wrote zero bytes")),
            Ok(count) => written += count,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("{label} failed: {error}")),
        }
    }
    if shutdown.load(Ordering::Acquire) || unix_millis_now()? >= deadline_unix_millis {
        return Err(format!("{label} was interrupted"));
    }
    stream
        .flush()
        .map_err(|error| format!("{label} failed: {error}"))
}

#[cfg(target_os = "linux")]
fn read_bounded_http_message(
    stream: &mut UnixStream,
    shutdown: &AtomicBool,
    deadline_unix_millis: u64,
) -> Result<Vec<u8>, String> {
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|error| format!("Claude local request timeout failed: {error}"))?;
    let mut bytes = Vec::new();
    let mut target_length = None;
    loop {
        if shutdown.load(Ordering::Acquire) || unix_millis_now()? >= deadline_unix_millis {
            return Err("Claude local request was interrupted".to_string());
        }
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk) {
            Ok(0) => return Err("Claude local request ended before framing completed".to_string()),
            Ok(read) => {
                if bytes.len().saturating_add(read) > MAX_BROKER_HTTP_BYTES {
                    return Err("Claude local request exceeded the bounded capture".to_string());
                }
                bytes.extend_from_slice(&chunk[..read]);
                if target_length.is_none() {
                    if let Some(split) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                        let head = std::str::from_utf8(&bytes[..split])
                            .map_err(|_| "Claude local request header is not UTF-8".to_string())?;
                        let content_length = http_content_length(head)?;
                        target_length = Some(split + 4 + content_length);
                    }
                }
                if target_length.is_some_and(|length| bytes.len() == length) {
                    return Ok(bytes);
                }
                if target_length.is_some_and(|length| bytes.len() > length) {
                    return Err("Claude local request contained trailing bytes".to_string());
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("Claude local request read failed: {error}")),
        }
    }
}

#[cfg(target_os = "linux")]
fn http_content_length(head: &str) -> Result<usize, String> {
    let mut length = None;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            return Err("Claude HTTP header is malformed".to_string());
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err("Claude HTTP content length is duplicated".to_string());
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "Claude HTTP content length is invalid".to_string())?,
            );
        }
    }
    Ok(length.unwrap_or(0))
}

#[cfg(target_os = "linux")]
fn forward_to_cam_relay(
    request: &ClaudeBrokerUpstreamRequest<'_>,
    rear_address: SocketAddr,
    local_relay_token: &str,
    shutdown: &AtomicBool,
    deadline_unix_millis: u64,
) -> Result<ClaudeBrokerUpstreamResponse, String> {
    if shutdown.load(Ordering::Acquire) {
        return Err("Claude upstream relay request was interrupted".to_string());
    }
    let connect_timeout = remaining_io_timeout(deadline_unix_millis)?;
    let mut stream = TcpStream::connect_timeout(&rear_address, connect_timeout)
        .map_err(|error| format!("Claude upstream relay connection failed: {error}"))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .and_then(|()| stream.set_write_timeout(Some(Duration::from_millis(200))))
        .map_err(|error| format!("Claude upstream relay timeout failed: {error}"))?;
    let body = request.request_body();
    let query = if request.beta_query { "?beta=true" } else { "" };
    let mut head = format!(
        "POST /v1/messages{query} HTTP/1.1\r\nHost: {rear_address}\r\nAuthorization: Bearer {local_relay_token}\r\nContent-Type: application/json\r\nAccept: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in request.anthropic_headers {
        use std::fmt::Write as _;
        write!(head, "{name}: {value}\r\n")
            .map_err(|_| "Claude upstream header formatting failed".to_string())?;
    }
    head.push_str("\r\n");
    write_with_shutdown(
        &mut stream,
        head.as_bytes(),
        shutdown,
        deadline_unix_millis,
        "Claude upstream relay header write",
    )?;
    write_with_shutdown(
        &mut stream,
        body,
        shutdown,
        deadline_unix_millis,
        "Claude upstream relay body write",
    )?;
    let mut response = Vec::new();
    let mut response_truncated = false;
    loop {
        if shutdown.load(Ordering::Acquire) || unix_millis_now()? >= deadline_unix_millis {
            if response.is_empty() {
                return Err("Claude upstream relay request was interrupted".to_string());
            }
            response_truncated = true;
            break;
        }
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let capture_limit = MAX_BROKER_HTTP_BYTES + 64 * 1024;
                let remaining = capture_limit.saturating_sub(response.len());
                if read > remaining {
                    response.extend_from_slice(&chunk[..remaining]);
                    response_truncated = true;
                    break;
                }
                response.extend_from_slice(&chunk[..read]);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => {
                if response.is_empty() {
                    return Err(format!("Claude upstream relay read failed: {error}"));
                }
                response_truncated = true;
                break;
            }
        }
    }
    parse_upstream_http_response(&response, response_truncated)
}

#[cfg(target_os = "linux")]
fn parse_upstream_http_response(
    bytes: &[u8],
    transport_truncated: bool,
) -> Result<ClaudeBrokerUpstreamResponse, String> {
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "Claude upstream relay response omitted its header".to_string())?;
    let head = std::str::from_utf8(&bytes[..split])
        .map_err(|_| "Claude upstream relay response header is not UTF-8".to_string())?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse::<u16>().ok())
        .ok_or_else(|| "Claude upstream relay response status is invalid".to_string())?;
    let mut content_type = None;
    let mut content_length = None;
    let mut chunked = false;
    let mut seen = BTreeSet::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "Claude upstream relay response header is malformed".to_string())?;
        let name = name.trim().to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            return Err("Claude upstream relay response header is duplicated".to_string());
        }
        let value = value.trim();
        match name.as_str() {
            "content-type" => content_type = Some(value.to_string()),
            "content-length" => {
                content_length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| "Claude upstream response length is invalid".to_string())?,
                )
            }
            "transfer-encoding" if value.eq_ignore_ascii_case("chunked") => chunked = true,
            "transfer-encoding" => {
                return Err("Claude upstream transfer encoding is unsupported".to_string())
            }
            _ => {}
        }
    }
    if chunked && content_length.is_some() {
        return Err("Claude upstream response framing conflicts".to_string());
    }
    let framed = &bytes[split + 4..];
    let (body, framing_truncated) = if chunked {
        decode_http_chunks(framed, true)?
    } else if content_length == Some(framed.len()) {
        let retained = framed.len().min(MAX_BROKER_HTTP_BYTES);
        (
            framed[..retained].to_vec(),
            framed.len() > MAX_BROKER_HTTP_BYTES,
        )
    } else if content_length.is_some_and(|content_length| framed.len() < content_length) {
        let retained = framed.len().min(MAX_BROKER_HTTP_BYTES);
        (framed[..retained].to_vec(), true)
    } else {
        return Err("Claude upstream response framing is incomplete".to_string());
    };
    Ok(ClaudeBrokerUpstreamResponse {
        status,
        content_type: content_type
            .ok_or_else(|| "Claude upstream response content type is missing".to_string())?,
        body,
        truncated: transport_truncated || framing_truncated,
    })
}

#[cfg(target_os = "linux")]
fn decode_http_chunks(bytes: &[u8], allow_truncated: bool) -> Result<(Vec<u8>, bool), String> {
    let mut remaining = bytes;
    let mut body = Vec::new();
    loop {
        let Some(line_end) = remaining.windows(2).position(|window| window == b"\r\n") else {
            if allow_truncated {
                return Ok((body, true));
            }
            return Err("Claude upstream chunk header is incomplete".to_string());
        };
        let size_text = match std::str::from_utf8(&remaining[..line_end]) {
            Ok(size) => size,
            Err(_) if allow_truncated && !body.is_empty() => return Ok((body, true)),
            Err(_) => return Err("Claude upstream chunk size is not UTF-8".to_string()),
        };
        if size_text.contains(';') {
            if allow_truncated && !body.is_empty() {
                return Ok((body, true));
            }
            return Err("Claude upstream chunk extensions are unsupported".to_string());
        }
        let size = match usize::from_str_radix(size_text, 16) {
            Ok(size) => size,
            Err(_) if allow_truncated && !body.is_empty() => return Ok((body, true)),
            Err(_) => return Err("Claude upstream chunk size is invalid".to_string()),
        };
        remaining = &remaining[line_end + 2..];
        if size == 0 {
            if remaining != b"\r\n" {
                if allow_truncated && remaining.len() < 2 {
                    return Ok((body, true));
                }
                if allow_truncated && !body.is_empty() {
                    return Ok((body, true));
                }
                return Err("Claude upstream chunk trailer is unsupported".to_string());
            }
            return Ok((body, false));
        }
        let framed_size = match size.checked_add(2) {
            Some(size) => size,
            None if allow_truncated && !body.is_empty() => return Ok((body, true)),
            None => return Err("Claude upstream chunk size overflowed".to_string()),
        };
        if remaining.len() < framed_size || &remaining[size..framed_size] != b"\r\n" {
            if allow_truncated && remaining.len() <= size + 1 {
                let available = MAX_BROKER_HTTP_BYTES.saturating_sub(body.len());
                let retained = remaining.len().min(size).min(available);
                body.extend_from_slice(&remaining[..retained]);
                return Ok((body, true));
            }
            if allow_truncated && !body.is_empty() {
                return Ok((body, true));
            }
            return Err("Claude upstream chunk body is incomplete".to_string());
        }
        if body.len().saturating_add(size) > MAX_BROKER_HTTP_BYTES {
            let available = MAX_BROKER_HTTP_BYTES.saturating_sub(body.len());
            body.extend_from_slice(&remaining[..available.min(size)]);
            return Ok((body, true));
        }
        body.extend_from_slice(&remaining[..size]);
        remaining = &remaining[framed_size..];
    }
}

#[cfg(target_os = "linux")]
fn unix_millis_now() -> Result<u64, String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock precedes the Unix epoch".to_string())?
        .as_millis();
    u64::try_from(millis).map_err(|_| "system clock does not fit Claude deadline".to_string())
}

#[cfg(target_os = "linux")]
fn remaining_io_timeout(deadline_unix_millis: u64) -> Result<Duration, String> {
    let remaining = deadline_unix_millis
        .checked_sub(unix_millis_now()?)
        .filter(|remaining| *remaining != 0)
        .ok_or_else(|| "Claude relay deadline expired".to_string())?;
    Ok(Duration::from_millis(remaining.min(200)))
}

#[cfg(any(target_os = "linux", test))]
fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    let length = left.len().max(right.len());
    for index in 0..length {
        difference |= usize::from(*left.get(index).unwrap_or(&0) ^ *right.get(index).unwrap_or(&0));
    }
    difference == 0
}

#[cfg(any(target_os = "linux", test))]
pub(crate) struct ClaudeBrokerUpstreamRequest<'a> {
    request: &'a ClaudeBrokerRequest,
    anthropic_headers: &'a [(&'static str, String)],
    beta_query: bool,
    #[cfg(test)]
    grant: &'a ClaudeTransportCredentialGrant,
}

#[cfg(any(target_os = "linux", test))]
impl ClaudeBrokerUpstreamRequest<'_> {
    pub(crate) fn request_body(&self) -> &[u8] {
        &self.request.body
    }

    #[cfg(test)]
    pub(crate) fn auth_mode(&self) -> ClaudeTransportAuthMode {
        self.grant.binding.auth_mode
    }

    #[cfg(test)]
    pub(crate) fn authorization_header_name(&self) -> &'static str {
        match self.grant.binding.auth_mode {
            ClaudeTransportAuthMode::BareApiKey => "x-api-key",
            ClaudeTransportAuthMode::OAuthBearer => "authorization",
        }
    }

    #[cfg(test)]
    pub(crate) fn authorization_value(&self) -> &[u8] {
        self.grant.authorization_value()
    }
}

#[derive(Debug)]
struct ClaudeBrokerSummary {
    messages: Vec<ClaudeBrokerMessageEvidence>,
    usage_by_model: BTreeMap<String, ClaudeUsageCounters>,
    models: BTreeSet<String>,
    failures: BTreeSet<ClaudeCoverageFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaudeBrokerMessageEvidence {
    message_id: String,
    observed_model: String,
    usage: ClaudeUsageCounters,
}

#[derive(Debug)]
struct ClaudeBrokerSseEvidence {
    message: Option<ClaudeBrokerMessageEvidence>,
    failures: BTreeSet<ClaudeCoverageFailure>,
}

#[cfg(any(target_os = "linux", test))]
fn broker_child_response(response: &ClaudeBrokerUpstreamResponse) -> Result<Vec<u8>, String> {
    if response.truncated {
        return Err("Claude broker upstream response was incomplete".to_string());
    }
    if response.body.len() > MAX_BROKER_HTTP_BYTES {
        return Err("Claude broker upstream response exceeds the bounded capture".to_string());
    }
    if response.content_type.contains(['\r', '\n']) {
        return Err("Claude broker upstream content type is invalid".to_string());
    }
    let reason = if response.status == 200 {
        "OK"
    } else {
        "Upstream"
    };
    let mut bytes = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    )
    .into_bytes();
    bytes.extend_from_slice(&response.body);
    Ok(bytes)
}

#[cfg(any(target_os = "linux", test))]
fn is_deferred_tool_placeholder_declaration(tool: &Map<String, Value>) -> bool {
    if tool.get("name").and_then(Value::as_str) != Some(CLAUDE_DEFERRED_TOOL_PLACEHOLDER_NAME) {
        return false;
    }
    if tool.get("type").is_some() {
        return false;
    }
    if tool.get("defer_loading").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    let Some(schema) = tool.get("input_schema").and_then(Value::as_object) else {
        return false;
    };
    schema.get("type").and_then(Value::as_str) == Some("object")
        && schema
            .get("properties")
            .and_then(Value::as_object)
            .is_some_and(Map::is_empty)
        && schema
            .get("required")
            .is_none_or(|value| value.as_array().is_some_and(Vec::is_empty))
}

#[cfg(any(target_os = "linux", test))]
fn parse_broker_http_request(bytes: &[u8]) -> Result<ParsedClaudeBrokerRequest, String> {
    if bytes.len() > MAX_BROKER_HTTP_BYTES {
        return Err("Claude broker HTTP request exceeds the bounded capture".to_string());
    }
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "Claude broker HTTP request has no complete header".to_string())?;
    let head = std::str::from_utf8(&bytes[..split])
        .map_err(|_| "Claude broker HTTP header is not UTF-8".to_string())?;
    let body = &bytes[split + 4..];
    let mut lines = head.split("\r\n");
    let mut request_line = lines
        .next()
        .ok_or_else(|| "Claude broker HTTP request line is missing".to_string())?
        .split_whitespace();
    let method = request_line.next().unwrap_or_default();
    let path = request_line.next().unwrap_or_default();
    let (path, beta_query) = match (method, path) {
        ("POST", "/v1/messages?beta=true") => ("/v1/messages", true),
        ("POST", "/v1/messages/count_tokens?beta=true") => ("/v1/messages/count_tokens", true),
        (_, p) => (p, false),
    };
    let version = request_line.next().unwrap_or_default();
    if request_line.next().is_some()
        || !matches!(method, "HEAD" | "POST")
        || !path.starts_with('/')
        || path.contains(['?', '#'])
        || version != "HTTP/1.1"
    {
        return Err("Claude broker HTTP request line is unsupported".to_string());
    }
    let mut content_length = None;
    let mut content_type = None;
    let mut authorization = None;
    let mut api_key = None;
    let mut anthropic_headers = Vec::new();
    let mut seen = BTreeSet::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "Claude broker HTTP header is malformed".to_string())?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name.is_empty() || !seen.insert(name.clone()) {
            return Err("Claude broker HTTP header is empty or duplicated".to_string());
        }
        match name.as_str() {
            "content-length" => {
                content_length = Some(
                    value
                        .parse::<usize>()
                        .map_err(|_| "Claude broker content length is invalid".to_string())?,
                );
            }
            "content-type" => content_type = Some(value.to_ascii_lowercase()),
            "authorization" => {
                authorization = Some(ClaudeRequestAuthorization(value.as_bytes().to_vec()))
            }
            "x-api-key" => api_key = Some(ClaudeRequestAuthorization(value.as_bytes().to_vec())),
            "anthropic-version" | "anthropic-beta" => {
                if value.is_empty()
                    || value.len() > 2048
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t'))
                {
                    return Err("Claude broker version or capability header is invalid".to_string());
                }
                let header = if name == "anthropic-beta" {
                    "anthropic-beta"
                } else {
                    "anthropic-version"
                };
                anthropic_headers.push((header, value.to_string()));
            }
            "transfer-encoding" => {
                return Err("Claude broker transfer encoding is unsupported".to_string());
            }
            _ => {}
        }
    }
    if content_length.unwrap_or(0) != body.len() {
        return Err("Claude broker HTTP body length does not match".to_string());
    }
    if authorization.is_some() && api_key.is_some() {
        return Err("Claude broker request mixed OAuth and API-key authorization".to_string());
    }
    let mut model = None;
    let mut declared_tools = BTreeSet::new();
    if method == "POST" {
        if !content_type
            .as_deref()
            .is_some_and(|value| value.starts_with("application/json"))
        {
            return Err("Claude broker messages request is not JSON".to_string());
        }
        let UniqueJson(root) = serde_json::from_slice::<UniqueJson>(body)
            .map_err(|error| format!("Claude broker messages JSON is invalid: {error}"))?;
        let object = root
            .as_object()
            .ok_or_else(|| "Claude broker messages JSON is not an object".to_string())?;
        model = object
            .get("model")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        if model.is_none()
            || (path == "/v1/messages"
                && (object.get("stream").and_then(Value::as_bool) != Some(true)
                    || object.get("max_tokens").and_then(Value::as_u64).is_none()))
        {
            return Err("Claude broker messages request omitted its bound controls".to_string());
        }
        if let Some(tools) = object.get("tools") {
            let tools = tools
                .as_array()
                .ok_or_else(|| "Claude broker tools value is not an array".to_string())?;
            let mut seen_tool_names = BTreeSet::new();
            for tool in tools {
                let tool_object = tool
                    .as_object()
                    .ok_or_else(|| "Claude broker tool has no name".to_string())?;
                let name = tool_object
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .ok_or_else(|| "Claude broker tool has no name".to_string())?;
                if !seen_tool_names.insert(name.to_string()) {
                    return Err("Claude broker tool name is duplicated".to_string());
                }
                if is_deferred_tool_placeholder_declaration(tool_object) {
                    continue;
                }
                declared_tools.insert(name.to_string());
            }
        }
    }
    Ok(ParsedClaudeBrokerRequest {
        request: ClaudeBrokerRequest {
            method: method.to_string(),
            path: path.to_string(),
            body: body.to_vec(),
            model,
            declared_tools,
        },
        authorization: authorization.or(api_key),
        anthropic_headers,
        beta_query,
    })
}

impl ClaudeWholeCallWitness {
    fn summarize(&self, expected: &ClaudeBrokerBinding) -> ClaudeBrokerSummary {
        let mut failures = BTreeSet::new();
        if &self.binding != expected {
            failures.insert(ClaudeCoverageFailure::BrokerBindingMismatch);
        }
        if self.captures.len() > MAX_BROKER_EXCHANGES
            || self.unclassified_requests != 0
            || !self.seal.child_exit_observed
            || !self.seal.listener_closed
            || !self.seal.upstream_quiescent
            || self.seal.interrupted
        {
            failures.insert(ClaudeCoverageFailure::BrokerRequestCoverage);
        }
        let mut messages: Vec<ClaudeBrokerMessageEvidence> = Vec::new();
        let mut usage_by_model = BTreeMap::<String, ClaudeUsageCounters>::new();
        let mut models = BTreeSet::new();
        let mut message_indices = BTreeMap::<String, usize>::new();
        let mut local_head_seen = false;
        let mut primary_seen = false;
        for capture in &self.captures {
            if capture.request.method == "HEAD"
                && matches!(capture.request.path.as_str(), "/" | "/api/hello")
                && capture.request.body.is_empty()
            {
                if capture.forwarded || capture.response.is_some() || local_head_seen {
                    failures.insert(ClaudeCoverageFailure::BrokerRequestCoverage);
                }
                local_head_seen = true;
                continue;
            }
            if capture.request.method == "POST"
                && capture.request.path == "/v1/messages/count_tokens"
            {
                if capture.forwarded || capture.response.is_some() {
                    failures.insert(ClaudeCoverageFailure::BrokerRequestCoverage);
                }
                let requested_model = capture.request.model.as_deref();
                let primary_model = self.binding.requested_model();
                let allowed_tools = self.binding.allowed_tools();
                let known_primary =
                    !primary_model.is_empty() && requested_model == Some(primary_model);
                let known_auxiliary = !primary_model.is_empty()
                    && self
                        .binding
                        .auxiliary_model()
                        .is_some_and(|aux| aux != primary_model && requested_model == Some(aux))
                    && capture.request.declared_tools.is_empty();
                if known_primary {
                    if capture
                        .request
                        .declared_tools
                        .iter()
                        .any(|tool| !allowed_tools.contains(&tool.as_str()))
                    {
                        failures.insert(ClaudeCoverageFailure::BrokerRequestCoverage);
                    }
                } else if !known_auxiliary {
                    failures.insert(ClaudeCoverageFailure::FallbackOrAuxiliaryModel);
                }
                continue;
            }
            if capture.request.method != "POST" || capture.request.path != "/v1/messages" {
                failures.insert(ClaudeCoverageFailure::BrokerUnknownTraffic);
                continue;
            }
            let requested_model = capture.request.model.as_deref();
            let primary_model = self.binding.requested_model();
            let known_primary = !primary_model.is_empty() && requested_model == Some(primary_model);
            let known_auxiliary = !primary_model.is_empty()
                && self
                    .binding
                    .auxiliary_model()
                    .is_some_and(|aux| aux != primary_model && requested_model == Some(aux))
                && capture.request.declared_tools.is_empty();
            let allowed_tools = self.binding.allowed_tools();
            if known_primary {
                primary_seen |= capture.forwarded;
                if capture
                    .request
                    .declared_tools
                    .iter()
                    .any(|tool| !allowed_tools.contains(&tool.as_str()))
                {
                    failures.insert(ClaudeCoverageFailure::BrokerRequestCoverage);
                }
            } else if !known_auxiliary {
                failures.insert(ClaudeCoverageFailure::FallbackOrAuxiliaryModel);
            }
            if !capture.forwarded {
                failures.insert(ClaudeCoverageFailure::BrokerRequestCoverage);
                continue;
            }
            let Some(response) = capture.response.as_ref() else {
                failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
                continue;
            };
            if response.truncated {
                failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
            }
            if response.status != 200
                || !response
                    .content_type
                    .to_ascii_lowercase()
                    .starts_with("text/event-stream")
            {
                failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
                continue;
            }
            let parsed = parse_broker_sse_with_tools(&response.body, allowed_tools);
            failures.extend(parsed.failures);
            let Some(message) = parsed.message else {
                continue;
            };
            if requested_model != Some(message.observed_model.as_str()) {
                failures.insert(ClaudeCoverageFailure::ConflictingObservedModel);
            }
            if let Some(index) = message_indices.get(&message.message_id).copied() {
                failures.insert(ClaudeCoverageFailure::DuplicateMessage);
                let retained = &mut messages[index];
                if retained.observed_model != message.observed_model {
                    failures.insert(ClaudeCoverageFailure::ConflictingObservedModel);
                } else {
                    let (usage, overflowed) =
                        retained.usage.checked_componentwise_max(message.usage);
                    retained.usage = usage;
                    if overflowed {
                        failures.insert(ClaudeCoverageFailure::CounterOverflow);
                    }
                }
                continue;
            }
            message_indices.insert(message.message_id.clone(), messages.len());
            messages.push(message);
        }
        for message in &messages {
            models.insert(message.observed_model.clone());
            let model_usage = usage_by_model
                .entry(message.observed_model.clone())
                .or_default();
            match model_usage.checked_add(message.usage) {
                Some(total) => *model_usage = total,
                None => {
                    failures.insert(ClaudeCoverageFailure::CounterOverflow);
                }
            }
        }
        if !local_head_seen || !primary_seen || messages.is_empty() {
            failures.insert(ClaudeCoverageFailure::BrokerRequestCoverage);
        }
        ClaudeBrokerSummary {
            messages,
            usage_by_model,
            models,
            failures,
        }
    }
}

#[cfg(test)]
fn parse_broker_sse(body: &[u8]) -> ClaudeBrokerSseEvidence {
    parse_broker_sse_with_tools(body, &CLAUDE_NATIVE_TOOLS)
}

fn parse_broker_sse_with_tools(
    body: &[u8],
    expected_tools: &'static [&'static str],
) -> ClaudeBrokerSseEvidence {
    let mut failures = BTreeSet::new();
    if body.len() > MAX_BROKER_HTTP_BYTES {
        failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
        return ClaudeBrokerSseEvidence {
            message: None,
            failures,
        };
    }
    let body = match std::str::from_utf8(body) {
        Ok(body) => body,
        Err(error) => {
            failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
            // Only the UTF-8 prefix is parsed; the invalid tail remains a coverage failure.
            std::str::from_utf8(&body[..error.valid_up_to()]).unwrap_or_default()
        }
    };
    let mut message_id = None;
    let mut model = None;
    let mut usage = None;
    let mut stopped = false;
    let mut output_delta_seen = false;
    // A complete JSON value without the SSE event terminator is still a
    // truncated event, not a complete provider receipt.
    if !body.ends_with("\n\n") && !body.ends_with("\r\n\r\n") {
        failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
    }
    let mut events = 0usize;
    for line in body.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let Some(next_events) = events.checked_add(1) else {
            failures.insert(ClaudeCoverageFailure::CounterOverflow);
            break;
        };
        events = next_events;
        if events > MAX_BROKER_SSE_EVENTS {
            failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
            break;
        }
        let data = data.trim_start();
        if data == "[DONE]" {
            continue;
        }
        let UniqueJson(value) = match serde_json::from_str::<UniqueJson>(data) {
            Ok(value) => value,
            Err(error) => {
                failures.insert(if error.to_string().contains(DUPLICATE_WIRE_KEY_ERROR) {
                    ClaudeCoverageFailure::DuplicateWireKey
                } else {
                    ClaudeCoverageFailure::BrokerResponseCoverage
                });
                continue;
            }
        };
        let Some(event) = value.as_object() else {
            failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
            continue;
        };
        if stopped && event.get("type").and_then(Value::as_str) != Some("ping") {
            failures.insert(ClaudeCoverageFailure::UnexpectedEventOrder);
        }
        match event.get("type").and_then(Value::as_str) {
            Some("message_start") => {
                if message_id.is_some() || usage.is_some() {
                    failures.insert(ClaudeCoverageFailure::DuplicateMessage);
                    continue;
                }
                let Some(message) = event.get("message").and_then(Value::as_object) else {
                    failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
                    continue;
                };
                message_id = message
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string);
                model = message
                    .get("model")
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string);
                let Some(counters) = message.get("usage").and_then(Value::as_object) else {
                    failures.insert(ClaudeCoverageFailure::MissingUsage);
                    continue;
                };
                let mut parse_failures = BTreeSet::new();
                let counters = parse_start_usage(counters, &mut parse_failures);
                failures.extend(parse_failures);
                usage = Some(counters);
            }
            Some("message_delta") => {
                check_delta_model(event, model.as_deref(), &mut failures);
                let Some(counters) = event.get("usage").and_then(Value::as_object) else {
                    failures.insert(ClaudeCoverageFailure::MissingUsage);
                    continue;
                };
                let Some(usage) = usage.as_mut() else {
                    failures.insert(ClaudeCoverageFailure::MessageDeltaWithoutStart);
                    continue;
                };
                output_delta_seen |= update_output_usage(usage, counters, &mut failures);
            }
            Some("message_stop") => {
                if stopped || usage.is_none() {
                    failures.insert(ClaudeCoverageFailure::MessageStopWithoutStart);
                    continue;
                }
                stopped = true;
            }
            Some("content_block_start") => {
                check_content_block(event.get("content_block"), expected_tools, &mut failures);
            }
            Some("content_block_delta" | "content_block_stop" | "ping") => {}
            _ => {
                failures.insert(ClaudeCoverageFailure::BrokerResponseCoverage);
            }
        }
    }
    if usage.is_none() {
        failures.insert(ClaudeCoverageFailure::MissingUsage);
    }
    if !stopped || !output_delta_seen {
        failures.insert(ClaudeCoverageFailure::MessageNotStopped);
    }
    if message_id.is_none() {
        failures.insert(ClaudeCoverageFailure::MissingMessageId);
    }
    if model.is_none() {
        failures.insert(ClaudeCoverageFailure::MissingObservedModel);
    }
    let message = message_id
        .zip(model)
        .zip(usage)
        .map(
            |((message_id, observed_model), usage)| ClaudeBrokerMessageEvidence {
                message_id,
                observed_model,
                usage,
            },
        );
    ClaudeBrokerSseEvidence { message, failures }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaudeNativeMessageEvidence {
    pub(crate) session_id: String,
    pub(crate) message_id: String,
    pub(crate) observed_model: String,
    pub(crate) usage: ClaudeUsageCounters,
    pub(crate) stopped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaudeNativeEvidence {
    pub(crate) session_id: Option<String>,
    pub(crate) observed_model: Option<String>,
    /// None means unknown. The pinned stream has no served-effort observation;
    /// argv, init configuration, hook effort and request output_config are not one.
    pub(crate) observed_effort: Option<String>,
    pub(crate) messages: Vec<ClaudeNativeMessageEvidence>,
    pub(crate) failures: BTreeSet<ClaudeCoverageFailure>,
    pub(crate) result_text: Option<Vec<u8>>,
    reported_models: Option<BTreeSet<String>>,
    reported_model_usage: Option<BTreeMap<String, ClaudeUsageCounters>>,
    usage_lower_bound: Option<Usage>,
    complete: bool,
}

impl ClaudeNativeEvidence {
    /// Whole-call usage coverage is independent of served-effort qualification.
    pub(crate) fn complete(&self) -> bool {
        self.complete
    }

    pub(crate) fn identity_publication_refusal(
        &self,
        requested_model: Option<&str>,
        requested_effort: Option<&str>,
    ) -> Option<&'static str> {
        let Some(model) = self.observed_model() else {
            return Some("Claude served model is missing or conflicting");
        };
        if requested_model != Some(model) {
            return Some("Claude served model does not match the requested model");
        }
        if !super::effort_matches_request(requested_effort, self.observed_effort.as_deref()) {
            return Some("Claude served effort does not match the requested effort");
        }
        None
    }

    pub(crate) fn complete_usage(&self) -> Option<Usage> {
        self.complete.then_some(self.usage_lower_bound).flatten()
    }

    pub(crate) fn usage_lower_bound(&self) -> Option<Usage> {
        self.usage_lower_bound
    }

    pub(crate) fn observed_model(&self) -> Option<&str> {
        (!self.failures.iter().any(|failure| {
            matches!(
                failure,
                ClaudeCoverageFailure::MissingObservedModel
                    | ClaudeCoverageFailure::ConflictingObservedModel
                    | ClaudeCoverageFailure::AssistantModelConflict
                    | ClaudeCoverageFailure::FallbackOrAuxiliaryModel
                    | ClaudeCoverageFailure::FallbackObserved
            )
        }))
        .then_some(self.observed_model.as_deref())
        .flatten()
    }

    pub(crate) fn mark_interrupted(&mut self) {
        self.failures.insert(ClaudeCoverageFailure::Interrupted);
        self.complete = false;
    }

    pub(crate) fn attach_whole_call_witness(
        &mut self,
        witness: &ClaudeWholeCallWitness,
        expected_binding: &ClaudeBrokerBinding,
    ) {
        let summary = witness.summarize(expected_binding);
        self.failures.extend(summary.failures.iter().copied());
        let native_messages_match = self.messages.iter().all(|native| {
            summary.messages.iter().any(|captured| {
                captured.message_id == native.message_id
                    && captured.observed_model == native.observed_model
                    && captured.usage == native.usage
            })
        });
        if !native_messages_match {
            self.failures
                .insert(ClaudeCoverageFailure::BrokerResponseCoverage);
        }
        let primary_model = expected_binding.requested_model();
        let mut admitted_models = BTreeSet::from([primary_model.to_string()]);
        if let Some(aux) = expected_binding.auxiliary_model() {
            if aux != primary_model {
                admitted_models.insert(aux.to_string());
            }
        }
        if summary.models.is_empty()
            || !summary.models.is_subset(&admitted_models)
            || !summary.models.contains(primary_model)
            || self.reported_models.as_ref() != Some(&summary.models)
        {
            self.failures
                .insert(ClaudeCoverageFailure::ModelCoverageMissing);
        }
        let reported_usage_matches = self.reported_model_usage.as_ref().is_some_and(|reported| {
            reported.len() == summary.usage_by_model.len()
                && reported.iter().all(|(model, usage)| {
                    summary
                        .usage_by_model
                        .get(model)
                        .is_some_and(|captured| same_four_usage_buckets(*usage, *captured))
                })
        });
        if !reported_usage_matches {
            self.failures
                .insert(ClaudeCoverageFailure::AggregateCounterConflict);
        }

        let mut observed_messages = BTreeMap::<String, (String, ClaudeUsageCounters)>::new();
        for native in &self.messages {
            observed_messages.insert(
                native.message_id.clone(),
                (native.observed_model.clone(), native.usage),
            );
        }
        if !summary
            .failures
            .contains(&ClaudeCoverageFailure::BrokerBindingMismatch)
        {
            for captured in &summary.messages {
                match observed_messages.get_mut(&captured.message_id) {
                    Some((model, usage)) => {
                        if model != &captured.observed_model || *usage != captured.usage {
                            self.failures
                                .insert(ClaudeCoverageFailure::BrokerResponseCoverage);
                            let (retained, overflowed) =
                                usage.checked_componentwise_max(captured.usage);
                            *usage = retained;
                            if overflowed {
                                self.failures.insert(ClaudeCoverageFailure::CounterOverflow);
                            }
                        }
                    }
                    None => {
                        observed_messages.insert(
                            captured.message_id.clone(),
                            (captured.observed_model.clone(), captured.usage),
                        );
                    }
                }
            }
        }
        let mut merged_usage = ClaudeUsageCounters::default();
        let mut merged_usage_observed = false;
        for (_, usage) in observed_messages.values() {
            if !usage.has_observed_tokens() {
                continue;
            }
            match merged_usage.checked_add(*usage) {
                Some(next) => {
                    merged_usage = next;
                    merged_usage_observed = true;
                }
                None => {
                    self.failures.insert(ClaudeCoverageFailure::CounterOverflow);
                }
            }
        }
        if self.failures.iter().all(|failure| {
            matches!(
                failure,
                ClaudeCoverageFailure::NativeCoverageWitnessMissing
                    | ClaudeCoverageFailure::FallbackOrAuxiliaryModel
            )
        }) {
            self.failures
                .remove(&ClaudeCoverageFailure::NativeCoverageWitnessMissing);
            self.failures
                .remove(&ClaudeCoverageFailure::FallbackOrAuxiliaryModel);
        }
        if merged_usage_observed {
            match merged_usage.as_usage() {
                Some(usage) => self.usage_lower_bound = Some(usage),
                None => {
                    self.failures.insert(ClaudeCoverageFailure::CounterOverflow);
                }
            }
        }
        self.complete = self.failures.is_empty();
    }
}

#[derive(Debug)]
struct NativeCollector {
    expected_tools: &'static [&'static str],
    session_id: Option<String>,
    observed_model: Option<String>,
    messages: BTreeMap<String, ClaudeNativeMessageEvidence>,
    message_order: Vec<String>,
    active_by_session: BTreeMap<String, String>,
    output_delta_messages: BTreeSet<String>,
    assistant_messages: BTreeMap<String, (String, bool)>,
    assistant_uuids: BTreeSet<String>,
    failures: BTreeSet<ClaudeCoverageFailure>,
    init_seen: bool,
    result_seen: bool,
    result_success: bool,
    result_turns: Option<u64>,
    result_models: Option<BTreeSet<String>>,
    result_model_usage: Option<BTreeMap<String, ClaudeUsageCounters>>,
    result_usage: Option<ClaudeUsageCounters>,
    result_text: Option<Vec<u8>>,
    user_events: usize,
    tool_use_ids: BTreeSet<String>,
    result_begun_message_ids: Option<Vec<String>>,
}

impl Default for NativeCollector {
    fn default() -> Self {
        Self {
            expected_tools: &CLAUDE_NATIVE_TOOLS,
            session_id: None,
            observed_model: None,
            messages: BTreeMap::new(),
            message_order: Vec::new(),
            active_by_session: BTreeMap::new(),
            output_delta_messages: BTreeSet::new(),
            assistant_messages: BTreeMap::new(),
            assistant_uuids: BTreeSet::new(),
            failures: BTreeSet::new(),
            init_seen: false,
            result_seen: false,
            result_success: false,
            result_turns: None,
            result_models: None,
            result_model_usage: None,
            result_usage: None,
            result_text: None,
            user_events: 0,
            tool_use_ids: BTreeSet::new(),
            result_begun_message_ids: None,
        }
    }
}

impl NativeCollector {
    fn fail(&mut self, failure: ClaudeCoverageFailure) {
        self.failures.insert(failure);
    }

    fn bind_session(&mut self, value: Option<&Value>) -> Option<String> {
        let Some(session) = value
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            self.fail(ClaudeCoverageFailure::MissingSessionId);
            return None;
        };
        if self
            .session_id
            .as_deref()
            .is_some_and(|known| known != session)
        {
            self.fail(ClaudeCoverageFailure::ConflictingSessionId);
        } else {
            self.session_id.get_or_insert_with(|| session.to_string());
        }
        Some(session.to_string())
    }

    fn bind_model(&mut self, model: Option<&Value>) -> Option<String> {
        let Some(model) = model
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
        else {
            self.fail(ClaudeCoverageFailure::MissingObservedModel);
            return None;
        };
        if self
            .observed_model
            .as_deref()
            .is_some_and(|known| known != model)
        {
            self.fail(ClaudeCoverageFailure::ConflictingObservedModel);
        } else {
            self.observed_model.get_or_insert_with(|| model.to_string());
        }
        Some(model.to_string())
    }

    fn collect_start(&mut self, root: &Map<String, Value>, event: &Map<String, Value>) {
        let Some(session_id) = self.bind_session(root.get("session_id")) else {
            return;
        };
        let Some(message) = event.get("message").and_then(Value::as_object) else {
            self.fail(ClaudeCoverageFailure::MissingMessageId);
            return;
        };
        let Some(message_id) = message
            .get("id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
        else {
            self.fail(ClaudeCoverageFailure::MissingMessageId);
            return;
        };
        let Some(observed_model) = self.bind_model(message.get("model")) else {
            return;
        };
        if self.messages.contains_key(&message_id)
            || self.active_by_session.contains_key(&session_id)
            || self.messages.len() >= MAX_NATIVE_MESSAGES
        {
            self.fail(if self.messages.len() >= MAX_NATIVE_MESSAGES {
                ClaudeCoverageFailure::TooManyMessages
            } else {
                ClaudeCoverageFailure::DuplicateMessage
            });
            return;
        }
        let Some(usage) = message.get("usage").and_then(Value::as_object) else {
            self.fail(ClaudeCoverageFailure::MissingUsage);
            return;
        };
        let counters = parse_start_usage(usage, &mut self.failures);
        self.message_order.push(message_id.clone());
        self.active_by_session
            .insert(session_id.clone(), message_id.clone());
        self.messages.insert(
            message_id.clone(),
            ClaudeNativeMessageEvidence {
                session_id,
                message_id,
                observed_model,
                usage: counters,
                stopped: false,
            },
        );
    }

    fn collect_delta(&mut self, root: &Map<String, Value>, event: &Map<String, Value>) {
        check_delta_model(event, self.observed_model.as_deref(), &mut self.failures);
        let Some(session_id) = self.bind_session(root.get("session_id")) else {
            return;
        };
        let Some(message_id) = self.active_by_session.get(&session_id).cloned() else {
            self.fail(ClaudeCoverageFailure::MessageDeltaWithoutStart);
            return;
        };
        let Some(usage) = event.get("usage").and_then(Value::as_object) else {
            self.fail(ClaudeCoverageFailure::MissingUsage);
            return;
        };
        let Some(message) = self.messages.get_mut(&message_id) else {
            self.fail(ClaudeCoverageFailure::MessageDeltaWithoutStart);
            return;
        };
        if update_output_usage(&mut message.usage, usage, &mut self.failures) {
            self.output_delta_messages.insert(message_id);
        }
    }

    fn collect_stop(&mut self, root: &Map<String, Value>) {
        let Some(session_id) = self.bind_session(root.get("session_id")) else {
            return;
        };
        let Some(message_id) = self.active_by_session.remove(&session_id) else {
            self.fail(ClaudeCoverageFailure::MessageStopWithoutStart);
            return;
        };
        let Some(message) = self.messages.get_mut(&message_id) else {
            self.fail(ClaudeCoverageFailure::MessageStopWithoutStart);
            return;
        };
        let missing_counter = !self.output_delta_messages.contains(&message_id);
        message.stopped = true;
        if missing_counter {
            self.fail(ClaudeCoverageFailure::MissingCounter);
        }
    }

    fn collect_assistant(&mut self, root: &Map<String, Value>) {
        let Some(session_id) = self.bind_session(root.get("session_id")) else {
            return;
        };
        let Some(message) = root.get("message").and_then(Value::as_object) else {
            self.fail(ClaudeCoverageFailure::AssistantWithoutRawMessage);
            return;
        };
        let Some(message_id) = message.get("id").and_then(Value::as_str) else {
            self.fail(ClaudeCoverageFailure::AssistantWithoutRawMessage);
            return;
        };
        if let Some(model) = self.bind_model(message.get("model")) {
            if self
                .messages
                .get(message_id)
                .is_some_and(|raw| raw.observed_model != model)
            {
                self.fail(ClaudeCoverageFailure::AssistantModelConflict);
            }
        }
        if let Some(content) = message.get("content").and_then(Value::as_array) {
            for block in content {
                check_content_block(Some(block), self.expected_tools, &mut self.failures);
                if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                    if let Some(id) = block
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.tool_use_ids.insert(id.to_string());
                    }
                }
            }
        }
        // One API message can produce multiple complete assistant wrappers,
        // each with its own CLI UUID. Account the raw message only once, while
        // refusing a replayed UUID or an unidentifiable repeated wrapper.
        let uuid = root
            .get("uuid")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty());
        if root.contains_key("uuid") && uuid.is_none() {
            self.fail(ClaudeCoverageFailure::DuplicateMessage);
        }
        if uuid.is_some_and(|uuid| !self.assistant_uuids.insert(uuid.to_string())) {
            self.fail(ClaudeCoverageFailure::DuplicateMessage);
        }
        if self
            .assistant_messages
            .insert(message_id.to_string(), (session_id.clone(), uuid.is_some()))
            .is_some_and(|(previous_session, had_uuid)| {
                previous_session != session_id || !had_uuid || uuid.is_none()
            })
        {
            self.fail(ClaudeCoverageFailure::DuplicateMessage);
        }
    }

    fn collect_init(&mut self, root: &Map<String, Value>) {
        self.bind_session(root.get("session_id"));
        if self.init_seen {
            self.fail(ClaudeCoverageFailure::DuplicateInit);
            return;
        }
        self.init_seen = true;
        let tools = root
            .get("tools")
            .and_then(Value::as_array)
            .filter(|values| values.len() == self.expected_tools.len())
            .and_then(|values| {
                values
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<BTreeSet<_>>>()
            });
        if tools != Some(self.expected_tools.iter().copied().collect::<BTreeSet<_>>()) {
            self.fail(ClaudeCoverageFailure::EffectiveToolsConflict);
        }
        if !root
            .get("mcp_servers")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
        {
            self.fail(ClaudeCoverageFailure::EffectiveMcpConfiguration);
        }
    }

    fn collect_result(&mut self, root: &Map<String, Value>) {
        let result_session = self.bind_session(root.get("session_id"));
        if self.result_seen {
            self.fail(ClaudeCoverageFailure::DuplicateResult);
            return;
        }
        self.result_seen = true;
        self.result_success = root.get("subtype").and_then(Value::as_str) == Some("success")
            && root.get("is_error").and_then(Value::as_bool) == Some(false);
        if !self.result_success {
            self.fail(ClaudeCoverageFailure::UnsuccessfulResult);
        }
        if result_session.as_deref() != self.session_id.as_deref() {
            self.fail(ClaudeCoverageFailure::ResultSessionConflict);
        }
        self.result_turns = root.get("num_turns").and_then(Value::as_u64);
        if self.result_turns.is_none() {
            self.fail(ClaudeCoverageFailure::TurnCountMissing);
        }
        if let Some(begun_raw) = root.get("begun_message_ids") {
            match begun_raw.as_array() {
                Some(arr) => {
                    let ids: Option<Vec<String>> = arr
                        .iter()
                        .map(|v| v.as_str().filter(|s| !s.is_empty()).map(str::to_string))
                        .collect();
                    match ids {
                        Some(ids) => {
                            self.result_begun_message_ids = Some(ids);
                        }
                        None => {
                            self.fail(ClaudeCoverageFailure::TurnCountConflict);
                        }
                    }
                }
                None => {
                    self.fail(ClaudeCoverageFailure::TurnCountConflict);
                }
            }
        }
        self.result_models = root
            .get("modelUsage")
            .and_then(Value::as_object)
            .map(|models| models.keys().cloned().collect::<BTreeSet<_>>());
        if self.result_models.is_none() {
            self.fail(ClaudeCoverageFailure::ModelCoverageMissing);
        }
        self.result_model_usage = root
            .get("modelUsage")
            .and_then(Value::as_object)
            .map(|models| {
                models
                    .iter()
                    .filter_map(|(model, usage)| {
                        usage.as_object().map(|usage| {
                            (model.clone(), parse_result_usage(usage, &mut self.failures))
                        })
                    })
                    .collect::<BTreeMap<_, _>>()
            });
        if self.result_model_usage.as_ref().is_some_and(|usage| {
            self.result_models
                .as_ref()
                .is_none_or(|models| usage.len() != models.len())
        }) {
            self.fail(ClaudeCoverageFailure::MissingUsage);
        }
        let result_usage = root
            .get("modelUsage")
            .and_then(Value::as_object)
            .filter(|models| models.len() == 1)
            .and_then(|models| models.values().next())
            .and_then(Value::as_object)
            .map(|usage| parse_result_usage(usage, &mut self.failures));
        self.result_usage = result_usage;
        if self
            .result_models
            .as_ref()
            .is_some_and(|models| models.len() == 1)
            && self.result_usage.is_none()
        {
            self.fail(ClaudeCoverageFailure::MissingUsage);
        }
        self.result_text = root
            .get("result")
            .and_then(Value::as_str)
            .map(|value| value.as_bytes().to_vec());
        if self.result_text.is_none() {
            self.fail(ClaudeCoverageFailure::MissingResultText);
        }
    }

    fn finish(mut self) -> ClaudeNativeEvidence {
        if !self.init_seen {
            self.fail(ClaudeCoverageFailure::MissingInit);
        }
        if !self.result_seen {
            self.fail(ClaudeCoverageFailure::MissingResult);
        }
        if !self.active_by_session.is_empty()
            || self.messages.values().any(|message| !message.stopped)
        {
            self.fail(ClaudeCoverageFailure::MessageNotStopped);
        }
        if self.messages.is_empty()
            || self.assistant_messages.len() != self.messages.len()
            || self
                .assistant_messages
                .keys()
                .any(|message_id| !self.messages.contains_key(message_id))
        {
            self.fail(ClaudeCoverageFailure::AssistantWithoutRawMessage);
        }
        if let Some(begun) = &self.result_begun_message_ids {
            if begun != &self.message_order {
                self.fail(ClaudeCoverageFailure::TurnCountConflict);
            }
        }
        if let Some(turns) = self.result_turns {
            let valid_turns = usize::try_from(turns).ok().is_some_and(|turns| {
                turns == self.messages.len()
                    || (turns == self.user_events.saturating_add(1)
                        && self.user_events >= self.messages.len()
                        && self.user_events <= self.tool_use_ids.len())
            });
            if !valid_turns {
                self.fail(ClaudeCoverageFailure::TurnCountConflict);
            }
        }
        if let Some(result_models) = &self.result_models {
            let observed = self.observed_model.iter().cloned().collect::<BTreeSet<_>>();
            if result_models != &observed {
                self.fail(ClaudeCoverageFailure::FallbackOrAuxiliaryModel);
            }
        }
        let mut total = ClaudeUsageCounters::default();
        let mut observed = false;
        let mut counter_overflow = false;
        for message in self.messages.values() {
            if !message.usage.has_observed_tokens() {
                continue;
            }
            match total.checked_add(message.usage) {
                Some(next) => {
                    total = next;
                    observed = true;
                }
                None => counter_overflow = true,
            }
        }
        if counter_overflow {
            self.fail(ClaudeCoverageFailure::CounterOverflow);
        }
        let usage_lower_bound = observed.then(|| total.as_usage()).flatten();
        if observed && usage_lower_bound.is_none() {
            self.fail(ClaudeCoverageFailure::CounterOverflow);
        }
        if let Some(aggregate) = self.result_usage {
            if aggregate.input_tokens != total.input_tokens
                || aggregate.cache_creation_input_tokens != total.cache_creation_input_tokens
                || aggregate.cache_read_input_tokens != total.cache_read_input_tokens
                || aggregate.output_tokens != total.output_tokens
            {
                self.fail(ClaudeCoverageFailure::AggregateCounterConflict);
            }
        }
        // The pinned stdout protocol does not attest that every physical native call was
        // represented. Result/init/request aggregates are consistency guards only. Until a
        // separately source-bound whole-call witness is attached by this concrete launcher,
        // observed raw counters remain lower bounds and can never become complete accounting.
        self.fail(ClaudeCoverageFailure::NativeCoverageWitnessMissing);
        let messages = self
            .message_order
            .iter()
            .filter_map(|id| self.messages.get(id).cloned())
            .collect::<Vec<_>>();
        ClaudeNativeEvidence {
            session_id: self.session_id,
            observed_model: self.observed_model,
            // 2.1.137 forwards API message events but exposes no served effort.
            // Do not promote requested configuration or unknown wire fields.
            observed_effort: None,
            messages,
            complete: self.failures.is_empty(),
            failures: self.failures,
            result_text: self.result_text,
            reported_models: self.result_models,
            reported_model_usage: self.result_model_usage,
            usage_lower_bound,
        }
    }
}

fn same_four_usage_buckets(left: ClaudeUsageCounters, right: ClaudeUsageCounters) -> bool {
    left.input_tokens == right.input_tokens
        && left.cache_creation_input_tokens == right.cache_creation_input_tokens
        && left.cache_read_input_tokens == right.cache_read_input_tokens
        && left.output_tokens == right.output_tokens
}

pub(crate) fn collect_native_stream(bytes: &[u8], capture_truncated: bool) -> ClaudeNativeEvidence {
    collect_native_stream_with_tools(bytes, capture_truncated, &CLAUDE_NATIVE_TOOLS)
}

pub(crate) fn collect_native_stream_with_tools(
    bytes: &[u8],
    capture_truncated: bool,
    expected_tools: &'static [&'static str],
) -> ClaudeNativeEvidence {
    let mut collector = NativeCollector {
        expected_tools,
        ..NativeCollector::default()
    };
    if capture_truncated {
        collector.fail(ClaudeCoverageFailure::CaptureTruncated);
    }
    let bytes = if bytes.len() > MAX_NATIVE_STREAM_BYTES {
        collector.fail(ClaudeCoverageFailure::StreamTooLarge);
        &bytes[..MAX_NATIVE_STREAM_BYTES]
    } else {
        bytes
    };
    let line_count = bytes.split(|byte| *byte == b'\n').count();
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if index >= MAX_NATIVE_STREAM_LINES {
            collector.fail(ClaudeCoverageFailure::TooManyLines);
            break;
        }
        if line.is_empty() {
            if index + 1 != line_count {
                collector.fail(ClaudeCoverageFailure::EmptyLine);
            }
            continue;
        }
        let value = match serde_json::from_slice::<UniqueJson>(line) {
            Ok(UniqueJson(value)) => value,
            Err(error) if error.to_string().contains(DUPLICATE_WIRE_KEY_ERROR) => {
                collector.fail(ClaudeCoverageFailure::DuplicateWireKey);
                continue;
            }
            Err(_) => {
                collector.fail(ClaudeCoverageFailure::MalformedJson);
                continue;
            }
        };
        let Some(root) = value.as_object() else {
            collector.fail(ClaudeCoverageFailure::MalformedJson);
            continue;
        };
        let event_type = root.get("type").and_then(Value::as_str);
        let subtype = root.get("subtype").and_then(Value::as_str);
        if !(collector.init_seen || event_type == Some("system") && subtype == Some("init"))
            || (collector.result_seen && event_type != Some("result"))
        {
            collector.fail(ClaudeCoverageFailure::UnexpectedEventOrder);
        }
        // Complete subagent messages can share the parent's session ID. They
        // must not be mistaken for evidence from this non-delegating Worker.
        if root
            .get("parent_tool_use_id")
            .is_some_and(|id| !id.is_null())
            || root.get("agent_id").is_some_and(|id| !id.is_null())
        {
            collector.fail(ClaudeCoverageFailure::DelegationObserved);
        }
        if event_type.is_some_and(|value| value.contains("compact"))
            || subtype.is_some_and(|value| value.contains("compact"))
        {
            collector.fail(ClaudeCoverageFailure::CompactionObserved);
        }
        match event_type {
            Some("system") if subtype == Some("init") => collector.collect_init(root),
            Some("system") if subtype == Some("status") => {
                if root
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|status| status.contains("compact"))
                {
                    collector.fail(ClaudeCoverageFailure::CompactionObserved);
                }
                collector.bind_session(root.get("session_id"));
            }
            Some("system") if subtype == Some("thinking_tokens") => {
                collector.bind_session(root.get("session_id"));
            }
            Some("assistant") => collector.collect_assistant(root),
            Some("result") => collector.collect_result(root),
            Some("stream_event") => {
                let Some(event) = root.get("event").and_then(Value::as_object) else {
                    collector.fail(ClaudeCoverageFailure::UnknownStreamEvent);
                    continue;
                };
                match event.get("type").and_then(Value::as_str) {
                    Some("message_start") => collector.collect_start(root, event),
                    Some("message_delta") => collector.collect_delta(root, event),
                    Some("message_stop") => collector.collect_stop(root),
                    Some("content_block_start") => {
                        check_content_block(
                            event.get("content_block"),
                            collector.expected_tools,
                            &mut collector.failures,
                        );
                    }
                    Some("content_block_delta" | "content_block_stop" | "ping") => {}
                    Some(value) if value.contains("compact") => {
                        collector.fail(ClaudeCoverageFailure::CompactionObserved)
                    }
                    _ => collector.fail(ClaudeCoverageFailure::UnknownStreamEvent),
                }
            }
            Some("user" | "tool_progress" | "auth_status" | "rate_limit_event") => {
                collector.bind_session(root.get("session_id"));
                if event_type == Some("user") {
                    collector.user_events = collector.user_events.saturating_add(1);
                }
                if event_type == Some("tool_progress")
                    && !root
                        .get("tool_name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| collector.expected_tools.contains(&name))
                {
                    collector.fail(ClaudeCoverageFailure::EffectiveToolsConflict);
                }
            }
            _ => collector.fail(ClaudeCoverageFailure::UnknownStreamEvent),
        }
    }
    collector.finish()
}

/// Extracts workspace-contained file paths successfully read via Claude's
/// native `Read` tool (matched by `tool_use.id` -> non-error `tool_result`).
pub(crate) fn extract_read_only_inspected_paths(
    bytes: &[u8],
    cwd: &Path,
) -> BTreeSet<std::path::PathBuf> {
    let mut pending_reads: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
    let mut verified_by_id: BTreeMap<String, std::path::PathBuf> = BTreeMap::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut seen_result_ids: BTreeSet<String> = BTreeSet::new();
    let mut ambiguous_ids: BTreeSet<String> = BTreeSet::new();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return BTreeSet::new();
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(root)) = parse_unique_json_slice(trimmed.as_bytes()) else {
            continue;
        };
        let event_type = root.get("type").and_then(Value::as_str);
        if event_type == Some("assistant") {
            if let Some(content) = root
                .get("message")
                .and_then(|msg| msg.get("content"))
                .and_then(Value::as_array)
            {
                for block in content {
                    if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                        let Some(id) = block
                            .get("id")
                            .and_then(Value::as_str)
                            .filter(|id| !id.is_empty())
                        else {
                            continue;
                        };
                        if !seen_ids.insert(id.to_string()) {
                            pending_reads.remove(id);
                            verified_by_id.remove(id);
                            ambiguous_ids.insert(id.to_string());
                            continue;
                        }
                        if block.get("name").and_then(Value::as_str) == Some("Read") {
                            let path_str =
                                block
                                    .get("input")
                                    .and_then(Value::as_object)
                                    .and_then(|input| {
                                        let mut found: Option<&str> = None;
                                        for key in ["filePath", "file_path", "path"] {
                                            if let Some(value) = input.get(key) {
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
                                        found
                                    });
                            if let Some(path_str) = path_str {
                                if let Ok(normalized) =
                                    super::antigravity::verify_contained_source_path(
                                        Path::new(path_str),
                                        cwd,
                                    )
                                {
                                    pending_reads.insert(id.to_string(), normalized);
                                }
                            }
                        }
                    }
                }
            }
        } else if event_type == Some("user") {
            if let Some(content) = root
                .get("message")
                .and_then(|msg| msg.get("content"))
                .and_then(Value::as_array)
            {
                for block in content {
                    if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                        let is_error_ok = match block.get("is_error") {
                            None => true,
                            Some(value) => value.as_bool() == Some(false),
                        };
                        let status_ok = match block.get("status") {
                            None => true,
                            Some(value) => {
                                matches!(value.as_str(), Some("completed" | "succeeded" | "ok"))
                            }
                        };
                        if let Some(tool_use_id) = block.get("tool_use_id").and_then(Value::as_str)
                        {
                            if !seen_result_ids.insert(tool_use_id.to_string()) {
                                pending_reads.remove(tool_use_id);
                                verified_by_id.remove(tool_use_id);
                                ambiguous_ids.insert(tool_use_id.to_string());
                                continue;
                            }
                            if !ambiguous_ids.contains(tool_use_id) {
                                if let Some(path) = pending_reads.remove(tool_use_id) {
                                    if is_error_ok && status_ok {
                                        verified_by_id.insert(tool_use_id.to_string(), path);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    verified_by_id
        .into_iter()
        .filter(|(id, _)| !ambiguous_ids.contains(id))
        .map(|(_, path)| path)
        .collect()
}

fn counter(
    usage: &Map<String, Value>,
    name: &str,
    failures: &mut BTreeSet<ClaudeCoverageFailure>,
    required: bool,
) -> Option<u64> {
    match usage.get(name) {
        Some(value) => match value.as_u64() {
            Some(value) => Some(value),
            None => {
                failures.insert(ClaudeCoverageFailure::InvalidCounter);
                None
            }
        },
        None if required => {
            failures.insert(ClaudeCoverageFailure::MissingCounter);
            None
        }
        None => None,
    }
}

fn parse_start_usage(
    usage: &Map<String, Value>,
    failures: &mut BTreeSet<ClaudeCoverageFailure>,
) -> ClaudeUsageCounters {
    check_usage_iterations(usage, failures);
    let input_tokens = counter(usage, "input_tokens", failures, true);
    let cache_creation_input_tokens = counter(usage, "cache_creation_input_tokens", failures, true);
    let cache_read_input_tokens = counter(usage, "cache_read_input_tokens", failures, true);
    let output_tokens = counter(usage, "output_tokens", failures, false);
    let cache_creation = usage.get("cache_creation").and_then(Value::as_object);
    if cache_creation.is_none() {
        failures.insert(ClaudeCoverageFailure::MissingCounter);
    }
    let cache_creation_5m_input_tokens = cache_creation
        .and_then(|value| counter(value, "ephemeral_5m_input_tokens", failures, true));
    let cache_creation_1h_input_tokens = cache_creation
        .and_then(|value| counter(value, "ephemeral_1h_input_tokens", failures, true));
    if let (Some(total), Some(five), Some(one)) = (
        cache_creation_input_tokens,
        cache_creation_5m_input_tokens,
        cache_creation_1h_input_tokens,
    ) {
        if five.checked_add(one) != Some(total) {
            failures.insert(ClaudeCoverageFailure::ConflictingCacheBuckets);
        }
    }
    ClaudeUsageCounters {
        input_tokens: input_tokens.unwrap_or(0),
        cache_creation_input_tokens: cache_creation_input_tokens.unwrap_or(0),
        cache_read_input_tokens: cache_read_input_tokens.unwrap_or(0),
        // message_start may already include generated output. Retain this
        // lower bound; only a later message_delta finalizes the output count.
        output_tokens: output_tokens.unwrap_or(0),
        cache_creation_5m_input_tokens: cache_creation_5m_input_tokens.unwrap_or(0),
        cache_creation_1h_input_tokens: cache_creation_1h_input_tokens.unwrap_or(0),
        presence: ClaudeCounterPresence {
            input_tokens: input_tokens.is_some(),
            cache_creation_input_tokens: cache_creation_input_tokens.is_some(),
            cache_read_input_tokens: cache_read_input_tokens.is_some(),
            output_tokens: output_tokens.is_some(),
            cache_creation_5m_input_tokens: cache_creation_5m_input_tokens.is_some(),
            cache_creation_1h_input_tokens: cache_creation_1h_input_tokens.is_some(),
        },
    }
}

fn parse_result_usage(
    usage: &Map<String, Value>,
    failures: &mut BTreeSet<ClaudeCoverageFailure>,
) -> ClaudeUsageCounters {
    let input_tokens = counter(usage, "inputTokens", failures, true);
    let cache_creation_input_tokens = counter(usage, "cacheCreationInputTokens", failures, true);
    let cache_read_input_tokens = counter(usage, "cacheReadInputTokens", failures, true);
    let output_tokens = counter(usage, "outputTokens", failures, true);
    ClaudeUsageCounters {
        input_tokens: input_tokens.unwrap_or(0),
        cache_creation_input_tokens: cache_creation_input_tokens.unwrap_or(0),
        cache_read_input_tokens: cache_read_input_tokens.unwrap_or(0),
        output_tokens: output_tokens.unwrap_or(0),
        cache_creation_5m_input_tokens: 0,
        cache_creation_1h_input_tokens: 0,
        presence: ClaudeCounterPresence {
            input_tokens: input_tokens.is_some(),
            cache_creation_input_tokens: cache_creation_input_tokens.is_some(),
            cache_read_input_tokens: cache_read_input_tokens.is_some(),
            output_tokens: output_tokens.is_some(),
            ..ClaudeCounterPresence::default()
        },
    }
}

/// Both the API SSE and CLI wrappers carry cumulative output counts, not
/// additive deltas. A regression retains the observed floor and refuses coverage.
/// Contract: https://platform.claude.com/docs/en/build-with-claude/streaming
fn update_output_usage(
    retained: &mut ClaudeUsageCounters,
    usage: &Map<String, Value>,
    failures: &mut BTreeSet<ClaudeCoverageFailure>,
) -> bool {
    let output = counter(usage, "output_tokens", failures, true);
    check_usage_iterations(usage, failures);
    for key in usage.keys() {
        if !matches!(
            key.as_str(),
            "output_tokens"
                | "server_tool_use"
                | "input_tokens"
                | "cache_creation_input_tokens"
                | "cache_read_input_tokens"
                | "output_tokens_details"
        ) {
            failures.insert(ClaudeCoverageFailure::DuplicateCounter);
        }
    }
    for (field, retained_val, retained_presence) in [
        (
            "input_tokens",
            retained.input_tokens,
            retained.presence.input_tokens,
        ),
        (
            "cache_creation_input_tokens",
            retained.cache_creation_input_tokens,
            retained.presence.cache_creation_input_tokens,
        ),
        (
            "cache_read_input_tokens",
            retained.cache_read_input_tokens,
            retained.presence.cache_read_input_tokens,
        ),
    ] {
        if let Some(value) = usage.get(field) {
            match value.as_u64() {
                Some(delta_val) => {
                    if !retained_presence {
                        failures.insert(ClaudeCoverageFailure::DuplicateCounter);
                    } else if delta_val != retained_val {
                        failures.insert(ClaudeCoverageFailure::AggregateCounterConflict);
                    }
                }
                None => {
                    failures.insert(ClaudeCoverageFailure::InvalidCounter);
                }
            }
        }
    }
    if let Some(details) = usage.get("output_tokens_details") {
        match details {
            Value::Null => {}
            Value::Object(map) => {
                for key in map.keys() {
                    if key != "thinking_tokens" {
                        failures.insert(ClaudeCoverageFailure::DuplicateCounter);
                    }
                }
                if let Some(thinking) = map.get("thinking_tokens") {
                    match thinking.as_u64() {
                        Some(thinking_val) => {
                            if let Some(out) = output {
                                if thinking_val > out {
                                    failures
                                        .insert(ClaudeCoverageFailure::AggregateCounterConflict);
                                }
                            }
                        }
                        None => {
                            failures.insert(ClaudeCoverageFailure::InvalidCounter);
                        }
                    }
                }
            }
            _ => {
                failures.insert(ClaudeCoverageFailure::InvalidCounter);
            }
        }
    }
    let Some(output) = output else {
        return false;
    };
    if retained.presence.output_tokens && output < retained.output_tokens {
        failures.insert(ClaudeCoverageFailure::AggregateCounterConflict);
    }
    retained.output_tokens = retained.output_tokens.max(output);
    retained.presence.output_tokens = true;
    true
}

fn check_usage_iterations(
    usage: &Map<String, Value>,
    failures: &mut BTreeSet<ClaudeCoverageFailure>,
) {
    if usage
        .get("iterations")
        .is_some_and(|value| !value.is_null())
    {
        // This pin has no per-iteration accounting contract. In particular,
        // fallback attempts must never be hidden by the initial model label.
        failures.insert(ClaudeCoverageFailure::FallbackObserved);
    }
}

fn check_delta_model(
    event: &Map<String, Value>,
    expected: Option<&str>,
    failures: &mut BTreeSet<ClaudeCoverageFailure>,
) {
    // A model claim on a delta may corroborate message_start, but must never
    // conceal a contradiction or replace the response's original identity.
    if let Some(model) = event.get("delta").and_then(|delta| delta.get("model")) {
        if model.as_str().filter(|model| !model.is_empty()).is_none() {
            failures.insert(ClaudeCoverageFailure::MissingObservedModel);
        } else if model.as_str() != expected {
            failures.insert(ClaudeCoverageFailure::ConflictingObservedModel);
        }
    }
}

fn check_content_block(
    value: Option<&Value>,
    expected_tools: &[&str],
    failures: &mut BTreeSet<ClaudeCoverageFailure>,
) {
    let Some(block) = value.and_then(Value::as_object) else {
        failures.insert(ClaudeCoverageFailure::UnknownStreamEvent);
        return;
    };
    match block.get("type").and_then(Value::as_str) {
        Some("tool_use")
            if !block
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| expected_tools.contains(&name)) =>
        {
            failures.insert(ClaudeCoverageFailure::EffectiveToolsConflict);
        }
        Some("fallback") => {
            failures.insert(ClaudeCoverageFailure::FallbackObserved);
        }
        Some("server_tool_use" | "mcp_tool_use") => {
            failures.insert(ClaudeCoverageFailure::EffectiveToolsConflict);
        }
        None => {
            failures.insert(ClaudeCoverageFailure::UnknownStreamEvent);
        }
        _ => {}
    }
}

#[cfg(test)]
#[path = "claude/stream_regressions.rs"]
mod stream_regressions;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    mod claude_live_usage {
        use super::*;
        use crate::runtime_adapter::antigravity::parse_rfc3339_unix_seconds;

        fn now() -> i64 {
            parse_rfc3339_unix_seconds("2026-12-27T15:00:00+00:00").unwrap()
        }

        fn usage_json(
            five: Option<(f64, &str)>,
            seven: Option<(f64, &str)>,
            extra: bool,
        ) -> Vec<u8> {
            let window = |entry: Option<(f64, &str)>| match entry {
                Some((used, reset)) => {
                    json!({"utilization": used.round(), "utilization_precise": used, "resets_at": reset})
                }
                None => Value::Null,
            };
            serde_json::to_vec(&json!({
                "five_hour": window(five),
                "seven_day": window(seven),
                "seven_day_opus": null,
                "seven_day_sonnet": null,
                "extra_usage": {"is_enabled": extra, "monthly_limit": null, "used_credits": null, "utilization": null}
            }))
            .unwrap()
        }

        #[test]
        fn parses_real_observed_payload_and_summarizes() {
            let bytes = br#"{"five_hour":{"utilization":11.0,"utilization_precise":10.2,"resets_at":"2026-12-27T18:00:00+00:00"},"seven_day":{"utilization":61.0,"utilization_precise":60.8,"resets_at":"2026-12-31T10:00:00+00:00"},"seven_day_opus":null,"seven_day_sonnet":null,"extra_usage":{"is_enabled":false,"monthly_limit":null,"used_credits":null,"utilization":null}}"#;
            let obs = parse_claude_oauth_usage_response(bytes, 42).unwrap();
            assert_eq!(obs.windows.len(), 2);
            assert_eq!(obs.windows[0].id, "five_hour");
            assert_eq!(obs.windows[0].window_seconds, 18_000);
            assert_eq!(obs.windows[0].remaining_basis_points, 8_980);
            assert_eq!(obs.windows[1].id, "seven_day");
            assert_eq!(obs.windows[1].window_seconds, 604_800);
            assert_eq!(obs.windows[1].remaining_basis_points, 3_920);
            assert!(!obs.extra_usage_enabled);
            assert_eq!(obs.observed_at_unix_millis, 42);
            assert_eq!(obs.source_sha256.len(), 64);
            let summary = obs.summary_at(now()).unwrap();
            assert_eq!(summary.remaining_basis_points, 3_920);
            assert_eq!(summary.pressure_basis_points, 6_080);
            assert_eq!(summary.reset_remaining_basis_points, Some(5_417));
            assert!(!summary.exhausted);
            // Fallback to coarse `utilization` when no precise value is present.
            let coarse = parse_claude_oauth_usage_response(
                br#"{"five_hour":{"utilization":11.0,"resets_at":" "}}"#,
                1,
            )
            .unwrap();
            assert_eq!(coarse.windows[0].remaining_basis_points, 8_900);
            assert_eq!(coarse.windows[0].reset_time, None);
        }

        #[test]
        fn scarce_week_anchors_to_seven_day_with_no_burn_down() {
            let bytes = usage_json(
                Some((10.0, "2026-12-27T16:00:00Z")),
                Some((85.0, "2027-01-02T22:12:00Z")),
                false,
            );
            let summary = parse_claude_oauth_usage_response(&bytes, 1)
                .unwrap()
                .summary_at(now())
                .unwrap();
            assert_eq!(summary.remaining_basis_points, 1_500);
            assert_eq!(summary.reset_remaining_basis_points, Some(9_000));
            assert!(!summary.exhausted);
        }

        #[test]
        fn expiring_week_with_fresh_five_hour_burns_down() {
            let bytes = usage_json(
                Some((10.0, "2026-12-27T18:00:00Z")),
                Some((64.0, "2026-12-27T16:40:48Z")),
                false,
            );
            let summary = parse_claude_oauth_usage_response(&bytes, 1)
                .unwrap()
                .summary_at(now())
                .unwrap();
            assert_eq!(summary.remaining_basis_points, 3_600);
            assert_eq!(summary.pressure_basis_points, 6_400);
            assert_eq!(summary.reset_remaining_basis_points, Some(100));
        }

        #[test]
        fn expired_week_never_lets_five_hour_trigger_burn_down() {
            let bytes = usage_json(
                Some((20.0, "2026-12-27T16:00:00Z")),
                Some((64.0, "2026-12-27T14:59:00Z")),
                false,
            );
            let obs = parse_claude_oauth_usage_response(&bytes, 1).unwrap();
            let summary = obs.summary_at(now()).unwrap();
            assert_eq!(summary.remaining_basis_points, 8_000);
            assert_eq!(summary.reset_remaining_basis_points, None);
            assert!(!summary.exhausted);
            // Everything expired -> no summary.
            assert_eq!(obs.summary_at(now() + 86_400), None);
        }

        #[test]
        fn exhausted_week_depends_on_extra_usage() {
            let reset = "2026-12-31T10:00:00Z";
            let off = parse_claude_oauth_usage_response(
                &usage_json(
                    Some((10.0, "2026-12-27T18:00:00Z")),
                    Some((100.0, reset)),
                    false,
                ),
                1,
            )
            .unwrap()
            .summary_at(now())
            .unwrap();
            assert_eq!(
                off,
                ClaudeQuotaSummary {
                    remaining_basis_points: 0,
                    pressure_basis_points: 10_000,
                    reset_remaining_basis_points: Some(5_417),
                    exhausted: true,
                }
            );
            let on = parse_claude_oauth_usage_response(
                &usage_json(
                    Some((10.0, "2026-12-27T18:00:00Z")),
                    Some((100.0, reset)),
                    true,
                ),
                1,
            )
            .unwrap();
            assert!(on.extra_usage_enabled);
            let on = on.summary_at(now()).unwrap();
            assert_eq!(on.remaining_basis_points, 0);
            assert_eq!(on.pressure_basis_points, 10_000);
            assert!(!on.exhausted);
        }

        #[test]
        fn rejects_malformed_out_of_range_and_oversized_payloads() {
            let ok = br#"{"five_hour":{"utilization":1.0}}"#;
            assert!(parse_claude_oauth_usage_response(ok, 0).is_err());
            assert!(parse_claude_oauth_usage_response(b"", 1).is_err());
            assert!(parse_claude_oauth_usage_response(b"[1]", 1).is_err());
            assert!(parse_claude_oauth_usage_response(b"{not json", 1).is_err());
            assert!(parse_claude_oauth_usage_response(b"{}", 1).is_err());
            assert!(parse_claude_oauth_usage_response(
                br#"{"five_hour":null,"seven_day":null}"#,
                1
            )
            .is_err());
            let clamped =
                parse_claude_oauth_usage_response(br#"{"five_hour":{"utilization":100.5}}"#, 1)
                    .unwrap();
            assert_eq!(clamped.windows[0].remaining_basis_points, 0);
            assert!(
                parse_claude_oauth_usage_response(br#"{"five_hour":{"utilization":NaN}}"#, 1)
                    .is_err()
            );
            assert!(
                parse_claude_oauth_usage_response(br#"{"seven_day":{"utilization":-1.0}}"#, 1)
                    .is_err()
            );
            assert!(parse_claude_oauth_usage_response(br#"{"seven_day":{}}"#, 1).is_err());
            assert!(parse_claude_oauth_usage_response(br#"{"seven_day":[]}"#, 1).is_err());
            let mut oversized = br#"{"five_hour":{"utilization":1.0},"pad":""#.to_vec();
            oversized.extend(std::iter::repeat_n(b'a', MAX_CLAUDE_USAGE_BYTES));
            oversized.extend_from_slice(b"\"}");
            assert!(parse_claude_oauth_usage_response(&oversized, 1).is_err());
        }

        #[cfg(unix)]
        #[test]
        fn credentials_gate_is_offline_and_fail_safe() {
            let dir = tempfile::tempdir().unwrap();
            // Missing file.
            assert_eq!(
                discover_claude_live_usage_from_config_dir(dir.path(), 2_000).unwrap(),
                None
            );
            let creds = dir.path().join(".credentials.json");
            std::fs::write(
                &creds,
                r#"{"claudeAiOauth":{"accessToken":"secret-token","expiresAt":1000}}"#,
            )
            .unwrap();
            // Expired -> no token, no network.
            assert!(read_claude_oauth_access_token(dir.path(), 2_000).is_none());
            assert_eq!(
                discover_claude_live_usage_from_config_dir(dir.path(), 2_000).unwrap(),
                None
            );
            // Unexpired -> token extracted; test builds never reach the network.
            let token = read_claude_oauth_access_token(dir.path(), 500).unwrap();
            assert_eq!(token.as_str(), "secret-token");
            assert_eq!(
                discover_claude_live_usage_from_config_dir(dir.path(), 500).unwrap(),
                None
            );
            // Malformed / tokenless credentials.
            assert!(claude_oauth_access_token_from_credentials(b"{", 1).is_none());
            assert!(
                claude_oauth_access_token_from_credentials(br#"{"claudeAiOauth":{}}"#, 1).is_none()
            );
            assert!(claude_oauth_access_token_from_credentials(
                br#"{"claudeAiOauth":{"accessToken":" "}}"#,
                1
            )
            .is_none());
            // No expiry field is accepted.
            assert!(claude_oauth_access_token_from_credentials(
                br#"{"claudeAiOauth":{"accessToken":"t"}}"#,
                1
            )
            .is_some());
        }

        #[cfg(unix)]
        #[test]
        fn credentials_symlink_is_not_followed() {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("real.json");
            std::fs::write(&target, r#"{"claudeAiOauth":{"accessToken":"t"}}"#).unwrap();
            std::os::unix::fs::symlink(&target, dir.path().join(".credentials.json")).unwrap();
            assert!(read_claude_oauth_access_token(dir.path(), 1).is_none());
        }
    }

    fn line(value: Value) -> String {
        serde_json::to_string(&value).unwrap()
    }

    pub(super) fn exact_stream(extra: impl IntoIterator<Item = Value>) -> Vec<u8> {
        let mut events = vec![json!({
            "type":"system","subtype":"init","session_id":"session-1",
            "tools":["Read","Glob","Grep","Edit","Write","Bash"],"mcp_servers":[]
        })];
        events.extend(extra);
        events
            .into_iter()
            .map(line)
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes()
    }

    fn message_events(id: &str, model: &str) -> Vec<Value> {
        vec![
            json!({"type":"stream_event","session_id":"session-1","event":{
            "type":"message_start","message":{"id":id,"model":model,"usage":{
                "input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":3,
                "output_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3}
            }}}}),
            json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_delta","usage":{"output_tokens":7}}}),
            json!({"type":"stream_event","session_id":"session-1","event":{"type":"message_stop"}}),
            json!({"type":"assistant","session_id":"session-1","message":{"id":id,"model":model}}),
        ]
    }

    pub(super) fn identity_stream(model: &str) -> Vec<Value> {
        let mut events = message_events("msg-identity", model);
        events.push(json!({"type":"result","subtype":"success","is_error":false,
            "session_id":"session-1","num_turns":1,"result":"done",
            "modelUsage":{(model):{"inputTokens":10,"cacheCreationInputTokens":5,
                "cacheReadInputTokens":3,"outputTokens":7}}}));
        events
    }

    #[test]
    fn native_identity_refuses_missing_and_mismatched_served_model() {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[0]["event"]["message"]
            .as_object_mut()
            .unwrap()
            .remove("model");
        let missing = collect_native_stream(&exact_stream(events), false);
        assert!(missing.observed_model().is_none());
        assert_eq!(
            missing.identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), Some("high")),
            Some("Claude served model is missing or conflicting")
        );

        let mismatch =
            collect_native_stream(&exact_stream(identity_stream("claude-sonnet-4-5")), false);
        assert_eq!(mismatch.observed_model(), Some("claude-sonnet-4-5"));
        assert_eq!(
            mismatch.identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), Some("high")),
            Some("Claude served model does not match the requested model")
        );
    }

    #[test]
    fn native_stream_effort_remains_unknown_despite_unrecognized_effort_fields() {
        for claimed in [json!("high"), json!("low"), json!("unknown"), Value::Null] {
            let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
            for event in &mut events {
                event["effort"] = claimed.clone();
                event["observed_effort"] = claimed.clone();
                event["output_config"] = json!({"effort":claimed});
            }
            events[0]["event"]["message"]["effort"] = claimed.clone();
            let evidence = collect_native_stream(&exact_stream(events), false);
            assert_eq!(
                evidence.observed_model(),
                Some(CLAUDE_MANAGED_PRIMARY_MODEL)
            );
            assert_eq!(evidence.observed_effort, None);
            for requested in [Some("high"), Some("low")] {
                assert_eq!(
                    evidence.identity_publication_refusal(
                        Some(CLAUDE_MANAGED_PRIMARY_MODEL),
                        requested
                    ),
                    None
                );
            }
            assert!(evidence.usage_lower_bound().is_some());
        }
    }

    #[test]
    fn native_identity_refuses_mismatched_effort_independently_of_usage() {
        let mut evidence = collect_native_stream(
            &exact_stream(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)),
            false,
        );
        // Synthetic matcher coverage only: no event in this pin can supply this value.
        evidence.observed_effort = Some("low".to_string());
        assert_eq!(
            evidence.identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), Some("high")),
            Some("Claude served effort does not match the requested effort")
        );
        assert!(evidence
            .identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), None)
            .is_some());
        assert!(evidence
            .identity_publication_refusal(None, Some("low"))
            .is_some());
        assert_eq!(
            evidence.identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), Some("low")),
            None
        );
        assert!(!evidence.complete());
    }

    #[test]
    fn exact_native_stream_retains_identity_ids_presence_and_disjoint_cache_totals() {
        let mut events = message_events("msg-1", "claude-sonnet-4-5");
        events.push(json!({"type":"result","subtype":"success","is_error":false,
            "session_id":"session-1","num_turns":1,"result":"done",
            "modelUsage":{"claude-sonnet-4-5":{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7}}}));
        let evidence = collect_native_stream(&exact_stream(events), false);
        assert!(!evidence.complete(), "{:?}", evidence.failures);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::NativeCoverageWitnessMissing));
        assert_eq!(evidence.session_id.as_deref(), Some("session-1"));
        assert_eq!(
            evidence.observed_model.as_deref(),
            Some("claude-sonnet-4-5")
        );
        assert_eq!(evidence.messages[0].message_id, "msg-1");
        assert!(
            evidence.messages[0]
                .usage
                .presence
                .cache_creation_5m_input_tokens
        );
        assert!(
            evidence.messages[0]
                .usage
                .presence
                .cache_creation_1h_input_tokens
        );
        assert!(evidence.complete_usage().is_none());
        assert_eq!(evidence.usage_lower_bound().unwrap().input_tokens, 18);
        assert_eq!(evidence.usage_lower_bound().unwrap().output_tokens, 7);
        assert_eq!(evidence.usage_lower_bound().unwrap().total_tokens, 25);
    }

    #[test]
    fn incomplete_native_streams_keep_lower_bounds_and_never_claim_complete_coverage() {
        for failure in [
            "truncated",
            "duplicate",
            "compaction",
            "fallback",
            "missing",
        ] {
            let mut events = message_events("msg-1", "claude-sonnet-4-5");
            match failure {
                "duplicate" => events.insert(1, events[0].clone()),
                "compaction" => events.push(
                    json!({"type":"system","subtype":"compact_boundary","session_id":"session-1"}),
                ),
                "missing" => {
                    events.pop();
                }
                _ => {}
            }
            events.push(json!({"type":"result","subtype":"success","is_error":false,
                "session_id":"session-1","num_turns":1,"result":"partial",
                "modelUsage": if failure == "fallback" {
                    json!({"claude-sonnet-4-5":{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7},"claude-haiku-4-5":{"inputTokens":0,"cacheCreationInputTokens":0,"cacheReadInputTokens":0,"outputTokens":0}})
                } else { json!({"claude-sonnet-4-5":{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7}}) }}));
            let evidence = collect_native_stream(&exact_stream(events), failure == "truncated");
            assert!(!evidence.complete(), "{failure}: {:?}", evidence.failures);
            assert!(evidence.complete_usage().is_none(), "{failure}");
            assert!(evidence.usage_lower_bound().is_some(), "{failure}");
        }
    }

    #[test]
    fn malformed_conflicting_and_overflow_counters_fail_closed() {
        let mut conflict = message_events("msg-1", "claude-sonnet-4-5");
        conflict[0]["event"]["message"]["usage"]["cache_creation"]["ephemeral_1h_input_tokens"] =
            json!(4);
        conflict.push(json!({"type":"result","subtype":"success","is_error":false,"session_id":"session-1","num_turns":1,"result":"x","modelUsage":{"claude-sonnet-4-5":{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7}}}));
        let evidence = collect_native_stream(&exact_stream(conflict), false);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::ConflictingCacheBuckets));

        let mut aggregate_conflict = message_events("msg-1", "claude-sonnet-4-5");
        aggregate_conflict.push(json!({"type":"result","subtype":"success","is_error":false,"session_id":"session-1","num_turns":1,"result":"x","modelUsage":{"claude-sonnet-4-5":{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":8}}}));
        let aggregate_conflict = collect_native_stream(&exact_stream(aggregate_conflict), false);
        assert!(aggregate_conflict
            .failures
            .contains(&ClaudeCoverageFailure::AggregateCounterConflict));
        assert!(aggregate_conflict.usage_lower_bound().is_some());

        let bytes = exact_stream([
            json!({"type":"stream_event","session_id":"session-1","event":{
            "type":"message_start","message":{"id":"msg-1","model":"claude-sonnet-4-5","usage":{
                "input_tokens":u64::MAX,"cache_creation_input_tokens":1,"cache_read_input_tokens":0,
                "cache_creation":{"ephemeral_5m_input_tokens":1,"ephemeral_1h_input_tokens":0}
            }}}}),
        ]);
        let overflow = collect_native_stream(&bytes, true);
        assert!(overflow
            .failures
            .contains(&ClaudeCoverageFailure::CounterOverflow));
        assert!(!overflow.complete());

        let duplicate_input_tokens = br#"{"type":"stream_event","session_id":"session-1","event":{"type":"message_start","message":{"id":"msg-1","model":"claude-sonnet-4-5","usage":{"input_tokens":99,"input_tokens":10,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":0}}}}"#;
        let duplicate_input_tokens = collect_native_stream(duplicate_input_tokens, false);
        assert!(duplicate_input_tokens
            .failures
            .contains(&ClaudeCoverageFailure::DuplicateWireKey));
        assert!(duplicate_input_tokens.messages.is_empty());
    }

    pub(super) fn broker_binding() -> ClaudeBrokerBinding {
        unbound_broker_binding()
            .with_requested_model(CLAUDE_MANAGED_PRIMARY_MODEL)
            .unwrap()
    }

    pub(super) fn unbound_broker_binding() -> ClaudeBrokerBinding {
        ClaudeBrokerBinding::new(
            "parent-nonce-1".to_string(),
            "launch-digest-1".to_string(),
            "selected-account-binding-1".to_string(),
            41,
            9_999_999,
            ClaudeTransportAuthMode::BareApiKey,
        )
        .unwrap()
        .with_requested_model(CLAUDE_MANAGED_PRIMARY_MODEL)
        .unwrap()
        .with_auxiliary_model(TEST_CLAUDE_AUXILIARY_MODEL)
        .unwrap()
    }

    pub(super) fn broker_request(model: &str, tools: &[&str]) -> Vec<u8> {
        let tools = tools
            .iter()
            .map(|name| json!({"name":name,"input_schema":{"type":"object"}}))
            .collect::<Vec<_>>();
        let body = serde_json::to_vec(&json!({
            "model":model,
            "max_tokens":256,
            "stream":true,
            "messages":[{"role":"user","content":"synthetic"}],
            "tools":tools
        }))
        .unwrap();
        let mut request = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nx-api-key: fake-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        request
    }

    fn broker_sse(id: &str, model: &str) -> Vec<u8> {
        let start = json!({"type":"message_start","message":{
            "id":id,"model":model,"usage":{
                "input_tokens":10,"cache_creation_input_tokens":5,
                "cache_read_input_tokens":3,"output_tokens":0,
                "cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3}
            }
        }});
        let delta = json!({"type":"message_delta","usage":{"output_tokens":7}});
        let stop = json!({"type":"message_stop"});
        format!(
            "event: message_start\ndata: {}\n\nevent: message_delta\ndata: {}\n\nevent: message_stop\ndata: {}\n\n",
            line(start),
            line(delta),
            line(stop)
        )
        .into_bytes()
    }

    #[test]
    fn parent_broker_preserves_native_message_capability_headers_and_beta_query() {
        let binding = broker_binding();
        let grant = ClaudeTransportCredentialGrant::new(binding, b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        let request = String::from_utf8(broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[])).unwrap();
        let request = request.replacen(
            "POST /v1/messages HTTP/1.1\r\n",
            "POST /v1/messages?beta=true HTTP/1.1\r\nanthropic-version: 2023-06-01\r\nanthropic-beta: fixture-a,fixture-b\r\n",
            1,
        );
        broker
            .handle_http(request.as_bytes(), |upstream| {
                assert!(upstream.beta_query);
                assert_eq!(
                    upstream.anthropic_headers,
                    &[
                        ("anthropic-version", "2023-06-01".to_string()),
                        ("anthropic-beta", "fixture-a,fixture-b".to_string()),
                    ]
                );
                Ok(ClaudeBrokerUpstreamResponse {
                    status: 200,
                    content_type: "text/event-stream".into(),
                    body: broker_sse("msg-fixture", CLAUDE_MANAGED_PRIMARY_MODEL),
                    truncated: false,
                })
            })
            .unwrap();
        assert!(
            parse_broker_http_request(request.replace("beta=true", "beta=false").as_bytes())
                .is_err()
        );
    }

    #[test]
    fn parent_broker_terminates_head_and_seals_known_auxiliary_plus_primary_calls() {
        let binding = broker_binding();
        let grant =
            ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        let mut forwarded = 0usize;
        let head = broker
            .handle_http(
                b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                |_| -> Result<ClaudeBrokerUpstreamResponse, String> {
                    panic!("HEAD must terminate locally")
                },
            )
            .unwrap();
        assert_eq!(head, LOCAL_HEAD_RESPONSE);
        let calls = [
            ("msg-aux", TEST_CLAUDE_AUXILIARY_MODEL, Vec::new()),
            ("msg-main-1", CLAUDE_MANAGED_PRIMARY_MODEL, vec!["Read"]),
            (
                "msg-main-2",
                CLAUDE_MANAGED_PRIMARY_MODEL,
                vec!["Edit", "Read"],
            ),
            ("msg-main-3", CLAUDE_MANAGED_PRIMARY_MODEL, vec!["Read"]),
        ];
        for (id, model, tools) in &calls {
            let response = broker
                .handle_http(&broker_request(model, tools), |request| {
                    assert_eq!(request.auth_mode(), ClaudeTransportAuthMode::BareApiKey);
                    assert_eq!(request.authorization_header_name(), "x-api-key");
                    assert_eq!(request.authorization_value(), b"fake-key");
                    assert!(!request.request_body().is_empty());
                    forwarded += 1;
                    Ok(ClaudeBrokerUpstreamResponse {
                        status: 200,
                        content_type: "text/event-stream".to_string(),
                        body: broker_sse(id, model),
                        truncated: false,
                    })
                })
                .unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        }
        assert_eq!(forwarded, 4);
        let witness = broker.seal(ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: true,
            upstream_quiescent: true,
            interrupted: false,
        });

        let mut events = Vec::new();
        for id in ["msg-main-1", "msg-main-2", "msg-main-3"] {
            events.extend(message_events(id, CLAUDE_MANAGED_PRIMARY_MODEL));
        }
        events.push(json!({"type":"result","subtype":"success","is_error":false,
            "session_id":"session-1","num_turns":3,"result":"done","modelUsage":{
                (CLAUDE_MANAGED_PRIMARY_MODEL):{"inputTokens":30,"cacheCreationInputTokens":15,"cacheReadInputTokens":9,"outputTokens":21},
                (TEST_CLAUDE_AUXILIARY_MODEL):{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7}
            }}));
        let mut evidence = collect_native_stream(&exact_stream(events), false);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::FallbackOrAuxiliaryModel));
        evidence.attach_whole_call_witness(&witness, &binding);
        assert!(evidence.complete(), "{:?}", evidence.failures);
        assert_eq!(evidence.observed_effort, None);
        assert_eq!(
            evidence.identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), Some("high")),
            None
        );
        assert_eq!(evidence.complete_usage().unwrap().input_tokens, 72);
        assert_eq!(evidence.complete_usage().unwrap().output_tokens, 28);
        assert_eq!(evidence.complete_usage().unwrap().total_tokens, 100);
    }

    #[test]
    fn oauth_broker_grant_is_bearer_bound_and_debug_redacted() {
        let binding = ClaudeBrokerBinding::new(
            "parent-nonce-1".to_string(),
            "launch-digest-1".to_string(),
            "selected-account-binding-1".to_string(),
            41,
            9_999_999,
            ClaudeTransportAuthMode::OAuthBearer,
        )
        .unwrap()
        .with_requested_model(CLAUDE_MANAGED_PRIMARY_MODEL)
        .unwrap();
        let grant = ClaudeTransportCredentialGrant::new(
            binding,
            b"fake-child-oauth-grant-for-relay".to_vec(),
        )
        .unwrap();
        assert_eq!(
            grant.authorization_value(),
            b"Bearer fake-child-oauth-grant-for-relay"
        );
        let debug = format!("{grant:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("fake-child-oauth-grant-for-relay"));
        assert!(!debug.contains("selected-account-binding-1"));
        assert!(!debug.contains("parent-nonce-1"));
    }

    #[test]
    fn incomplete_broker_coverage_keeps_auxiliary_and_primary_counter_floors() {
        let binding = broker_binding();
        let grant =
            ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        broker
            .handle_http(
                b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                |_| -> Result<ClaudeBrokerUpstreamResponse, String> { unreachable!() },
            )
            .unwrap();
        broker
            .handle_http(&broker_request(TEST_CLAUDE_AUXILIARY_MODEL, &[]), |_| {
                Ok(ClaudeBrokerUpstreamResponse {
                    status: 200,
                    content_type: "text/event-stream".to_string(),
                    body: broker_sse("msg-aux", TEST_CLAUDE_AUXILIARY_MODEL),
                    truncated: false,
                })
            })
            .unwrap();
        let partial_start = json!({"type":"message_start","message":{
            "id":"msg-main-1","model":CLAUDE_MANAGED_PRIMARY_MODEL,"usage":{
                "input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":3,
                "output_tokens":0,"cache_creation":{
                    "ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3
                }
            }
        }});
        let refusal = broker
            .handle_http(
                &broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &["Read"]),
                |_| {
                    Ok(ClaudeBrokerUpstreamResponse {
                        status: 200,
                        content_type: "text/event-stream".to_string(),
                        body: format!("data: {}\n\n", line(partial_start)).into_bytes(),
                        truncated: true,
                    })
                },
            )
            .unwrap_err();
        assert!(refusal.contains("upstream response was incomplete"));
        let witness = broker.seal(ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: true,
            upstream_quiescent: true,
            interrupted: false,
        });

        let mut events = message_events("msg-main-1", CLAUDE_MANAGED_PRIMARY_MODEL);
        events.push(json!({"type":"result","subtype":"success","is_error":false,
            "session_id":"session-1","num_turns":1,"result":"done","modelUsage":{
                (CLAUDE_MANAGED_PRIMARY_MODEL):{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7},
                (TEST_CLAUDE_AUXILIARY_MODEL):{"inputTokens":10,"cacheCreationInputTokens":5,"cacheReadInputTokens":3,"outputTokens":7}
            }}));
        let mut evidence = collect_native_stream(&exact_stream(events), false);
        evidence.attach_whole_call_witness(&witness, &binding);

        assert!(!evidence.complete());
        assert!(evidence.complete_usage().is_none());
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::BrokerResponseCoverage));
        let lower_bound = evidence.usage_lower_bound().unwrap();
        assert_eq!(lower_bound.input_tokens, 36);
        assert_eq!(lower_bound.output_tokens, 14);
        assert_eq!(lower_bound.total_tokens, 50);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn truncated_upstream_http_keeps_complete_sse_event_prefix_for_private_accounting() {
        let start = json!({"type":"message_start","message":{
            "id":"msg-partial","model":CLAUDE_MANAGED_PRIMARY_MODEL,"usage":{
                "input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":3,
                "output_tokens":0,"cache_creation":{
                    "ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3
                }
            }
        }});
        let body = format!("data: {}\n\n", line(start)).into_bytes();
        let mut http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
            body.len() + 64
        )
        .into_bytes();
        http.extend_from_slice(&body);
        let response = parse_upstream_http_response(&http, false).unwrap();
        assert!(response.truncated);
        assert!(broker_child_response(&response).is_err());
        let parsed = parse_broker_sse(&response.body);
        assert!(parsed.message.is_some());
        assert!(parsed
            .failures
            .contains(&ClaudeCoverageFailure::MessageNotStopped));
        let message = parsed.message.unwrap();
        assert_eq!(message.usage.input_tokens, 10);
        assert_eq!(message.usage.cache_creation_input_tokens, 5);
        assert_eq!(message.usage.cache_read_input_tokens, 3);
        // The start reports zero, but supplies no final output delta.
        assert!(message.usage.presence.output_tokens);
    }

    #[test]
    fn invalid_utf8_tail_keeps_complete_sse_message_floor_and_marks_incomplete() {
        let mut body = broker_sse("msg-prefix", CLAUDE_MANAGED_PRIMARY_MODEL);
        body.extend_from_slice(&[0xf0, 0x9f, 0x92]);
        let parsed = parse_broker_sse(&body);
        assert!(parsed
            .failures
            .contains(&ClaudeCoverageFailure::BrokerResponseCoverage));
        let message = parsed.message.expect("complete SSE prefix message");
        assert_eq!(message.message_id, "msg-prefix");
        assert_eq!(message.usage.input_tokens, 10);
        assert_eq!(message.usage.cache_creation_input_tokens, 5);
        assert_eq!(message.usage.cache_read_input_tokens, 3);
        assert_eq!(message.usage.output_tokens, 7);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn malformed_later_chunk_keeps_prior_complete_payload_and_marks_incomplete() {
        let body = broker_sse("msg-chunk-prefix", CLAUDE_MANAGED_PRIMARY_MODEL);
        let mut framed = format!("{:x}\r\n", body.len()).into_bytes();
        framed.extend_from_slice(&body);
        framed.extend_from_slice(b"\r\nnot-a-chunk-size\r\n");
        let (retained, truncated) = decode_http_chunks(&framed, true).unwrap();
        assert_eq!(retained, body);
        assert!(truncated);
    }

    #[test]
    fn repeated_message_id_uses_component_floors_once_and_keeps_conflict() {
        let binding = broker_binding();
        let grant =
            ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        broker
            .handle_http(
                b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                |_| -> Result<ClaudeBrokerUpstreamResponse, String> { unreachable!() },
            )
            .unwrap();
        broker
            .handle_http(
                &broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &["Read"]),
                |_| {
                    Ok(ClaudeBrokerUpstreamResponse {
                        status: 200,
                        content_type: "text/event-stream".to_string(),
                        body: broker_sse("msg-repeat", CLAUDE_MANAGED_PRIMARY_MODEL),
                        truncated: false,
                    })
                },
            )
            .unwrap();
        let start = json!({"type":"message_start","message":{
            "id":"msg-repeat","model":CLAUDE_MANAGED_PRIMARY_MODEL,"usage":{
                "input_tokens":12,"cache_creation_input_tokens":5,"cache_read_input_tokens":8,
                "output_tokens":0,"cache_creation":{
                    "ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":5
                }
            }
        }});
        let delta = json!({"type":"message_delta","usage":{"output_tokens":6}});
        let stop = json!({"type":"message_stop"});
        let second = format!(
            "data: {}\n\ndata: {}\n\ndata: {}\n\n",
            line(start),
            line(delta),
            line(stop)
        )
        .into_bytes();
        broker
            .handle_http(
                &broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &["Read"]),
                |_| {
                    Ok(ClaudeBrokerUpstreamResponse {
                        status: 200,
                        content_type: "text/event-stream".to_string(),
                        body: second,
                        truncated: false,
                    })
                },
            )
            .unwrap();
        let witness = broker.seal(ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: true,
            upstream_quiescent: true,
            interrupted: false,
        });
        let summary = witness.summarize(&binding);
        assert!(summary
            .failures
            .contains(&ClaudeCoverageFailure::DuplicateMessage));
        assert_eq!(summary.messages.len(), 1);
        let usage = summary
            .usage_by_model
            .get(CLAUDE_MANAGED_PRIMARY_MODEL)
            .expect("primary component floor");
        assert_eq!(usage.input_tokens, 12);
        assert_eq!(usage.cache_creation_input_tokens, 7);
        assert_eq!(usage.cache_read_input_tokens, 8);
        assert_eq!(usage.output_tokens, 7);
        assert_eq!(usage.cache_creation_5m_input_tokens, 2);
        assert_eq!(usage.cache_creation_1h_input_tokens, 5);
    }

    fn broker_refuses(binding: ClaudeBrokerBinding, model: &str, tools: &[&str]) -> bool {
        let grant = ClaudeTransportCredentialGrant::new(binding, b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        broker
            .handle_http(
                &broker_request(model, tools),
                |_request| -> Result<ClaudeBrokerUpstreamResponse, String> {
                    Ok(ClaudeBrokerUpstreamResponse {
                        status: 200,
                        content_type: "text/event-stream".to_string(),
                        body: broker_sse("msg-probe", model),
                        truncated: false,
                    })
                },
            )
            .is_err()
    }

    fn bare_binding() -> ClaudeBrokerBinding {
        ClaudeBrokerBinding::new(
            "parent-nonce-1".to_string(),
            "launch-digest-1".to_string(),
            "selected-account-binding-1".to_string(),
            41,
            9_999_999,
            ClaudeTransportAuthMode::BareApiKey,
        )
        .unwrap()
    }

    #[test]
    fn unbound_requested_model_fails_closed() {
        let binding = bare_binding();
        assert_eq!(binding.requested_model(), "");
        assert_eq!(binding.auxiliary_model(), None);
        assert!(broker_refuses(
            binding.clone(),
            CLAUDE_MANAGED_PRIMARY_MODEL,
            &[]
        ));
        assert!(broker_refuses(binding, "", &[]));
    }

    #[test]
    fn absent_auxiliary_model_refuses_toolless_non_primary_request() {
        let binding = bare_binding()
            .with_requested_model(CLAUDE_MANAGED_PRIMARY_MODEL)
            .unwrap();
        assert!(!broker_refuses(
            binding.clone(),
            CLAUDE_MANAGED_PRIMARY_MODEL,
            &["Read"]
        ));
        assert!(broker_refuses(binding, TEST_CLAUDE_AUXILIARY_MODEL, &[]));
    }

    #[test]
    fn designated_auxiliary_model_admits_only_toolless_requests() {
        let binding = broker_binding();
        assert_eq!(binding.auxiliary_model(), Some(TEST_CLAUDE_AUXILIARY_MODEL));
        assert!(!broker_refuses(
            binding.clone(),
            TEST_CLAUDE_AUXILIARY_MODEL,
            &[]
        ));
        assert!(broker_refuses(
            binding.clone(),
            TEST_CLAUDE_AUXILIARY_MODEL,
            &["Read"]
        ));
        assert!(broker_refuses(binding, "claude-undesignated-other", &[]));
        assert!(bare_binding().with_auxiliary_model("bad model").is_err());
    }

    #[test]
    fn auxiliary_equal_to_primary_is_not_double_admitted() {
        let binding = bare_binding()
            .with_requested_model(CLAUDE_MANAGED_PRIMARY_MODEL)
            .unwrap()
            .with_auxiliary_model(CLAUDE_MANAGED_PRIMARY_MODEL)
            .unwrap();
        // Primary rules apply: tools stay governed by the primary allowlist,
        // and no auxiliary-only admission widens the model set.
        assert!(!broker_refuses(
            binding.clone(),
            CLAUDE_MANAGED_PRIMARY_MODEL,
            &["Read"]
        ));
        assert!(broker_refuses(binding, TEST_CLAUDE_AUXILIARY_MODEL, &[]));
    }

    #[test]
    fn parent_broker_refuses_unknown_or_authoritative_auxiliary_traffic() {
        let binding = broker_binding();
        let grant =
            ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        let error = broker
            .handle_http(
                b"GET /unknown HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                |_| -> Result<ClaudeBrokerUpstreamResponse, String> {
                    panic!("unknown traffic must not be forwarded")
                },
            )
            .unwrap_err();
        assert!(error.contains("unsupported"));
        let error = broker
            .handle_http(
                &broker_request(TEST_CLAUDE_AUXILIARY_MODEL, &["Read"]),
                |_request| -> Result<ClaudeBrokerUpstreamResponse, String> {
                    panic!("authoritative auxiliary traffic must not be forwarded")
                },
            )
            .unwrap_err();
        assert!(error.contains("unqualified model or tool set"));
        let mut mixed_auth = broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &["Read"]);
        let header_end = mixed_auth
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        mixed_auth.splice(
            header_end..header_end,
            b"\r\nAuthorization: Bearer fake-oauth".iter().copied(),
        );
        let error = broker
            .handle_http(
                &mixed_auth,
                |_request| -> Result<ClaudeBrokerUpstreamResponse, String> {
                    panic!("mixed authorization must not be forwarded")
                },
            )
            .unwrap_err();
        assert!(error.contains("mixed OAuth and API-key"));
        let error = broker
            .handle_http(
                &broker_request("claude-unqualified-model", &[]),
                |_request| -> Result<ClaudeBrokerUpstreamResponse, String> {
                    panic!("unknown model traffic must not be forwarded")
                },
            )
            .unwrap_err();
        assert!(error.contains("unqualified model or tool set"));
        let witness = broker.seal(ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: true,
            upstream_quiescent: true,
            interrupted: false,
        });
        let summary = witness.summarize(&binding);
        assert!(summary
            .failures
            .contains(&ClaudeCoverageFailure::BrokerRequestCoverage));
        assert!(summary
            .failures
            .contains(&ClaudeCoverageFailure::FallbackOrAuxiliaryModel));

        let grant =
            ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        broker
            .handle_http(
                b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                |_| -> Result<ClaudeBrokerUpstreamResponse, String> { unreachable!() },
            )
            .unwrap();
        broker
            .handle_http(
                &broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &["Read"]),
                |_| {
                    Ok(ClaudeBrokerUpstreamResponse {
                        status: 200,
                        content_type: "text/event-stream".to_string(),
                        body: broker_sse("msg-conflict", TEST_CLAUDE_AUXILIARY_MODEL),
                        truncated: false,
                    })
                },
            )
            .unwrap();
        let witness = broker.seal(ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: false,
            upstream_quiescent: true,
            interrupted: false,
        });
        let summary = witness.summarize(&binding);
        assert!(summary
            .failures
            .contains(&ClaudeCoverageFailure::ConflictingObservedModel));
        assert!(summary
            .failures
            .contains(&ClaudeCoverageFailure::BrokerRequestCoverage));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relay_peer_identity_binds_pid_start_cgroup_uid_and_program() {
        let (peer_stream, _other) = UnixStream::pair().unwrap();
        let peer = unix_peer_credentials(&peer_stream).unwrap();
        let identity = ClaudeRelayHelperIdentity {
            pid: peer.pid,
            start_ticks: process_start_ticks(peer.pid).unwrap(),
            cgroup: process_cgroup(peer.pid).unwrap(),
            unit: "test-helper.service".to_string(),
        };
        verify_registered_helper_peer(peer, &identity).unwrap();

        let mut wrong_start = identity.clone();
        wrong_start.start_ticks = wrong_start.start_ticks.saturating_add(1);
        assert!(verify_registered_helper_peer(peer, &wrong_start).is_err());
        let mut wrong_cgroup = identity;
        wrong_cgroup.cgroup.push_str("-foreign");
        assert!(verify_registered_helper_peer(peer, &wrong_cgroup).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn helper_registration_requires_actual_containment_owner_before_ack() {
        let nonce = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cgroup = process_cgroup(std::process::id()).unwrap();
        let owner = crate::process_runner::ClaudeContainmentOwnerBinding::new();
        owner
            .bind(crate::process_runner::ClaudeContainmentOwnerIdentity {
                unit: "mars-process-test.service".to_string(),
                cgroup: cgroup.clone(),
            })
            .unwrap();
        let shutdown = AtomicBool::new(false);

        let (mut parent, mut helper) = UnixStream::pair().unwrap();
        let peer = unix_peer_credentials(&parent).unwrap();
        let start = process_start_ticks(peer.pid).unwrap();
        writeln!(
            helper,
            "{HELPER_REGISTRATION_PREFIX}\t{nonce}\t{}\t{start}\tmars-process-test.service\t{cgroup}",
            peer.pid
        )
        .unwrap();
        helper.shutdown(std::net::Shutdown::Write).unwrap();
        let identity = register_helper_connection(
            &mut parent,
            peer,
            nonce,
            &owner,
            &shutdown,
            unix_millis_now().unwrap().saturating_add(1_000),
        )
        .unwrap();
        assert_eq!(identity.pid, peer.pid);
        assert_eq!(identity.start_ticks, start);
        assert_eq!(identity.cgroup, cgroup);
        let expected_acknowledgement = b"MARS-CLAUDE-HELPER-ACK-V1\n";
        let mut acknowledgement = vec![0; expected_acknowledgement.len()];
        helper.read_exact(&mut acknowledgement).unwrap();
        assert_eq!(acknowledgement.as_slice(), expected_acknowledgement);

        let (mut parent, mut helper) = UnixStream::pair().unwrap();
        let peer = unix_peer_credentials(&parent).unwrap();
        writeln!(
            helper,
            "{HELPER_REGISTRATION_PREFIX}\t{nonce}\t{}\t{}\tmars-process-test.service\t{cgroup}",
            peer.pid,
            start.saturating_add(1)
        )
        .unwrap();
        helper.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(register_helper_connection(
            &mut parent,
            peer,
            nonce,
            &owner,
            &shutdown,
            unix_millis_now().unwrap().saturating_add(1_000),
        )
        .is_err());
        helper.set_nonblocking(true).unwrap();
        let mut acknowledgement = [0u8; 1];
        assert!(matches!(
            helper.read(&mut acknowledgement).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        ));

        let (mut parent, mut helper) = UnixStream::pair().unwrap();
        let peer = unix_peer_credentials(&parent).unwrap();
        writeln!(
            helper,
            "{HELPER_REGISTRATION_PREFIX}\t{nonce}\t{}\t{}\tforeign.service\t{cgroup}",
            peer.pid, start
        )
        .unwrap();
        helper.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(register_helper_connection(
            &mut parent,
            peer,
            nonce,
            &owner,
            &shutdown,
            unix_millis_now().unwrap().saturating_add(1_000),
        )
        .is_err());
        helper.set_nonblocking(true).unwrap();
        let mut acknowledgement = [0u8; 1];
        assert!(matches!(
            helper.read(&mut acknowledgement).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rear_startup_guard_stops_and_joins_before_returning_failure() {
        let (stop_tx, stop_rx) = mpsc::channel();
        let stopped = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&stopped);
        let handle = std::thread::spawn(move || {
            stop_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            observed.store(true, Ordering::Release);
            Ok(())
        });
        let guard = ClaudeRearStartupGuard::new(stop_tx, handle, Duration::from_secs(1));
        assert_eq!(guard.fail("startup failed".to_string()), "startup failed");
        assert!(stopped.load(Ordering::Acquire));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relay_write_refuses_cancelled_parent_without_emitting_bytes() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer
            .set_write_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        reader.set_nonblocking(true).unwrap();
        let shutdown = AtomicBool::new(true);
        assert!(write_with_shutdown(
            &mut writer,
            b"must-not-be-written",
            &shutdown,
            unix_millis_now().unwrap().saturating_add(1_000),
            "test relay write",
        )
        .is_err());
        let mut byte = [0u8; 1];
        assert!(matches!(
            reader.read(&mut byte).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn managed_launch_contract_is_exact_and_primary_capability_stays_refused() {
        let cwd = std::env::current_dir().unwrap();
        let config = RuntimeAdapterConfig::defaults_for(AdapterId::ClaudeCode);
        assert_eq!(config.binary.as_deref(), Some(Path::new("claude")));
        let portable_exec = cwd.join("bin").join("claude");
        assert!(admitted_native_executable(
            &portable_exec,
            CLAUDE_NATIVE_SHA256
        ));
        assert!(admitted_native_executable(
            Path::new(CLAUDE_NATIVE_EXECUTABLE),
            CLAUDE_NATIVE_SHA256
        ));
        assert!(!admitted_native_executable(
            Path::new("relative/claude"),
            CLAUDE_NATIVE_SHA256
        ));
        assert!(!admitted_native_executable(
            &cwd.join("bin").join("..").join("claude"),
            CLAUDE_NATIVE_SHA256
        ));
        assert!(!admitted_native_executable(
            &portable_exec,
            "operator-supplied-digest"
        ));
        for model in [
            CLAUDE_MANAGED_PRIMARY_MODEL,
            "claude-opus-4-6",
            "claude-next-9-0",
        ] {
            let context = LaunchContext {
                prompt: std::path::Path::new("prompt"),
                model: Some(model),
                effort: Some("high"),
                cwd: &cwd,
                output: std::path::Path::new("output"),
            };
            let contract = prove_managed_launch(&config, &context).expect("exact contract");
            assert_eq!(contract.auth_mode(), ClaudeAuthMode::BareApiKey);
            assert!(contract.capabilities().admits_worktree_writable());
            assert_eq!(
                contract.capabilities().writable_refusal(),
                Some("blocking_pre_action_callback != All")
            );
            let binding = broker_binding()
                .with_requested_model(model)
                .expect("valid dynamic model binding");
            assert_eq!(binding.requested_model(), model);
        }
        assert!(broker_binding()
            .with_requested_model("--injected-flag")
            .is_err());
        assert!(broker_binding().with_requested_model("bad model").is_err());
        assert!(broker_binding()
            .with_requested_model(" claude-opus-4-6 ")
            .is_err());
        let invalid_context = LaunchContext {
            prompt: std::path::Path::new("prompt"),
            model: Some("--bad-flag"),
            effort: Some("high"),
            cwd: &cwd,
            output: std::path::Path::new("output"),
        };
        assert!(prove_managed_launch(&config, &invalid_context).is_none());
        let mut drifted = config;
        drifted.argument_template.push("--add-dir".to_string());
        let context = LaunchContext {
            prompt: std::path::Path::new("prompt"),
            model: Some("claude-opus-4-6"),
            effort: Some("high"),
            cwd: &cwd,
            output: std::path::Path::new("output"),
        };
        assert!(prove_managed_launch(&drifted, &context).is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let temp = tempfile::tempdir().unwrap();
            let dir1 = temp.path().join("first");
            let dir_writable = temp.path().join("writable-dir");
            let dir2 = temp.path().join("second");
            std::fs::create_dir_all(&dir1).unwrap();
            std::fs::create_dir_all(&dir_writable).unwrap();
            std::fs::create_dir_all(&dir2).unwrap();
            let non_exec = dir1.join("claude");
            std::fs::write(&non_exec, "#!/bin/sh\necho not-exec\n").unwrap();
            std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
            let writable_dir_exec = dir_writable.join("claude");
            std::fs::write(&writable_dir_exec, "#!/bin/sh\necho writable-dir\n").unwrap();
            std::fs::set_permissions(&writable_dir_exec, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&dir_writable, std::fs::Permissions::from_mode(0o777))
                .unwrap();
            let valid_exec = dir2.join("claude");
            std::fs::write(&valid_exec, "#!/bin/sh\necho ok\n").unwrap();
            std::fs::set_permissions(&valid_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
            let joined_path = std::env::join_paths([&dir1, &dir_writable, &dir2]).unwrap();
            let resolved =
                resolve_configured_claude_executable_with_path(None, Some(joined_path.as_os_str()))
                    .unwrap();
            assert_eq!(resolved, std::fs::canonicalize(&valid_exec).unwrap());

            let empty_dir = temp.path().join("empty");
            std::fs::create_dir_all(&empty_dir).unwrap();
            let missing_err =
                resolve_configured_claude_executable_with_path(None, Some(empty_dir.as_os_str()))
                    .unwrap_err();
            assert!(
                missing_err.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                }),
                "absent claude executable must preserve NotFound: {missing_err:#}"
            );
        }
    }

    #[test]
    fn read_only_launch_contract_and_stream_evidence_restrict_tools_to_read_glob_grep() {
        let config = RuntimeAdapterConfig::defaults_for(AdapterId::ClaudeCode)
            .with_claude_read_only_template();
        let cwd = std::env::current_dir().unwrap();
        let context = LaunchContext {
            prompt: std::path::Path::new("prompt"),
            model: Some(CLAUDE_MANAGED_PRIMARY_MODEL),
            effort: Some("high"),
            cwd: &cwd,
            output: std::path::Path::new("output"),
        };
        assert!(prove_read_only_launch(&config, &context).is_some());
        assert!(prove_managed_launch(&config, &context).is_none());

        let mut ro_events = vec![json!({
            "type": "system",
            "subtype": "init",
            "session_id": "session-1",
            "tools": ["Read", "Glob", "Grep"],
            "mcp_servers": []
        })];
        ro_events.extend(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL));
        let valid_stream = ro_events
            .into_iter()
            .map(line)
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();
        let evidence =
            collect_native_stream_with_tools(&valid_stream, false, &CLAUDE_READ_ONLY_TOOLS);
        // Without a live broker whole-call witness attached, the sole remaining
        // gap on a valid read-only stream must be NativeCoverageWitnessMissing.
        assert_eq!(
            evidence.failures,
            BTreeSet::from([ClaudeCoverageFailure::NativeCoverageWitnessMissing]),
            "unexpected read-only stream failures: {:?}",
            evidence.failures
        );

        let writable_tool_stream = exact_stream(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL));
        let rejected =
            collect_native_stream_with_tools(&writable_tool_stream, false, &CLAUDE_READ_ONLY_TOOLS);
        assert!(!rejected.complete());
        assert!(rejected
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));

        let outer = tempfile::tempdir().unwrap();
        let workspace = outer.path().join("ws");
        let src_dir = workspace.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let lib_file = src_dir.join("lib.rs");
        std::fs::write(&lib_file, "pub fn ok() {}\n").unwrap();
        let errored_file = src_dir.join("errored.rs");
        std::fs::write(&errored_file, "pub fn err() {}\n").unwrap();
        let outside_file = outer.path().join("outside.rs");
        std::fs::write(&outside_file, "pub fn secret() {}\n").unwrap();
        let canonical_lib = std::fs::canonicalize(&lib_file).unwrap();
        let read_stream = concat!(
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/lib.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_2\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_2b\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_2c\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_2d\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_path_conflict\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\",\"filePath\":\"src/lib.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_dup\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_dup\",\"name\":\"Read\",\"input\":{\"file_path\":\"../outside.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_post_dup\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\"}},{\"type\":\"tool_use\",\"id\":\"tu_3\",\"name\":\"Read\",\"input\":{\"file_path\":\"../outside.rs\"}}]}}\n",
            "{\"type\":\"user\",\"message\":{\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"tu_1\",\"is_error\":false,\"content\":\"ok\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_2\",\"is_error\":true,\"content\":\"permission denied\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_2b\",\"is_error\":\"true\",\"content\":\"malformed\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_2c\",\"status\":\"failed\",\"content\":\"failed\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_2d\",\"status\":null,\"content\":\"null-status\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_path_conflict\",\"is_error\":false,\"content\":\"conflict\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_dup\",\"is_error\":false,\"content\":\"ambiguous\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_post_dup\",\"is_error\":false,\"content\":\"ok-before-dup\"},{\"type\":\"tool_result\",\"tool_use_id\":\"tu_3\",\"is_error\":false,\"content\":\"secret\"}]}}\n",
            "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"tu_post_dup\",\"name\":\"Read\",\"input\":{\"file_path\":\"src/errored.rs\"}}]}}\n"
        );
        let inspected = extract_read_only_inspected_paths(read_stream.as_bytes(), &workspace);
        assert_eq!(inspected, BTreeSet::from([canonical_lib]));

        // Read-only broker SSE rejects Edit/Write tool_use blocks when validated against CLAUDE_READ_ONLY_TOOLS.
        let edit_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_ro\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0,\"output_tokens\":0,\"cache_creation\":{\"ephemeral_5m_input_tokens\":0,\"ephemeral_1h_input_tokens\":0}}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_edit\",\"name\":\"Edit\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );
        let parsed = parse_broker_sse_with_tools(edit_sse.as_bytes(), &CLAUDE_READ_ONLY_TOOLS);
        assert!(parsed
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
        let ro_binding = broker_binding().with_read_only_tools();
        assert_eq!(ro_binding.allowed_tools(), &CLAUDE_READ_ONLY_TOOLS);
    }

    fn broker_request_with_tool_objects(model: &str, tools: Vec<Value>) -> Vec<u8> {
        let body = serde_json::to_vec(&json!({
            "model": model,
            "max_tokens": 256,
            "stream": true,
            "messages": [{"role": "user", "content": "synthetic"}],
            "tools": tools
        }))
        .unwrap();
        let mut request = format!(
            "POST /v1/messages?beta=true HTTP/1.1\r\nHost: 127.0.0.1\r\nx-api-key: fake-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        request
    }

    fn deferred_tool_placeholder_declaration() -> Value {
        json!({
            "name": "DeferredToolPlaceholder",
            "description": "Reserved placeholder that keeps deferred tool loading active; never call this tool.",
            "input_schema": {"type": "object", "properties": {}},
            "defer_loading": true
        })
    }

    #[test]
    fn parent_broker_admits_verified_deferred_tool_placeholder_for_writable_and_read_only_bindings()
    {
        for (label, binding, allowed) in [
            ("writable", broker_binding(), CLAUDE_NATIVE_TOOLS.as_slice()),
            (
                "read-only",
                broker_binding().with_read_only_tools(),
                CLAUDE_READ_ONLY_TOOLS.as_slice(),
            ),
        ] {
            let grant =
                ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
            let mut broker = ClaudeParentBroker::new(grant);
            broker
                .handle_http(
                    b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    |_| -> Result<ClaudeBrokerUpstreamResponse, String> {
                        panic!("HEAD must terminate locally")
                    },
                )
                .unwrap();

            let mut tools = allowed
                .iter()
                .map(|name| json!({"name": name, "input_schema": {"type": "object"}}))
                .collect::<Vec<_>>();
            tools.push(deferred_tool_placeholder_declaration());
            let request = broker_request_with_tool_objects(CLAUDE_MANAGED_PRIMARY_MODEL, tools);
            let parsed = parse_broker_http_request(&request).unwrap();
            assert!(
                !parsed
                    .request
                    .declared_tools
                    .contains(CLAUDE_DEFERRED_TOOL_PLACEHOLDER_NAME),
                "{label}: placeholder must not enter declared_tools"
            );
            assert_eq!(
                parsed.request.declared_tools,
                allowed
                    .iter()
                    .map(|name| (*name).to_string())
                    .collect::<BTreeSet<_>>(),
                "{label}: allowed tools must remain exact"
            );

            let response = broker
                .handle_http(&request, |_| {
                    Ok(ClaudeBrokerUpstreamResponse {
                        status: 200,
                        content_type: "text/event-stream".to_string(),
                        body: broker_sse("msg-placeholder-ok", CLAUDE_MANAGED_PRIMARY_MODEL),
                        truncated: false,
                    })
                })
                .unwrap();
            assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"), "{label}");

            let witness = broker.seal(ClaudeBrokerTerminalSeal {
                child_exit_observed: true,
                listener_closed: true,
                upstream_quiescent: true,
                interrupted: false,
            });
            let summary = witness.summarize(&binding);
            assert!(
                summary.failures.is_empty(),
                "{label}: unexpected witness failures: {:?}",
                summary.failures
            );
            assert_eq!(summary.messages.len(), 1, "{label}");
        }
    }

    #[test]
    fn parent_broker_rejects_spoofed_or_duplicate_deferred_tool_placeholder_declarations() {
        let spoofed_cases = [
            (
                "missing defer_loading",
                json!({
                    "name": "DeferredToolPlaceholder",
                    "description": "spoof",
                    "input_schema": {"type": "object", "properties": {}}
                }),
            ),
            (
                "defer_loading false",
                json!({
                    "name": "DeferredToolPlaceholder",
                    "description": "spoof",
                    "input_schema": {"type": "object", "properties": {}},
                    "defer_loading": false
                }),
            ),
            (
                "non-empty input_schema.properties",
                json!({
                    "name": "DeferredToolPlaceholder",
                    "description": "spoof",
                    "input_schema": {
                        "type": "object",
                        "properties": {"cmd": {"type": "string"}}
                    },
                    "defer_loading": true
                }),
            ),
            (
                "non-empty required",
                json!({
                    "name": "DeferredToolPlaceholder",
                    "description": "spoof",
                    "input_schema": {
                        "type": "object",
                        "properties": {},
                        "required": ["cmd"]
                    },
                    "defer_loading": true
                }),
            ),
            (
                "non-object schema",
                json!({
                    "name": "DeferredToolPlaceholder",
                    "description": "spoof",
                    "input_schema": {"type": "string", "properties": {}},
                    "defer_loading": true
                }),
            ),
            (
                "server-side built-in tool type",
                json!({
                    "name": "DeferredToolPlaceholder",
                    "type": "bash_20250124",
                    "description": "spoof",
                    "input_schema": {"type": "object", "properties": {}},
                    "defer_loading": true
                }),
            ),
        ];

        for (case, spoofed_tool) in spoofed_cases {
            let binding = broker_binding();
            let grant = ClaudeTransportCredentialGrant::new(binding, b"fake-key".to_vec()).unwrap();
            let mut broker = ClaudeParentBroker::new(grant);
            let request = broker_request_with_tool_objects(
                CLAUDE_MANAGED_PRIMARY_MODEL,
                vec![
                    json!({"name": "Read", "input_schema": {"type": "object"}}),
                    spoofed_tool,
                ],
            );
            let error = broker
                .handle_http(&request, |_| {
                    panic!("{case}: spoofed placeholder must never be forwarded")
                })
                .unwrap_err();
            assert_eq!(
                error, "Claude broker refused an unqualified model or tool set",
                "{case}"
            );
        }

        // Duplicate DeferredToolPlaceholder must still be rejected as a duplicated tool name.
        let duplicate_request = broker_request_with_tool_objects(
            CLAUDE_MANAGED_PRIMARY_MODEL,
            vec![
                json!({"name": "Read", "input_schema": {"type": "object"}}),
                deferred_tool_placeholder_declaration(),
                deferred_tool_placeholder_declaration(),
            ],
        );
        assert_eq!(
            parse_broker_http_request(&duplicate_request)
                .err()
                .as_deref(),
            Some("Claude broker tool name is duplicated")
        );
    }

    #[test]
    fn broker_sse_and_witness_still_reject_tool_use_for_deferred_tool_placeholder() {
        let placeholder_sse = concat!(
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_placeholder_call\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":10,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0,\"output_tokens\":0,\"cache_creation\":{\"ephemeral_5m_input_tokens\":0,\"ephemeral_1h_input_tokens\":0}}}}\n\n",
            "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_placeholder\",\"name\":\"DeferredToolPlaceholder\"}}\n\n",
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\n",
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
        );

        for allowed in [
            CLAUDE_NATIVE_TOOLS.as_slice(),
            CLAUDE_READ_ONLY_TOOLS.as_slice(),
        ] {
            assert!(!allowed.contains(&CLAUDE_DEFERRED_TOOL_PLACEHOLDER_NAME));
        }

        let parsed_writable =
            parse_broker_sse_with_tools(placeholder_sse.as_bytes(), &CLAUDE_NATIVE_TOOLS);
        assert!(parsed_writable
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
        let parsed_read_only =
            parse_broker_sse_with_tools(placeholder_sse.as_bytes(), &CLAUDE_READ_ONLY_TOOLS);
        assert!(parsed_read_only
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));

        let binding = broker_binding();
        let grant =
            ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        broker
            .handle_http(
                b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                |_| -> Result<ClaudeBrokerUpstreamResponse, String> { unreachable!() },
            )
            .unwrap();
        let request = broker_request_with_tool_objects(
            CLAUDE_MANAGED_PRIMARY_MODEL,
            vec![
                json!({"name": "Read", "input_schema": {"type": "object"}}),
                deferred_tool_placeholder_declaration(),
            ],
        );
        broker
            .handle_http(&request, |_| {
                Ok(ClaudeBrokerUpstreamResponse {
                    status: 200,
                    content_type: "text/event-stream".to_string(),
                    body: placeholder_sse.as_bytes().to_vec(),
                    truncated: false,
                })
            })
            .unwrap();
        let witness = broker.seal(ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: true,
            upstream_quiescent: true,
            interrupted: false,
        });
        let summary = witness.summarize(&binding);
        assert!(summary
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
    }

    #[test]
    fn configured_claude_executable_rejects_relative_paths_and_requires_absolute_path_entries() {
        let temp = tempfile::tempdir().expect("tempdir");
        #[cfg(windows)]
        let bin_name = "claude.exe";
        #[cfg(not(windows))]
        let bin_name = "claude";
        let fixture = temp.path().join(bin_name);
        std::fs::write(&fixture, "#!/bin/sh\nexit 0\n").expect("write fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fixture, std::fs::Permissions::from_mode(0o755))
                .expect("chmod fixture");
        }
        let abs_dir = std::fs::canonicalize(temp.path()).expect("canonical tempdir");
        let canonical_fixture = std::fs::canonicalize(&fixture).expect("canonical fixture");

        // Build a relative path from CWD to `abs_dir` without mutating CWD or writing to the repo.
        let cwd = std::env::current_dir().expect("cwd");
        let mut rel_dir = std::path::PathBuf::new();
        for _ in cwd
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
        {
            rel_dir.push("..");
        }
        for comp in abs_dir
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
        {
            rel_dir.push(comp.as_os_str());
        }
        assert!(
            !rel_dir.is_absolute() && rel_dir.join(bin_name).is_file(),
            "relative fixture path must point to the real executable"
        );

        let rel = resolve_configured_claude_executable_with_path(
            Some(std::ffi::OsStr::new("./claude")),
            Some(abs_dir.as_os_str()),
        );
        assert!(rel.is_err(), "relative multi-component override must fail");

        let bare_relative_path = resolve_configured_claude_executable_with_path(
            Some(std::ffi::OsStr::new(bin_name)),
            Some(rel_dir.as_os_str()),
        );
        assert!(
            bare_relative_path.is_err(),
            "bare override must ignore relative PATH entries even when executable exists there"
        );

        let default_relative_path =
            resolve_configured_claude_executable_with_path(None, Some(rel_dir.as_os_str()));
        assert!(
            default_relative_path.is_err(),
            "default search must ignore relative PATH entries even when executable exists there"
        );

        let bare_absolute_path = resolve_configured_claude_executable_with_path(
            Some(std::ffi::OsStr::new(bin_name)),
            Some(abs_dir.as_os_str()),
        )
        .expect("bare override succeeds on absolute PATH");
        assert_eq!(bare_absolute_path, canonical_fixture);

        let default_absolute_path =
            resolve_configured_claude_executable_with_path(None, Some(abs_dir.as_os_str()))
                .expect("default search succeeds on absolute PATH");
        assert_eq!(default_absolute_path, canonical_fixture);
    }

    /// The catalog shape Claude Code 2.1 writes, reduced to one model of each kind and
    /// carrying the neighbouring fields that observation must ignore.
    fn native_catalog_fixture() -> serde_json::Value {
        serde_json::json!({
            "version": 2,
            "fetchedAt": 1_797_889_531_499i64,
            "staleAt": 1_797_893_131_499i64,
            "catalog": {
                "surface": "cc",
                "state": {"selected": null},
                "config": {
                    "id": "catalog",
                    "provider_alias_targets": {},
                    "safeguard_fallback_notices": {},
                    "settings_vocabulary": {},
                    "models": [
                        {
                            "id": "claude-opus-5-5",
                            "name": "Opus",
                            "section": "main",
                            "min_claude_code_version": "2.1.0",
                            "thinking": {
                                "type": "effort",
                                "description": "text",
                                "effort_options": [
                                    {"id": "low", "name": "Low"},
                                    {"id": "medium", "name": "Medium", "badge": {"message": "Recommended"}},
                                    {"id": "max", "name": "Max", "tooltip": {"content": "text"}},
                                    {"id": "a-future-level", "name": "Future"}
                                ]
                            },
                            "runtime": {
                                "max_input_tokens": 1_000_000,
                                "effort_levels": ["low", "medium", "max"],
                                "default_effort": "medium"
                            }
                        },
                        {
                            "id": "claude-haiku-4-5-20251001",
                            "section": "overflow",
                            "auto_permission_mode": "off",
                            "thinking": {"type": "none"},
                            "runtime": {"max_input_tokens": 200_000}
                        },
                        {"id": "claude-future-1", "thinking": {"type": "a-future-type"}}
                    ]
                }
            }
        })
    }

    /// Payloads that must never yield a catalog, whatever else they contain.
    fn malformed_catalogs() -> Vec<(&'static str, Vec<u8>)> {
        let with_models = |models: serde_json::Value| {
            let mut root = native_catalog_fixture();
            root["catalog"]["config"]["models"] = models;
            root.to_string().into_bytes()
        };
        let mut truncated = native_catalog_fixture().to_string().into_bytes();
        truncated.pop();
        let mut state_only = native_catalog_fixture();
        state_only["catalog"]
            .as_object_mut()
            .expect("catalog object")
            .remove("config");
        let too_many = (0..=MAX_CLAUDE_MODEL_CATALOG_MODELS)
            .map(|index| serde_json::json!({"id": format!("claude-{index}")}))
            .collect::<Vec<_>>();
        vec![
            ("empty", Vec::new()),
            ("truncated", truncated),
            ("not an object", b"[]".to_vec()),
            ("no config", state_only.to_string().into_bytes()),
            ("models not an array", with_models(serde_json::json!({}))),
            ("no models", with_models(serde_json::json!([]))),
            (
                "model without id",
                with_models(serde_json::json!([{"name": "x"}])),
            ),
            (
                "unsafe id",
                with_models(serde_json::json!([{"id": "--model x"}])),
            ),
            (
                "duplicate id",
                with_models(serde_json::json!([{"id": "claude-a"}, {"id": "claude-a"}])),
            ),
            ("too many models", with_models(serde_json::json!(too_many))),
            ("oversized", vec![b' '; MAX_CLAUDE_MODEL_CATALOG_BYTES + 1]),
        ]
    }

    #[test]
    fn claude_model_catalog_accepts_the_native_schema_and_refuses_malformed_payloads() {
        let observed = parse_claude_model_catalog_cache(
            native_catalog_fixture().to_string().as_bytes(),
            1_797_889_999_000,
        )
        .expect("native schema");
        let models = observed
            .models()
            .iter()
            .map(|model| {
                (
                    model.id.as_str(),
                    model.max_input_tokens,
                    model.supported_efforts.join(","),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            models,
            [
                ("claude-future-1", None, String::new()),
                ("claude-haiku-4-5-20251001", Some(200_000), String::new()),
                (
                    "claude-opus-5-5",
                    Some(1_000_000),
                    "low,medium,max".to_string()
                ),
            ]
        );
        for (case, bytes) in malformed_catalogs() {
            assert!(
                parse_claude_model_catalog_cache(&bytes, 1_797_889_999_000).is_err(),
                "{case} must fail closed"
            );
        }
    }

    #[test]
    fn claude_model_catalog_cache_selects_freshest_snapshot_and_rejects_symlinks() {
        let temp = tempfile::tempdir().expect("tempdir");
        assert!(
            discover_claude_model_catalog_from_config_dir(temp.path(), 1_797_889_999_000)
                .expect("missing catalog dir")
                .is_none()
        );

        let catalog_dir = temp.path().join("cache").join("model-catalog");
        std::fs::create_dir_all(&catalog_dir).expect("mkdir");
        let older = serde_json::json!({
            "version": 2,
            "fetchedAt": 1_700_000_000_000i64,
            "catalog": {
                "surface": "cc",
                "config": {
                    "models": [
                        {
                            "id": "claude-sonnet-4-6",
                            "section": "overflow",
                            "thinking": {"type": "effort", "effort_options": [{"id": "high"}]},
                            "runtime": {"max_input_tokens": 1_000_000}
                        }
                    ]
                }
            }
        });
        let newer = serde_json::json!({
            "version": 2,
            "fetchedAt": 1_797_889_531_499i64,
            "catalog": {
                "surface": "cc",
                "config": {
                    "models": [
                        {
                            "id": "claude-opus-5-6",
                            "section": "main",
                            "thinking": {
                                "type": "effort",
                                "effort_options": [{"id": "low"}, {"id": "medium"}, {"id": "high"}, {"id": "xhigh"}, {"id": "max"}]
                            },
                            "runtime": {"max_input_tokens": 1_000_000}
                        },
                        {
                            "id": "claude-haiku-4-5-20251001",
                            "section": "overflow",
                            "thinking": {"type": "none"},
                            "runtime": {"max_input_tokens": 200_000}
                        }
                    ]
                }
            }
        });
        std::fs::write(
            catalog_dir.join("older.json"),
            serde_json::to_vec(&older).expect("older json"),
        )
        .expect("write older");
        let newer_path = catalog_dir.join("newer.json");
        std::fs::write(&newer_path, serde_json::to_vec(&newer).expect("newer json"))
            .expect("write newer");

        let observed =
            discover_claude_model_catalog_from_config_dir(temp.path(), 1_797_889_999_000)
                .expect("discover claude catalog")
                .expect("catalog present");
        assert_eq!(observed.fetched_at_unix_millis(), Some(1_797_889_531_499));
        let slugs: Vec<&str> = observed.slugs().collect();
        assert_eq!(slugs, vec!["claude-haiku-4-5-20251001", "claude-opus-5-6"]);
        assert!(observed.models()[0].supported_efforts.is_empty());
        assert_eq!(
            observed.models()[1].supported_efforts,
            vec!["low", "medium", "high", "xhigh", "max"]
        );

        #[cfg(unix)]
        {
            let symlink_cfg = temp.path().join("symlink-cfg");
            let symlink_dir = symlink_cfg.join("cache").join("model-catalog");
            std::fs::create_dir_all(&symlink_dir).expect("mkdir symlink dir");
            std::os::unix::fs::symlink(&newer_path, symlink_dir.join("link.json"))
                .expect("symlink");
            assert!(
                discover_claude_model_catalog_from_config_dir(&symlink_cfg, 1_797_889_999_000)
                    .is_err()
            );
        }
    }
}
