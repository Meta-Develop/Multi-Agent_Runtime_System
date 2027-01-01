//! Pure parser and custody checks for Antigravity (`agy --output-format stream-json`).
//!
//! Enforces strict stream ordering (`init` first, `step_update` in the middle,
//! unique `result` last), conversation-id binding, model consistency, terminal
//! usage validation, and mode-specific fail-closed tool allowlists:
//! - [`AntigravityStreamMode::ReadOnly`]: strict 5-tool read-only allowlist
//!   with zero write exceptions.
//! - [`AntigravityStreamMode::WritableWorktree`]: read-only tools plus bounded
//!   workspace edit/command tools with normalized mutation-path recording.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    artifacts::state_auth::sha256_hex,
    process_runner::{
        ProcessTreeEvidence, SideEffectConfinementEvidence, SideEffectConfinementProfileKind,
    },
};

/// Maximum accepted size of a captured NDJSON stream (8 MiB).
const MAX_STREAM_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted number of NDJSON lines.
const MAX_STREAM_LINES: usize = 100_000;
/// Maximum length of a conversation identifier.
const MAX_CONVERSATION_ID_LEN: usize = 128;
/// Maximum accepted size of `agy models` catalog output (512 KiB).
const ANTIGRAVITY_CATALOG_MAX_BYTES: usize = 512 * 1024;
/// Maximum accepted number of models advertised by `agy models`.
const ANTIGRAVITY_CATALOG_MAX_MODELS: usize = 512;
/// Bounded timeout for `agy models`.
const ANTIGRAVITY_CATALOG_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on the growth of a prompt encoded by [`encode_stdin_prompt`]: JSON
/// escapes one input byte as at most six (`\u0001`), plus the fixed envelope.
pub(crate) const fn max_stdin_payload_bytes(max_prompt_bytes: usize) -> usize {
    max_prompt_bytes.saturating_mul(6).saturating_add(256)
}

/// Encode one prompt for `agy --input-format stream-json`: a single
/// newline-terminated user event. The session ends when stdin closes after it.
pub(crate) fn encode_stdin_prompt(prompt: &[u8]) -> Result<Vec<u8>> {
    let content =
        std::str::from_utf8(prompt).context("Antigravity prompt is not valid UTF-8 text")?;
    if content.trim().is_empty() {
        bail!("Antigravity prompt is empty");
    }
    let mut line = serde_json::to_vec(&serde_json::json!({
        "event": "user",
        "message": { "content": content },
    }))
    .context("failed to encode the Antigravity prompt event")?;
    line.push(b'\n');
    Ok(line)
}

/// Exact bounded command request for Antigravity's account-visible catalog (`agy models`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntigravityCatalogCommandSpec {
    program: PathBuf,
    args: Vec<OsString>,
    current_dir: PathBuf,
    environment: BTreeMap<String, String>,
    capture_limit_bytes: usize,
    timeout: Duration,
}

impl AntigravityCatalogCommandSpec {
    pub fn new(current_dir: impl Into<PathBuf>) -> Self {
        Self {
            program: PathBuf::from("agy"),
            args: vec![OsString::from("models")],
            current_dir: current_dir.into(),
            environment: BTreeMap::from([
                ("NO_COLOR".to_string(), "1".to_string()),
                ("TERM".to_string(), "dumb".to_string()),
            ]),
            capture_limit_bytes: ANTIGRAVITY_CATALOG_MAX_BYTES,
            timeout: ANTIGRAVITY_CATALOG_TIMEOUT,
        }
    }

    pub fn new_usage(current_dir: impl Into<PathBuf>) -> Self {
        Self {
            args: vec![OsString::from("usage"), OsString::from("--json")],
            ..Self::new(current_dir)
        }
    }

    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    /// Run the command against one managed multi-account Antigravity `HOME`
    /// instead of the ambient operator home (`<HOME>/.gemini/antigravity-cli`).
    ///
    /// Also pins `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` and `SSH_CONNECTION=1`
    /// so `agy` reads the isolated file-backed token store and never probes a
    /// missing `$HOME/Library/Keychains/login.keychain-db` on macOS.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn with_home(mut self, home: &Path) -> Result<Self> {
        let home = home
            .to_str()
            .filter(|home| Path::new(home).is_absolute())
            .context("managed Antigravity home must be an absolute UTF-8 path")?;
        self.environment
            .insert("HOME".to_string(), home.to_string());
        self.environment.insert(
            "AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(),
            "1".to_string(),
        );
        self.environment
            .insert("SSH_CONNECTION".to_string(), "1".to_string());
        Ok(self)
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn args(&self) -> &[OsString] {
        &self.args
    }

    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub fn current_dir(&self) -> &Path {
        &self.current_dir
    }

    pub fn environment(&self) -> &BTreeMap<String, String> {
        &self.environment
    }

    pub const fn capture_limit_bytes(&self) -> usize {
        self.capture_limit_bytes
    }

    pub const fn timeout(&self) -> Duration {
        self.timeout
    }
}

/// Bounded command evidence returned by a production or hermetic Antigravity catalog runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntigravityCatalogCommandOutput {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub process_tree: ProcessTreeEvidence,
    pub side_effects: SideEffectConfinementEvidence,
}

/// Injectable command boundary for `agy models`.
pub trait AntigravityCatalogCommandRunner {
    fn run(&self, spec: &AntigravityCatalogCommandSpec) -> Result<AntigravityCatalogCommandOutput>;
}

/// One model advertised by `agy models`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntigravityCatalogModel {
    pub id: String,
    pub supported_efforts: Vec<String>,
}

/// Immutable snapshot of one successful Antigravity model catalog observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AntigravityAdvertisedCatalogObservation {
    models: Vec<AntigravityCatalogModel>,
    source_sha256: String,
    observed_at_unix_millis: u64,
}

impl AntigravityAdvertisedCatalogObservation {
    pub fn models(&self) -> &[AntigravityCatalogModel] {
        &self.models
    }

    #[cfg(test)]
    pub fn slugs(&self) -> impl Iterator<Item = &str> {
        self.models.iter().map(|model| model.id.as_str())
    }

    pub fn source_sha256(&self) -> &str {
        &self.source_sha256
    }

    pub const fn observed_at_unix_millis(&self) -> u64 {
        self.observed_at_unix_millis
    }
}

fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn collapse_cr_overwrites(cleaned: &str) -> String {
    cleaned
        .lines()
        .map(|raw_line| {
            raw_line
                .trim_end_matches('\r')
                .rsplit('\r')
                .next()
                .unwrap_or("")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_known_antigravity_effort(value: &str) -> bool {
    matches!(
        value,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
    )
}

fn looks_like_antigravity_model_slug(token: &str) -> bool {
    validate_model(Some(token)).is_ok()
        && token.contains('-')
        && token.as_bytes()[0].is_ascii_alphanumeric()
        && !token.contains("..")
}

/// Parse bounded `agy models` stdout (JSON or plain-text/tabular list) into concrete models.
pub fn parse_antigravity_model_catalog(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> Result<AntigravityAdvertisedCatalogObservation> {
    if observed_at_unix_millis == 0 {
        bail!("Antigravity model catalog observation requires a non-zero timestamp");
    }
    if bytes.is_empty() {
        bail!("Antigravity model catalog output is empty");
    }
    if bytes.len() > ANTIGRAVITY_CATALOG_MAX_BYTES {
        bail!(
            "Antigravity model catalog output exceeds {ANTIGRAVITY_CATALOG_MAX_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    let text = std::str::from_utf8(bytes)
        .context("Antigravity model catalog output is not valid UTF-8")?;
    let cleaned = collapse_cr_overwrites(&strip_ansi_sequences(text));
    let trimmed = cleaned.trim();

    let mut seen_ids = BTreeSet::new();
    let mut models = Vec::new();

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let value: Value = serde_json::from_str(trimmed)
            .context("failed to parse JSON Antigravity model catalog output")?;
        let array = value
            .as_array()
            .or_else(|| value.get("models").and_then(Value::as_array))
            .context("JSON Antigravity model catalog must be an array or object with 'models'")?;
        for item in array {
            let (raw_id, efforts) = match item {
                Value::String(slug) => (slug.as_str(), Vec::new()),
                Value::Object(obj) => {
                    let slug = obj
                        .get("id")
                        .or_else(|| obj.get("slug"))
                        .or_else(|| obj.get("model"))
                        .or_else(|| obj.get("name"))
                        .and_then(Value::as_str)
                        .context("JSON Antigravity model entry is missing string id/slug")?;
                    let mut efforts = Vec::new();
                    if let Some(raw_efforts) = obj
                        .get("supported_efforts")
                        .or_else(|| obj.get("thinking_levels"))
                        .or_else(|| obj.get("efforts"))
                        .and_then(Value::as_array)
                    {
                        for raw in raw_efforts {
                            if let Some(level) = raw.as_str() {
                                let normalized = level.trim().to_ascii_lowercase();
                                if is_known_antigravity_effort(&normalized)
                                    && !efforts.contains(&normalized)
                                {
                                    efforts.push(normalized);
                                }
                            }
                        }
                    }
                    (slug, efforts)
                }
                _ => bail!("JSON Antigravity model entry must be a string or object"),
            };
            let id = validate_model(Some(raw_id))?.to_string();
            if !seen_ids.insert(id.clone()) {
                bail!("Antigravity model catalog repeats model id '{id}'");
            }
            models.push(AntigravityCatalogModel {
                id,
                supported_efforts: efforts,
            });
        }
    } else {
        for raw_line in cleaned.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with("Available")
                || line.starts_with("MODEL")
                || line.starts_with("Model")
                || line.starts_with("---")
                || line.starts_with("===")
            {
                continue;
            }
            let stripped = line
                .strip_prefix('*')
                .or_else(|| line.strip_prefix('-'))
                .unwrap_or(line)
                .trim_start();
            let token = stripped
                .split(|ch: char| ch.is_whitespace() || ch == '\t' || ch == '|')
                .next()
                .unwrap_or_default()
                .trim();
            if !looks_like_antigravity_model_slug(token) {
                continue;
            }
            let id = validate_model(Some(token))?.to_string();
            if !seen_ids.insert(id.clone()) {
                bail!("Antigravity model catalog repeats model id '{id}'");
            }
            models.push(AntigravityCatalogModel {
                id,
                supported_efforts: Vec::new(),
            });
        }
    }

    if models.is_empty() {
        bail!("Antigravity model catalog output advertised no concrete models");
    }
    if models.len() > ANTIGRAVITY_CATALOG_MAX_MODELS {
        bail!(
            "Antigravity model catalog exceeds {ANTIGRAVITY_CATALOG_MAX_MODELS} models: {}",
            models.len()
        );
    }
    models.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(AntigravityAdvertisedCatalogObservation {
        models,
        source_sha256: sha256_hex(bytes),
        observed_at_unix_millis,
    })
}

/// Discover Antigravity's advertised model catalog through a screened `agy models` runner.
pub fn discover_antigravity_model_catalog(
    runner: &dyn AntigravityCatalogCommandRunner,
    spec: &AntigravityCatalogCommandSpec,
    observed_at_unix_millis: Option<u64>,
) -> Result<AntigravityAdvertisedCatalogObservation> {
    let observed_at = observed_at_unix_millis
        .filter(|value| *value != 0)
        .context("Antigravity model catalog observation requires a non-zero timestamp")?;
    let output = runner
        .run(spec)
        .context("failed to execute Antigravity model catalog command")?;
    if output.timed_out {
        bail!("Antigravity model catalog command timed out");
    }
    if output.stdout_truncated || output.stderr_truncated {
        bail!("Antigravity model catalog output was truncated");
    }
    if !matches!(output.process_tree, ProcessTreeEvidence::VerifiedEmpty(_)) {
        bail!("Antigravity model catalog process tree was not verified empty");
    }
    if !matches!(
        output.side_effects,
        SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::TrustedFixedNetwork
        )
    ) {
        bail!("Antigravity model catalog side-effect confinement was not verified");
    }
    if output.status != Some(0) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "Antigravity model catalog command failed with exit status {:?}: {}",
            output.status,
            stderr.trim()
        );
    }
    parse_antigravity_model_catalog(&output.stdout, observed_at)
}

/// One quota bucket reported by `agy usage --json` (or tabular `agy usage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravityQuotaBucket {
    pub id: String,
    pub name: String,
    pub window: String,
    pub remaining_basis_points: u16,
    pub reset_time: Option<String>,
    pub disabled: bool,
}

/// One quota group (e.g. "Gemini Models", "Claude and GPT models") reported by `agy usage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravityQuotaGroup {
    pub name: String,
    pub buckets: Vec<AntigravityQuotaBucket>,
}

/// Immutable snapshot of one successful Antigravity usage observation (`agy usage --json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravityUsageObservation {
    pub groups: Vec<AntigravityQuotaGroup>,
    pub source_sha256: String,
    pub observed_at_unix_millis: u64,
}

/// Summarized active quota state for the Gemini group at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravityGroupQuotaSummary {
    pub remaining_basis_points: u16,
    pub pressure_basis_points: u16,
    pub reset_remaining_basis_points: Option<u16>,
    pub exhausted: bool,
}

const ANTIGRAVITY_CRITICAL_REMAINING_BP: u16 = 1_000;

pub(crate) fn parse_rfc3339_unix_seconds(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    let (date_part, rest) = trimmed
        .split_once('T')
        .or_else(|| trimmed.split_once('t'))?;
    let mut date_iter = date_part.split('-');
    let year_str = date_iter.next()?;
    let month_str = date_iter.next()?;
    let day_str = date_iter.next()?;
    if date_iter.next().is_some()
        || year_str.len() != 4
        || month_str.len() != 2
        || day_str.len() != 2
        || !year_str.bytes().all(|b| b.is_ascii_digit())
        || !month_str.bytes().all(|b| b.is_ascii_digit())
        || !day_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let year: i64 = year_str.parse().ok()?;
    let month: u32 = month_str.parse().ok()?;
    let day: u32 = day_str.parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    let (time_core, tz_offset_seconds) =
        if let Some(core) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
            (core, 0_i64)
        } else if let Some((core, tz)) = rest.rsplit_once('+') {
            let (h_str, m_str) = tz.split_once(':')?;
            if h_str.len() != 2
                || m_str.len() != 2
                || !h_str.bytes().all(|b| b.is_ascii_digit())
                || !m_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let h: i64 = h_str.parse().ok()?;
            let m: i64 = m_str.parse().ok()?;
            if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
                return None;
            }
            (core, h.checked_mul(3_600)?.checked_add(m.checked_mul(60)?)?)
        } else if let Some((core, tz)) = rest.rsplit_once('-') {
            let (h_str, m_str) = tz.split_once(':')?;
            if h_str.len() != 2
                || m_str.len() != 2
                || !h_str.bytes().all(|b| b.is_ascii_digit())
                || !m_str.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let h: i64 = h_str.parse().ok()?;
            let m: i64 = m_str.parse().ok()?;
            if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
                return None;
            }
            let mag = h.checked_mul(3_600)?.checked_add(m.checked_mul(60)?)?;
            (core, mag.checked_neg()?)
        } else {
            return None;
        };
    let time_no_frac = if let Some((base, frac)) = time_core.split_once('.') {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        base
    } else {
        time_core
    };
    let mut time_iter = time_no_frac.split(':');
    let hour_str = time_iter.next()?;
    let minute_str = time_iter.next()?;
    let second_str = time_iter.next()?;
    if time_iter.next().is_some()
        || hour_str.len() != 2
        || minute_str.len() != 2
        || second_str.len() != 2
        || !hour_str.bytes().all(|b| b.is_ascii_digit())
        || !minute_str.bytes().all(|b| b.is_ascii_digit())
        || !second_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let hour: i64 = hour_str.parse().ok()?;
    let minute: i64 = minute_str.parse().ok()?;
    let second: i64 = second_str.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }
    let adj_year = year - i64::from(month <= 2);
    let era = adj_year.div_euclid(400);
    let yoe = adj_year.rem_euclid(400);
    let m_adj = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    days.checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?
        .checked_sub(tz_offset_seconds)
}

fn parse_antigravity_window_seconds(window: &str) -> Option<i64> {
    let normalized = window.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "weekly" | "7d" | "1w" => return Some(604_800),
        "5h" => return Some(18_000),
        "daily" | "1d" | "24h" => return Some(86_400),
        _ => {}
    }
    let (digits, multiplier) = if let Some(v) = normalized.strip_suffix('m') {
        (v, 60_i64)
    } else if let Some(v) = normalized.strip_suffix('h') {
        (v, 3_600_i64)
    } else if let Some(v) = normalized.strip_suffix('d') {
        (v, 86_400_i64)
    } else if let Some(v) = normalized.strip_suffix('w') {
        (v, 604_800_i64)
    } else {
        return None;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count = digits.parse::<i64>().ok()?;
    (count > 0).then(|| count.checked_mul(multiplier)).flatten()
}

fn infer_window_from_label(label: &str) -> String {
    let lower = label.trim().to_ascii_lowercase();
    if lower.contains("weekly") || lower.contains("7d") || lower.contains("1w") {
        return "weekly".to_string();
    }
    if lower.contains("five hour") || lower.contains("5 hour") || lower.contains("5h") {
        return "5h".to_string();
    }
    if lower.contains("daily") || lower.contains("24h") || lower.contains("1d") {
        return "daily".to_string();
    }
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if parse_antigravity_window_seconds(token).is_some() {
            return token.to_string();
        }
    }
    lower
}

fn synthesize_text_bucket_id(group_name: &str, window: &str) -> String {
    let lower = group_name.trim().to_ascii_lowercase();
    let prefix = if lower.contains("gemini") {
        "gemini".to_string()
    } else if lower.contains("claude") || lower.contains("gpt") {
        "3p".to_string()
    } else {
        let slug: String = lower
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
            .collect();
        let trimmed = slug.trim_matches('-');
        if trimmed.is_empty() {
            "group".to_string()
        } else {
            trimmed.to_string()
        }
    };
    format!("{prefix}-{window}")
}

fn split_multi_space_columns(line: &str) -> Vec<&str> {
    let mut columns = Vec::new();
    let mut start = None;
    let mut space_run = 0usize;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            if start.is_some() {
                space_run += 1;
                if space_run == 2 {
                    if let Some(col_start) = start.take() {
                        let col_end = i - 1;
                        let col = line[col_start..col_end].trim();
                        if !col.is_empty() {
                            columns.push(col);
                        }
                    }
                }
            }
        } else {
            if start.is_none() {
                start = Some(i);
            }
            space_run = 0;
        }
        i += 1;
    }
    if let Some(col_start) = start {
        let col = line[col_start..].trim();
        if !col.is_empty() {
            columns.push(col);
        }
    }
    columns
}

fn parse_antigravity_usage_json(trimmed: &str) -> Result<Vec<AntigravityQuotaGroup>> {
    let value: Value =
        serde_json::from_str(trimmed).context("failed to parse JSON Antigravity usage output")?;
    if let Some(status) = value.get("status").and_then(Value::as_str) {
        if !status.eq_ignore_ascii_case("SUCCESS") {
            bail!("Antigravity usage JSON reported non-success status '{status}'");
        }
    }
    let raw_groups = value
        .get("command")
        .and_then(|command| command.get("data"))
        .and_then(|data| data.get("groups"))
        .and_then(Value::as_array)
        .or_else(|| {
            value
                .get("data")
                .and_then(|data| data.get("groups"))
                .and_then(Value::as_array)
        })
        .or_else(|| value.get("groups").and_then(Value::as_array))
        .context("JSON Antigravity usage output is missing 'groups' array")?;

    let mut groups = Vec::with_capacity(raw_groups.len());
    for raw_group in raw_groups {
        let group_obj = raw_group
            .as_object()
            .context("JSON Antigravity usage group entry must be an object")?;
        let group_name = group_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .context("JSON Antigravity usage group is missing non-empty string 'name'")?
            .to_string();
        let raw_buckets = group_obj
            .get("buckets")
            .and_then(Value::as_array)
            .context("JSON Antigravity usage group is missing 'buckets' array")?;
        let mut buckets = Vec::with_capacity(raw_buckets.len());
        for raw_bucket in raw_buckets {
            let bucket_obj = raw_bucket
                .as_object()
                .context("JSON Antigravity usage bucket entry must be an object")?;
            let id = bucket_obj
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .context("JSON Antigravity usage bucket is missing non-empty string 'id'")?
                .to_string();
            let name = match bucket_obj.get("name") {
                None | Some(Value::Null) => id.clone(),
                Some(Value::String(raw)) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        id.clone()
                    } else {
                        trimmed.to_string()
                    }
                }
                Some(_) => bail!("JSON Antigravity usage bucket 'name' must be a string"),
            };
            let window = match bucket_obj.get("window") {
                None | Some(Value::Null) => infer_window_from_label(&name),
                Some(Value::String(raw)) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        infer_window_from_label(&name)
                    } else {
                        trimmed.to_string()
                    }
                }
                Some(_) => bail!("JSON Antigravity usage bucket 'window' must be a string"),
            };
            let disabled = match bucket_obj.get("disabled") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(flag)) => *flag,
                Some(_) => bail!("JSON Antigravity usage bucket 'disabled' must be a boolean"),
            };
            let remaining_basis_points = match bucket_obj.get("remaining_fraction") {
                Some(raw_fraction) => {
                    let fraction = raw_fraction.as_f64().context(
                        "JSON Antigravity usage bucket 'remaining_fraction' must be a number",
                    )?;
                    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
                        bail!(
                            "JSON Antigravity usage bucket '{id}' has out-of-range remaining_fraction: {fraction}"
                        );
                    }
                    (fraction * 10_000.0).round().clamp(0.0, 10_000.0) as u16
                }
                None if disabled => 10_000,
                None => bail!(
                    "JSON Antigravity usage bucket '{id}' is missing numeric 'remaining_fraction'"
                ),
            };
            let reset_time = match bucket_obj.get("reset_time") {
                None | Some(Value::Null) => None,
                Some(Value::String(raw)) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    }
                }
                Some(_) => {
                    bail!("JSON Antigravity usage bucket '{id}' reset_time must be string or null")
                }
            };
            buckets.push(AntigravityQuotaBucket {
                id,
                name,
                window,
                remaining_basis_points,
                reset_time,
                disabled,
            });
        }
        groups.push(AntigravityQuotaGroup {
            name: group_name,
            buckets,
        });
    }
    Ok(groups)
}

fn parse_antigravity_usage_text(cleaned: &str) -> Vec<AntigravityQuotaGroup> {
    let mut groups: Vec<AntigravityQuotaGroup> = Vec::new();
    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("---") || line.starts_with("===") {
            continue;
        }
        let columns: Vec<&str> = if line.contains('\t') {
            line.split('\t').map(str::trim).collect()
        } else {
            split_multi_space_columns(line)
        };
        if columns.len() < 3 {
            continue;
        }
        let group_name = columns[0];
        let bucket_name = columns[1];
        let status_cell = columns[2];
        if group_name.is_empty() || bucket_name.is_empty() || status_cell.is_empty() {
            continue;
        }
        let (disabled, remaining_basis_points) = if status_cell.eq_ignore_ascii_case("disabled") {
            (true, 10_000_u16)
        } else if let Some(pct_raw) = status_cell.strip_suffix('%') {
            let Ok(pct) = pct_raw.trim().parse::<f64>() else {
                continue;
            };
            if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                continue;
            }
            (false, (pct * 100.0).round().clamp(0.0, 10_000.0) as u16)
        } else {
            continue;
        };
        let reset_time = columns
            .get(3)
            .copied()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let window = infer_window_from_label(bucket_name);
        let id = synthesize_text_bucket_id(group_name, &window);
        let bucket = AntigravityQuotaBucket {
            id,
            name: bucket_name.to_string(),
            window,
            remaining_basis_points,
            reset_time,
            disabled,
        };
        if let Some(existing) = groups.iter_mut().find(|group| group.name == group_name) {
            existing.buckets.push(bucket);
        } else {
            groups.push(AntigravityQuotaGroup {
                name: group_name.to_string(),
                buckets: vec![bucket],
            });
        }
    }
    groups
}

/// Parse bounded `agy usage --json` (or tabular `agy usage`) stdout into quota groups.
pub fn parse_antigravity_usage(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> Result<AntigravityUsageObservation> {
    if observed_at_unix_millis == 0 {
        bail!("Antigravity usage observation requires a non-zero timestamp");
    }
    if bytes.is_empty() {
        bail!("Antigravity usage output is empty");
    }
    if bytes.len() > ANTIGRAVITY_CATALOG_MAX_BYTES {
        bail!(
            "Antigravity usage output exceeds {ANTIGRAVITY_CATALOG_MAX_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    let text = std::str::from_utf8(bytes).context("Antigravity usage output is not valid UTF-8")?;
    let cleaned = collapse_cr_overwrites(&strip_ansi_sequences(text));
    let trimmed = cleaned.trim();

    let groups = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_antigravity_usage_json(trimmed)?
    } else {
        parse_antigravity_usage_text(&cleaned)
    };

    if groups.iter().all(|group| group.buckets.is_empty()) {
        bail!("Antigravity usage output contained no valid quota buckets");
    }

    Ok(AntigravityUsageObservation {
        groups,
        source_sha256: sha256_hex(bytes),
        observed_at_unix_millis,
    })
}

/// Discover Antigravity's live quota usage through a screened `agy usage --json` runner.
pub fn discover_antigravity_usage(
    runner: &dyn AntigravityCatalogCommandRunner,
    spec: &AntigravityCatalogCommandSpec,
    observed_at_unix_millis: Option<u64>,
) -> Result<AntigravityUsageObservation> {
    let observed_at = observed_at_unix_millis
        .filter(|value| *value != 0)
        .context("Antigravity usage observation requires a non-zero timestamp")?;
    let output = runner
        .run(spec)
        .context("failed to execute Antigravity usage command")?;
    if output.timed_out {
        bail!("Antigravity usage command timed out");
    }
    if output.stdout_truncated || output.stderr_truncated {
        bail!("Antigravity usage output was truncated");
    }
    if !matches!(output.process_tree, ProcessTreeEvidence::VerifiedEmpty(_)) {
        bail!("Antigravity usage process tree was not verified empty");
    }
    if !matches!(
        output.side_effects,
        SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::TrustedFixedNetwork
        )
    ) {
        bail!("Antigravity usage side-effect confinement was not verified");
    }
    if output.status != Some(0) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "Antigravity usage command failed with exit status {:?}: {}",
            output.status,
            stderr.trim()
        );
    }
    parse_antigravity_usage(&output.stdout, observed_at)
}

/// [`discover_antigravity_usage`] for one managed multi-account Antigravity home.
#[cfg_attr(not(test), allow(dead_code))]
pub fn discover_antigravity_usage_with_home(
    runner: &dyn AntigravityCatalogCommandRunner,
    spec: &AntigravityCatalogCommandSpec,
    home: &Path,
    observed_at_unix_millis: Option<u64>,
) -> Result<AntigravityUsageObservation> {
    let spec = spec.clone().with_home(home)?;
    discover_antigravity_usage(runner, &spec, observed_at_unix_millis)
}

/// Quota group identifier for Antigravity's Gemini and Orchestrator models
/// (`gemini-weekly` + `gemini-5h`).
pub const ANTIGRAVITY_GEMINI_QUOTA_GROUP: &str = "gemini";

/// Quota group identifier for Antigravity's external third-party models such as
/// Claude and GPT (`3p-weekly` + `3p-5h`).
pub const ANTIGRAVITY_THIRD_PARTY_QUOTA_GROUP: &str = "third_party";

/// Classify an Antigravity model ID into its independent quota group.
///
/// Gemini and Orchestrator models draw from `Gemini Models`; all external
/// models (Claude, GPT, etc.) draw from `Claude and GPT models`.
pub fn antigravity_model_quota_group(model_id: &str) -> &'static str {
    let lower = model_id.trim().to_ascii_lowercase();
    let normalized = lower.strip_prefix("models/").unwrap_or(&lower);
    if normalized == "gemini"
        || normalized.starts_with("gemini-")
        || normalized.starts_with("gemini ")
        || normalized.starts_with("gemini_")
        || normalized == "orchestrator"
        || normalized.starts_with("orchestrator-")
        || normalized.starts_with("orchestrator ")
        || normalized.starts_with("orchestrator_")
        || normalized.starts_with("orchestrator(")
    {
        ANTIGRAVITY_GEMINI_QUOTA_GROUP
    } else {
        ANTIGRAVITY_THIRD_PARTY_QUOTA_GROUP
    }
}

impl AntigravityUsageObservation {
    fn group_matches_gemini(group: &AntigravityQuotaGroup) -> bool {
        group.name.to_ascii_lowercase().contains("gemini")
            || group
                .buckets
                .iter()
                .any(|bucket| bucket.id.to_ascii_lowercase().starts_with("gemini-"))
    }

    fn group_matches_third_party(group: &AntigravityQuotaGroup) -> bool {
        let lower_name = group.name.to_ascii_lowercase();
        lower_name.contains("claude")
            || lower_name.contains("gpt")
            || group
                .buckets
                .iter()
                .any(|bucket| bucket.id.to_ascii_lowercase().starts_with("3p-"))
    }

    fn bucket_reset_remaining_bp(
        bucket: &AntigravityQuotaBucket,
        parsed_reset_secs: Option<i64>,
        now_unix_secs: i64,
    ) -> Option<u16> {
        let reset_secs = parsed_reset_secs?;
        let window_secs = parse_antigravity_window_seconds(&bucket.window)?;
        if window_secs <= 0 {
            return None;
        }
        let remaining_secs = reset_secs.saturating_sub(now_unix_secs).max(0);
        let ratio = (remaining_secs as f64 / window_secs as f64) * 10_000.0;
        ratio
            .is_finite()
            .then_some(ratio.round().clamp(0.0, 10_000.0) as u16)
    }

    fn group_summary_at(
        &self,
        now_unix_secs: i64,
        matches_group: impl Fn(&AntigravityQuotaGroup) -> bool,
    ) -> Option<AntigravityGroupQuotaSummary> {
        struct ActiveBucket<'a> {
            id: &'a str,
            remaining_bp: u16,
            reset_secs: Option<i64>,
            reset_bp: Option<u16>,
            window_secs: Option<i64>,
        }

        let mut active = Vec::new();
        let mut max_expired_window_secs: Option<i64> = None;
        for group in self.groups.iter().filter(|group| matches_group(group)) {
            for bucket in &group.buckets {
                if bucket.disabled {
                    continue;
                }
                let window_secs = parse_antigravity_window_seconds(&bucket.window);
                let parsed_reset_secs = bucket
                    .reset_time
                    .as_deref()
                    .and_then(parse_rfc3339_unix_seconds);
                if parsed_reset_secs.is_some_and(|reset_secs| reset_secs <= now_unix_secs) {
                    if let Some(secs) = window_secs {
                        max_expired_window_secs =
                            Some(max_expired_window_secs.map_or(secs, |cur| cur.max(secs)));
                    }
                    continue;
                }
                let remaining_bp = bucket.remaining_basis_points.min(10_000);
                let reset_bp =
                    Self::bucket_reset_remaining_bp(bucket, parsed_reset_secs, now_unix_secs);
                active.push(ActiveBucket {
                    id: bucket.id.as_str(),
                    remaining_bp,
                    reset_secs: parsed_reset_secs,
                    reset_bp,
                    window_secs,
                });
            }
        }

        if active.is_empty() {
            return None;
        }

        // The group only recovers once its latest exhausted window resets. An
        // unknown reset time sorts last so the recovery horizon stays unknown.
        if let Some(latest_exhausted) = active
            .iter()
            .filter(|bucket| bucket.remaining_bp == 0)
            .max_by_key(|bucket| (bucket.reset_secs.unwrap_or(i64::MAX), bucket.id))
        {
            return Some(AntigravityGroupQuotaSummary {
                remaining_basis_points: 0,
                pressure_basis_points: 10_000,
                reset_remaining_basis_points: latest_exhausted.reset_bp,
                exhausted: true,
            });
        }

        let longest = active.iter().max_by_key(|bucket| {
            (
                bucket.window_secs,
                bucket.reset_bp.unwrap_or(u16::MAX),
                bucket.id,
            )
        })?;
        let tightest = active.iter().min_by_key(|bucket| {
            (
                bucket.remaining_bp,
                Reverse(bucket.reset_bp.unwrap_or(u16::MAX)),
                Reverse(bucket.window_secs),
                bucket.id,
            )
        })?;
        let longer_window_expired = max_expired_window_secs.is_some_and(|expired| {
            longest
                .window_secs
                .is_none_or(|active_secs| expired > active_secs)
        });
        let reset_bp = if longer_window_expired {
            // Once a longer window (e.g. weekly) has reset since this snapshot was
            // captured, its renewed pace is unknown; never let a shorter remaining
            // window (e.g. 5h) trigger burn-down on a freshly renewed week.
            None
        } else if tightest.remaining_bp < ANTIGRAVITY_CRITICAL_REMAINING_BP {
            // A critically tight bucket sets the headroom, but its reset must not
            // look sooner than the longest window's: otherwise a short window
            // about to reset could burn down a scarce or on-pace long window.
            tightest
                .reset_bp
                .zip(longest.reset_bp)
                .map(|(tight, long)| tight.max(long))
        } else {
            longest.reset_bp
        };

        Some(AntigravityGroupQuotaSummary {
            remaining_basis_points: tightest.remaining_bp,
            pressure_basis_points: 10_000_u16.saturating_sub(tightest.remaining_bp),
            reset_remaining_basis_points: reset_bp,
            exhausted: false,
        })
    }

    /// Summarize the active Gemini quota group (`gemini-weekly` + `gemini-5h`) at `now_unix_secs`.
    pub fn gemini_group_summary_at(
        &self,
        now_unix_secs: i64,
    ) -> Option<AntigravityGroupQuotaSummary> {
        self.group_summary_at(now_unix_secs, Self::group_matches_gemini)
    }

    /// Summarize the active third-party (Claude/GPT / `3p-weekly` + `3p-5h`) quota group at
    /// `now_unix_secs`.
    pub fn third_party_group_summary_at(
        &self,
        now_unix_secs: i64,
    ) -> Option<AntigravityGroupQuotaSummary> {
        self.group_summary_at(now_unix_secs, Self::group_matches_third_party)
    }

    /// Return true when any active (non-disabled, non-expired) bucket in the
    /// third-party (Claude/GPT / `3p-*`) quota group is exhausted (`0%` remaining).
    pub fn third_party_group_exhausted_at(&self, now_unix_secs: i64) -> bool {
        self.third_party_group_summary_at(now_unix_secs)
            .is_some_and(|summary| summary.exhausted)
    }
}

/// Tools explicitly permitted during read-only Antigravity runs.
const READ_ONLY_ALLOWED_TOOLS: [&str; 5] = [
    "read_file",
    "view_file",
    "list_dir",
    "find_by_name",
    "grep_search",
];

/// Additional workspace edit/command tools permitted only during confined
/// managed-child-worktree Antigravity Worker runs.
const WRITABLE_WORKTREE_EXTRA_TOOLS: [&str; 9] = [
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "sed_file",
    "edit_file",
    "run_command",
    "command_status",
    "send_command_input",
];

/// Tools that prove a direct file read when `state == "DONE"` with no error.
const FILE_READ_TOOLS: [&str; 2] = ["read_file", "view_file"];

/// Tools that directly mutate a file path in `WritableWorktree` mode.
const FILE_WRITE_TOOLS: [&str; 6] = [
    "write_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
    "sed_file",
    "edit_file",
];

/// Execution custody mode enforced while parsing an Antigravity `stream-json` capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AntigravityStreamMode {
    ReadOnly,
    WritableWorktree,
}

/// Validated token usage counters emitted on a terminal Antigravity `result` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AntigravityStreamUsage {
    pub(crate) input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) total_tokens: u64,
}

/// Validate a plain Antigravity model identifier before it reaches argv.
pub(crate) fn validate_model(model: Option<&str>) -> Result<&str> {
    let model = model
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .context("Antigravity launch requires a non-empty model identifier")?;
    if model.len() > 128
        || model.starts_with('-')
        || !model.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
    {
        bail!("Antigravity model identifier is invalid: {model:?}");
    }
    Ok(model)
}

/// Parsed parent-held evidence from an Antigravity `stream-json` stdout capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedAntigravityStream {
    pub(crate) conversation_id: String,
    pub(crate) model: String,
    pub(crate) cwd: PathBuf,
    pub(crate) model_contradicted: bool,
    pub(crate) completed: bool,
    pub(crate) final_text: Option<String>,
    pub(crate) successful_reads: Vec<PathBuf>,
    pub(crate) mutated_paths: Vec<PathBuf>,
    pub(crate) usage: Option<AntigravityStreamUsage>,
}

fn validate_conversation_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > MAX_CONVERSATION_ID_LEN {
        bail!(
            "Antigravity conversation_id must be non-empty and <= {MAX_CONVERSATION_ID_LEN} bytes"
        );
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("Antigravity conversation_id contains unsupported characters: {id:?}");
    }
    Ok(())
}

/// Lexically normalize `path` against `cwd`, rejecting any `..` traversal.
pub(crate) fn normalized_source_path(path: &Path, cwd: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("Antigravity source path must not be empty");
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                bail!(
                    "Antigravity source path must not contain parent traversal: {}",
                    path.display()
                );
            }
        }
    }
    if !normalized.is_absolute() {
        bail!(
            "Antigravity source path must resolve to an absolute path: {}",
            path.display()
        );
    }
    Ok(normalized)
}

/// Resolve `path` against `cwd` and verify via `std::fs::canonicalize` that the
/// real filesystem target stays strictly inside canonical `cwd`.
pub(crate) fn verify_contained_source_path(path: &Path, cwd: &Path) -> Result<PathBuf> {
    let lexical = normalized_source_path(path, cwd)?;
    let canonical_cwd = std::fs::canonicalize(cwd).with_context(|| {
        format!(
            "failed to canonicalize Antigravity workspace root {}",
            cwd.display()
        )
    })?;
    let canonical_target = std::fs::canonicalize(&lexical).with_context(|| {
        format!(
            "failed to canonicalize Antigravity source path {}",
            lexical.display()
        )
    })?;
    if !canonical_target.starts_with(&canonical_cwd) {
        bail!(
            "Antigravity source path {} resolves outside workspace {}",
            path.display(),
            canonical_cwd.display()
        );
    }
    Ok(canonical_target)
}

fn extract_read_path(tool_info: &Value) -> Result<PathBuf> {
    extract_tool_target_path(tool_info, &["Path", "AbsolutePath", "path"], "read")
}

fn extract_write_path(tool_info: &Value) -> Result<PathBuf> {
    extract_tool_target_path(
        tool_info,
        &["Path", "TargetFile", "AbsolutePath", "path"],
        "write",
    )
}

fn extract_tool_target_path(tool_info: &Value, keys: &[&str], kind: &str) -> Result<PathBuf> {
    let params = tool_info
        .get("parameters")
        .and_then(Value::as_object)
        .with_context(|| format!("Antigravity {kind} tool call is missing parameters object"))?;
    let candidates: Vec<&str> = keys
        .iter()
        .filter_map(|key| params.get(*key).and_then(Value::as_str))
        .filter(|value| !value.trim().is_empty())
        .collect();
    if candidates.is_empty() {
        bail!("Antigravity {kind} tool call has no target path");
    }
    let first = candidates[0];
    if candidates.iter().any(|candidate| *candidate != first) {
        bail!("Antigravity {kind} tool call has conflicting target paths");
    }
    Ok(PathBuf::from(first))
}

fn parse_result_usage(
    result: &serde_json::Map<String, Value>,
) -> Result<Option<AntigravityStreamUsage>> {
    let Some(raw_usage) = result.get("usage") else {
        return Ok(None);
    };
    if raw_usage.is_null() {
        return Ok(None);
    }
    let usage = raw_usage
        .as_object()
        .context("Antigravity result.usage must be an object")?;
    let input_tokens = usage
        .get("input_tokens")
        .and_then(Value::as_u64)
        .context("Antigravity result.usage is missing integer input_tokens")?;
    let output_tokens = usage
        .get("output_tokens")
        .and_then(Value::as_u64)
        .context("Antigravity result.usage is missing integer output_tokens")?;
    let total_tokens = usage
        .get("total_tokens")
        .and_then(Value::as_u64)
        .context("Antigravity result.usage is missing integer total_tokens")?;
    if input_tokens.checked_add(output_tokens) != Some(total_tokens) {
        bail!(
            "Antigravity result.usage token accounting mismatch: input_tokens({input_tokens}) + output_tokens({output_tokens}) != total_tokens({total_tokens})"
        );
    }
    Ok(Some(AntigravityStreamUsage {
        input_tokens,
        output_tokens,
        total_tokens,
    }))
}

fn tool_allowed_in_mode(tool_name: &str, mode: AntigravityStreamMode) -> bool {
    READ_ONLY_ALLOWED_TOOLS.contains(&tool_name)
        || (mode == AntigravityStreamMode::WritableWorktree
            && WRITABLE_WORKTREE_EXTRA_TOOLS.contains(&tool_name))
}

/// Tracks `agent_response` `text_delta` fragments per step so multi-turn streams
/// that resume after a `system_message` wakeup can isolate the final response turn.
/// Retained text is strictly bounded by `MAX_STREAM_BYTES` because each delta is a
/// decoded substring of the size-checked NDJSON stream.
#[derive(Default)]
struct AgentResponseTracker {
    indexed: BTreeMap<u64, String>,
    unindexed: Vec<String>,
    in_unindexed_step: bool,
    last_was_indexed: bool,
}

impl AgentResponseTracker {
    fn on_non_agent_step(&mut self) {
        self.in_unindexed_step = false;
    }

    fn record_delta(&mut self, step_index: Option<u64>, state: Option<&str>, delta: Option<&str>) {
        if let Some(delta) = delta.filter(|delta| !delta.is_empty()) {
            if let Some(index) = step_index {
                self.indexed.entry(index).or_default().push_str(delta);
                self.last_was_indexed = true;
                self.in_unindexed_step = false;
            } else {
                if !self.in_unindexed_step {
                    self.unindexed.push(String::new());
                    self.in_unindexed_step = true;
                }
                if let Some(buf) = self.unindexed.last_mut() {
                    buf.push_str(delta);
                }
                self.last_was_indexed = false;
            }
        }
        if step_index.is_none() && state == Some("DONE") {
            self.in_unindexed_step = false;
        }
    }

    fn last_non_empty(&self) -> Option<&str> {
        let last_indexed = || {
            self.indexed
                .values()
                .rev()
                .map(String::as_str)
                .find(|text| !text.trim().is_empty())
        };
        let last_unindexed = || {
            self.unindexed
                .iter()
                .rev()
                .map(String::as_str)
                .find(|text| !text.trim().is_empty())
        };
        if self.last_was_indexed {
            last_indexed().or_else(last_unindexed)
        } else {
            last_unindexed().or_else(last_indexed)
        }
    }
}

fn resolve_final_response(
    response: &str,
    saw_wakeup_after_agent_response: bool,
    post_wakeup_agent_response: Option<&str>,
) -> String {
    if saw_wakeup_after_agent_response {
        if let Some(post) = post_wakeup_agent_response
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            if response.trim() != post && response.trim_end().ends_with(post) {
                return post.to_string();
            }
        }
    }
    response.to_string()
}

/// Parse an Antigravity `--output-format stream-json` NDJSON capture fail-closed
/// under strict read-only custody.
pub(crate) fn parse_event_stream(
    bytes: &[u8],
    requested_model: Option<&str>,
) -> Result<ParsedAntigravityStream> {
    parse_event_stream_with_mode(bytes, requested_model, AntigravityStreamMode::ReadOnly)
}

/// Parse an Antigravity `--output-format stream-json` NDJSON capture fail-closed
/// under the requested custody mode.
pub(crate) fn parse_event_stream_with_mode(
    bytes: &[u8],
    requested_model: Option<&str>,
    mode: AntigravityStreamMode,
) -> Result<ParsedAntigravityStream> {
    if bytes.len() > MAX_STREAM_BYTES {
        bail!("Antigravity stream exceeds {MAX_STREAM_BYTES} bytes");
    }
    let text = std::str::from_utf8(bytes).context("Antigravity stream is not valid UTF-8")?;

    let mut init_seen = false;
    let mut result_seen = false;
    let mut conversation_id = String::new();
    let mut model = String::new();
    let mut cwd = PathBuf::new();
    let mut model_contradicted = false;
    let mut completed = false;
    let mut final_text = None;
    let mut successful_reads = Vec::new();
    let mut mutated_paths = Vec::new();
    let mut usage = None;
    let mut line_count = 0usize;
    let mut saw_non_empty_agent_response_before_wakeup = false;
    let mut saw_wakeup_after_agent_response = false;
    let mut post_wakeup_responses = AgentResponseTracker::default();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        if line_count > MAX_STREAM_LINES {
            bail!("Antigravity stream exceeds {MAX_STREAM_LINES} lines");
        }
        if result_seen {
            bail!("Antigravity stream contains unexpected event after terminal result");
        }

        let value: Value =
            serde_json::from_str(line).context("Antigravity stream contains malformed JSON")?;
        let event = value
            .get("event")
            .and_then(Value::as_str)
            .context("Antigravity stream event is missing string 'event' field")?;

        match event {
            "init" => {
                if init_seen {
                    bail!("Antigravity stream contains duplicate init event");
                }
                let conv = value
                    .get("conversation_id")
                    .and_then(Value::as_str)
                    .context("Antigravity init event is missing conversation_id")?;
                validate_conversation_id(conv)?;
                let init = value
                    .get("init")
                    .and_then(Value::as_object)
                    .context("Antigravity init event is missing init object")?;
                let init_model = init
                    .get("model")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .context("Antigravity init event is missing model")?;
                let init_cwd = init
                    .get("cwd")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .context("Antigravity init event is missing cwd")?;
                let cwd_path = PathBuf::from(init_cwd);
                if !cwd_path.is_absolute() {
                    bail!("Antigravity init cwd must be absolute: {init_cwd:?}");
                }
                if let Some(expected) = requested_model {
                    if expected != init_model {
                        model_contradicted = true;
                    }
                }
                init_seen = true;
                conversation_id = conv.to_string();
                model = init_model.to_string();
                cwd = cwd_path;
            }
            "step_update" => {
                if !init_seen {
                    bail!("Antigravity step_update arrived before init event");
                }
                let update = value
                    .get("step_update")
                    .and_then(Value::as_object)
                    .context("Antigravity step_update event is missing step_update object")?;
                let update_conv = update
                    .get("conversation_id")
                    .and_then(Value::as_str)
                    .context("Antigravity step_update is missing conversation_id")?;
                if update_conv != conversation_id {
                    bail!("Antigravity step_update conversation_id does not match init");
                }
                let step_type = update
                    .get("step_type")
                    .and_then(Value::as_str)
                    .context("Antigravity step_update is missing string step_type")?;
                let has_tool_fields =
                    update.get("tool_name").is_some() || update.get("tool_info").is_some();
                if step_type != "agent_response" {
                    post_wakeup_responses.on_non_agent_step();
                }
                match step_type {
                    "user_input" | "agent_response" | "system_message" => {
                        if has_tool_fields {
                            bail!(
                                "Antigravity non-tool step_type '{step_type}' must not carry tool fields"
                            );
                        }
                        if step_type == "system_message" {
                            if saw_non_empty_agent_response_before_wakeup {
                                saw_wakeup_after_agent_response = true;
                                post_wakeup_responses = AgentResponseTracker::default();
                            }
                        } else if step_type == "agent_response" {
                            let text_delta = update.get("text_delta").and_then(Value::as_str);
                            if !saw_wakeup_after_agent_response
                                && text_delta.is_some_and(|delta| !delta.trim().is_empty())
                            {
                                saw_non_empty_agent_response_before_wakeup = true;
                            }
                            if saw_wakeup_after_agent_response {
                                post_wakeup_responses.record_delta(
                                    update.get("step_index").and_then(Value::as_u64),
                                    update.get("state").and_then(Value::as_str),
                                    text_delta,
                                );
                            }
                        }
                    }
                    "tool" => {
                        let tool_name = update
                            .get("tool_name")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                            .context("Antigravity tool step_update is missing tool_name")?;
                        if let Some(info_name) = update
                            .get("tool_info")
                            .and_then(|info| info.get("name"))
                            .and_then(Value::as_str)
                        {
                            if info_name != tool_name {
                                bail!(
                                    "Antigravity tool identity conflict: tool_name='{tool_name}' != tool_info.name='{info_name}'"
                                );
                            }
                        }
                        if !tool_allowed_in_mode(tool_name, mode) {
                            let mode_label = match mode {
                                AntigravityStreamMode::ReadOnly => "read-only research",
                                AntigravityStreamMode::WritableWorktree => "writable worktree",
                            };
                            bail!("Antigravity {mode_label} refused disallowed tool '{tool_name}'");
                        }
                        let state = update
                            .get("state")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if state == "DONE" && FILE_READ_TOOLS.contains(&tool_name) {
                            let tool_info = update
                                .get("tool_info")
                                .context("Antigravity completed read tool is missing tool_info")?;
                            let has_error = tool_info
                                .get("error")
                                .is_some_and(|err| !err.is_null() && err.as_str() != Some(""));
                            let has_output = tool_info
                                .get("output")
                                .and_then(Value::as_str)
                                .is_some_and(|output| !output.trim().is_empty());
                            if !has_error && has_output {
                                let path = extract_read_path(tool_info)?;
                                let normalized = normalized_source_path(&path, &cwd)?;
                                successful_reads.push(normalized);
                            }
                        } else if mode == AntigravityStreamMode::WritableWorktree
                            && FILE_WRITE_TOOLS.contains(&tool_name)
                        {
                            if let Some(tool_info) = update.get("tool_info") {
                                if tool_info.get("parameters").is_some() || state == "DONE" {
                                    let path = extract_write_path(tool_info)?;
                                    let normalized = normalized_source_path(&path, &cwd)?;
                                    if !mutated_paths.contains(&normalized) {
                                        mutated_paths.push(normalized);
                                    }
                                }
                            } else if state == "DONE" {
                                bail!(
                                    "Antigravity completed write tool '{tool_name}' is missing tool_info"
                                );
                            }
                        }
                    }
                    other => {
                        bail!("Antigravity step_update contains unrecognized step_type '{other}'");
                    }
                }
            }
            "result" => {
                if !init_seen {
                    bail!("Antigravity result arrived before init event");
                }
                let result = value
                    .get("result")
                    .and_then(Value::as_object)
                    .context("Antigravity result event is missing result object")?;
                let result_conv = result
                    .get("conversation_id")
                    .and_then(Value::as_str)
                    .context("Antigravity result event is missing conversation_id")?;
                if result_conv != conversation_id {
                    bail!("Antigravity result conversation_id does not match init");
                }
                let status = result
                    .get("status")
                    .and_then(Value::as_str)
                    .context("Antigravity result event is missing status")?;
                completed = status == "SUCCESS";
                let post_wakeup_response = post_wakeup_responses.last_non_empty();
                final_text = result.get("response").and_then(Value::as_str).map(|resp| {
                    resolve_final_response(
                        resp,
                        saw_wakeup_after_agent_response,
                        post_wakeup_response,
                    )
                });
                usage = parse_result_usage(result)?;
                result_seen = true;
            }
            other => {
                bail!("Antigravity stream contains unknown event type '{other}'");
            }
        }
    }

    if !init_seen {
        bail!("Antigravity stream is missing init event");
    }
    if !result_seen {
        bail!("Antigravity stream is missing terminal result event");
    }

    Ok(ParsedAntigravityStream {
        conversation_id,
        model,
        cwd,
        model_contradicted,
        completed,
        final_text,
        successful_reads,
        mutated_paths,
        usage,
    })
}

/// Extract the terminal response text from a valid, completed read-only Antigravity stream.
#[allow(dead_code)]
pub(crate) fn capture_report_text(bytes: &[u8], requested_model: Option<&str>) -> Result<Vec<u8>> {
    capture_report_text_with_mode(bytes, requested_model, AntigravityStreamMode::ReadOnly)
}

/// Extract the terminal response text from a valid, completed Antigravity stream
/// under the requested custody mode.
pub(crate) fn capture_report_text_with_mode(
    bytes: &[u8],
    requested_model: Option<&str>,
    mode: AntigravityStreamMode,
) -> Result<Vec<u8>> {
    let parsed = parse_event_stream_with_mode(bytes, requested_model, mode)?;
    if parsed.model_contradicted {
        bail!(
            "Antigravity stream model '{}' contradicted requested model",
            parsed.model
        );
    }
    if !parsed.completed {
        bail!("Antigravity stream did not terminate with status SUCCESS");
    }
    Ok(parsed
        .final_text
        .context("Antigravity completed result has no response text")?
        .into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn init_line(conv: &str, model: &str, cwd: &Path) -> String {
        json!({
            "event": "init",
            "conversation_id": conv,
            "init": {
                "model": model,
                "cwd": cwd.display().to_string(),
                "tools": ["read_file"]
            }
        })
        .to_string()
    }

    fn read_done_line(conv: &str, tool: &str, info_name: &str, path: &Path) -> String {
        json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": conv,
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": tool,
                "tool_info": {
                    "name": info_name,
                    "parameters": { "Path": path.display().to_string() },
                    "output": "10 lines"
                }
            }
        })
        .to_string()
    }

    fn result_line(conv: &str, status: &str, response: &str) -> String {
        json!({
            "event": "result",
            "result": {
                "conversation_id": conv,
                "status": status,
                "response": response
            }
        })
        .to_string()
    }

    #[test]
    fn stdin_prompt_is_one_lossless_event_line_of_any_size() -> Result<()> {
        // Larger than Linux MAX_ARG_STRLEN, with content argv refused or mangled.
        let prompt = format!(
            "--print \"quoted\"\r\n\ttab \u{1} \u{2028} 日本語\n{}",
            "x".repeat(300 * 1024)
        );
        let line = encode_stdin_prompt(prompt.as_bytes())?;
        assert_eq!(line.iter().filter(|byte| **byte == b'\n').count(), 1);
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(
            serde_json::from_slice::<Value>(&line)?,
            json!({ "event": "user", "message": { "content": prompt } })
        );

        let worst_case = vec![1u8; 4096];
        assert!(encode_stdin_prompt(&worst_case)?.len() <= max_stdin_payload_bytes(4096));
        assert!(encode_stdin_prompt(&[0xff, 0xfe]).is_err());
        assert!(encode_stdin_prompt(b" \n").is_err());
        Ok(())
    }

    #[test]
    fn parses_clean_stream_and_records_read_paths() -> Result<()> {
        let cwd = Path::new("/workspace/repo");
        let readme = cwd.join("README.md");
        let stream = [
            init_line("conv-123", "gemini-4-carbon-medium", cwd),
            read_done_line("conv-123", "read_file", "read_file", &readme),
            result_line("conv-123", "SUCCESS", "{\"ok\":true}"),
        ]
        .join("\n");
        let parsed = parse_event_stream(stream.as_bytes(), Some("gemini-4-carbon-medium"))?;
        assert!(parsed.completed);
        assert!(!parsed.model_contradicted);
        assert_eq!(parsed.successful_reads, vec![readme]);
        assert_eq!(
            capture_report_text(stream.as_bytes(), Some("gemini-4-carbon-medium"))?,
            b"{\"ok\":true}"
        );
        Ok(())
    }

    #[test]
    fn rejects_write_file_unknown_tool_and_tool_identity_conflict() {
        let cwd = Path::new("/workspace/repo");
        // Any write_file (even to a brain artifact path) is rejected fail-closed.
        let brain_write = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-1",
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "write_file",
                "tool_info": {
                    "name": "write_file",
                    "parameters": { "Path": "/home/user/.gemini/antigravity-cli/brain/conv-1/implementation_plan.md" }
                }
            }
        })
        .to_string();
        let stream = [
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            brain_write,
            result_line("conv-1", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(parse_event_stream(stream.as_bytes(), None).is_err());

        // Unknown / shell tools are rejected.
        let shell_step = read_done_line(
            "conv-1",
            "run_command",
            "run_command",
            &cwd.join("README.md"),
        );
        let stream = [
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            shell_step,
            result_line("conv-1", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(parse_event_stream(stream.as_bytes(), None).is_err());

        // Conflicting tool_name vs tool_info.name is rejected.
        let conflict = read_done_line("conv-1", "read_file", "write_file", &cwd.join("README.md"));
        let stream = [
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            conflict,
            result_line("conv-1", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(parse_event_stream(stream.as_bytes(), None).is_err());

        // Missing or unrecognized step_type carrying tool_name is rejected fail-closed.
        let ambiguous_step = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-1",
                "step_index": 2,
                "state": "DONE",
                "step_type": "unknown_kind",
                "tool_name": "write_file"
            }
        })
        .to_string();
        let stream = [
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            ambiguous_step,
            result_line("conv-1", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(parse_event_stream(stream.as_bytes(), None).is_err());

        // DONE read without affirmative tool_info.output does not record read custody.
        let no_output_read = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-1",
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "read_file",
                "tool_info": {
                    "name": "read_file",
                    "parameters": { "Path": cwd.join("README.md").display().to_string() }
                }
            }
        })
        .to_string();
        let stream = [
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            no_output_read,
            result_line("conv-1", "SUCCESS", "ok"),
        ]
        .join("\n");
        let parsed = parse_event_stream(stream.as_bytes(), None).expect("parses without custody");
        assert!(parsed.successful_reads.is_empty());
    }

    #[test]
    fn rejects_strict_ordering_and_conversation_id_violations() {
        let cwd = Path::new("/workspace/repo");
        // Unsafe conversation_id.
        let bad_conv = [
            init_line("../escape", "gemini-4-carbon-medium", cwd),
            result_line("../escape", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(parse_event_stream(bad_conv.as_bytes(), None).is_err());

        // Duplicate init.
        let dup_init = [
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            result_line("conv-1", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(parse_event_stream(dup_init.as_bytes(), None).is_err());

        // Event after result.
        let after_result = [
            init_line("conv-1", "gemini-4-carbon-medium", cwd),
            result_line("conv-1", "SUCCESS", "ok"),
            read_done_line("conv-1", "read_file", "read_file", &cwd.join("README.md")),
        ]
        .join("\n");
        assert!(parse_event_stream(after_result.as_bytes(), None).is_err());

        // Model contradiction fails capture_report_text.
        let mismatched = [
            init_line("conv-1", "gemini-4-neon-high", cwd),
            result_line("conv-1", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(
            capture_report_text(mismatched.as_bytes(), Some("gemini-4-carbon-medium")).is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn verify_contained_source_path_rejects_symlink_escape() -> Result<()> {
        let outer = tempfile::tempdir()?;
        let repo = outer.path().join("repo");
        std::fs::create_dir_all(&repo)?;
        let secret = outer.path().join("outside.txt");
        std::fs::write(&secret, "secret")?;
        let link = repo.join("escape.txt");
        std::os::unix::fs::symlink(&secret, &link)?;
        let inside = repo.join("README.md");
        std::fs::write(&inside, "hello")?;

        assert!(verify_contained_source_path(&inside, &repo).is_ok());
        assert!(verify_contained_source_path(&link, &repo).is_err());
        assert!(verify_contained_source_path(Path::new("../outside.txt"), &repo).is_err());
        Ok(())
    }

    #[test]
    fn writable_mode_records_mutations_and_usage_while_blocking_unknown_tools() -> Result<()> {
        let cwd = Path::new("/work/repo");
        let write_line = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-w1",
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "replace_file_content",
                "tool_info": {
                    "name": "replace_file_content",
                    "parameters": { "TargetFile": "/work/repo/src/lib.rs" },
                    "output": "updated"
                }
            }
        })
        .to_string();
        let cmd_line = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-w1",
                "step_index": 3,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "run_command",
                "tool_info": {
                    "name": "run_command",
                    "parameters": { "CommandLine": "cargo test" },
                    "output": "ok"
                }
            }
        })
        .to_string();
        let result_with_usage = json!({
            "event": "result",
            "result": {
                "conversation_id": "conv-w1",
                "status": "SUCCESS",
                "response": "{\"status\":\"succeeded\"}",
                "usage": {
                    "input_tokens": 16026,
                    "output_tokens": 1762,
                    "thinking_tokens": 1182,
                    "cache_read_tokens": 18506,
                    "total_tokens": 17788
                }
            }
        })
        .to_string();
        let stream = [
            init_line("conv-w1", "gemini-4-carbon-medium", cwd),
            write_line,
            cmd_line,
            result_with_usage,
        ]
        .join("\n");

        // ReadOnly mode still refuses write tools.
        assert!(parse_event_stream(stream.as_bytes(), Some("gemini-4-carbon-medium")).is_err());

        // WritableWorktree mode admits workspace edits & commands and captures usage.
        let parsed = parse_event_stream_with_mode(
            stream.as_bytes(),
            Some("gemini-4-carbon-medium"),
            AntigravityStreamMode::WritableWorktree,
        )?;
        assert_eq!(
            parsed.mutated_paths,
            vec![PathBuf::from("/work/repo/src/lib.rs")]
        );
        assert_eq!(
            parsed.usage,
            Some(AntigravityStreamUsage {
                input_tokens: 16026,
                output_tokens: 1762,
                total_tokens: 17788,
            })
        );

        // Browser/network/MCP tools remain refused even in WritableWorktree mode.
        let disallowed = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-w1",
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "search_web",
                "tool_info": { "name": "search_web", "parameters": { "query": "x" } }
            }
        })
        .to_string();
        let bad_stream = [
            init_line("conv-w1", "gemini-4-carbon-medium", cwd),
            disallowed,
            result_line("conv-w1", "SUCCESS", "ok"),
        ]
        .join("\n");
        assert!(parse_event_stream_with_mode(
            bad_stream.as_bytes(),
            None,
            AntigravityStreamMode::WritableWorktree,
        )
        .is_err());

        // Malformed usage fails closed.
        let bad_usage_result = json!({
            "event": "result",
            "result": {
                "conversation_id": "conv-w1",
                "status": "SUCCESS",
                "response": "ok",
                "usage": { "input_tokens": 10, "output_tokens": 5, "total_tokens": 99 }
            }
        })
        .to_string();
        let bad_usage_stream = [
            init_line("conv-w1", "gemini-4-carbon-medium", cwd),
            bad_usage_result,
        ]
        .join("\n");
        assert!(parse_event_stream_with_mode(
            bad_usage_stream.as_bytes(),
            None,
            AntigravityStreamMode::WritableWorktree,
        )
        .is_err());

        // validate_model accepts plain ids and rejects flags/whitespace/empty.
        assert_eq!(
            validate_model(Some("gemini-4-neon-high"))?,
            "gemini-4-neon-high"
        );
        assert!(validate_model(None).is_err());
        assert!(validate_model(Some("")).is_err());
        assert!(validate_model(Some("--evil")).is_err());
        assert!(validate_model(Some("bad model")).is_err());
        Ok(())
    }

    #[test]
    fn writable_worker_accepts_native_journal_and_edit_tools_and_refuses_delegation() -> Result<()>
    {
        let cwd = std::env::current_dir()?;
        let main = cwd.join("src/main.rs");
        let conversation = "conv-journal";
        let model = "gemini-4-carbon-medium";
        let init = init_line(conversation, model, &cwd);
        let result = result_line(conversation, "SUCCESS", "{\"status\":\"succeeded\"}");
        let step = |name: &str, parameters: Value| {
            json!({
                "event": "step_update",
                "step_update": {
                    "conversation_id": conversation,
                    "step_type": "tool",
                    "state": "DONE",
                    "tool_name": name,
                    "tool_info": { "name": name, "parameters": parameters, "output": "ok" }
                }
            })
            .to_string()
        };
        let command = step(
            "run_command",
            json!({
                "CommandLine": "'/usr/local/bin/mars' 'supervise' 'journal-append' '--journal' '/run/journal.jsonl' '--device' '1' '--inode' '2' '--cwd' '/work/repo' '--auto-timestamps' '--observe-changes' '--' 'true'",
            }),
        );
        let events = [
            init.clone(),
            command,
            step("command_status", json!({"CommandId": "command-1"})),
            step(
                "send_command_input",
                json!({"CommandId": "command-1", "Input": "\n"}),
            ),
            step("read_file", json!({"Path": "README.md"})),
            step("view_file", json!({"AbsolutePath": main})),
            step("list_dir", json!({"DirectoryPath": "/work/repo/src"})),
            step("find_by_name", json!({"SearchDirectory": "/work/repo"})),
            step("grep_search", json!({"SearchPath": "/work/repo"})),
            step("write_to_file", json!({"TargetFile": "new.txt"})),
            step("replace_file_content", json!({"TargetFile": main})),
            step("multi_replace_file_content", json!({"TargetFile": main})),
            step("sed_file", json!({"Path": "README.md"})),
            result.clone(),
        ];
        let parsed = parse_event_stream_with_mode(
            events.join("\n").as_bytes(),
            Some(model),
            AntigravityStreamMode::WritableWorktree,
        )?;
        assert_eq!(
            parsed.successful_reads,
            [cwd.join("README.md"), main.clone()]
        );
        assert_eq!(
            parsed.mutated_paths,
            [cwd.join("new.txt"), main, cwd.join("README.md"),]
        );
        for name in [
            "invoke_subagent",
            "define_subagent",
            "run_workflow",
            "schedule",
            "browser_subagent",
            "browser_navigate",
            "call_mcp_tool",
        ] {
            let stream = [init.clone(), step(name, json!({})), result.clone()].join("\n");
            let error = parse_event_stream_with_mode(
                stream.as_bytes(),
                Some(model),
                AntigravityStreamMode::WritableWorktree,
            )
            .unwrap_err();
            assert!(error
                .to_string()
                .contains(&format!("disallowed tool '{name}'")));
        }
        Ok(())
    }

    #[test]
    fn edit_file_accepted_in_writable_mode_and_rejected_in_read_only() -> Result<()> {
        let cwd = Path::new("/work/repo");
        let edit_line = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-ef1",
                "step_index": 2,
                "state": "DONE",
                "step_type": "tool",
                "tool_name": "edit_file",
                "tool_info": {
                    "name": "edit_file",
                    "parameters": { "Path": "/work/repo/src/main.rs" },
                    "output": "patched"
                }
            }
        })
        .to_string();
        let stream = [
            init_line("conv-ef1", "gemini-4-carbon-medium", cwd),
            edit_line.clone(),
            result_line("conv-ef1", "SUCCESS", "ok"),
        ]
        .join("\n");

        // ReadOnly mode must reject edit_file.
        assert!(
            parse_event_stream(stream.as_bytes(), Some("gemini-4-carbon-medium")).is_err(),
            "edit_file must be rejected in ReadOnly mode"
        );

        // WritableWorktree mode must accept edit_file and record the mutated path.
        let parsed = parse_event_stream_with_mode(
            stream.as_bytes(),
            Some("gemini-4-carbon-medium"),
            AntigravityStreamMode::WritableWorktree,
        )?;
        assert_eq!(
            parsed.mutated_paths,
            vec![PathBuf::from("/work/repo/src/main.rs")]
        );
        Ok(())
    }

    #[test]
    fn system_message_step_is_allowed_without_tool_fields_and_rejected_with_tool_fields(
    ) -> Result<()> {
        let cwd = Path::new("/work/repo");
        let model = "gemini-4-carbon-medium";
        let system_msg = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-sys1",
                "step_index": 16,
                "state": "DONE",
                "step_type": "system_message",
                "duration_seconds": 0.00027121
            }
        })
        .to_string();
        let valid_stream = [
            init_line("conv-sys1", model, cwd),
            system_msg,
            result_line("conv-sys1", "SUCCESS", "{\"status\":\"succeeded\"}"),
        ]
        .join("\n");

        for mode in [
            AntigravityStreamMode::ReadOnly,
            AntigravityStreamMode::WritableWorktree,
        ] {
            let parsed = parse_event_stream_with_mode(valid_stream.as_bytes(), Some(model), mode)?;
            assert!(parsed.completed);
            assert_eq!(
                parsed.final_text.as_deref(),
                Some("{\"status\":\"succeeded\"}")
            );
        }

        // system_message carrying tool_name or tool_info must still be rejected fail-closed.
        let with_tool_name = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-sys1",
                "step_index": 16,
                "state": "DONE",
                "step_type": "system_message",
                "tool_name": "read_file"
            }
        })
        .to_string();
        let with_tool_info = json!({
            "event": "step_update",
            "step_update": {
                "conversation_id": "conv-sys1",
                "step_index": 16,
                "state": "DONE",
                "step_type": "system_message",
                "tool_info": { "name": "run_command" }
            }
        })
        .to_string();

        for bad_step in [with_tool_name, with_tool_info] {
            let bad_stream = [
                init_line("conv-sys1", model, cwd),
                bad_step,
                result_line("conv-sys1", "SUCCESS", "ok"),
            ]
            .join("\n");
            for mode in [
                AntigravityStreamMode::ReadOnly,
                AntigravityStreamMode::WritableWorktree,
            ] {
                assert!(
                    parse_event_stream_with_mode(bad_stream.as_bytes(), Some(model), mode).is_err(),
                    "system_message with tool fields must be rejected in {mode:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn multi_turn_system_message_isolates_final_agent_response_and_single_turn_preserves_response(
    ) -> Result<()> {
        let cwd = Path::new("/work/repo");
        let model = "gemini-4-carbon-medium";
        let agent_step = |conv: &str, step_index: u64, state: &str, delta: Option<&str>| {
            let mut body = json!({
                "conversation_id": conv,
                "step_index": step_index,
                "state": state,
                "step_type": "agent_response",
            });
            if let Some(text) = delta {
                body["text_delta"] = Value::String(text.to_string());
            }
            json!({
                "event": "step_update",
                "step_update": body,
            })
            .to_string()
        };
        let system_step = |conv: &str, step_index: u64| {
            json!({
                "event": "step_update",
                "step_update": {
                    "conversation_id": conv,
                    "step_index": step_index,
                    "state": "DONE",
                    "step_type": "system_message",
                    "duration_seconds": 0.00027121
                }
            })
            .to_string()
        };

        // Multi-turn stream: earlier waiting prose + system_message wakeup + chunked final JSON.
        let multi_turn_stream = [
            init_line("conv-mt1", model, cwd),
            agent_step("conv-mt1", 5, "RUNNING", Some("Waiting for command...\n")),
            agent_step("conv-mt1", 5, "DONE", None),
            system_step("conv-mt1", 16),
            agent_step("conv-mt1", 17, "RUNNING", Some("{\"status\":")),
            agent_step("conv-mt1", 17, "RUNNING", Some("\"succeeded\"}")),
            agent_step("conv-mt1", 17, "DONE", None),
            result_line(
                "conv-mt1",
                "SUCCESS",
                "Waiting for command...\n{\"status\":\"succeeded\"}",
            ),
        ]
        .join("\n");

        let parsed = parse_event_stream_with_mode(
            multi_turn_stream.as_bytes(),
            Some(model),
            AntigravityStreamMode::WritableWorktree,
        )?;
        assert_eq!(
            parsed.final_text,
            Some("{\"status\":\"succeeded\"}".to_string())
        );
        assert_eq!(
            capture_report_text_with_mode(
                multi_turn_stream.as_bytes(),
                Some(model),
                AntigravityStreamMode::WritableWorktree,
            )?,
            b"{\"status\":\"succeeded\"}"
        );

        // If last captured delta does not match the suffix of result.response, keep response verbatim.
        let mismatched_suffix_stream = [
            init_line("conv-mt2", model, cwd),
            agent_step("conv-mt2", 5, "RUNNING", Some("Waiting for command...\n")),
            system_step("conv-mt2", 16),
            agent_step("conv-mt2", 17, "RUNNING", Some("stale chunk")),
            result_line(
                "conv-mt2",
                "SUCCESS",
                "Waiting for command...\n{\"status\":\"succeeded\"}",
            ),
        ]
        .join("\n");
        let mismatched_parsed = parse_event_stream_with_mode(
            mismatched_suffix_stream.as_bytes(),
            Some(model),
            AntigravityStreamMode::WritableWorktree,
        )?;
        assert_eq!(
            mismatched_parsed.final_text.as_deref(),
            Some("Waiting for command...\n{\"status\":\"succeeded\"}")
        );

        // Normal single-turn stream without system_message preserves result.response verbatim.
        let single_turn_stream = [
            init_line("conv-st1", model, cwd),
            agent_step("conv-st1", 2, "RUNNING", Some("Leading note.\n")),
            agent_step("conv-st1", 2, "DONE", None),
            agent_step("conv-st1", 4, "RUNNING", Some("{\"status\":\"succeeded\"}")),
            agent_step("conv-st1", 4, "DONE", None),
            result_line(
                "conv-st1",
                "SUCCESS",
                "Leading note.\n{\"status\":\"succeeded\"}",
            ),
        ]
        .join("\n");
        let single_parsed = parse_event_stream_with_mode(
            single_turn_stream.as_bytes(),
            Some(model),
            AntigravityStreamMode::ReadOnly,
        )?;
        assert_eq!(
            single_parsed.final_text.as_deref(),
            Some("Leading note.\n{\"status\":\"succeeded\"}")
        );

        // system_message BEFORE the first agent_response preserves result.response verbatim.
        let system_before_first_response_stream = [
            init_line("conv-sb1", model, cwd),
            system_step("conv-sb1", 1),
            agent_step("conv-sb1", 2, "RUNNING", Some("Leading note.\n")),
            agent_step("conv-sb1", 2, "DONE", None),
            agent_step("conv-sb1", 4, "RUNNING", Some("{\"status\":\"succeeded\"}")),
            agent_step("conv-sb1", 4, "DONE", None),
            result_line(
                "conv-sb1",
                "SUCCESS",
                "Leading note.\n{\"status\":\"succeeded\"}",
            ),
        ]
        .join("\n");
        let system_before_parsed = parse_event_stream_with_mode(
            system_before_first_response_stream.as_bytes(),
            Some(model),
            AntigravityStreamMode::WritableWorktree,
        )?;
        assert_eq!(
            system_before_parsed.final_text.as_deref(),
            Some("Leading note.\n{\"status\":\"succeeded\"}")
        );

        // system_message AFTER the last agent_response (no subsequent agent_response) preserves
        // result.response verbatim.
        let system_after_last_response_stream = [
            init_line("conv-sa1", model, cwd),
            agent_step("conv-sa1", 2, "RUNNING", Some("Leading note.\n")),
            agent_step("conv-sa1", 2, "DONE", None),
            agent_step("conv-sa1", 4, "RUNNING", Some("{\"status\":\"succeeded\"}")),
            agent_step("conv-sa1", 4, "DONE", None),
            system_step("conv-sa1", 6),
            result_line(
                "conv-sa1",
                "SUCCESS",
                "Leading note.\n{\"status\":\"succeeded\"}",
            ),
        ]
        .join("\n");
        let system_after_parsed = parse_event_stream_with_mode(
            system_after_last_response_stream.as_bytes(),
            Some(model),
            AntigravityStreamMode::WritableWorktree,
        )?;
        assert_eq!(
            system_after_parsed.final_text.as_deref(),
            Some("Leading note.\n{\"status\":\"succeeded\"}")
        );
        Ok(())
    }

    #[test]
    fn antigravity_model_catalog_parser_handles_text_and_json_outputs() -> Result<()> {
        let text = b"Available models:\n  * gemini-4-neon-high  (Frontier)\n  - gemini-4-carbon-medium  (Balanced)\n";
        let parsed = parse_antigravity_model_catalog(text, 1_797_889_999_000)?;
        assert_eq!(
            parsed.slugs().collect::<Vec<_>>(),
            vec!["gemini-4-carbon-medium", "gemini-4-neon-high"]
        );

        let json_out = br#"{"models":[{"id":"gemini-4-neon-high","thinking_levels":["low","high","xhigh"]},{"id":"gemini-4-carbon-medium","thinking_levels":["medium","high"]}]}"#;
        let json_parsed = parse_antigravity_model_catalog(json_out, 1_797_889_999_000)?;
        assert_eq!(json_parsed.models().len(), 2);
        assert_eq!(
            json_parsed.models()[1].supported_efforts,
            vec!["low", "high", "xhigh"]
        );

        assert!(parse_antigravity_model_catalog(b"", 1).is_err());
        assert!(parse_antigravity_model_catalog(b"Not authenticated", 1).is_err());

        struct FakeRunner(Vec<u8>);
        impl AntigravityCatalogCommandRunner for FakeRunner {
            fn run(
                &self,
                spec: &AntigravityCatalogCommandSpec,
            ) -> Result<AntigravityCatalogCommandOutput> {
                assert_eq!(spec.args(), &[OsString::from("models")]);
                assert!(spec.capture_limit_bytes() > 0);
                assert!(!spec.timeout().is_zero());
                assert!(!spec.environment().is_empty());
                assert_eq!(spec.current_dir(), Path::new("/workspace"));
                assert_eq!(spec.program(), Path::new("/opt/agy"));
                Ok(AntigravityCatalogCommandOutput {
                    status: Some(0),
                    stdout: self.0.clone(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    process_tree: ProcessTreeEvidence::VerifiedEmpty(
                        crate::process_runner::ContainmentBackend::DirectChild,
                    ),
                    side_effects: SideEffectConfinementEvidence::Verified(
                        SideEffectConfinementProfileKind::TrustedFixedNetwork,
                    ),
                })
            }
        }
        let spec = AntigravityCatalogCommandSpec::new("/workspace").with_program("/opt/agy");
        let discovered = discover_antigravity_model_catalog(
            &FakeRunner(text.to_vec()),
            &spec,
            Some(1_797_889_999_000),
        )?;
        assert_eq!(discovered, parsed);
        Ok(())
    }

    #[test]
    fn antigravity_parsers_handle_carriage_return_spinner_prefixes() -> Result<()> {
        let spinner_models = "\r⠋ Fetching available models...\r⠙ Fetching available models...\rgemini-4-neon-high  Gemini Neon (High)\r\ngemini-4-neon-medium  Gemini Neon (Medium)\r\r\n";
        let parsed = parse_antigravity_model_catalog(spinner_models.as_bytes(), 1_797_889_999_000)?;
        assert_eq!(
            parsed.slugs().collect::<Vec<_>>(),
            vec!["gemini-4-neon-high", "gemini-4-neon-medium"]
        );

        let trailing_cr_model = "gemini-4-neon-high  Gemini Neon (High)\r";
        let parsed_trailing =
            parse_antigravity_model_catalog(trailing_cr_model.as_bytes(), 1_797_889_999_000)?;
        assert_eq!(
            parsed_trailing.slugs().collect::<Vec<_>>(),
            vec!["gemini-4-neon-high"]
        );

        let spinner_json_models = "\r⠋ Fetching available models...\r{\"models\":[{\"id\":\"gemini-4-neon-high\",\"thinking_levels\":[\"low\",\"high\"]}]}\r";
        let parsed_json_models =
            parse_antigravity_model_catalog(spinner_json_models.as_bytes(), 1_797_889_999_000)?;
        assert_eq!(
            parsed_json_models.slugs().collect::<Vec<_>>(),
            vec!["gemini-4-neon-high"]
        );
        assert_eq!(
            parsed_json_models.models()[0].supported_efforts,
            vec!["low", "high"]
        );

        let spinner_usage = "\r⠋ Fetching usage...\r⠙ Fetching usage...\rGemini Models\tWeekly Limit Remaining\t36%\t2026-12-27T14:54:52Z\r\nGemini Models\tFive Hour Limit Remaining\t91%\t2026-12-27T17:31:31Z\r";
        let now = parse_rfc3339_unix_seconds("2026-12-27T13:22:00Z").expect("valid timestamp");
        let usage = parse_antigravity_usage(spinner_usage.as_bytes(), (now as u64) * 1_000)?;
        let summary = usage.gemini_group_summary_at(now).expect("gemini summary");
        assert_eq!(summary.remaining_basis_points, 3_600);

        let spinner_json_usage = "\r⠋ Fetching usage...\r{\"status\":\"SUCCESS\",\"command\":{\"data\":{\"groups\":[{\"name\":\"Gemini Models\",\"buckets\":[{\"id\":\"gemini-weekly\",\"name\":\"Weekly Limit Remaining\",\"window\":\"weekly\",\"remaining_fraction\":0.36,\"reset_time\":\"2026-12-27T14:54:52Z\"}]}]}}}\r";
        let json_usage =
            parse_antigravity_usage(spinner_json_usage.as_bytes(), (now as u64) * 1_000)?;
        let json_summary = json_usage
            .gemini_group_summary_at(now)
            .expect("spinner json gemini summary");
        assert_eq!(json_summary.remaining_basis_points, 3_600);
        Ok(())
    }

    #[test]
    fn antigravity_usage_parses_real_json_and_projects_multi_window_summary() -> Result<()> {
        let real_json = br#"{
          "conversation_id": "",
          "status": "SUCCESS",
          "response": "Gemini Models\tWeekly Limit Remaining\t36%\t2026-12-27T14:54:52Z\nGemini Models\tFive Hour Limit Remaining\t91%\t2026-12-27T17:31:31Z\nClaude and GPT models\tWeekly Limit Remaining\t0%\t2026-12-27T14:55:25Z\nClaude and GPT models\tFive Hour Limit Remaining\tdisabled\t\n",
          "command": {
            "name": "usage",
            "data": {
              "groups": [
                {
                  "name": "Gemini Models",
                  "buckets": [
                    {
                      "id": "gemini-weekly",
                      "name": "Weekly Limit Remaining",
                      "window": "weekly",
                      "remaining_fraction": 0.36300674080848694,
                      "reset_time": "2026-12-27T14:54:52Z"
                    },
                    {
                      "id": "gemini-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "remaining_fraction": 0.9094554781913757,
                      "reset_time": "2026-12-27T17:31:31Z"
                    }
                  ]
                },
                {
                  "name": "Claude and GPT models",
                  "buckets": [
                    {
                      "id": "3p-weekly",
                      "name": "Weekly Limit Remaining",
                      "window": "weekly",
                      "remaining_fraction": 0,
                      "reset_time": "2026-12-27T14:55:25Z"
                    },
                    {
                      "id": "3p-5h",
                      "name": "Five Hour Limit Remaining",
                      "window": "5h",
                      "disabled": true,
                      "remaining_fraction": 1
                    }
                  ]
                }
              ]
            }
          }
        }"#;

        let now = parse_rfc3339_unix_seconds("2026-12-27T13:22:00Z").expect("valid timestamp");
        let obs = parse_antigravity_usage(real_json, (now as u64) * 1_000)?;
        assert_eq!(obs.groups.len(), 2);
        assert_eq!(obs.groups[0].buckets[0].remaining_basis_points, 3_630);
        assert_eq!(obs.groups[0].buckets[1].remaining_basis_points, 9_095);
        assert_eq!(obs.groups[1].buckets[0].remaining_basis_points, 0);
        assert!(!obs.groups[1].buckets[0].disabled);
        assert!(obs.groups[1].buckets[1].disabled);

        // Both active Gemini buckets have >=10% headroom, so the summary anchors to
        // the longest (weekly) window and its imminent reset (~92 bp remaining).
        let summary = obs.gemini_group_summary_at(now).expect("gemini summary");
        assert_eq!(summary.remaining_basis_points, 3_630);
        assert_eq!(summary.pressure_basis_points, 6_370);
        assert_eq!(summary.reset_remaining_basis_points, Some(92));
        assert!(!summary.exhausted);

        // 3P weekly bucket is at 0% before its reset timestamp.
        assert!(obs.third_party_group_exhausted_at(now));

        // After 3P weekly reset, 3P is no longer marked exhausted (3p-5h is disabled).
        let after_3p_reset =
            parse_rfc3339_unix_seconds("2026-12-27T14:55:25Z").expect("valid timestamp");
        assert!(!obs.third_party_group_exhausted_at(after_3p_reset));

        // After weekly reset (14:54:52Z) but before 5h reset (17:31:31Z), only 5h stays active;
        // reset_remaining_basis_points must be None so 5h cannot trigger burn-down on a renewed week.
        let between_resets =
            parse_rfc3339_unix_seconds("2026-12-27T15:00:00Z").expect("valid timestamp");
        let mid_summary = obs
            .gemini_group_summary_at(between_resets)
            .expect("5h bucket still active");
        assert_eq!(mid_summary.remaining_basis_points, 9_095);
        assert_eq!(mid_summary.pressure_basis_points, 905);
        assert_eq!(mid_summary.reset_remaining_basis_points, None);
        assert!(!mid_summary.exhausted);
        let mid_pool = crate::selection::RuntimePoolState {
            account_id: None,
            quota_group: None,
            runtime: "antigravity".to_string(),
            admission_open: true,
            pool_reference: None,
            pool_kind: None,
            entitlement_bounded: true,
            entitlement_capacity_units: 10_000,
            entitlement_remaining_units: u64::from(mid_summary.remaining_basis_points),
            pool_pressure_basis_points: mid_summary.pressure_basis_points,
            reset_remaining_basis_points: mid_summary.reset_remaining_basis_points,
            expected_burn_before_reset_basis_points: None,
            observed_consumption_units: 0,
            marginal_cost_microunits: 0,
            exhausted: false,
            exhaustion_behavior: None,
            authorized_alternatives: Vec::new(),
            observation_revision: "antigravity-usage-test".to_string(),
            observation_source: None,
            admission_provenance: "test".to_string(),
            limit_closed: false,
            soft_reached: false,
            failover_provenance: None,
        };
        assert_eq!(
            crate::selection::expiring_quota_burndown_bp(&mid_pool).expect("burndown"),
            0
        );

        // After both Gemini resets pass, summary returns None.
        let after_all_resets =
            parse_rfc3339_unix_seconds("2026-12-27T18:00:00Z").expect("valid timestamp");
        assert_eq!(obs.gemini_group_summary_at(after_all_resets), None);

        // Runner discovery checks `usage --json` args and confinement.
        struct FakeUsageRunner(Vec<u8>);
        impl AntigravityCatalogCommandRunner for FakeUsageRunner {
            fn run(
                &self,
                spec: &AntigravityCatalogCommandSpec,
            ) -> Result<AntigravityCatalogCommandOutput> {
                assert_eq!(
                    spec.args(),
                    &[OsString::from("usage"), OsString::from("--json")]
                );
                Ok(AntigravityCatalogCommandOutput {
                    status: Some(0),
                    stdout: self.0.clone(),
                    stderr: Vec::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    process_tree: ProcessTreeEvidence::VerifiedEmpty(
                        crate::process_runner::ContainmentBackend::DirectChild,
                    ),
                    side_effects: SideEffectConfinementEvidence::Verified(
                        SideEffectConfinementProfileKind::TrustedFixedNetwork,
                    ),
                })
            }
        }
        let spec = AntigravityCatalogCommandSpec::new_usage("/workspace");
        let homed = spec
            .clone()
            .with_home(Path::new("/data/accounts/agy/work"))?;
        assert_eq!(
            homed.environment().get("HOME").map(String::as_str),
            Some("/data/accounts/agy/work")
        );
        assert_eq!(
            homed
                .environment()
                .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            homed
                .environment()
                .get("SSH_CONNECTION")
                .map(String::as_str),
            Some("1")
        );
        assert!(spec.environment().get("HOME").is_none());
        assert!(spec
            .environment()
            .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
            .is_none());
        assert!(spec.clone().with_home(Path::new("relative")).is_err());
        let discovered = discover_antigravity_usage_with_home(
            &FakeUsageRunner(real_json.to_vec()),
            &spec,
            Path::new("/data/accounts/agy/work"),
            Some((now as u64) * 1_000),
        )?;
        assert_eq!(discovered, obs);
        let discovered = discover_antigravity_usage(
            &FakeUsageRunner(real_json.to_vec()),
            &spec,
            Some((now as u64) * 1_000),
        )?;
        assert_eq!(discovered, obs);
        Ok(())
    }

    #[test]
    fn antigravity_usage_handles_text_fallback_tight_5h_and_exhausted_gemini() -> Result<()> {
        let tabular = b"\x1b[32mGemini Models\x1b[0m\tWeekly Limit Remaining\t36%\t2026-12-27T14:54:52Z\nGemini Models\tFive Hour Limit Remaining\t91%\t2026-12-27T17:31:31Z\nClaude and GPT models\tWeekly Limit Remaining\t0%\t2026-12-27T14:55:25Z\nClaude and GPT models\tFive Hour Limit Remaining\tdisabled\t\n";
        let now = parse_rfc3339_unix_seconds("2026-12-27T13:22:00Z").expect("valid timestamp");
        let text_obs = parse_antigravity_usage(tabular, (now as u64) * 1_000)?;
        let text_summary = text_obs
            .gemini_group_summary_at(now)
            .expect("tabular gemini summary");
        assert_eq!(text_summary.remaining_basis_points, 3_600);
        assert_eq!(text_summary.pressure_basis_points, 6_400);
        assert_eq!(text_summary.reset_remaining_basis_points, Some(92));
        assert!(!text_summary.exhausted);
        assert!(text_obs.third_party_group_exhausted_at(now));

        // Multi-space tabular fallback also parses cleanly.
        let spaced = b"Gemini Models   Weekly Limit Remaining   40%   2026-12-27T14:54:52Z\n";
        let spaced_obs = parse_antigravity_usage(spaced, (now as u64) * 1_000)?;
        assert_eq!(
            spaced_obs
                .gemini_group_summary_at(now)
                .expect("spaced summary")
                .remaining_basis_points,
            4_000
        );

        // Critically tight 5h bucket (<10% remaining) overrides imminent weekly reset.
        let tight_5h_json = br#"{
          "groups": [{
            "name": "Gemini Models",
            "buckets": [
              {
                "id": "gemini-weekly",
                "name": "Weekly Limit Remaining",
                "window": "weekly",
                "remaining_fraction": 0.40,
                "reset_time": "2026-12-27T14:54:52Z"
              },
              {
                "id": "gemini-5h",
                "name": "Five Hour Limit Remaining",
                "window": "5h",
                "remaining_fraction": 0.05,
                "reset_time": "2026-12-27T17:31:31Z"
              }
            ]
          }]
        }"#;
        let tight_obs = parse_antigravity_usage(tight_5h_json, (now as u64) * 1_000)?;
        let tight_summary = tight_obs
            .gemini_group_summary_at(now)
            .expect("tight 5h summary");
        assert_eq!(tight_summary.remaining_basis_points, 500);
        assert_eq!(tight_summary.pressure_basis_points, 9_500);
        assert!(!tight_summary.exhausted);

        // Exhausted Gemini bucket reports exhausted=true with full pressure.
        let exhausted_json = br#"{
          "data": {
            "groups": [{
              "name": "Gemini Models",
              "buckets": [
                {
                  "id": "gemini-weekly",
                  "name": "Weekly Limit Remaining",
                  "window": "weekly",
                  "remaining_fraction": 0.36,
                  "reset_time": "2026-12-27T14:54:52Z"
                },
                {
                  "id": "gemini-5h",
                  "name": "Five Hour Limit Remaining",
                  "window": "5h",
                  "remaining_fraction": 0,
                  "reset_time": "2026-12-27T15:22:00Z"
                }
              ]
            }]
          }
        }"#;
        let exhausted_obs = parse_antigravity_usage(exhausted_json, (now as u64) * 1_000)?;
        let exhausted_summary = exhausted_obs
            .gemini_group_summary_at(now)
            .expect("exhausted summary");
        assert_eq!(exhausted_summary.remaining_basis_points, 0);
        assert_eq!(exhausted_summary.pressure_basis_points, 10_000);
        assert_eq!(exhausted_summary.reset_remaining_basis_points, Some(4_000));
        assert!(exhausted_summary.exhausted);

        // Invalid inputs fail closed.
        assert!(parse_antigravity_usage(b"", 1).is_err());
        assert!(parse_antigravity_usage(tabular, 0).is_err());
        assert!(parse_antigravity_usage(b"Not authenticated", 1).is_err());
        assert!(parse_antigravity_usage(br#"{"groups":[]}"#, 1).is_err());
        assert!(parse_antigravity_usage(
            br#"{"groups":[{"name":"Gemini","buckets":[{"id":"gemini-5h","name":"5h","window":"5h","remaining_fraction":1.5}]}]}"#,
            1
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn antigravity_usage_short_window_never_burns_down_a_scarce_or_on_pace_week() -> Result<()> {
        let now = parse_rfc3339_unix_seconds("2026-12-27T00:00:00Z").expect("valid timestamp");
        // Each window is (remaining fraction, reset timestamp).
        let summarize = |weekly: (f64, &str),
                         five_hour: (f64, &str)|
         -> Result<AntigravityGroupQuotaSummary> {
            let bytes = serde_json::to_vec(&json!({"groups": [{
                "name": "Gemini Models",
                "buckets": [
                    {"id": "gemini-weekly", "name": "Weekly Limit Remaining", "window": "weekly",
                     "remaining_fraction": weekly.0, "reset_time": weekly.1},
                    {"id": "gemini-5h", "name": "Five Hour Limit Remaining", "window": "5h",
                     "remaining_fraction": five_hour.0, "reset_time": five_hour.1}
                ]
            }]}))?;
            parse_antigravity_usage(&bytes, (now as u64) * 1_000)?
                .gemini_group_summary_at(now)
                .context("expected Gemini summary")
        };
        let burndown_bp = |summary: &AntigravityGroupQuotaSummary| {
            crate::selection::expiring_quota_burndown_bp(&crate::selection::RuntimePoolState {
                account_id: None,
                quota_group: None,
                runtime: "antigravity".to_string(),
                admission_open: !summary.exhausted,
                pool_reference: None,
                pool_kind: None,
                entitlement_bounded: true,
                entitlement_capacity_units: 10_000,
                entitlement_remaining_units: u64::from(summary.remaining_basis_points),
                pool_pressure_basis_points: summary.pressure_basis_points,
                reset_remaining_basis_points: summary.reset_remaining_basis_points,
                expected_burn_before_reset_basis_points: None,
                observed_consumption_units: 0,
                marginal_cost_microunits: 0,
                exhausted: summary.exhausted,
                exhaustion_behavior: None,
                authorized_alternatives: Vec::new(),
                observation_revision: "antigravity-usage-sha256:test".to_string(),
                observation_source: None,
                admission_provenance: "test fixture".to_string(),
                limit_closed: false,
                soft_reached: false,
                failover_provenance: None,
            })
        };
        let check = |summary: AntigravityGroupQuotaSummary, remaining: u16, reset: u16| {
            assert_eq!(summary.remaining_basis_points, remaining);
            assert_eq!(summary.pressure_basis_points, 10_000 - remaining);
            assert_eq!(summary.reset_remaining_basis_points, Some(reset));
        };

        // Expiring week with a healthy 5h window: strong burn-down.
        let expiring = summarize(
            (0.363, "2026-12-27T01:32:44Z"),
            (0.909, "2026-12-27T04:10:00Z"),
        )?;
        assert!(burndown_bp(&expiring)? >= 5_000);
        check(expiring, 3_630, 92);

        // Scarce week with a soon-resetting 5h window: no burn-down.
        let scarce = summarize(
            (0.15, "2027-01-02T07:12:00Z"),
            (0.90, "2026-12-27T01:00:00Z"),
        )?;
        assert_eq!(burndown_bp(&scarce)?, 0);
        check(scarce, 1_500, 9_000);

        // On-pace week with a soon-resetting 5h window: no burn-down.
        let on_pace = summarize(
            (0.80, "2027-01-01T14:24:00Z"),
            (0.90, "2026-12-27T01:00:00Z"),
        )?;
        assert_eq!(burndown_bp(&on_pace)?, 0);
        check(on_pace, 8_000, 8_000);

        // A critically tight 5h window wins over an expiring week.
        let tight = summarize(
            (0.363, "2026-12-27T01:32:44Z"),
            (0.05, "2026-12-27T04:00:00Z"),
        )?;
        assert_eq!(burndown_bp(&tight)?, 0);
        check(tight, 500, 8_000);

        // A critically tight 5h window about to reset still cannot burn down a scarce week.
        let tight_resetting = summarize(
            (0.15, "2027-01-02T07:12:00Z"),
            (0.09, "2026-12-27T00:03:00Z"),
        )?;
        assert_eq!(burndown_bp(&tight_resetting)?, 0);
        check(tight_resetting, 900, 9_000);

        // Both exhausted: the later weekly reset (595 bp of a week) gates recovery,
        // even though the 5h window has the larger basis-point value (8000).
        let exhausted = summarize((0.0, "2026-12-27T10:00:00Z"), (0.0, "2026-12-27T04:00:00Z"))?;
        assert!(exhausted.exhausted);
        assert_eq!(burndown_bp(&exhausted)?, 0);
        check(exhausted, 0, 595);
        Ok(())
    }

    #[test]
    fn antigravity_third_party_group_summary_tracks_both_windows_and_model_classification(
    ) -> Result<()> {
        // Model-family classifier routes Gemini + Orchestrator to "gemini" and
        // external models (Claude, GPT, etc.) to "third_party".
        for gemini_model in [
            "gemini-4-neon-high",
            "gemini-4-carbon-medium",
            "GEMINI-3.1-PRO-HIGH",
            "orchestrator-neon",
            "Orchestrator (Carbon)",
        ] {
            assert_eq!(
                antigravity_model_quota_group(gemini_model),
                ANTIGRAVITY_GEMINI_QUOTA_GROUP,
                "{gemini_model}"
            );
        }
        for third_party_model in [
            "claude-opus-4-6-thinking",
            "claude-sonnet-4-6",
            "gpt-oss-120b",
            "gpt-6.3-astra",
        ] {
            assert_eq!(
                antigravity_model_quota_group(third_party_model),
                ANTIGRAVITY_THIRD_PARTY_QUOTA_GROUP,
                "{third_party_model}"
            );
        }

        let now = parse_rfc3339_unix_seconds("2026-12-27T00:00:00Z").expect("valid timestamp");
        let summarize_3p =
            |weekly: (f64, &str),
             five_hour: (f64, &str)|
             -> Result<(AntigravityUsageObservation, AntigravityGroupQuotaSummary)> {
                let bytes = serde_json::to_vec(&json!({"groups": [{
                    "name": "Claude and GPT models",
                    "buckets": [
                        {"id": "3p-weekly", "name": "Weekly Limit Remaining", "window": "weekly",
                         "remaining_fraction": weekly.0, "reset_time": weekly.1},
                        {"id": "3p-5h", "name": "Five Hour Limit Remaining", "window": "5h",
                         "remaining_fraction": five_hour.0, "reset_time": five_hour.1}
                    ]
                }]}))?;
                let obs = parse_antigravity_usage(&bytes, (now as u64) * 1_000)?;
                let summary = obs
                    .third_party_group_summary_at(now)
                    .context("expected 3p summary")?;
                Ok((obs, summary))
            };
        let burndown_bp = |summary: &AntigravityGroupQuotaSummary| {
            crate::selection::expiring_quota_burndown_bp(&crate::selection::RuntimePoolState {
                account_id: None,
                quota_group: Some(ANTIGRAVITY_THIRD_PARTY_QUOTA_GROUP.to_string()),
                runtime: "antigravity".to_string(),
                admission_open: !summary.exhausted,
                pool_reference: None,
                pool_kind: None,
                entitlement_bounded: true,
                entitlement_capacity_units: 10_000,
                entitlement_remaining_units: u64::from(summary.remaining_basis_points),
                pool_pressure_basis_points: summary.pressure_basis_points,
                reset_remaining_basis_points: summary.reset_remaining_basis_points,
                expected_burn_before_reset_basis_points: None,
                observed_consumption_units: 0,
                marginal_cost_microunits: 0,
                exhausted: summary.exhausted,
                exhaustion_behavior: None,
                authorized_alternatives: Vec::new(),
                observation_revision: "antigravity-usage-sha256:test".to_string(),
                observation_source: None,
                admission_provenance: "test fixture".to_string(),
                limit_closed: false,
                soft_reached: false,
                failover_provenance: None,
            })
        };

        // 1. Weekly 2% / 5h 100% -> tightest is 2% (200 bp remaining, 9800 bp pressure), not exhausted.
        let (obs_near_empty, near_empty) = summarize_3p(
            (0.02, "2027-01-01T14:24:00Z"),
            (1.00, "2026-12-27T04:00:00Z"),
        )?;
        assert_eq!(near_empty.remaining_basis_points, 200);
        assert_eq!(near_empty.pressure_basis_points, 9_800);
        assert!(!near_empty.exhausted);
        assert!(!obs_near_empty.third_party_group_exhausted_at(now));

        // 2. Weekly 80% (on-pace, 80% week left) / 5h 5% (about to reset in 3 min) ->
        //    remaining=500, pressure=9500, not exhausted, and short 5h never burns down the week.
        let (obs_tight_5h, tight_5h) = summarize_3p(
            (0.80, "2027-01-01T14:24:00Z"),
            (0.05, "2026-12-27T00:03:00Z"),
        )?;
        assert_eq!(tight_5h.remaining_basis_points, 500);
        assert_eq!(tight_5h.pressure_basis_points, 9_500);
        assert_eq!(tight_5h.reset_remaining_basis_points, Some(8_000));
        assert!(!tight_5h.exhausted);
        assert!(!obs_tight_5h.third_party_group_exhausted_at(now));
        assert_eq!(burndown_bp(&tight_5h)?, 0);

        // 3. 5h 0% -> exhausted=true even when weekly has 80% remaining.
        let (obs_5h_zero, zero_5h) = summarize_3p(
            (0.80, "2027-01-01T14:24:00Z"),
            (0.0, "2026-12-27T02:00:00Z"),
        )?;
        assert!(zero_5h.exhausted);
        assert_eq!(zero_5h.remaining_basis_points, 0);
        assert_eq!(zero_5h.pressure_basis_points, 10_000);
        assert_eq!(zero_5h.reset_remaining_basis_points, Some(4_000));
        assert!(obs_5h_zero.third_party_group_exhausted_at(now));

        // 4. Weekly 0% -> exhausted=true even when 5h has 100% remaining.
        let (obs_weekly_zero, zero_weekly) =
            summarize_3p((0.0, "2026-12-27T10:00:00Z"), (1.0, "2026-12-27T04:00:00Z"))?;
        assert!(zero_weekly.exhausted);
        assert_eq!(zero_weekly.remaining_basis_points, 0);
        assert_eq!(zero_weekly.pressure_basis_points, 10_000);
        assert_eq!(zero_weekly.reset_remaining_basis_points, Some(595));
        assert!(obs_weekly_zero.third_party_group_exhausted_at(now));

        Ok(())
    }

    #[test]
    fn antigravity_model_quota_group_handles_display_names_underscores_and_prefixes() {
        for gemini_model in [
            "gemini",
            "Gemini Neon (High)",
            "gemini_4_neon",
            "models/gemini-4-neon-high",
            "MODELS/Gemini Neon (High)",
            "orchestrator",
            "Orchestrator (Carbon)",
            "orchestrator(carbon)",
            "orchestrator-neon",
            "orchestrator_carbon",
            "models/Orchestrator (Neon)",
        ] {
            assert_eq!(
                antigravity_model_quota_group(gemini_model),
                ANTIGRAVITY_GEMINI_QUOTA_GROUP,
                "{gemini_model}"
            );
        }
        for third_party_model in [
            "claude-opus-5-5",
            "gpt-6-3",
            "models/claude-opus-5-5",
            "models/gpt-6-3",
            "gemini2-custom",
            "orchestrator2-custom",
        ] {
            assert_eq!(
                antigravity_model_quota_group(third_party_model),
                ANTIGRAVITY_THIRD_PARTY_QUOTA_GROUP,
                "{third_party_model}"
            );
        }
    }
}
