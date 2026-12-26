//! Pure parser and custody checks for Antigravity (`agy --output-format stream-json`).
//!
//! Enforces strict stream ordering (`init` first, `step_update` in the middle,
//! unique `result` last), conversation-id binding, model consistency, terminal
//! usage validation, and mode-specific fail-closed tool allowlists:
//! - [`AntigravityStreamMode::ReadOnly`]: strict 5-tool read-only allowlist
//!   with zero write exceptions.
//! - [`AntigravityStreamMode::WritableWorktree`]: read-only tools plus bounded
//!   workspace edit/command tools with normalized mutation-path recording.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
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

    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn args(&self) -> &[OsString] {
        &self.args
    }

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
    let cleaned = strip_ansi_sequences(text);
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
                match step_type {
                    "user_input" | "agent_response" => {
                        if has_tool_fields {
                            bail!(
                                "Antigravity non-tool step_type '{step_type}' must not carry tool fields"
                            );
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
                final_text = result
                    .get("response")
                    .and_then(Value::as_str)
                    .map(str::to_string);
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
}
