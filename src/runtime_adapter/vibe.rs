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

/// Tools explicitly permitted during read-only Vibe runs.
pub(crate) const VIBE_READ_ONLY_TOOLS: [&str; 1] = ["read_file"];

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

/// Generated Vibe config document for a single managed model.
///
/// The document pins one model, disables every optional subsystem that could
/// reach the network or spawn background work, and routes utility models back
/// to the active model. It carries no credential and no cost field.
pub(crate) fn config_document(model: &str) -> Result<String> {
    let model = validate_model(Some(model))?;
    let quoted = serde_json::to_string(model).context("quote vibe model id")?;
    let document = format!(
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
    Ok(document)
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

#[derive(Deserialize)]
struct StreamEntry {
    #[serde(rename = "type")]
    entry_type: String,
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
        let entry: StreamEntry = serde_json::from_slice(line)
            .with_context(|| format!("parse vibe stream line {}", index + 1))?;
        if entry.entry_type != "message" {
            continue;
        }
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
        fn validate_tool_aliases(
            map: &serde_json::Map<String, serde_json::Value>,
            keys: &[&str],
            required: bool,
            context: &str,
        ) -> Result<()> {
            let mut saw_name = false;
            for key in keys {
                if let Some(value) = map.get(*key) {
                    let tool_name = value.as_str().with_context(|| {
                        format!("vibe read-only {context} refused non-string {key}")
                    })?;
                    if !VIBE_READ_ONLY_TOOLS.contains(&tool_name) {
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
        const ALL_TOOL_KEYS: [&str; 3] = ["name", "tool_name", "toolName"];

        validate_tool_aliases(object, &["tool_name", "toolName"], false, "stream")?;
        let event_type = object.get("type").and_then(serde_json::Value::as_str);
        if matches!(event_type, Some("tool_call" | "tool_use" | "function_call")) {
            validate_tool_aliases(object, &ALL_TOOL_KEYS, true, "tool_call")?;
        }
        if matches!(event_type, Some("tool_result" | "tool_output")) {
            validate_tool_aliases(object, &ALL_TOOL_KEYS, false, "tool_result")?;
        }
        if event_type == Some("effect") {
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
            let name = object
                .get("name")
                .or_else(|| object.get("tool_name"))
                .or_else(|| object.get("toolName"))
                .and_then(serde_json::Value::as_str);
            if name == Some("read_file") {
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
                ["name", "tool_name", "toolName"]
                    .into_iter()
                    .all(|key| match object.get(key) {
                        None => true,
                        Some(value) => value.as_str() == Some("read_file"),
                    });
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
                if let Some(detail) = object.get("detail").and_then(serde_json::Value::as_object) {
                    let tool_name = detail
                        .get("toolName")
                        .or_else(|| detail.get("tool_name"))
                        .or_else(|| detail.get("name"))
                        .and_then(serde_json::Value::as_str);
                    let kind = detail.get("kind").and_then(serde_json::Value::as_str);
                    if tool_name == Some("read_file") && kind == Some("file_read") {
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
#[path = "vibe_tests.rs"]
mod tests;
