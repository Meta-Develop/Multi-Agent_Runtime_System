//! Observation of Gemini CLI 0.41.2's terminal `--output-format json` output.
//!
//! Source contract: `packages/core/src/output/json-formatter.ts`,
//! `telemetry/uiTelemetry.ts`, and `telemetry/types.ts` in that release.
//! These are CLI telemetry counters, not authenticated provider usage. Missing
//! provider counters are defaulted to zero upstream, and telemetry model keys
//! can be `response.modelVersion || request.model`. Neither completeness nor
//! actual provider identity can be recovered from this JSON alone.
//! No conversion to MARS Usage, pricing, private custody or capabilities occurs.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, Context, Result};
use serde::{de, Deserialize, Deserializer};
use serde_json::{Map, Value};

use crate::{
    artifacts::state_auth::sha256_hex,
    process_runner::{
        ProcessTreeEvidence, SideEffectConfinementEvidence, SideEffectConfinementProfileKind,
    },
};

mod events;
pub use events::{
    observe_gemini_stream_usage, GeminiStreamObservation, GeminiStreamTokens, GeminiStreamUsage,
};

const MAX_TERMINAL_BYTES: usize = 1024 * 1024;
const MAX_MODELS: usize = 64;
const GEMINI_CATALOG_MAX_BYTES: usize = 512 * 1024;
const GEMINI_CATALOG_MAX_MODELS: usize = 512;
const GEMINI_CATALOG_TIMEOUT: Duration = Duration::from_secs(30);
// The producer accumulates JavaScript Numbers, so larger integers are inexact
// even when the JSON parser could represent them as u64.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Exact bounded command request for Gemini CLI's account-visible catalog (`gemini --list-models`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiCatalogCommandSpec {
    program: PathBuf,
    args: Vec<OsString>,
    current_dir: PathBuf,
    environment: BTreeMap<String, String>,
    capture_limit_bytes: usize,
    timeout: Duration,
}

impl GeminiCatalogCommandSpec {
    pub fn new(current_dir: impl Into<PathBuf>) -> Self {
        Self {
            program: PathBuf::from("gemini"),
            args: vec![OsString::from("--list-models")],
            current_dir: current_dir.into(),
            environment: BTreeMap::from([
                ("NO_COLOR".to_string(), "1".to_string()),
                ("TERM".to_string(), "dumb".to_string()),
            ]),
            capture_limit_bytes: GEMINI_CATALOG_MAX_BYTES,
            timeout: GEMINI_CATALOG_TIMEOUT,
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

/// Bounded command evidence returned by a production or hermetic Gemini catalog runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiCatalogCommandOutput {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub process_tree: ProcessTreeEvidence,
    pub side_effects: SideEffectConfinementEvidence,
}

/// Injectable command boundary for `gemini --list-models`.
pub trait GeminiCatalogCommandRunner {
    fn run(&self, spec: &GeminiCatalogCommandSpec) -> Result<GeminiCatalogCommandOutput>;
}

/// One concrete model advertised by `gemini --list-models`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiCatalogModel {
    pub id: String,
    pub max_input_tokens: Option<u64>,
    pub max_output_tokens: Option<u64>,
}

/// Immutable snapshot of one successful Gemini CLI model catalog observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiAdvertisedCatalogObservation {
    models: Vec<GeminiCatalogModel>,
    source_sha256: String,
    observed_at_unix_millis: u64,
}

impl GeminiAdvertisedCatalogObservation {
    pub fn models(&self) -> &[GeminiCatalogModel] {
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

pub(crate) fn validate_gemini_model_id(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 128
        && model.as_bytes()[0].is_ascii_alphanumeric()
        && !model.contains("..")
        && model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'))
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

fn parse_comma_u64(raw: &str) -> Option<u64> {
    let digits: String = raw.chars().filter(|ch| *ch != ',').collect();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn parse_gemini_context_limit_line(line: &str) -> (Option<u64>, Option<u64>) {
    let Some(rest) = line.trim().strip_prefix("Context limit:") else {
        return (None, None);
    };
    let mut max_in = None;
    let mut max_out = None;
    for part in rest.split('/') {
        let tokens: Vec<&str> = part.split_whitespace().collect();
        if let Some(first) = tokens.first() {
            let parsed = parse_comma_u64(first);
            let lower = part.to_ascii_lowercase();
            if lower.contains("input") {
                max_in = parsed;
            } else if lower.contains("output") {
                max_out = parsed;
            }
        }
    }
    (max_in, max_out)
}

/// Parse bounded `gemini --list-models` stdout (text or JSON) into concrete model entries.
///
/// The `auto` router meta-alias is intentionally skipped so only concrete pinned
/// Gemini model identifiers enter selection catalogs.
pub fn parse_gemini_model_catalog(
    bytes: &[u8],
    observed_at_unix_millis: u64,
) -> Result<GeminiAdvertisedCatalogObservation> {
    if observed_at_unix_millis == 0 {
        bail!("Gemini model catalog observation requires a non-zero timestamp");
    }
    if bytes.is_empty() {
        bail!("Gemini model catalog output is empty");
    }
    if bytes.len() > GEMINI_CATALOG_MAX_BYTES {
        bail!(
            "Gemini model catalog output exceeds {GEMINI_CATALOG_MAX_BYTES} bytes: {} bytes",
            bytes.len()
        );
    }
    let text =
        std::str::from_utf8(bytes).context("Gemini model catalog output is not valid UTF-8")?;
    let cleaned = strip_ansi_sequences(text);
    let trimmed = cleaned.trim();

    let mut models = Vec::new();
    let mut seen_ids = BTreeSet::new();

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let value: Value = serde_json::from_str(trimmed)
            .context("failed to parse JSON Gemini model catalog output")?;
        let array = value
            .as_array()
            .or_else(|| value.get("models").and_then(Value::as_array))
            .context("JSON Gemini model catalog must be an array or object with 'models'")?;
        for item in array {
            let (raw_id, max_in, max_out) = match item {
                Value::String(slug) => (slug.as_str(), None, None),
                Value::Object(obj) => {
                    let slug = obj
                        .get("id")
                        .or_else(|| obj.get("name"))
                        .or_else(|| obj.get("model"))
                        .and_then(Value::as_str)
                        .context("JSON Gemini model entry is missing string id/name")?;
                    let max_in = obj
                        .get("inputTokenLimit")
                        .or_else(|| obj.get("max_input_tokens"))
                        .and_then(Value::as_u64);
                    let max_out = obj
                        .get("outputTokenLimit")
                        .or_else(|| obj.get("max_output_tokens"))
                        .and_then(Value::as_u64);
                    (slug, max_in, max_out)
                }
                _ => bail!("JSON Gemini model entry must be a string or object"),
            };
            let slug = raw_id.strip_prefix("models/").unwrap_or(raw_id).trim();
            if slug.eq_ignore_ascii_case("auto") {
                continue;
            }
            if !validate_gemini_model_id(slug) {
                bail!("Gemini model catalog contains invalid model id '{slug}'");
            }
            if !seen_ids.insert(slug.to_string()) {
                bail!("Gemini model catalog repeats model id '{slug}'");
            }
            models.push(GeminiCatalogModel {
                id: slug.to_string(),
                max_input_tokens: max_in,
                max_output_tokens: max_out,
            });
        }
    } else {
        let mut saw_header = false;
        let mut current_index: Option<usize> = None;
        for raw_line in cleaned.lines() {
            let trimmed_line = raw_line.trim();
            if trimmed_line.is_empty() {
                current_index = None;
                continue;
            }
            if trimmed_line.eq_ignore_ascii_case("Available Gemini Models:") {
                saw_header = true;
                current_index = None;
                continue;
            }
            if !saw_header {
                continue;
            }
            let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
            if is_indented {
                if let Some(index) = current_index {
                    let (max_in, max_out) = parse_gemini_context_limit_line(trimmed_line);
                    if max_in.is_some() {
                        models[index].max_input_tokens = max_in;
                    }
                    if max_out.is_some() {
                        models[index].max_output_tokens = max_out;
                    }
                }
                continue;
            }
            let slug = trimmed_line
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim();
            if slug.eq_ignore_ascii_case("auto") {
                current_index = None;
                continue;
            }
            if !validate_gemini_model_id(slug) {
                current_index = None;
                continue;
            }
            if !seen_ids.insert(slug.to_string()) {
                bail!("Gemini model catalog repeats model id '{slug}'");
            }
            models.push(GeminiCatalogModel {
                id: slug.to_string(),
                max_input_tokens: None,
                max_output_tokens: None,
            });
            current_index = Some(models.len() - 1);
        }
        if !saw_header {
            bail!("Gemini model catalog output is missing 'Available Gemini Models:' header");
        }
    }

    if models.is_empty() {
        bail!("Gemini model catalog output advertised no concrete models");
    }
    if models.len() > GEMINI_CATALOG_MAX_MODELS {
        bail!(
            "Gemini model catalog exceeds {GEMINI_CATALOG_MAX_MODELS} models: {}",
            models.len()
        );
    }
    models.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(GeminiAdvertisedCatalogObservation {
        models,
        source_sha256: sha256_hex(bytes),
        observed_at_unix_millis,
    })
}

/// Discover Gemini CLI's concrete advertised model catalog through a screened runner.
pub fn discover_gemini_model_catalog(
    runner: &dyn GeminiCatalogCommandRunner,
    spec: &GeminiCatalogCommandSpec,
    observed_at_unix_millis: Option<u64>,
) -> Result<GeminiAdvertisedCatalogObservation> {
    let observed_at = observed_at_unix_millis
        .filter(|value| *value != 0)
        .context("Gemini model catalog observation requires a non-zero timestamp")?;
    let output = runner
        .run(spec)
        .context("failed to execute Gemini model catalog command")?;
    if output.timed_out {
        bail!("Gemini model catalog command timed out");
    }
    if output.stdout_truncated || output.stderr_truncated {
        bail!("Gemini model catalog output was truncated");
    }
    if !matches!(output.process_tree, ProcessTreeEvidence::VerifiedEmpty(_)) {
        bail!("Gemini model catalog process tree was not verified empty");
    }
    if !matches!(
        output.side_effects,
        SideEffectConfinementEvidence::Verified(
            SideEffectConfinementProfileKind::TrustedFixedNetwork
        )
    ) {
        bail!("Gemini model catalog side-effect confinement was not verified");
    }
    if output.status != Some(0) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "Gemini model catalog command failed with exit status {:?}: {}",
            output.status,
            stderr.trim()
        );
    }
    parse_gemini_model_catalog(&output.stdout, observed_at)
}

/// Pure native observations never establish complete invocation billing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeminiUsageObservation {
    NotProcessObservable,
    Incomplete,
    Native(GeminiNativeUsage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiNativeUsage {
    /// Keys from `stats.models`, NOT verified provider model identities.
    pub telemetry_models: BTreeMap<String, GeminiModelUsage>,
}

/// Exact producer fields; no summing across models or role sub-breakdowns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiModelUsage {
    pub total_requests: u64,
    pub tokens: GeminiTokens,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeminiTokens {
    /// Uncached input: upstream computes max(0, prompt - cached).
    pub input: u64,
    /// Full prompt count, already including cached input.
    pub prompt: u64,
    pub candidates: u64,
    pub total: u64,
    pub cached: u64,
    pub thoughts: u64,
    pub tool: u64,
}

/// Observe a single bounded terminal document, not streaming JSON. The caller's
/// process/capture flags only downgrade observations; they grant no authority.
/// `Native` means structurally usable CLI counters, NOT proven complete usage:
/// upstream loses the distinction between absent metadata and measured zero.
pub fn observe_gemini_terminal_usage(
    bytes: &[u8],
    process_succeeded: bool,
    capture_truncated: bool,
) -> GeminiUsageObservation {
    if !process_succeeded || capture_truncated || bytes.len() > MAX_TERMINAL_BYTES {
        return GeminiUsageObservation::Incomplete;
    }
    if bytes.is_empty() {
        return GeminiUsageObservation::NotProcessObservable;
    }
    let Ok(UniqueJson(document)) = serde_json::from_slice(bytes) else {
        return GeminiUsageObservation::Incomplete;
    };
    observe_document(document).unwrap_or(GeminiUsageObservation::Incomplete)
}

fn observe_document(document: Value) -> Option<GeminiUsageObservation> {
    let object = document.as_object()?;
    if object.contains_key("error") || !object.get("response")?.is_string() {
        return None;
    }
    let Some(stats) = object.get("stats") else {
        return Some(GeminiUsageObservation::NotProcessObservable);
    };
    let models = stats.as_object()?.get("models")?.as_object()?;
    if models.is_empty() {
        return Some(GeminiUsageObservation::NotProcessObservable);
    }
    if models.len() > MAX_MODELS {
        return None;
    }
    let mut telemetry_models = BTreeMap::new();
    for (key, value) in models {
        if !valid_model_key(key) {
            return None;
        }
        let api = value.get("api")?.as_object()?;
        let total_requests = safe_integer(api.get("totalRequests")?)?;
        if total_requests == 0 || safe_integer(api.get("totalErrors")?)? != 0 {
            return None;
        }
        let latency = api.get("totalLatencyMs")?.as_f64()?;
        if !latency.is_finite() || latency < 0.0 || latency > MAX_SAFE_INTEGER as f64 {
            return None;
        }
        let tokens: GeminiTokens = serde_json::from_value(value.get("tokens")?.clone()).ok()?;
        if [
            tokens.input,
            tokens.prompt,
            tokens.candidates,
            tokens.total,
            tokens.cached,
            tokens.thoughts,
            tokens.tool,
        ]
        .into_iter()
        .any(|count| count > MAX_SAFE_INTEGER)
            || tokens.cached > tokens.prompt
            || tokens.input.checked_add(tokens.cached)? != tokens.prompt
            || [
                tokens.prompt,
                tokens.candidates,
                tokens.thoughts,
                tokens.tool,
            ]
            .into_iter()
            .any(|count| count > tokens.total)
        {
            return None;
        }
        // Do not assert an invented additive identity between provider counters.
        // In particular input/cached are already included in prompt, and role
        // metrics repeat the model counters rather than adding another usage.
        telemetry_models.insert(
            key.clone(),
            GeminiModelUsage {
                total_requests,
                tokens,
            },
        );
    }
    Some(GeminiUsageObservation::Native(GeminiNativeUsage {
        telemetry_models,
    }))
}

fn valid_model_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 256 && key.trim() == key && !key.chars().any(char::is_control)
}

fn safe_integer(value: &Value) -> Option<u64> {
    value.as_u64().filter(|count| *count <= MAX_SAFE_INTEGER)
}

// Value's normal last-key-wins behavior would conceal duplicated models,
// counters or envelopes. Reject duplicates at every depth before interpretation.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = UniqueJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Bool(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(value.into()))
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Number(
                    serde_json::Number::from_f64(value)
                        .ok_or_else(|| E::custom("nonfinite number"))?,
                )))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::String(value.into())))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueJson(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(UniqueJson(Value::Array(values)))
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some((key, UniqueJson(value))) = map.next_entry::<String, UniqueJson>()? {
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(UniqueJson(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Synthetic document in the installed 0.41.2 formatter/telemetry shape,
    // not a provider capture. Roles are overlapping breakdowns, not extra spend.
    const DOCUMENT: &str = r#"{
      "session_id":"local-shape-test", "response":"Inspected the supplied source.",
      "stats":{"models":{"gemini-request-or-version-key":{
        "api":{"totalRequests":2,"totalErrors":0,"totalLatencyMs":12.5},
        "tokens":{"input":70,"prompt":100,"candidates":20,"total":125,"cached":30,"thoughts":5,"tool":0},
        "roles":{"main":{"totalRequests":2,"totalErrors":0,"totalLatencyMs":12.5,
          "tokens":{"input":70,"prompt":100,"candidates":20,"total":125,"cached":30,"thoughts":5,"tool":0}}}
      }},"tools":{"totalCalls":0},"files":{"totalLinesAdded":0,"totalLinesRemoved":0}}
    }"#;

    fn observe(value: &Value) -> GeminiUsageObservation {
        observe_gemini_terminal_usage(&serde_json::to_vec(value).unwrap(), true, false)
    }

    #[test]
    fn native_json_preserves_model_keys_and_overlapping_native_counters() {
        let GeminiUsageObservation::Native(usage) =
            observe_gemini_terminal_usage(DOCUMENT.as_bytes(), true, false)
        else {
            panic!("native observation")
        };
        assert_eq!(usage.telemetry_models.len(), 1);
        let model = &usage.telemetry_models["gemini-request-or-version-key"];
        assert_eq!(model.total_requests, 2);
        assert_eq!(
            model.tokens,
            GeminiTokens {
                input: 70,
                prompt: 100,
                candidates: 20,
                total: 125,
                cached: 30,
                thoughts: 5,
                tool: 0
            }
        );
        let capabilities = crate::runtime_adapter::RuntimeId::GeminiCli.capabilities();
        assert_eq!(
            capabilities.usage_reporting,
            crate::runtime_adapter::UsageReporting::None
        );
        assert_eq!(
            capabilities.side_effect_confinement,
            crate::runtime_adapter::SideEffectConfinement::Unverified
        );
    }

    #[test]
    fn native_json_keeps_distinct_models_without_summing_or_resolving_identity() {
        let mut value: Value = serde_json::from_str(DOCUMENT).unwrap();
        let model = value["stats"]["models"]["gemini-request-or-version-key"].clone();
        value["stats"]["models"]["second-request-key"] = model;
        let GeminiUsageObservation::Native(usage) = observe(&value) else {
            panic!("native observation")
        };
        assert_eq!(usage.telemetry_models.len(), 2);
        assert!(usage
            .telemetry_models
            .values()
            .all(|m| m.tokens.total == 125));
    }

    #[test]
    fn native_json_missing_usage_is_not_observable_not_measured_zero() {
        for bytes in [
            b"".as_slice(),
            br#"{"response":"ok"}"#,
            br#"{"response":"ok","stats":{"models":{}}}"#,
        ] {
            assert_eq!(
                observe_gemini_terminal_usage(bytes, true, false),
                GeminiUsageObservation::NotProcessObservable
            );
        }
        let mut value: Value = serde_json::from_str(DOCUMENT).unwrap();
        value["stats"]["models"]["gemini-request-or-version-key"]
            .as_object_mut()
            .unwrap()
            .remove("tokens");
        assert_eq!(observe(&value), GeminiUsageObservation::Incomplete);
    }

    #[test]
    fn native_json_failed_or_truncated_capture_never_yields_native_usage() {
        for (success, truncated) in [(false, false), (true, true), (false, true)] {
            assert_eq!(
                observe_gemini_terminal_usage(DOCUMENT.as_bytes(), success, truncated),
                GeminiUsageObservation::Incomplete
            );
        }
        for error in [json!(null), json!({"type":"ApiError","message":"failed"})] {
            let mut value: Value = serde_json::from_str(DOCUMENT).unwrap();
            value["error"] = error;
            assert_eq!(observe(&value), GeminiUsageObservation::Incomplete);
        }
        let mut value: Value = serde_json::from_str(DOCUMENT).unwrap();
        value["stats"]["models"]["gemini-request-or-version-key"]["api"]["totalErrors"] = json!(1);
        assert_eq!(observe(&value), GeminiUsageObservation::Incomplete);
    }

    #[test]
    fn native_json_rejects_duplicates_at_envelope_model_and_counter_depths() {
        for (old, new) in [
            ("\"response\":", "\"response\":\"hidden\",\"response\":"),
            ("\"models\":{", "\"models\":{},\"models\":{"),
            ("\"input\":70", "\"input\":0,\"input\":70"),
            ("\"api\":{", "\"api\":{},\"api\":{"),
        ] {
            let bytes = DOCUMENT.replacen(old, new, 1);
            assert_eq!(
                observe_gemini_terminal_usage(bytes.as_bytes(), true, false),
                GeminiUsageObservation::Incomplete
            );
        }
        let value: Value = serde_json::from_str(DOCUMENT).unwrap();
        let model = &value["stats"]["models"]["gemini-request-or-version-key"];
        let duplicate = format!(
            r#"{{"response":"ok","stats":{{"models":{{"same":{model},"same":{model}}}}}}}"#
        );
        assert_eq!(
            observe_gemini_terminal_usage(duplicate.as_bytes(), true, false),
            GeminiUsageObservation::Incomplete
        );
    }

    #[test]
    fn native_json_rejects_invalid_overflow_and_inconsistent_counters() {
        for (key, bad) in [
            ("input", json!(-1)),
            ("prompt", json!("100")),
            ("candidates", json!(1.5)),
            ("cached", json!(101)),
            ("input", json!(71)),
            ("total", json!(99)),
            ("total", json!(u64::MAX)),
            ("total", json!(MAX_SAFE_INTEGER + 1)),
            ("tool", json!(null)),
        ] {
            let mut value: Value = serde_json::from_str(DOCUMENT).unwrap();
            value["stats"]["models"]["gemini-request-or-version-key"]["tokens"][key] = bad;
            assert_eq!(observe(&value), GeminiUsageObservation::Incomplete, "{key}");
        }
        let overflow = DOCUMENT.replace("\"total\":125", "\"total\":18446744073709551616");
        assert_eq!(
            observe_gemini_terminal_usage(overflow.as_bytes(), true, false),
            GeminiUsageObservation::Incomplete
        );
    }

    #[test]
    fn native_json_rejects_malformed_streaming_and_oversized_documents() {
        for bytes in [
            b"not json".as_slice(),
            b"{",
            b"[]",
            br#"{"response":"ok"} {"response":"second"}"#,
            br#"{"type":"result","status":"success","stats":{"total_tokens":125}}"#,
        ] {
            assert_eq!(
                observe_gemini_terminal_usage(bytes, true, false),
                GeminiUsageObservation::Incomplete
            );
        }
        assert_eq!(
            observe_gemini_terminal_usage(&vec![b' '; MAX_TERMINAL_BYTES + 1], true, false),
            GeminiUsageObservation::Incomplete
        );
        let mut value: Value = serde_json::from_str(DOCUMENT).unwrap();
        let model = value["stats"]["models"]["gemini-request-or-version-key"].clone();
        value["stats"]["models"] = Value::Object(
            (0..=MAX_MODELS)
                .map(|i| (format!("model-{i}"), model.clone()))
                .collect(),
        );
        assert_eq!(observe(&value), GeminiUsageObservation::Incomplete);
    }

    #[test]
    fn gemini_list_models_parser_extracts_concrete_models_and_skips_auto() {
        let sample = b"Loaded cached credentials.\nAvailable Gemini Models:\n\nauto (Auto)\n  Description:   Let Gemini CLI decide\n  Context limit: 1,048,576 input tokens / 65,536 output tokens\n\ngemini-2.5-pro (gemini-2.5-pro)\n  Context limit: 1,048,576 input tokens / 65,536 output tokens\n\ngemini-3.5-flash (gemini-3.5-flash)\n  Context limit: 1,048,576 input tokens / 65,536 output tokens\n\ngemini-3.1-flash-lite (gemini-3.1-flash-lite)\n  Context limit: 1,048,576 input tokens / 65,536 output tokens\n";
        let observed =
            parse_gemini_model_catalog(sample, 1_797_889_999_000).expect("parse gemini catalog");
        let slugs: Vec<&str> = observed.slugs().collect();
        assert_eq!(
            slugs,
            vec![
                "gemini-2.5-pro",
                "gemini-3.1-flash-lite",
                "gemini-3.5-flash"
            ]
        );
        assert_eq!(observed.models()[0].max_input_tokens, Some(1_048_576));
        assert_eq!(observed.models()[0].max_output_tokens, Some(65_536));

        // JSON form also works and strips `models/` prefix and skips `auto`.
        let json_sample = br#"{"models":[{"name":"models/auto"},{"name":"models/gemini-3.5-flash","inputTokenLimit":1048576,"outputTokenLimit":65536}]}"#;
        let json_obs = parse_gemini_model_catalog(json_sample, 1_797_889_999_000)
            .expect("parse json gemini catalog");
        assert_eq!(
            json_obs.slugs().collect::<Vec<_>>(),
            vec!["gemini-3.5-flash"]
        );

        // Missing header or empty output fails closed.
        assert!(parse_gemini_model_catalog(b"error: not logged in", 1).is_err());
        assert!(parse_gemini_model_catalog(b"", 1).is_err());

        // Hermetic runner discovery exercises command spec + confinement checks.
        struct FakeRunner(Vec<u8>);
        impl GeminiCatalogCommandRunner for FakeRunner {
            fn run(&self, spec: &GeminiCatalogCommandSpec) -> Result<GeminiCatalogCommandOutput> {
                assert_eq!(spec.args(), &[OsString::from("--list-models")]);
                assert!(spec.capture_limit_bytes() > 0);
                assert!(!spec.timeout().is_zero());
                assert!(!spec.environment().is_empty());
                assert_eq!(spec.current_dir(), Path::new("/workspace"));
                assert_eq!(spec.program(), Path::new("/opt/gemini"));
                Ok(GeminiCatalogCommandOutput {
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
        let spec = GeminiCatalogCommandSpec::new("/workspace").with_program("/opt/gemini");
        let discovered = discover_gemini_model_catalog(
            &FakeRunner(sample.to_vec()),
            &spec,
            Some(1_797_889_999_000),
        )
        .expect("discover via fake runner");
        assert_eq!(discovered, observed);
    }
}
