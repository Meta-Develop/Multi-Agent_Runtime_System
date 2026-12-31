//! Parent-held Vibe launch staging, credential handling, and export usage custody.
//!
//! Vibe is admitted only for the writable execution-phase non-delegating terminal
//! Worker. This module owns the per-attempt private `VIBE_HOME` (with a fresh
//! `config.toml`), the private shell/XDG directories, the private export directory,
//! and the no-follow bounded reads of the child-written `export.json`.
//! The raw export (effective config/transcript) is never published.
use super::*;
#[cfg(unix)]
use zeroize::{Zeroize, Zeroizing};

/// A transient provider rejection, separate from task or completion quality.
/// Only bounded protocol identifiers are retained; provider message bodies are private.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ProviderCapacityFailure {
    pub raw_http_status: Option<u16>,
    pub provider_error_code: Option<String>,
}

fn capacity_failure(text: &str) -> Option<ProviderCapacityFailure> {
    text.lines().find_map(|line| {
        let line = line.trim();
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
            return structured_capacity_failure(&value);
        }
        // This is the Mistral SDK exception envelope. Do not scan arbitrary
        // prose for status numbers or JSON quoted by tests and tool diagnostics.
        sdk_capacity_failure(line)
    })
}

fn sdk_capacity_failure(text: &str) -> Option<ProviderCapacityFailure> {
    let envelope = text.trim().strip_prefix("API error occurred: Status ")?;
    let (status_line, body) = envelope.split_once(". Body: ")?;
    let status = status_line
        .split_once(" Content-Type ")
        .map_or(status_line, |(status, _)| status);
    let status = status.parse::<u16>().ok()?;
    let structured = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|mut body| {
            body.as_object_mut()?
                .entry("status")
                .or_insert(serde_json::json!(status));
            structured_capacity_failure(&body)
        });
    // The SDK reports the transport status even when a gateway returns a
    // non-JSON body or a body too long for the SDK to print intact.
    structured.or_else(|| {
        (status == 429).then_some(ProviderCapacityFailure {
            raw_http_status: Some(status),
            provider_error_code: None,
        })
    })
}

fn provider_identifier(value: &serde_json::Value) -> Option<String> {
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return None,
    };
    (!text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')))
    .then_some(text)
}

/// Inspect protocol fields only, never recursively search message/tool text.
fn structured_capacity_failure(value: &serde_json::Value) -> Option<ProviderCapacityFailure> {
    let object = value.as_object()?;
    if object
        .get("type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|kind| {
            matches!(
                kind,
                "message"
                    | "tool_result"
                    | "tool_call"
                    | "tool.stdout"
                    | "tool.stderr"
                    | "turn.completed"
                    | "turn.failed"
            )
        })
    {
        return None;
    }
    let error = object.get("error").and_then(serde_json::Value::as_object);
    let field = |key| {
        error
            .and_then(|error| error.get(key))
            .or_else(|| object.get(key))
    };
    let raw_http_status = ["raw_status_code", "status_code", "status", "http_status"]
        .into_iter()
        .find_map(|key| {
            field(key)
                .and_then(provider_identifier)?
                .parse::<u16>()
                .ok()
        });
    let provider_error_code = ["code", "error_code"]
        .into_iter()
        .find_map(|key| field(key).and_then(provider_identifier));
    let capacity_type = ["type", "error"]
        .into_iter()
        .filter_map(|key| field(key).and_then(serde_json::Value::as_str))
        .any(|kind| {
            matches!(
                kind,
                "backend_out_of_capacity"
                    | "rate_limit_exceeded"
                    | "rate_limited"
                    | "rate_limit_error"
                    | "rate_limit"
            )
        });
    if raw_http_status == Some(429)
        || capacity_type
        || provider_error_code.as_deref() == Some("3505")
    {
        return Some(ProviderCapacityFailure {
            raw_http_status,
            provider_error_code,
        });
    }
    // Runtime error events may carry the SDK exception as their error/message.
    ["error", "message"]
        .into_iter()
        .find_map(|key| object.get(key)?.as_str().and_then(sdk_capacity_failure))
}

/// Called on parent-held failure captures only. Completed assistant/tool content
/// in stdout is never searched for provider errors.
pub(super) fn retain_capacity_failure(
    report: &mut ExternalAgentRun,
    invocation: ExternalAgentInvocation,
) {
    if invocation != ExternalAgentInvocation::Vibe
        || report.exit_code == Some(0)
        || !report.stdout.target_launch_attempted
        || report
            .stdout
            .run_metadata
            .provider_capacity_failure
            .is_some()
    {
        return;
    }
    let mut failure = capacity_failure(&String::from_utf8_lossy(&report.stderr.bytes));
    let runtime_failure = report.error.as_deref().and_then(capacity_failure);
    let stream_failures = report
        .stdout
        .bytes
        .split(|byte| *byte == b'\n')
        .filter_map(|line| {
            let value: serde_json::Value = serde_json::from_slice(line).ok()?;
            let kind = value.get("type").and_then(serde_json::Value::as_str)?;
            if !matches!(kind, "error" | "runtime.error" | "runtime.failure") {
                return None;
            }
            structured_capacity_failure(&value)
        });
    for additional in runtime_failure.into_iter().chain(stream_failures) {
        if let Some(failure) = &mut failure {
            failure.raw_http_status = failure.raw_http_status.or(additional.raw_http_status);
            if failure.provider_error_code.is_none() {
                failure.provider_error_code = additional.provider_error_code;
            }
        } else {
            failure = Some(additional);
        }
    }
    let Some(failure) = failure else { return };
    let summary = format!(
        "transient provider capacity rejection: HTTP status {:?}, provider error code {:?}",
        failure.raw_http_status, failure.provider_error_code
    );
    report
        .stdout
        .run_metadata
        .environment_failures
        .push(environment_failure(
            EnvironmentFailureCategory::NetworkUnavailable,
            None,
            summary.clone(),
        ));
    report.stdout.run_metadata.provider_capacity_failure = Some(failure);
    report.stdout.run_metadata.held_provider_capacity_failure = true;
    report.error = append_external_error(report.error.take(), Some(summary));
    report.publishable = false;
}

/// Child environment key carrying the Mistral credential. Never argv/prompt/report.
pub(super) const CREDENTIAL_ENV: &str = "MISTRAL_API_KEY";
/// Operator-only dotenv source for the Mistral credential.
pub(super) const CREDENTIAL_FILE_ENV: &str = "MARS_VIBE_CREDENTIAL_FILE";
/// Bounded read limit for the operator credential source.
#[cfg(unix)]
const CREDENTIAL_FILE_LIMIT_BYTES: usize = 64 * 1024;
/// Bounded read limit for the child-written export leaf.
const VIBE_EXPORT_LIMIT_BYTES: usize = 1024 * 1024;
/// Name of the export leaf Vibe writes inside the private export directory.
const EXPORT_LEAF_NAME: &str = "export.json";
/// Vibe OAuth/OIDC token file stored under `$HOME/.vibe/`.
const OIDC_TOKENS_FILE: &str = "oidc_tokens.json";
/// Vibe authentication mechanism metadata stored under `$HOME/.vibe/`.
#[cfg(unix)]
const AUTH_MECHANISM_FILE: &str = "auth_mechanism.json";

/// Parent-owned token counts captured from the held export leaf. The served model
/// remains UNKNOWN; only the requested model is recorded. Cost is never derived.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VibeUsageCapture {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_input_tokens: u64,
    pub total_tokens: u64,
}

impl VibeUsageCapture {
    fn from_parsed(usage: crate::runtime_adapter::vibe::VibeUsage) -> Self {
        Self {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cached_input_tokens: usage.cached_input_tokens,
            total_tokens: usage.total_tokens,
        }
    }
}

/// Descriptive launch evidence; only the live parent holds the staging capability.
/// Never carries credential bytes or a credential source path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VibeLaunchEvidence {
    pub model: String,
    pub config_sha256: String,
    pub export_dir: PathBuf,
    /// Original command request fields, retained so held usage can be bound
    /// back to the exact launch via [`VibeLaunchEvidence::matches`].
    pub program: PathBuf,
    pub cwd: PathBuf,
    pub prompt: PathBuf,
    pub output_last_message: PathBuf,
    pub reasoning_effort: Option<String>,
}

impl VibeLaunchEvidence {
    /// Whether this evidence describes exactly the given command's Vibe
    /// invocation and request. The manager binds retained usage to the original
    /// launch with this check instead of rereading mutable export state.
    pub(super) fn matches(&self, command: &ExternalAgentCommand) -> bool {
        if !matches!(command.invocation, ExternalAgentInvocation::Vibe) {
            return false;
        }
        command.program == self.program
            && command.cwd == self.cwd
            && command.prompt == self.prompt
            && command.output_last_message == self.output_last_message
            && command.reasoning_effort == self.reasoning_effort
            && command.model.as_deref() == Some(self.model.as_str())
    }
}

/// Held private directories and leaves for one Vibe attempt. Lives inside
/// [`ExternalOutputStaging`] so cleanup owns it with the staging root.
pub(crate) struct VibeStaging {
    /// Private `VIBE_HOME` (0700 held child of the staging root).
    pub(crate) home: SecureOutputRoot,
    /// Fresh `config.toml` inside `VIBE_HOME` pinning the requested model.
    /// Held for capability lifetime only; the digest lives in `evidence`.
    pub(crate) config: ReservedOutputFile,
    #[cfg(target_os = "linux")]
    pub(super) journal_shell: Option<JournalShell>,
    /// Ancestor `.vibe` directories the sandbox makes inaccessible.
    #[cfg(target_os = "linux")]
    pub(super) masked_project_config: Vec<PathBuf>,
    /// Private export directory created before launch and held by inode.
    pub(crate) export: SecureOutputRoot,
    /// Private shell HOME/TMPDIR and XDG directories.
    pub(crate) shell_directories: Vec<SecureOutputRoot>,
    /// Whether an authenticated OAuth/OIDC session was staged into `VIBE_HOME`.
    pub(super) oidc_staged: bool,
    /// Bounded secret token values from a staged OIDC session, registered with
    /// [`CredentialRedactor`] before launch.
    pub(super) oidc_redaction_tokens: OidcRedactionTokens,
    pub(crate) evidence: VibeLaunchEvidence,
}

impl VibeStaging {
    /// Returns staged OIDC token values for prelaunch credential redaction.
    pub(super) fn oidc_redaction_tokens(&self) -> &[String] {
        &self.oidc_redaction_tokens.0
    }

    /// Remove held leaves and directories only after target quiescence. XDG
    /// directories are removed before their containing VIBE_HOME.
    pub(super) fn cleanup(self) -> Result<()> {
        self.home.verify_path_identity()?;
        #[cfg(target_os = "linux")]
        if let Some(shell) = self.journal_shell {
            shell.verify()?;
            fs::remove_file(&shell.path)?;
        }
        self.config
            .remove()
            .context("failed to remove the held Vibe config")?;
        for directory in self.shell_directories {
            remove_directory(directory)?;
        }
        remove_directory(self.export)?;
        remove_directory(self.home)
    }
}

fn remove_directory(directory: SecureOutputRoot) -> Result<()> {
    directory
        .verify_path_identity()
        .context("staged Vibe directory identity changed before removal")?;
    #[cfg(unix)]
    restore_owner_directory_access(directory.path())?;
    fs::remove_dir_all(directory.path()).with_context(|| {
        format!(
            "failed to remove staged Vibe directory {}",
            directory.path().display()
        )
    })
}

/// Vibe leaves read-only directories behind (for example plugin packages under
/// its session logs), which block recursive removal. Restore owner `u+rwx` on
/// owned directories only. Entry types come from `symlink_metadata`, so symlinks
/// are never followed or chmodded. Runs only after target quiescence.
#[cfg(unix)]
fn restore_owner_directory_access(root: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    // SAFETY: `geteuid` has no preconditions and cannot fail.
    let owner = unsafe { libc::geteuid() };
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to inspect {}", path.display()))?;
        if !metadata.file_type().is_dir() || metadata.uid() != owner {
            continue;
        }
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & 0o700 != 0o700 {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o700))
                .with_context(|| format!("failed to restore access to {}", path.display()))?;
        }
        let entries =
            fs::read_dir(&path).with_context(|| format!("failed to list {}", path.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| format!("failed to list {}", path.display()))?;
            pending.push(entry.path());
        }
    }
    Ok(())
}

/// Journal argv is execution evidence: redacting it would change its meaning.
/// Withhold the entire capture if it contains a runtime credential instead.
pub(super) fn withhold_credential_journals(
    captures: &mut [WorkerJournalArtifactCapture],
    redactor: &CredentialRedactor,
) {
    for capture in captures {
        if let WorkerJournalArtifactCaptureStatus::Loaded(bytes) = &capture.status {
            if redactor.redact_bytes(bytes) != *bytes {
                capture.status = WorkerJournalArtifactCaptureStatus::Invalid(
                    "worker journal contained the runtime credential and was withheld".to_string(),
                );
            }
        }
    }
}

/// The export directory Vibe writes to, derived from the staged output leaf.
pub(super) fn export_dir_for(staged_output: &Path) -> PathBuf {
    crate::runtime_adapter::vibe::export_directory(staged_output)
}

/// File name of the export directory below the staging root (single component).
pub(super) fn export_dir_name(staged_output: &Path) -> Result<std::ffi::OsString> {
    let name = export_dir_for(staged_output)
        .file_name()
        .context("Vibe export directory has no single-component name")?
        .to_os_string();
    if name.is_empty() || export_dir_for(staged_output).parent() != staged_output.parent() {
        bail!("Vibe export directory must be a sibling of the staged output leaf");
    }
    Ok(name)
}

/// Privacy pins for the sanitized child environment. The fresh config.toml and
/// these booleans together keep subagents, MCP, connectors, telemetry, update
/// checks, and background processes disabled, and pin the requested model.
pub(super) fn privacy_environment(model: &str) -> Vec<(String, String)> {
    let allowed = serde_json::to_string(&[model]).unwrap_or_else(|_| format!("[\"{model}\"]"));
    // Pin the models map so a project config alias cannot redefine the
    // requested model or its provider. The alias key is the model id itself
    // with a fixed Mistral provider; utility models reuse the same pin.
    let models = serde_json::to_string(&serde_json::json!({
        model: {
            "name": model,
            "alias": model,
            "provider": "mistral",
        }
    }))
    .unwrap_or_else(|_| {
        format!(
        "{{\"{model}\":{{\"name\":\"{model}\",\"alias\":\"{model}\",\"provider\":\"mistral\"}}}}"
    )
    });
    let utility = serde_json::to_string(&serde_json::json!({
        "title": model,
        "smart_approve": model,
    }))
    .unwrap_or_else(|_| format!("{{\"title\":\"{model}\",\"smart_approve\":\"{model}\"}}"));
    [
        ("VIBE_ENABLE_SUBAGENTS", "false"),
        ("VIBE_ENABLE_MCP", "false"),
        ("VIBE_ENABLE_CONNECTORS", "false"),
        ("VIBE_ENABLE_TELEMETRY", "false"),
        ("VIBE_ENABLE_OTEL", "false"),
        ("VIBE_ENABLE_UPDATE_CHECKS", "false"),
        ("VIBE_ENABLE_AUTO_UPDATE", "false"),
        ("VIBE_ENABLE_BACKGROUND_PROCESSES", "false"),
        ("VIBE_SESSION_LOGGING__GENERATE_TITLES", "false"),
        ("VIBE_ACTIVE_MODEL", model),
        ("VIBE_ALLOWED_MODELS", &allowed),
        ("VIBE_MODELS", &models),
        ("VIBE_UTILITY_MODELS", &utility),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value.to_string()))
    .collect()
}

/// Pure dotenv parsing: returns the single `MISTRAL_API_KEY` value.
///
/// Safe parsing only: no shell expansion, no `export` inheritance, no source
/// interpolation. Duplicate or conflicting keys are refused.
pub(super) fn parse_dotenv_mistral_key(bytes: &[u8]) -> Result<String> {
    if bytes.contains(&0) {
        bail!("Vibe credential source contains a NUL byte");
    }
    let text = std::str::from_utf8(bytes).context("Vibe credential source is not valid UTF-8")?;
    let mut found: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            bail!("Vibe credential source contains a non-assignment line");
        };
        if key.trim() != CREDENTIAL_ENV {
            continue;
        }
        let mut value = value.trim();
        if (value.starts_with('"') && value.ends_with('"') && value.len() >= 2)
            || (value.starts_with('\'') && value.ends_with('\'') && value.len() >= 2)
        {
            value = &value[1..value.len() - 1];
        }
        if found.is_some() {
            bail!("Vibe credential source declares {CREDENTIAL_ENV} more than once");
        }
        found = Some(value.to_string());
    }
    let value = found.context("Vibe credential source has no MISTRAL_API_KEY assignment")?;
    if !(MIN_CREDENTIAL_BYTES..=MAX_CREDENTIAL_BYTES).contains(&value.len())
        || value.contains(['\n', '\r', '\0'])
    {
        bail!("Vibe credential value is absent or malformed");
    }
    Ok(value)
}

/// Reads the explicit operator credential source with no-follow bounded safe parsing.
/// There is no ambient fallback: absent `MARS_VIBE_CREDENTIAL_FILE` is `Ok(None)`.
pub(super) fn load_credential() -> Result<Option<String>> {
    #[cfg(all(test, target_os = "linux"))]
    if super::vibe_tests::loopback_fixture_active() {
        return Ok(Some(super::vibe_tests::LOOPBACK_FIXTURE_KEY.to_owned()));
    }
    // A managed account home always wins: never fall back to the operator key.
    #[cfg(unix)]
    if assigned_account_home().is_some() {
        return Ok(None);
    }
    let source = match std::env::var_os(CREDENTIAL_FILE_ENV) {
        Some(source) => source,
        None => return Ok(None),
    };
    let source = PathBuf::from(&source);
    if !source.is_absolute() {
        bail!("{CREDENTIAL_FILE_ENV} must be an absolute path");
    }
    let bytes = read_credential_source(&source)?;
    let value = parse_dotenv_mistral_key(&bytes)?;
    Ok(Some(value))
}

/// No-follow bounded read of an owner-only 0600 regular dotenv source.
///
/// The leaf is opened with `O_NOFOLLOW|O_NONBLOCK` so a FIFO cannot block the
/// parent, metadata is verified, and the read itself is bounded with
/// [`std::io::Read::take`]: an overbound source is rejected, never slurped.
/// Errors never include file bytes or the credential value.
#[cfg(unix)]
fn read_credential_source(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Vibe credential source is unavailable: {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("Vibe credential source is not a regular file");
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode != 0o600 {
        bail!("Vibe credential source must be owner-only 0600");
    }
    if metadata.uid() != unsafe { libc::getuid() } {
        bail!("Vibe credential source must be owned by the current user");
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(CREDENTIAL_FILE_LIMIT_BYTES + 1));
    file.take(CREDENTIAL_FILE_LIMIT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > CREDENTIAL_FILE_LIMIT_BYTES {
        bail!("Vibe credential source exceeds the bounded read limit");
    }
    Ok(bytes)
}

#[cfg(not(unix))]
fn read_credential_source(_path: &Path) -> Result<Vec<u8>> {
    bail!("Vibe credential source requires a Unix host");
}

// This guard moves from the parsed session into staging, including on cleanup errors.
#[derive(Default, Clone)]
#[cfg_attr(test, derive(Debug))]
pub(super) struct OidcRedactionTokens(Vec<String>);

#[cfg(unix)]
impl Drop for OidcRedactionTokens {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(all(unix, test))]
impl PartialEq<Vec<String>> for OidcRedactionTokens {
    fn eq(&self, other: &Vec<String>) -> bool {
        self.0 == *other
    }
}

/// Bounded OAuth/OIDC session files read from the operator's `~/.vibe/` directory.
#[cfg(unix)]
pub(super) struct VibeOidcSession {
    tokens: Zeroizing<Vec<u8>>,
    auth_mechanism: Option<Vec<u8>>,
    pub(super) redaction_tokens: OidcRedactionTokens,
    usable_until: Option<f64>,
}

#[cfg(unix)]
struct BoundedZeroizingWriter {
    buf: Zeroizing<Vec<u8>>,
    limit: usize,
}

#[cfg(unix)]
impl BoundedZeroizingWriter {
    fn new() -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(CREDENTIAL_FILE_LIMIT_BYTES)),
            limit: CREDENTIAL_FILE_LIMIT_BYTES,
        }
    }
}

#[cfg(unix)]
impl std::io::Write for BoundedZeroizingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Vibe OIDC session exceeds the file limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
struct OidcJson(serde_json::Value);

#[cfg(unix)]
impl OidcJson {
    fn serialize(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut writer = BoundedZeroizingWriter::new();
        serde_json::to_writer(&mut writer, &self.0)?;
        Ok(writer.buf)
    }

    fn encode_into(&self, encoded: &mut String) -> Result<()> {
        let mut bytes = self.serialize()?;
        encoded.zeroize();
        *encoded = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|err| {
            let mut raw = err.into_bytes();
            raw.zeroize();
            anyhow::anyhow!("invalid UTF-8 in Vibe OIDC entry")
        })?;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for OidcJson {
    fn drop(&mut self) {
        use serde_json::Value;
        fn wipe(value: &mut Value) {
            match value {
                Value::String(text) => text.zeroize(),
                Value::Object(map) => map.values_mut().for_each(wipe),
                Value::Array(items) => items.iter_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

#[cfg(unix)]
impl VibeOidcSession {
    pub(super) fn is_fresh_at(&self, now_unix_seconds: f64) -> bool {
        // Match the CLI's token-expiry leeway.
        self.usable_until
            .is_some_and(|until| until > now_unix_seconds + 30.0)
    }
}

#[cfg(unix)]
const OIDC_ENTRY: &str = "cli-oidc:v1:tokens";

#[cfg(unix)]
fn oidc_usable_until(object: &serde_json::Map<String, serde_json::Value>) -> Option<f64> {
    for field in ["access_token", "id_token"] {
        if object.get(field)?.as_str()?.trim().is_empty() {
            return None;
        }
    }
    let access = object.get("expires_at")?.as_f64()?;
    let Some(id) = object
        .get("id_token_expires_at")
        .and_then(serde_json::Value::as_f64)
    else {
        tracing::debug!(
            "Vibe OIDC freshness cannot be determined: id_token_expires_at is missing or invalid"
        );
        return None;
    };
    Some(access.min(id))
}

#[cfg(unix)]
fn collect_and_validate_oidc_token_object(
    object: &serde_json::Map<String, serde_json::Value>,
    redaction_tokens: &mut Vec<String>,
) -> Result<bool> {
    let mut has_usable_token = false;
    for field in ["access_token", "refresh_token", "id_token"] {
        match object.get(field) {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(raw)) => {
                let value = raw.trim();
                if !value.is_empty() {
                    if !(MIN_CREDENTIAL_BYTES..=MAX_CREDENTIAL_BYTES).contains(&value.len()) {
                        bail!("Vibe OIDC session token length is outside bounded redaction limits");
                    }
                    if !redaction_tokens.iter().any(|existing| existing == value) {
                        redaction_tokens.push(value.to_string());
                    }
                    if matches!(field, "access_token" | "refresh_token") {
                        has_usable_token = true;
                    }
                }
            }
            Some(_) => {
                bail!("Vibe OIDC session {field} must be a string or null");
            }
        }
    }
    Ok(has_usable_token)
}

/// Validates and reads an owner-only `0600` Vibe OIDC session from `vibe_dir`.
/// Supports both top-level token objects and Vibe 3.2+ `entries` envelopes
/// (`{"version": 1, "entries": { "<key>": "<json>" }}`).
/// Returns `Ok(None)` when `oidc_tokens.json` does not exist.
#[cfg(unix)]
pub(super) fn load_oidc_session_from_dir(vibe_dir: &Path) -> Result<Option<VibeOidcSession>> {
    let tokens_path = vibe_dir.join(OIDC_TOKENS_FILE);
    match fs::symlink_metadata(&tokens_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect Vibe OIDC session at {}",
                    tokens_path.display()
                )
            });
        }
    }
    let tokens = read_credential_source(&tokens_path)?;
    parse_oidc_session(vibe_dir, &tokens).map(Some)
}

#[cfg(unix)]
fn parse_oidc_session(vibe_dir: &Path, tokens: &[u8]) -> Result<VibeOidcSession> {
    let mut parsed = OidcJson(
        serde_json::from_slice(tokens).context("Vibe OIDC session file is not valid JSON")?,
    );
    let object = parsed
        .0
        .as_object_mut()
        .context("Vibe OIDC session file must be a JSON object")?;
    let mut redaction_tokens = OidcRedactionTokens::default();
    let mut has_token = collect_and_validate_oidc_token_object(object, &mut redaction_tokens.0)?;
    let mut usable_until = if object.contains_key("entries") {
        None
    } else {
        oidc_usable_until(object)
    };
    if let Some(entries_value) = object.get_mut("entries") {
        let entries = entries_value
            .as_object_mut()
            .context("Vibe OIDC session entries field must be a JSON object")?;
        for (key, entry_value) in entries.iter_mut() {
            match entry_value {
                serde_json::Value::String(raw_inner) => {
                    let inner_parsed = OidcJson(
                        serde_json::from_str(raw_inner)
                            .context("Vibe OIDC session entry string is not valid JSON")?,
                    );
                    let inner_object = inner_parsed
                        .0
                        .as_object()
                        .context("Vibe OIDC session entry JSON must be an object")?;
                    if key == OIDC_ENTRY {
                        usable_until = oidc_usable_until(inner_object);
                    }
                    if collect_and_validate_oidc_token_object(
                        inner_object,
                        &mut redaction_tokens.0,
                    )? {
                        has_token = true;
                    }
                    inner_parsed.encode_into(raw_inner)?;
                }
                serde_json::Value::Object(inner_object) => {
                    if key == OIDC_ENTRY {
                        usable_until = oidc_usable_until(inner_object);
                    }
                    if collect_and_validate_oidc_token_object(
                        inner_object,
                        &mut redaction_tokens.0,
                    )? {
                        has_token = true;
                    }
                }
                _ => {
                    bail!("Vibe OIDC session entry must be a JSON object or JSON-encoded string");
                }
            }
        }
    }
    if !has_token {
        bail!("Vibe OIDC session file has no usable access_token or refresh_token");
    }
    let mechanism_path = vibe_dir.join(AUTH_MECHANISM_FILE);
    let auth_mechanism = match fs::symlink_metadata(&mechanism_path) {
        Ok(_) => Some(read_non_secret_vibe_file(&mechanism_path)?),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to inspect Vibe auth mechanism at {}",
                    mechanism_path.display()
                )
            });
        }
    };
    let canonical_tokens = parsed.serialize()?;
    Ok(VibeOidcSession {
        tokens: canonical_tokens,
        auth_mechanism,
        redaction_tokens,
        usable_until,
    })
}

#[cfg(unix)]
fn read_non_secret_vibe_file(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("Vibe auth metadata is unavailable: {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("Vibe auth metadata is not a regular file");
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o002 != 0 {
        bail!("Vibe auth metadata must not be world-writable");
    }
    if metadata.uid() != unsafe { libc::getuid() } {
        bail!("Vibe auth metadata must be owned by the current user");
    }
    let mut bytes = Vec::new();
    file.take(CREDENTIAL_FILE_LIMIT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > CREDENTIAL_FILE_LIMIT_BYTES {
        bail!("Vibe auth metadata exceeds the bounded read limit");
    }
    Ok(bytes)
}

#[cfg(all(unix, test))]
#[path = "vibe_oidc_tests.rs"]
mod oidc_tests;

#[cfg(unix)]
mod oidc_refresh {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use serde_json::Value;
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::sync::mpsc;

    const ISSUER: &str = "https://auth.mistral.ai";
    const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
    const REFRESH_LOCK: &str = ".oidc_tokens.json.refresh.lock";
    pub(super) const MAX_REFRESH_RESPONSE_BYTES: usize = 16 * 1024;
    // In a string entry, escaped access/refresh tokens cost at most 2x their
    // wire bytes. A base64url ID costs 1x plus at most 2 * 3/4 for its decoded,
    // re-escaped subject. All share one response budget. Reserve keys and times too.
    pub(super) const MIN_REFRESH_HEADROOM: usize = MAX_REFRESH_RESPONSE_BYTES * 5 / 2 + 512;

    fn now() -> Result<f64> {
        Ok(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs_f64())
    }

    pub(super) fn load(
        dir: &Path,
        #[cfg(test)] token_endpoint: &str,
    ) -> Result<Option<VibeOidcSession>> {
        #[cfg(not(test))]
        let token_endpoint = "https://auth.mistral.ai/oauth2/token";
        let Some(session) = load_oidc_session_from_dir(dir)? else {
            return Ok(None);
        };
        if session.is_fresh_at(now()?) {
            return Ok(Some(session));
        }
        refresh(
            dir,
            token_endpoint,
            &session.tokens,
            Instant::now() + HTTP_TIMEOUT,
        )
    }

    fn lock(path: &Path, dir_private: bool, deadline: Instant) -> Result<fs::File> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        let held = file.metadata()?;
        if !held.is_file() || held.nlink() != 1 || held.uid() != unsafe { libc::geteuid() } {
            bail!("unsafe Vibe OIDC lock file");
        }
        let mode = held.mode() & 0o7777;
        if mode != 0o600 {
            // Vibe opens only the refresh lock with a+b (0644 under umask 0022,
            // or 0664 under Linux UPG umask 0002 inside a private 0700 ~/.vibe dir).
            // With dir_private (0700) + nlink == 1 + owner uid, no other user can reach it.
            let allowed = if dir_private { 0o664 } else { 0o644 };
            if path.file_name() != Some(OsStr::new(REFRESH_LOCK)) || mode & !allowed != 0 {
                bail!("unsafe Vibe OIDC lock permissions");
            }
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        // File::try_lock uses exclusive, nonblocking flock on Unix.
        loop {
            if Instant::now() >= deadline {
                bail!("timed out waiting for Vibe OIDC lock");
            }
            match file.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(Duration::from_millis(10)));
                }
                Err(error) => return Err(error).context("cannot lock Vibe OIDC session"),
            }
        }
        let current = fs::symlink_metadata(path)?;
        if (held.dev(), held.ino()) != (current.dev(), current.ino()) {
            bail!("Vibe OIDC lock file changed");
        }
        Ok(file)
    }

    fn update_entry(
        document: &mut OidcJson,
        update: impl FnOnce(&mut Value) -> Result<()>,
    ) -> Result<()> {
        let entry = match document.0.get_mut("entries") {
            Some(entries) => entries
                .get_mut(OIDC_ENTRY)
                .context("missing Vibe OIDC entry")?,
            None => &mut document.0,
        };
        if let Value::String(encoded) = entry {
            let mut inner = OidcJson(serde_json::from_str(encoded)?);
            update(&mut inner.0)?;
            inner.encode_into(encoded)
        } else {
            update(entry)
        }
    }

    fn refresh_base_len(document: &mut OidcJson) -> Result<usize> {
        // Only these fields are always replaced. Reserve space for the old
        // refresh and ID tokens in case the provider omits either replacement.
        update_entry(document, |tokens| {
            let object = tokens.as_object_mut().context("invalid Vibe OIDC entry")?;
            for field in ["access_token", "expires_at"] {
                if let Some(value) = object.remove(field) {
                    drop(OidcJson(value));
                }
            }
            Ok(())
        })?;
        Ok(document.serialize()?.len())
    }

    pub(super) fn refresh(
        dir: &Path,
        token_endpoint: &str,
        snapshot: &[u8],
        deadline: Instant,
    ) -> Result<Option<VibeOidcSession>> {
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
            bail!("unsafe Vibe OIDC directory");
        }
        let dir_private = meta.mode() & 0o077 == 0;
        let _flight = lock(&dir.join(REFRESH_LOCK), dir_private, deadline)?;
        // Check the store lock before spending a potentially single-use grant.
        let _store = lock(&dir.join(".oidc_tokens.json.lock"), dir_private, deadline)?;
        // Re-read after acquiring the CLI's lock. A waiter must never submit a
        // refresh token from its pre-lock snapshot.
        let path = dir.join(OIDC_TOKENS_FILE);
        let original = read_credential_source(&path)?;
        let session = parse_oidc_session(dir, &original)?;
        if session.is_fresh_at(now()?) {
            return Ok(Some(session));
        }
        // A preceding caller may have rotated the grant without renewing the ID.
        if session.tokens.as_slice() != snapshot {
            return Ok(None);
        }
        let mut document = OidcJson(serde_json::from_slice(&original)?);
        let mut base_len = refresh_base_len(&mut document)?;
        // Staging canonicalizes sibling entries, while persistence preserves them.
        if session.tokens != original {
            let mut canonical = OidcJson(serde_json::from_slice(&session.tokens)?);
            base_len = base_len.max(refresh_base_len(&mut canonical)?);
        }
        drop(session);
        if base_len + MIN_REFRESH_HEADROOM > CREDENTIAL_FILE_LIMIT_BYTES {
            bail!("insufficient space for Vibe OIDC refresh");
        }
        // Pre-create the replacement file before spending a potentially single-use grant.
        let mut temp = tempfile::Builder::new()
            .prefix(".oidc_tokens.")
            .make_in(dir, |path| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(path)
            })?;
        update_entry(&mut document, |tokens| {
            exchange(tokens, token_endpoint, deadline, MAX_REFRESH_RESPONSE_BYTES)
        })?;
        let updated = document.serialize()?;
        // Validate the store before replacement. Launch freshness is separate:
        // an omitted ID token must not cost us a single-use refresh rotation.
        let session = parse_oidc_session(dir, &updated)?;

        temp.write_all(&updated)?;
        temp.as_file().sync_all()?;
        // Refuse to clobber a concurrent login/logout outside the CLI locks.
        if read_credential_source(&path)? != original {
            bail!("Vibe OIDC session changed during refresh");
        }
        temp.persist(path).map_err(|error| error.error)?;
        Ok(session.is_fresh_at(now()?).then_some(session))
    }

    fn nonempty(value: &Value) -> Option<&str> {
        value.as_str().filter(|text| !text.trim().is_empty())
    }

    #[derive(Deserialize)]
    struct Grant {
        #[serde(deserialize_with = "secret")]
        access_token: Zeroizing<String>,
        expires_in: f64,
        #[serde(default, deserialize_with = "optional_secret")]
        refresh_token: Option<Zeroizing<String>>,
        #[serde(default, deserialize_with = "optional_secret")]
        id_token: Option<Zeroizing<String>>,
    }

    fn secret<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(de).map(Zeroizing::new)
    }

    fn optional_secret<'de, D: serde::Deserializer<'de>>(
        de: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Ok(Option::<String>::deserialize(de)?.map(Zeroizing::new))
    }

    fn replace_token(slot: &mut Value, mut token: Zeroizing<String>) {
        // Transfer the allocation to the guarded document and wipe its predecessor.
        drop(OidcJson(slot.take()));
        *slot = Value::String(std::mem::take(&mut *token));
    }

    fn exchange(
        tokens: &mut Value,
        endpoint: &str,
        deadline: Instant,
        max_response_bytes: usize,
    ) -> Result<()> {
        if tokens["issuer"].as_str() != Some(ISSUER) {
            bail!("untrusted Vibe OIDC issuer");
        }
        let client_id = nonempty(&tokens["client_id"]).context("missing Vibe OIDC client ID")?;
        // A refresh may rotate the grant without returning a new ID token.
        let prior_identity = validate_prior_identity(tokens, client_id)?;
        let refresh =
            nonempty(&tokens["refresh_token"]).context("missing Vibe OIDC refresh token")?;
        let audience = nonempty(&tokens["audience"]);
        // Reserve for worst-case percent encoding so the secret never reallocates.
        let capacity = 64 + 3 * (client_id.len() + refresh.len() + audience.map_or(0, str::len));
        let mut form = Zeroizing::new(String::with_capacity(capacity));
        let mut encoder = url::form_urlencoded::Serializer::new(&mut *form);
        encoder
            .append_pair("grant_type", "refresh_token")
            .append_pair("client_id", client_id)
            .append_pair("refresh_token", refresh);
        if let Some(audience) = audience {
            encoder.append_pair("audience", audience);
        }
        encoder.finish();

        // Blocking reqwest must run outside Tokio. DNS and client shutdown can
        // outlive the request timeout, so only the caller owns locks and storage.
        let (tx, rx) = mpsc::channel();
        let endpoint = endpoint.to_owned();
        std::thread::Builder::new()
            .name("vibe-oidc-refresh".into())
            .spawn(move || {
                let client = reqwest::blocking::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never())
                    .build();
                let result = client
                    .as_ref()
                    .ok()
                    .context("Vibe OIDC client unavailable")
                    .and_then(|client| {
                        request(client, &endpoint, form, deadline, max_response_bytes)
                    });
                let _ = tx.send(result);
            })?;
        let grant = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .context("Vibe OIDC refresh thread failed or timed out")??;

        if let Some(id) = grant.id_token {
            let (exp, subject) = validate_id(&id, tokens, client_id, &prior_identity)?;
            tokens["id_token_expires_at"] = Value::from(exp);
            tokens["subject"] = Value::String(subject);
            replace_token(&mut tokens["id_token"], id);
        }
        replace_token(&mut tokens["access_token"], grant.access_token);
        tokens["expires_at"] = Value::from(now()? + grant.expires_in);
        if let Some(refresh) = grant.refresh_token.filter(|s| !s.trim().is_empty()) {
            replace_token(&mut tokens["refresh_token"], refresh);
        }
        Ok(())
    }

    fn request(
        client: &reqwest::blocking::Client,
        endpoint: &str,
        form: Zeroizing<String>,
        deadline: Instant,
        max_response_bytes: usize,
    ) -> Result<Grant> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("Vibe OIDC refresh timed out")?;
        let len = form.len() as u64;
        let response = client
            .post(endpoint)
            .timeout(remaining)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(reqwest::blocking::Body::sized(
                std::io::Cursor::new(form),
                len,
            ))
            .send()
            .ok()
            .context("Vibe OIDC refresh failed")?;
        if response.status() != reqwest::StatusCode::OK {
            bail!("Vibe OIDC refresh rejected");
        }
        let mut body = Zeroizing::new(Vec::with_capacity(max_response_bytes + 1));
        response
            .take(max_response_bytes as u64 + 1)
            .read_to_end(&mut body)
            .ok()
            .context("Vibe OIDC response read failed")?;
        if body.len() > max_response_bytes {
            bail!("Vibe OIDC response exceeded refresh limits");
        }
        // serde can also deserialize structs from positional arrays. Require
        // the object wire format and never propagate provider data or errors.
        if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            bail!("invalid Vibe OIDC response");
        }
        let grant: Grant = serde_json::from_slice(&body)
            .ok()
            .context("invalid Vibe OIDC response")?;
        if grant.access_token.trim().is_empty() || !(1.0..=31_536_000.0).contains(&grant.expires_in)
        {
            bail!("invalid Vibe OIDC grant");
        }
        Ok(grant)
    }

    const INVALID_ID: &str = "invalid Vibe OIDC ID token";

    fn decode(segment: &str) -> Result<Zeroizing<Vec<u8>>> {
        if segment.is_empty() {
            bail!(INVALID_ID);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(segment.len()));
        URL_SAFE_NO_PAD
            .decode_vec(segment, &mut bytes)
            .ok()
            .context(INVALID_ID)?;
        Ok(bytes)
    }

    fn decode_object(segment: &str) -> Result<OidcJson> {
        let json = OidcJson(
            serde_json::from_slice(&decode(segment)?)
                .ok()
                .context(INVALID_ID)?,
        );
        if !json.0.is_object() {
            bail!(INVALID_ID);
        }
        Ok(json)
    }

    fn audience_matches(claims: &Value, client_id: &str) -> bool {
        claims.get("azp").is_none_or(|azp| azp == client_id)
            && match &claims["aud"] {
                Value::String(aud) => aud == client_id,
                Value::Array(aud) => !aud.is_empty() && aud.iter().all(|item| item == client_id),
                _ => false,
            }
    }

    fn nonce_claim(claims: &Value) -> Result<Option<&str>> {
        claims
            .get("nonce")
            .map(|value| nonempty(value).context(INVALID_ID))
            .transpose()
    }

    struct PriorIdentity {
        subject: Option<Zeroizing<String>>,
        expected_nonce: Option<Zeroizing<String>>,
    }

    fn validate_prior_identity(tokens: &Value, client_id: &str) -> Result<PriorIdentity> {
        let stored_subject = if tokens["subject"].is_null() {
            None
        } else {
            Some(nonempty(&tokens["subject"]).context(INVALID_ID)?)
        };
        let stored_nonce = if tokens["nonce"].is_null() {
            None
        } else {
            Some(nonempty(&tokens["nonce"]).context(INVALID_ID)?)
        };
        let prior;
        let (subject, prior_nonce) = if tokens["id_token"].is_null() {
            (None, None)
        } else {
            let existing = nonempty(&tokens["id_token"]).context(INVALID_ID)?;
            prior = decode_object(existing.split('.').nth(1).context(INVALID_ID)?)?;
            let prior = &prior.0;
            let subject = nonempty(&prior["sub"]).context(INVALID_ID)?;
            if prior["iss"] != tokens["issuer"]
                || !audience_matches(prior, client_id)
                || stored_subject.is_some_and(|stored| stored != subject)
            {
                bail!(INVALID_ID);
            }
            (Some(subject), nonce_claim(prior)?)
        };
        if matches!((stored_nonce, prior_nonce), (Some(a), Some(b)) if a != b) {
            bail!(INVALID_ID);
        }
        Ok(PriorIdentity {
            subject: stored_subject
                .or(subject)
                .map(|s| Zeroizing::new(s.to_owned())),
            expected_nonce: stored_nonce
                .or(prior_nonce)
                .map(|s| Zeroizing::new(s.to_owned())),
        })
    }

    // Check the token returned by the pinned HTTPS endpoint for structural
    // validity and identity continuity. This is not signature verification.
    fn validate_id(
        id: &str,
        tokens: &Value,
        client_id: &str,
        prior_identity: &PriorIdentity,
    ) -> Result<(f64, String)> {
        let mut parts = id.split('.');
        let header = decode_object(parts.next().context(INVALID_ID)?)?;
        let claims = decode_object(parts.next().context(INVALID_ID)?)?;
        let signature = decode(parts.next().context(INVALID_ID)?)?;
        let alg = nonempty(&header.0["alg"]).context(INVALID_ID)?;
        if alg.trim().eq_ignore_ascii_case("none") || signature.is_empty() || parts.next().is_some()
        {
            bail!(INVALID_ID);
        }
        let claims = &claims.0;
        let exp = claims["exp"].as_f64().context(INVALID_ID)?;
        let iat = claims["iat"].as_f64().context(INVALID_ID)?;
        if !iat.is_finite() || iat <= 0.0 || iat >= exp {
            bail!(INVALID_ID);
        }
        if !exp.is_finite() || exp <= now()? || claims["iss"] != tokens["issuer"] {
            bail!(INVALID_ID);
        }
        let subject = nonempty(&claims["sub"]).context(INVALID_ID)?;
        if !audience_matches(claims, client_id)
            || (!tokens["subject"].is_null() && tokens["subject"] != subject)
            || prior_identity
                .subject
                .as_deref()
                .is_some_and(|prior| prior != subject)
        {
            bail!(INVALID_ID);
        }
        if let Some(returned) = nonce_claim(claims)? {
            if prior_identity.expected_nonce.as_deref().map(String::as_str) != Some(returned) {
                bail!(INVALID_ID);
            }
        }
        Ok((exp, subject.to_owned()))
    }
}

#[cfg(unix)]
thread_local! {
    /// Managed account `VIBE_HOME` assigned to the launches staged on this thread.
    static ASSIGNED_ACCOUNT_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Restores the previously assigned managed account home when dropped.
#[cfg(unix)]
#[must_use = "the assignment ends when the guard is dropped"]
pub(crate) struct AssignedVibeAccountHome {
    previous: Option<PathBuf>,
}

#[cfg(unix)]
impl Drop for AssignedVibeAccountHome {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ASSIGNED_ACCOUNT_HOME.with(|slot| *slot.borrow_mut() = previous);
    }
}

/// Source the staged OIDC session from a managed multi-account `VIBE_HOME`
/// instead of the ambient `$HOME/.vibe` while the returned guard is alive.
///
/// The override is scoped to the calling thread, so concurrent assignments
/// bound to different accounts never observe each other's home.
#[cfg(unix)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    allow(dead_code)
)]
pub(crate) fn assign_managed_account_home(home: &Path) -> Result<AssignedVibeAccountHome> {
    if !home.is_absolute() {
        bail!("managed Vibe account home must be an absolute path");
    }
    let previous = ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow_mut().replace(home.to_path_buf()));
    Ok(AssignedVibeAccountHome { previous })
}

#[cfg(unix)]
fn assigned_account_home() -> Option<PathBuf> {
    ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow().clone())
}

#[cfg(unix)]
fn load_oidc_session() -> Result<Option<VibeOidcSession>> {
    if let Some(home) = assigned_account_home() {
        // A managed account never falls back to the ambient operator session.
        #[cfg(test)]
        return load_oidc_session_from_dir(&home);
        #[cfg(not(test))]
        return oidc_refresh::load(&home);
    }
    if std::env::var_os(CREDENTIAL_FILE_ENV).is_some() {
        return Ok(None);
    }
    #[cfg(test)]
    {
        Ok(None)
    }
    #[cfg(not(test))]
    {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return Ok(None);
        };
        if !home.is_absolute() {
            return Ok(None);
        }
        oidc_refresh::load(&home.join(".vibe"))
    }
}

#[cfg(unix)]
pub(super) fn write_staged_oidc_session(
    home: &SecureOutputRoot,
    session: &VibeOidcSession,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    home.verify_path_identity()?;
    let write_private = |name: &str, bytes: &[u8]| -> Result<()> {
        let target = home.path().join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&target)
            .with_context(|| format!("failed to stage private Vibe {name}"))?;
        if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&target);
            return Err(error).with_context(|| format!("failed to persist private Vibe {name}"));
        }
        Ok(())
    };
    write_private(OIDC_TOKENS_FILE, &session.tokens)?;
    if let Some(mechanism) = &session.auth_mechanism {
        if let Err(error) = write_private(AUTH_MECHANISM_FILE, mechanism) {
            let _ = fs::remove_file(home.path().join(OIDC_TOKENS_FILE));
            return Err(error);
        }
    }
    Ok(())
}

/// Stages the per-attempt private Vibe directories below the output staging root
/// and returns the held capability set. The export directory is created fresh
/// before launch so its inode identity is established prelaunch.
pub(super) fn stage(
    spec: &ExternalAgentCommand,
    staging_root: &mut SecureOutputRoot,
    staged_output: &Path,
) -> Result<VibeStaging> {
    #[cfg(target_os = "linux")]
    let host_relayed = if let Some(relay) = crate::macos_vm_cam::active_relay_for("vibe-cli") {
        relay.verify_ready()?;
        true
    } else {
        false
    };
    #[cfg(all(unix, not(target_os = "linux")))]
    let host_relayed = false;
    let model = crate::runtime_adapter::vibe::validate_model(spec.model.as_deref())?;
    let document = crate::runtime_adapter::vibe::config_document(model)?;
    let export_name = export_dir_name(staged_output)?;
    staging_root.verify_path_identity()?;
    let home = staging_root
        .create_child(OsStr::new("vibe-home"))
        .context("failed to stage the private Vibe home")?;
    let config = home
        .reserve(OsStr::new("config.toml"))
        .context("failed to reserve the fresh Vibe config.toml")?;
    let mut config = config;
    config.write_bytes_atomic(document.as_bytes(), MAX_PROMPT_BYTES)?;
    let export = staging_root
        .create_child(&export_name)
        .context("failed to stage the private Vibe export directory")?;
    export.verify_path_identity()?;
    let mut shell_directories = Vec::new();
    for name in ["vibe-shell-home", "vibe-shell-tmp"] {
        let directory = staging_root
            .create_child(OsStr::new(name))
            .with_context(|| format!("failed to stage the private Vibe {name} directory"))?;
        shell_directories.push(directory);
    }
    for name in ["vibe-xdg-config", "vibe-xdg-cache", "vibe-xdg-data"] {
        let directory = home
            .create_child(OsStr::new(name))
            .with_context(|| format!("failed to stage the private Vibe {name} directory"))?;
        shell_directories.push(directory);
    }
    let staging = VibeStaging {
        evidence: VibeLaunchEvidence {
            model: model.to_string(),
            config_sha256: sha256_hex(document.as_bytes()),
            export_dir: export.path().to_path_buf(),
            program: spec.program.clone(),
            cwd: spec.cwd.clone(),
            prompt: spec.prompt.clone(),
            output_last_message: spec.output_last_message.clone(),
            reasoning_effort: spec.reasoning_effort.clone(),
        },
        home,
        config,
        #[cfg(target_os = "linux")]
        journal_shell: None,
        #[cfg(target_os = "linux")]
        masked_project_config: Vec::new(),
        export,
        shell_directories,
        oidc_staged: false,
        oidc_redaction_tokens: OidcRedactionTokens::default(),
    };
    #[cfg(unix)]
    let mut staging = staging;
    #[cfg(unix)]
    if !host_relayed {
        if let Some(session) = match load_oidc_session() {
            Ok(session) => session,
            Err(error) => {
                let _ = staging.cleanup();
                return Err(error);
            }
        } {
            if let Err(error) = write_staged_oidc_session(&staging.home, &session) {
                let _ = staging.cleanup();
                return Err(error);
            }
            staging.oidc_staged = true;
            staging.oidc_redaction_tokens = session.redaction_tokens;
        }
    }
    Ok(staging)
}

/// Executable control leaf retained by descriptor and digest for the attempt.
#[cfg(target_os = "linux")]
pub(super) struct JournalShell {
    pub(super) path: PathBuf,
    file: fs::File,
    digest: String,
}

#[cfg(target_os = "linux")]
impl JournalShell {
    fn verify(&self) -> Result<()> {
        use std::os::unix::fs::{FileExt, MetadataExt};
        let held = self.file.metadata()?;
        let path = fs::symlink_metadata(&self.path)?;
        let mut bytes = vec![0; usize::try_from(held.len())?];
        self.file.read_exact_at(&mut bytes, 0)?;
        if !path.is_file()
            || held.dev() != path.dev()
            || held.ino() != path.ino()
            || path.mode() & 0o7777 != 0o700
            || path.nlink() != 1
            || sha256_hex(&bytes) != self.digest
        {
            bail!("Vibe journal shell identity or bytes changed");
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Vibe also invokes this shell with -lc to snapshot its environment. Refuse
/// that setup silently, without executing or journaling the environment dump.
#[cfg(target_os = "linux")]
fn journal_shell_document(binding: &BoundWorkerJournalAppend, cwd: &Path) -> Result<String> {
    if !Path::new("/bin/bash").is_file() {
        bail!("Vibe journal shell requires the absolute system /bin/bash");
    }
    let mut argv = binding.command_prefix()?;
    argv.extend([
        "--cwd".into(),
        cwd.to_str()
            .context("Vibe journal cwd requires UTF-8")?
            .into(),
        "--auto-timestamps".into(),
        "--".into(),
        "/bin/bash".into(),
        "-c".into(),
    ]);
    let command = argv
        .iter()
        .map(|value| shell_quote(value))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!(
        "#!/bin/bash\nif [ \"$#\" -ne 2 ] || [ \"$1\" != '-c' ]; then\n  exit 64\nfi\nexec {command} \"$2\"\n"
    ))
}

/// Find project configuration that could override the held shell and other fixed
/// settings of a `--trust` launch, and return the directories to mask.
///
/// Vibe 3.1.0's default_orchestrator.py puts project TOML above user TOML.
/// Match layers/project.py::project_config_candidates: cwd and each ancestor,
/// stopping BEFORE VIBE_HOME's parent. VIBE_HOME is private staging, normally not
/// an ancestor of cwd, so that walk reaches the filesystem root and with it
/// configuration that is not the project's at all, such as the operator's own
/// `~/.vibe/config.toml`. Refusing the launch for that would refuse every worktree
/// below the operator's home, so an ancestor's `.vibe` directory is masked instead.
///
/// Inside cwd nothing can be masked without altering the assigned worktree, so
/// configuration there is refused. Independently, agents/registry.py discovers
/// builtin profile overrides via HarnessFilesManager.project_agents_dirs and
/// paths/_local_config_files.py. Native argv has no --add-dir: that discovery checks
/// only cwd/.vibe/agents, without requiring config.toml. No file is ever read.
#[cfg(target_os = "linux")]
fn screen_project_config(cwd: &Path, home: &Path) -> Result<Vec<PathBuf>> {
    fn present(path: &Path) -> Result<Option<fs::Metadata>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Ok(Some(metadata)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context(format!(
                "cannot exclude Vibe project configuration at {}",
                path.display()
            )),
        }
    }

    let stop = home.parent().context("Vibe home requires a parent")?;
    let cwd = fs::canonicalize(cwd)?;
    let mut masks = Vec::new();
    for directory in cwd.ancestors().take_while(|directory| *directory != stop) {
        let root = directory.join(".vibe");
        let config = root.join("config.toml");
        // Links and non-files count as well: they are never interpreted here.
        if present(&config)?.is_none() {
            continue;
        }
        // A link would leave its target readable through another path.
        let maskable = directory != cwd
            && !cwd.starts_with(&root)
            && present(&root)?.is_some_and(|metadata| metadata.is_dir());
        if !maskable {
            bail!(
                "automatic Vibe journal refuses project configuration at {}: \
                 trusted project TOML can override the managed shell and fixed settings",
                config.display()
            );
        }
        masks.push(root);
    }
    let agents = cwd.join(".vibe/agents");
    if present(&agents)?.is_some() {
        bail!(
            "automatic Vibe journal refuses project configuration at {}: \
             project agent profiles can override the managed shell",
            agents.display()
        );
    }
    Ok(masks)
}

/// Make every ancestor project configuration inaccessible to the child, for
/// writable and read-only launches alike. Must precede [`prepare_journal_shell`].
/// Starts no process and changes nothing on refusal.
#[cfg(target_os = "linux")]
pub(super) fn mask_ancestor_project_config(
    staging: &mut VibeStaging,
    profile: &mut Option<SideEffectConfinementProfile>,
) -> Result<()> {
    let masks = screen_project_config(&staging.evidence.cwd, staging.home.path())?;
    let Some(SideEffectConfinementProfile::ExternalCodex(mounted)) = profile else {
        bail!("Vibe project configuration masking requires the existing ExternalCodex profile");
    };
    for mask in &masks {
        *mounted = mounted.clone().with_hidden_root(mask);
    }
    staging.masked_project_config = masks;
    Ok(())
}

/// Refuse project configuration that is neither absent nor masked, including any
/// that appeared after masking.
#[cfg(target_os = "linux")]
fn require_project_config_masked(staging: &VibeStaging) -> Result<()> {
    for root in screen_project_config(&staging.evidence.cwd, staging.home.path())? {
        if !staging.masked_project_config.contains(&root) {
            bail!(
                "Vibe project configuration at {} is not masked: \
                 trusted project TOML can override the managed shell and fixed settings",
                root.join("config.toml").display()
            );
        }
    }
    Ok(())
}

/// Runs after native argv authentication and effective prompt staging, before
/// process construction. The existing binding alone supplies helper custody.
#[cfg(target_os = "linux")]
pub(super) fn prepare_journal_shell(
    staging: &mut VibeStaging,
    spec: &ExternalAgentCommand,
    binding: Option<&BoundWorkerJournalAppend>,
    argv: &mut Vec<OsString>,
    profile: &mut Option<SideEffectConfinementProfile>,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if spec.invocation != ExternalAgentInvocation::Vibe
        || spec.workspace_access != WorkspaceAccess::ReadWrite
        || spec.writable_launch_target != WritableLaunchTarget::ManagedChildWorktree
        || spec
            .agent_lifecycle
            .as_ref()
            .is_none_or(|id| id.role != "worker")
    {
        return Ok(());
    }
    let binding = binding.context("Vibe writable Worker requires a bound execution journal")?;
    binding.revalidate()?;
    let cwd = fs::canonicalize(&spec.cwd)?;
    if cwd != spec.cwd || staging.evidence.cwd != cwd {
        bail!("Vibe journal shell requires the exact canonical assigned worktree");
    }
    require_project_config_masked(staging)?;
    if staging.journal_shell.is_some() {
        bail!("Vibe journal shell is already staged");
    }
    if *argv != runtime_adapter_argv(spec)? {
        bail!("Vibe journal shell requires the exact native argv");
    }
    let Some(SideEffectConfinementProfile::ExternalCodex(mounted)) = profile else {
        bail!("Vibe journal shell requires the existing ExternalCodex profile");
    };
    staging.home.verify_path_identity()?;
    let path = staging.home.path().join("journal-shell");
    let document = journal_shell_document(binding, &cwd)?;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)?;
    file.write_all(document.as_bytes())?;
    file.sync_all()?;
    file.set_permissions(fs::Permissions::from_mode(0o700))?;
    drop(file);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    let shell = JournalShell {
        path,
        file,
        digest: sha256_hex(document.as_bytes()),
    };
    shell.verify()?;
    staging.journal_shell = Some(shell);
    let shell = staging.journal_shell.as_ref().unwrap();
    let document = crate::runtime_adapter::vibe::journaled_config_document(
        &staging.evidence.model,
        &shell.path,
    )?;
    staging
        .config
        .write_bytes_atomic(document.as_bytes(), MAX_PROMPT_BYTES)?;
    staging.evidence.config_sha256 = sha256_hex(document.as_bytes());
    *mounted = mounted
        .clone()
        .with_visible_read_only_file(&binding.helper_path)
        .with_visible_read_only_file(staging.config.path())
        .with_visible_read_only_file(&shell.path);
    crate::runtime_adapter::vibe::journaled_worker_arguments(argv);
    // One explicit initial observation per attempt, through the existing core.
    // This records retained edits against HEAD without executing or reapplying
    // them. Never repeat this before individual commands: later unobserved
    // mutations must still fail the core's baseline continuity check.
    binding.revalidate()?;
    crate::supervise::run_worker_execution_journal_command_with_clock(
        &binding.journal.path,
        &crate::safe_state::FileIdentity {
            device: binding.journal.identity.device,
            file: binding.journal.identity.inode,
        },
        &crate::supervise::WorkerExecutionJournalEntry {
            command: vec!["true".into()],
            cwd,
            start_timestamp: String::new(),
            end_timestamp: String::new(),
            changed_paths: Vec::new(),
            observation: None,
        },
        true,
        true,
    )
    .context("Vibe initial journal observation failed before launch")?;
    binding.revalidate()?;
    Ok(())
}

/// Recheck held controls immediately before target release for BOTH writable
/// and read-only Vibe launches (blocking unmasked project `.vibe/config.toml` /
/// `.vibe/agents` overrides and verifying staged config integrity).
#[cfg(target_os = "linux")]
pub(super) fn verify_journal_shell(staging: &VibeStaging) -> Result<()> {
    staging.home.verify_path_identity()?;
    require_project_config_masked(staging)?;
    if let Some(shell) = &staging.journal_shell {
        shell.verify()?;
    }
    let document = staging.config.read_bounded(MAX_PROMPT_BYTES)?;
    if sha256_hex(&document) != staging.evidence.config_sha256 {
        bail!("Vibe staged config bytes changed before release");
    }
    Ok(())
}

/// Selection and staging both refresh stale OIDC credentials in the parent.
#[cfg(target_os = "linux")]
pub(crate) fn has_usable_credential() -> bool {
    if let Some(relay) = crate::macos_vm_cam::active_relay_for("vibe-cli") {
        return relay.verify_ready().is_ok();
    }
    if load_credential().ok().flatten().is_some() {
        return true;
    }
    load_oidc_session().ok().flatten().is_some()
}

/// Applies the private Vibe environment to the sanitized child environment map.
/// On Linux with an active Lima host relay for `vibe-cli`, verifies relay
/// readiness fail-closed and authenticates via the ephemeral host relay token
/// (`MISTRAL_API_KEY`) with an empty isolated `VIBE_HOME` (zero guest credentials).
/// Otherwise, when `MARS_VIBE_CREDENTIAL_FILE` is configured, the API key travels
/// only as `MISTRAL_API_KEY`; or a staged owner-only OAuth/OIDC session in
/// `VIBE_HOME` authenticates the child. When none is present, launch fails closed.
pub(super) fn apply_environment(
    staging: &VibeStaging,
    environment: &mut BTreeMap<String, String>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    if crate::macos_vm_cam::active_relay_for("vibe-cli").is_some() {
        apply_base_environment(staging, environment)?;
        if !crate::runtime_adapter::vibe::apply_host_relay_environment(environment)? {
            bail!("Lima host Vibe relay disappeared before environment staging");
        }
        return Ok(());
    }
    // A staged OIDC session (always the managed home when one is assigned)
    // is authoritative: the operator credential file is never consulted.
    let credential = if staging.oidc_staged {
        None
    } else {
        load_credential()?
    };
    apply_environment_with_optional_credential(staging, environment, credential.as_deref())
}

/// Pure host-relay token variant for testing host-relayed Vibe environment staging
/// without ambient credentials or live Lima host sockets.
#[cfg(test)]
pub(super) fn apply_environment_with_host_relay_token(
    staging: &VibeStaging,
    environment: &mut BTreeMap<String, String>,
    token: &str,
) -> Result<()> {
    apply_base_environment(staging, environment)?;
    crate::runtime_adapter::vibe::apply_host_relay_token_environment(environment, token);
    Ok(())
}

/// Pure credential-selection variant of [`apply_environment`] so tests never
/// read ambient `MARS_VIBE_CREDENTIAL_FILE`.
pub(super) fn apply_environment_with_optional_credential(
    staging: &VibeStaging,
    environment: &mut BTreeMap<String, String>,
    credential: Option<&str>,
) -> Result<()> {
    if let Some(credential) = credential {
        return apply_environment_with_credential(staging, environment, credential);
    }
    if staging.oidc_staged {
        environment.remove(CREDENTIAL_ENV);
        return apply_base_environment(staging, environment);
    }
    bail!(
        "{CREDENTIAL_FILE_ENV} or an authenticated Vibe OIDC session (~/.vibe/{OIDC_TOKENS_FILE}) is required for the Vibe launch"
    );
}

/// Pure credential-injected variant of [`apply_environment`]. Tests use a
/// synthetic key and never read ambient credential paths.
pub(super) fn apply_environment_with_credential(
    staging: &VibeStaging,
    environment: &mut BTreeMap<String, String>,
    credential: &str,
) -> Result<()> {
    apply_base_environment(staging, environment)?;
    environment.insert(CREDENTIAL_ENV.to_string(), credential.to_string());
    // API-key mode only: in Vibe 3.2.4 this also disables the file-backed OIDC
    // token store, so OIDC launches must not set it.
    environment.insert("VIBE_TEST_DISABLE_KEYRING".to_string(), "1".to_string());
    Ok(())
}

fn apply_base_environment(
    staging: &VibeStaging,
    environment: &mut BTreeMap<String, String>,
) -> Result<()> {
    let home = staging
        .home
        .path()
        .to_str()
        .context("private Vibe home is not valid UTF-8")?;
    let shell_home = staging.shell_directories[0]
        .path()
        .to_str()
        .context("private Vibe shell home is not valid UTF-8")?;
    let shell_tmp = staging.shell_directories[1]
        .path()
        .to_str()
        .context("private Vibe shell tmp is not valid UTF-8")?;
    let xdg_config = staging.shell_directories[2]
        .path()
        .to_str()
        .context("private Vibe XDG config is not valid UTF-8")?;
    let xdg_cache = staging.shell_directories[3]
        .path()
        .to_str()
        .context("private Vibe XDG cache is not valid UTF-8")?;
    let xdg_data = staging.shell_directories[4]
        .path()
        .to_str()
        .context("private Vibe XDG data is not valid UTF-8")?;
    environment.insert("VIBE_HOME".to_string(), home.to_string());
    environment.insert("HOME".to_string(), shell_home.to_string());
    environment.insert("TMPDIR".to_string(), shell_tmp.to_string());
    environment.insert("XDG_CONFIG_HOME".to_string(), xdg_config.to_string());
    environment.insert("XDG_CACHE_HOME".to_string(), xdg_cache.to_string());
    environment.insert("XDG_DATA_HOME".to_string(), xdg_data.to_string());
    for (key, value) in privacy_environment(&staging.evidence.model) {
        environment.insert(key, value);
    }
    Ok(())
}

/// Seals the private runtime home: the shared runner must not overwrite the
/// explicitly projected HOME/XDG/TMPDIR control directories.
pub(super) fn seal_private_runtime_home(
    spec: &mut crate::process_runner::ProcessSpec,
) -> Result<()> {
    let EnvironmentMode::ClearAndSet(environment) = &spec.environment else {
        bail!("private Vibe directories require a sanitized environment");
    };
    for key in ["VIBE_HOME", "HOME", "TMPDIR", "XDG_CONFIG_HOME"] {
        if !environment.contains_key(key) {
            bail!("private Vibe environment is missing {key}");
        }
    }
    spec.private_runtime_home = false;
    Ok(())
}

/// Captures usage from the held export directory after verified process quiescence.
///
/// The leaf is captured once and its identity verified while reading: a missing,
/// replaced, oversized, or malformed export means usage is unavailable.
pub(super) fn capture_usage_with_outcome(
    export: &SecureOutputRoot,
) -> Result<(VibeUsageCapture, Option<String>)> {
    export.verify_path_identity()?;
    let leaf = export
        .open_existing_leaf(OsStr::new(EXPORT_LEAF_NAME))
        .context("Vibe export.json is missing from the held export directory")?;
    let bytes = leaf
        .read_bounded(VIBE_EXPORT_LIMIT_BYTES)
        .context("Vibe export.json could not be read from the held leaf")?;
    let usage = crate::runtime_adapter::vibe::parse_usage(&bytes)?;
    let outcome = crate::runtime_adapter::vibe::parse_outcome(&bytes);
    Ok((VibeUsageCapture::from_parsed(usage), outcome))
}

/// Captures usage alone; see [`capture_usage_with_outcome`].
#[cfg(test)]
#[cfg(unix)]
pub(super) fn capture_usage(export: &SecureOutputRoot) -> Result<VibeUsageCapture> {
    capture_usage_with_outcome(export).map(|(usage, _)| usage)
}

/// Extracts the final assistant text from the captured NDJSON stdout stream.
pub(super) fn capture_report_text(stdout: &[u8]) -> Result<Vec<u8>> {
    let text = crate::runtime_adapter::vibe::final_assistant_text(stdout)?;
    Ok(text.into_bytes())
}

#[cfg(all(test, unix))]
mod managed_account_home_tests {
    use super::*;

    #[test]
    fn assigned_managed_home_is_absolute_thread_scoped_and_restored() -> Result<()> {
        let outer = tempfile::tempdir()?;
        let inner = tempfile::tempdir()?;
        assert!(assign_managed_account_home(Path::new("relative/home")).is_err());
        assert!(assigned_account_home().is_none());

        let outer_guard = assign_managed_account_home(outer.path())?;
        {
            let _inner_guard = assign_managed_account_home(inner.path())?;
            assert_eq!(assigned_account_home().as_deref(), Some(inner.path()));
            // A sibling thread (another assignment) never sees this account.
            std::thread::spawn(|| assert!(assigned_account_home().is_none()))
                .join()
                .map_err(|_| anyhow::anyhow!("sibling thread panicked"))?;
        }
        assert_eq!(assigned_account_home().as_deref(), Some(outer.path()));
        drop(outer_guard);
        assert!(assigned_account_home().is_none());
        Ok(())
    }

    #[test]
    fn assigned_managed_home_replaces_the_ambient_oidc_source() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir()?;
        // An empty managed home has no session; it never falls back to ambient.
        {
            let _assigned = assign_managed_account_home(home.path())?;
            assert!(load_oidc_session()?.is_none());
        }
        // An invalid managed session is consulted (and refused), proving the
        // assigned home is the source rather than the ambient one.
        let tokens = home.path().join(OIDC_TOKENS_FILE);
        std::fs::write(&tokens, b"{ not json")?;
        std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600))?;
        let _assigned = assign_managed_account_home(home.path())?;
        assert!(load_oidc_session().is_err());
        Ok(())
    }

    #[test]
    fn host_relayed_vibe_staging_uses_ephemeral_token_and_empty_vibe_home() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let staging_dir = temp.path().join("staging");
        fs::create_dir(&staging_dir)?;
        fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700))?;
        let mut root = SecureOutputRoot::open_private(&staging_dir)?;
        let staged_output = staging_dir.join("last-message.raw");
        let mut spec = ExternalAgentCommand::codex(
            "/usr/local/bin/vibe",
            temp.path(),
            temp.path().join("prompt.md"),
            temp.path().join("events.jsonl"),
            &staged_output,
            Duration::from_secs(10),
        );
        spec.model = Some("devstral-2".to_string());

        let staging = stage(&spec, &mut root, &staged_output)?;
        assert!(!staging.oidc_staged);
        assert!(!staging.home.path().join(OIDC_TOKENS_FILE).exists());
        assert!(!staging.home.path().join(AUTH_MECHANISM_FILE).exists());
        assert!(staging.home.path().join("config.toml").is_file());

        let mut env = BTreeMap::from([(
            "VIBE_TOKEN_STORE".to_string(),
            "/tmp/ambient-token-store".to_string(),
        )]);
        apply_environment_with_host_relay_token(&staging, &mut env, "ephemeral-host-relay-token")?;
        assert_eq!(
            env.get(CREDENTIAL_ENV).map(String::as_str),
            Some("ephemeral-host-relay-token")
        );
        assert_eq!(
            env.get("VIBE_TEST_DISABLE_KEYRING").map(String::as_str),
            Some("1")
        );
        assert!(!env.contains_key("VIBE_TOKEN_STORE"));
        assert_eq!(
            env.get("VIBE_HOME").map(String::as_str),
            staging.home.path().to_str()
        );
        assert_eq!(
            env.get("VIBE_ACTIVE_MODEL").map(String::as_str),
            Some("devstral-2")
        );
        staging.cleanup()?;
        Ok(())
    }
}
