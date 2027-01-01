//! One catalog-only vendor command for managed account setup.
//!
//! The vendor is the only writer of `models_cache.json`. The command is an
//! allowlisted argv, with a cleared environment, null stdin, discarded
//! output, and a bounded timeout. Vendor bytes are never returned.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::account_authority::{
    model_has_selectable_efforts, CategoryObservation, ModelsObservation, ObservationOutcome,
};

pub(crate) const CATALOG_REFRESH_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const MODEL_CATALOG_CACHE_FILE: &str = "model_catalog_cache.json";
pub(crate) const MAX_MODEL_CATALOG_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_MODEL_CATALOG_MODELS: usize = 512;
pub(crate) const MODEL_CATALOG_MAX_AGE: time::Duration = time::Duration::days(7);
pub(crate) const MODEL_CATALOG_MAX_FUTURE_SKEW: time::Duration = time::Duration::minutes(5);
const DEFAULT_CATALOG_EFFORTS: &[&str] = &["low", "medium", "high"];
const DEFAULT_CATALOG_EFFORT: &str = "high";

/// Returns `true` only when live network auto-fetch of a provider's model
/// catalog is permitted: never under `cfg!(test)`, never when an isolated
/// `home` is injected, and only when `data_dir` is unset or equals the real
/// system application data directory (`paths::project_dirs()`).
pub(crate) fn allows_live_model_catalog_fetch(
    home: Option<&Path>,
    data_dir: Option<&Path>,
) -> bool {
    if cfg!(test) || home.is_some() {
        return false;
    }
    match data_dir {
        None => true,
        Some(dir) => crate::paths::project_dirs().is_some_and(|dirs| dir == dirs.data_dir()),
    }
}

pub(crate) fn validate_catalog_model_slug(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || !trimmed.as_bytes()[0].is_ascii_alphanumeric()
        || !trimmed.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'/' | b':')
        })
    {
        return None;
    }
    Some(trimmed)
}

fn is_known_catalog_effort(value: &str) -> bool {
    matches!(
        value,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
    )
}

/// Bounded `O_NOFOLLOW` read of an owner-only (`0600`) regular
/// `model_catalog_cache.json` file. Returns `Ok(None)` when absent.
pub(crate) fn read_bounded_model_catalog_cache(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read as _;

    let link_meta = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if link_meta.nlink() != 1
            || link_meta.uid() != unsafe { libc::geteuid() }
            || link_meta.permissions().mode() & 0o077 != 0
        {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    if usize::try_from(link_meta.len()).map_or(true, |len| len > MAX_MODEL_CATALOG_BYTES) {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fd_meta.nlink() != 1
            || fd_meta.dev() != link_meta.dev()
            || fd_meta.ino() != link_meta.ino()
            || fd_meta.uid() != unsafe { libc::geteuid() }
            || fd_meta.permissions().mode() & 0o077 != 0
        {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_MODEL_CATALOG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MODEL_CATALOG_BYTES {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(Some(bytes))
}

/// Parse a managed `model_catalog_cache.json` payload against `now` (7-day max
/// age, 5-minute max future skew). Missing `fetched_at` yields `stale: true`.
pub(crate) fn parse_model_catalog_cache_at(
    bytes: &[u8],
    now: time::OffsetDateTime,
) -> Option<ModelsObservation> {
    use crate::account_authority::{
        validate_observed_models, ModelAccessOutcome, ModelCatalogProvenance,
        ModelCatalogSourceKind, ObservedModel,
    };
    use std::collections::HashSet;
    use time::format_description::well_known::Rfc3339;

    if bytes.is_empty() || bytes.len() > MAX_MODEL_CATALOG_BYTES {
        return None;
    }
    let root: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let obj = root.as_object()?;
    let fetched_at = match obj.get("fetched_at") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(ts)) => {
            time::OffsetDateTime::parse(ts, &Rfc3339).ok()?;
            Some(ts.clone())
        }
        Some(_) => return None,
    };
    let stale = match fetched_at.as_deref() {
        Some(ts) => {
            let dt = time::OffsetDateTime::parse(ts, &Rfc3339).ok()?;
            dt - now > MODEL_CATALOG_MAX_FUTURE_SKEW || now - dt > MODEL_CATALOG_MAX_AGE
        }
        None => true,
    };
    let raw_models = obj.get("models")?.as_array()?;
    if raw_models.is_empty() || raw_models.len() > MAX_MODEL_CATALOG_MODELS {
        return None;
    }
    let mut seen = HashSet::new();
    let mut models = Vec::with_capacity(raw_models.len());
    for entry in raw_models {
        let (raw_id, supported_efforts, default_effort) = match entry {
            serde_json::Value::String(id) => (
                id.as_str(),
                DEFAULT_CATALOG_EFFORTS
                    .iter()
                    .map(|e| (*e).to_string())
                    .collect::<Vec<_>>(),
                Some(DEFAULT_CATALOG_EFFORT.to_string()),
            ),
            serde_json::Value::Object(map) => {
                let id = map.get("id")?.as_str()?;
                let mut efforts = Vec::new();
                if let Some(arr) = map.get("supported_efforts").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            let norm = s.trim().to_ascii_lowercase();
                            if is_known_catalog_effort(&norm) && !efforts.contains(&norm) {
                                efforts.push(norm);
                            }
                        }
                    }
                }
                if efforts.is_empty() {
                    efforts = DEFAULT_CATALOG_EFFORTS
                        .iter()
                        .map(|e| (*e).to_string())
                        .collect();
                }
                let default_effort = map
                    .get("default_effort")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|e| efforts.iter().any(|candidate| candidate == e))
                    .or_else(|| {
                        efforts
                            .iter()
                            .find(|e| e.as_str() == DEFAULT_CATALOG_EFFORT)
                            .cloned()
                            .or_else(|| efforts.first().cloned())
                    });
                (id, efforts, default_effort)
            }
            _ => return None,
        };
        let valid_id = validate_catalog_model_slug(raw_id)?.to_string();
        if !seen.insert(valid_id.clone()) {
            return None;
        }
        models.push(ObservedModel {
            model_id: valid_id,
            supported_efforts: Some(supported_efforts),
            default_effort,
            access: ModelAccessOutcome::UnknownAccess,
        });
    }
    models.sort_by(|left, right| left.model_id.cmp(&right.model_id));
    let observed = ModelsObservation {
        models,
        provenance: Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::ManagedHomeCache,
            fetched_at,
            client_version: None,
            stale,
            principal_binding: None,
            access_basis: None,
        }),
    };
    validate_observed_models(&observed).ok()?;
    Some(observed)
}

/// Parse an OpenAI-compatible `GET .../models` response (`{ "data": [{ "id": "..." }] }`)
/// into a validated, fresh [`ModelsObservation`].
pub(crate) fn parse_openai_models_response_at(
    bytes: &[u8],
    now: time::OffsetDateTime,
) -> Option<ModelsObservation> {
    if bytes.is_empty() || bytes.len() > MAX_MODEL_CATALOG_BYTES {
        return None;
    }
    let root: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    parse_model_entries(root.get("data")?.as_array()?, now, false)
}

pub(crate) fn parse_model_entries(
    data: &[serde_json::Value],
    now: time::OffsetDateTime,
    allow_name: bool,
) -> Option<ModelsObservation> {
    use crate::account_authority::{
        validate_observed_models, ModelAccessOutcome, ModelCatalogProvenance,
        ModelCatalogSourceKind, ObservedModel,
    };
    use std::collections::HashSet;
    use time::format_description::well_known::Rfc3339;
    if data.is_empty() {
        return None;
    }
    let mut seen = HashSet::new();
    let mut models = Vec::with_capacity(data.len().min(MAX_MODEL_CATALOG_MODELS));
    for item in data {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(raw_id) = obj
            .get("id")
            .or_else(|| if allow_name { obj.get("name") } else { None })
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let Some(valid_id) = validate_catalog_model_slug(raw_id) else {
            continue;
        };
        let id = valid_id.to_string();
        if !seen.insert(id.clone()) {
            continue;
        }
        models.push(ObservedModel {
            model_id: id,
            supported_efforts: Some(
                DEFAULT_CATALOG_EFFORTS
                    .iter()
                    .map(|e| (*e).to_string())
                    .collect(),
            ),
            default_effort: Some(DEFAULT_CATALOG_EFFORT.to_string()),
            access: ModelAccessOutcome::UnknownAccess,
        });
        if models.len() >= MAX_MODEL_CATALOG_MODELS {
            break;
        }
    }
    if models.is_empty() {
        return None;
    }
    models.sort_by(|left, right| left.model_id.cmp(&right.model_id));
    let fetched_at = now.format(&Rfc3339).ok()?;
    let observed = ModelsObservation {
        models,
        provenance: Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::ManagedHomeCache,
            fetched_at: Some(fetched_at),
            client_version: None,
            stale: false,
            principal_binding: None,
            access_basis: None,
        }),
    };
    validate_observed_models(&observed).ok()?;
    Some(observed)
}

/// Atomically persist `observed` as a `0600` `model_catalog_cache.json` inside `home`.
pub(crate) fn write_model_catalog_cache_atomic(
    home: &Path,
    provider_id: &str,
    observed: &ModelsObservation,
) -> crate::error::Result<()> {
    let path = home.join(MODEL_CATALOG_CACHE_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(crate::error::Error::ConfigWrite {
                provider: provider_id.to_string(),
                reason: "model_catalog_cache.json is not a regular non-symlink file".to_string(),
            });
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(crate::error::Error::ConfigWrite {
                provider: provider_id.to_string(),
                reason: format!(
                    "model_catalog_cache.json cannot be inspected ({})",
                    error.kind()
                ),
            });
        }
    }
    let fetched_at = observed
        .provenance
        .as_ref()
        .and_then(|p| p.fetched_at.clone());
    let models: Vec<serde_json::Value> = observed
        .models
        .iter()
        .map(|model| {
            serde_json::json!({
                "id": model.model_id,
                "supported_efforts": model.supported_efforts,
                "default_effort": model.default_effort,
            })
        })
        .collect();
    let payload = serde_json::json!({
        "fetched_at": fetched_at,
        "models": models,
    });
    let bytes = serde_json::to_vec(&payload).map_err(|_| crate::error::Error::ConfigWrite {
        provider: provider_id.to_string(),
        reason: "model_catalog_cache.json serialization failed".to_string(),
    })?;
    if bytes.len() > MAX_MODEL_CATALOG_BYTES {
        return Err(crate::error::Error::ConfigWrite {
            provider: provider_id.to_string(),
            reason: "model_catalog_cache.json exceeds size limit".to_string(),
        });
    }
    crate::fsx::write_atomic(&path, &bytes)
}

/// Bounded HTTPS (or loopback HTTP) `GET` for OpenAI-compatible `/models` endpoints.
pub(crate) fn http_openai_models_probe(
    url: &str,
    bearer_token: &str,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
) -> std::result::Result<Vec<u8>, String> {
    bounded_bearer_get(url, bearer_token, extra_headers, timeout).map(|(_, body)| body)
}

/// Retain response headers for providers that return identity outside the body.
pub(crate) fn bounded_bearer_get(
    url: &str,
    bearer_token: &str,
    extra_headers: &[(&str, &str)],
    timeout: Duration,
) -> std::result::Result<(reqwest::header::HeaderMap, Vec<u8>), String> {
    use zeroize::Zeroizing;

    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid models URL".to_string())?;
    let is_loopback = crate::relay::endpoint_host_is_loopback(&parsed);
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
        return Err("models URL must use HTTPS".to_string());
    }
    let url = url.to_string();
    let auth_header = Zeroizing::new(format!("Bearer {bearer_token}"));
    let owned_headers: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("provider-models-probe".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "could not start models-probe runtime".to_string())
                .and_then(|runtime| {
                    runtime.block_on(async move {
                        tokio::time::timeout(timeout, async move {
                            let mut auth_val = reqwest::header::HeaderValue::from_str(&auth_header)
                                .map_err(|_| "invalid authorization header".to_string())?;
                            auth_val.set_sensitive(true);
                            let mut builder = reqwest::Client::builder()
                                .redirect(reqwest::redirect::Policy::none())
                                .retry(reqwest::retry::never());
                            if is_loopback {
                                builder = builder.no_proxy();
                            }
                            let client = builder
                                .build()
                                .map_err(|_| "could not build HTTPS client".to_string())?;
                            let mut req = client
                                .get(&url)
                                .header(reqwest::header::AUTHORIZATION, auth_val)
                                .header(reqwest::header::ACCEPT, "application/json");
                            for (name, value) in &owned_headers {
                                req = req.header(name.as_str(), value.as_str());
                            }
                            let mut response = req
                                .send()
                                .await
                                .map_err(|_| "models catalog request failed".to_string())?;
                            if response.status() != reqwest::StatusCode::OK {
                                return Err(format!(
                                    "models catalog request returned HTTP {}",
                                    response.status().as_u16()
                                ));
                            }
                            let mut body = Vec::new();
                            while let Some(chunk) = response.chunk().await.map_err(|_| {
                                "models catalog response could not be read".to_string()
                            })? {
                                if body.len().saturating_add(chunk.len()) > MAX_MODEL_CATALOG_BYTES
                                {
                                    return Err(
                                        "models catalog response exceeded size limit".to_string()
                                    );
                                }
                                body.extend_from_slice(&chunk);
                            }
                            Ok((response.headers().clone(), body))
                        })
                        .await
                        .map_err(|_| "models catalog request timed out".to_string())?
                    })
                });
            let _ = sender.send(result);
        })
        .map_err(|_| "could not start models probe".to_string())?;
    receiver
        .recv_timeout(timeout + Duration::from_millis(500))
        .map_err(|_| "models catalog request timed out".to_string())?
}

const TRUSTED_PATH: &str = "/run/current-system/sw/bin:/usr/bin:/bin";
#[cfg(not(all(test, unix)))]
const TRUSTED_VENDOR_DIRS: &[&str] = &["/run/current-system/sw/bin", "/usr/bin", "/bin"];

pub(crate) struct VendorCatalogCommand {
    pub program_name: &'static str,
    pub args: &'static [&'static str],
    pub home_env: &'static str,
}

#[cfg(unix)]
pub(crate) const CODEX_CATALOG_COMMAND: VendorCatalogCommand = VendorCatalogCommand {
    program_name: "codex",
    args: &["debug", "models"],
    home_env: "CODEX_HOME",
};

pub(crate) fn grok_catalog_command() -> VendorCatalogCommand {
    VendorCatalogCommand {
        program_name: "grok",
        args: &["--no-auto-update", "models"],
        home_env: "GROK_HOME",
    }
}

pub(crate) fn shell_single_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\"'\"'"))
}

pub(crate) fn remediation_command(tool: &str, data_dir: &Path, account_id: &str) -> String {
    match data_dir.to_str() {
        Some(path) => format!(
            "{tool} --data-dir {} refresh-models {account_id}",
            shell_single_quote(path)
        ),
        None => format!("{tool} refresh-models {account_id}"),
    }
}

/// Human summary plus one JSON object. `preamble` is empty or already ends
/// with a newline. Vendor output is not included.
pub(crate) fn format_model_refresh_report(
    preamble: &str,
    event: &str,
    account_id: &str,
    model_count: Option<usize>,
    remediation: &str,
) -> String {
    let (summary, value) = match model_count {
        Some(count) => {
            let summary = if count == 1 {
                "Observed 1 model.".to_string()
            } else {
                format!("Observed {count} models.")
            };
            (
                summary,
                serde_json::json!({
                    "event": event,
                    "accountId": account_id,
                    "modelObservation": "observed",
                    "modelCount": count,
                }),
            )
        }
        None => (
            format!("Warning: model metadata is still unobserved. Remediation: {remediation}"),
            serde_json::json!({
                "event": event,
                "accountId": account_id,
                "modelObservation": "unobserved",
                "modelCount": null,
                "remediation": remediation,
            }),
        ),
    };
    let json = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    format!("{preamble}{summary}\n{json}\n")
}

pub(crate) fn observed_model_count(
    observation: &CategoryObservation<ModelsObservation>,
) -> Option<usize> {
    if observation.outcome != ObservationOutcome::Observed {
        return None;
    }
    let usable = observation
        .content
        .as_ref()?
        .models
        .iter()
        .filter(|model| model_has_selectable_efforts(model))
        .count();
    (usable > 0).then_some(usable)
}

pub(crate) fn managed_models_cache_is_regular_file(home: &Path) -> bool {
    fs::symlink_metadata(home.join("models_cache.json"))
        .is_ok_and(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
}

/// `true` only when the allowlisted command exits 0. Failure, timeout, and a
/// missing binary are all `false`. Nothing is written on the vendor's behalf.
pub(crate) fn vendor_catalog_exited_zero(command: &VendorCatalogCommand, home: &Path) -> bool {
    vendor_catalog_exited_zero_within(command, home, CATALOG_REFRESH_TIMEOUT)
}

#[cfg(unix)]
pub(crate) fn vendor_catalog_exited_zero_trusted(
    command: &VendorCatalogCommand,
    home: &Path,
) -> bool {
    if !home.is_absolute() {
        return false;
    }
    #[cfg(test)]
    let program = resolve_vendor_program(command.program_name);
    #[cfg(not(test))]
    let program = if command.program_name == "codex" {
        resolve_codex_catalog_program()
    } else {
        None
    };
    let Some(program) = program else {
        return false;
    };
    run_vendor_catalog_program(&program, command, home, CATALOG_REFRESH_TIMEOUT)
}

fn vendor_catalog_exited_zero_within(
    command: &VendorCatalogCommand,
    home: &Path,
    timeout: Duration,
) -> bool {
    if timeout.is_zero() || !home.is_absolute() {
        return false;
    }
    let Some(program) = resolve_vendor_program(command.program_name) else {
        return false;
    };
    run_vendor_catalog_program(&program, command, home, timeout)
}

fn run_vendor_catalog_program(
    program: &Path,
    command: &VendorCatalogCommand,
    home: &Path,
    timeout: Duration,
) -> bool {
    let mut child = Command::new(program);
    child
        .args(command.args)
        .current_dir(home)
        .env_clear()
        .env("PATH", contained_path(program))
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env("TERM", "dumb")
        .env("HOME", home)
        .env(command.home_env, home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(bundle) = trusted_cert_bundle() {
        child
            .env("SSL_CERT_FILE", &bundle)
            .env("NIX_SSL_CERT_FILE", &bundle);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        child.process_group(0);
    }
    let Ok(child) = child.spawn() else {
        return false;
    };
    wait_for_exit(child, timeout)
}

fn contained_path(program: &Path) -> OsString {
    let mut entries = Vec::new();
    if let Some(parent) = program.parent() {
        if !parent.as_os_str().is_empty() {
            entries.push(parent.to_path_buf());
        }
    }
    entries.extend(TRUSTED_PATH.split(':').map(PathBuf::from));
    std::env::join_paths(entries).unwrap_or_else(|_| OsString::from(TRUSTED_PATH))
}

fn trusted_cert_bundle() -> Option<PathBuf> {
    for candidate in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        let path = Path::new(candidate);
        if path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    None
}

fn resolve_vendor_program(name: &str) -> Option<PathBuf> {
    #[cfg(all(test, unix))]
    {
        let _ = name;
        PROGRAM_OVERRIDE.with(|slot| {
            slot.borrow()
                .as_ref()
                .and_then(|path| validated_vendor_program(path))
        })
    }
    #[cfg(not(all(test, unix)))]
    {
        resolve_allowlisted_vendor_program(name)
    }
}

/// Absolute PATH entries precede the fixed system directories so an
/// owner-supplied test double is selected ahead of a host binary. Every
/// candidate still has to pass the ancestor and file trust check.
#[cfg(not(all(test, unix)))]
fn resolve_allowlisted_vendor_program(name: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            if directory.is_absolute() {
                candidates.push(directory.join(name));
            }
        }
    }
    for directory in TRUSTED_VENDOR_DIRS {
        candidates.push(Path::new(directory).join(name));
    }
    candidates
        .into_iter()
        .find_map(|candidate| validated_vendor_program(&candidate))
}

/// Match the orchestrator's fixed-path/pin policy. An ambient PATH entry must
/// never select a different client for a managed Codex catalog refresh.
#[cfg(all(unix, not(test)))]
fn resolve_codex_catalog_program() -> Option<PathBuf> {
    use std::io::Read;
    use std::os::unix::{fs::MetadataExt, fs::OpenOptionsExt};

    let pin = Path::new("/etc/mars/trusted-codex");
    let target = match fs::symlink_metadata(pin) {
        Ok(_) => {
            for path in pin.ancestors() {
                let metadata = fs::symlink_metadata(path).ok()?;
                if metadata.file_type().is_symlink()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o022 != 0
                    || (path != pin && !metadata.is_dir())
                {
                    return None;
                }
            }
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(pin)
                .ok()?;
            let metadata = file.metadata().ok()?;
            if !metadata.is_file()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
                || metadata.len() > 4096
            {
                return None;
            }
            let mut text = String::new();
            file.take(4097).read_to_string(&mut text).ok()?;
            if text.len() > 4096 {
                return None;
            }
            let text = text.strip_suffix('\n').unwrap_or(&text);
            if text.is_empty() || text.trim() != text || text.chars().any(char::is_control) {
                return None;
            }
            let target = PathBuf::from(text);
            if !target.is_absolute() {
                return None;
            }
            target
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => TRUSTED_VENDOR_DIRS
            .iter()
            .map(|directory| Path::new(directory).join("codex"))
            .find(|candidate| candidate.exists())?,
        Err(_) => return None,
    };
    let resolved = validated_vendor_program(&target)?;
    for path in resolved.ancestors() {
        if fs::symlink_metadata(path).ok()?.uid() != 0 {
            return None;
        }
    }
    Some(resolved)
}

fn validated_vendor_program(path: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        resolve_trusted_executable(path)
    }
    #[cfg(not(unix))]
    {
        let listed = fs::symlink_metadata(path).ok()?;
        if listed.file_type().is_symlink() || !listed.is_file() {
            return None;
        }
        let canonical = fs::canonicalize(path).ok()?;
        let metadata = fs::symlink_metadata(&canonical).ok()?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return None;
        }
        Some(canonical)
    }
}

/// Follow every symlink and require each directory and the final file to be
/// owned by the caller or root and not group- or world-writable. A root-owned
/// sticky directory is the only writable ancestor that is accepted.
#[cfg(unix)]
fn resolve_trusted_executable(path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    const MAX_SYMLINKS: u8 = 16;
    let mut current = path.to_path_buf();
    for _ in 0..MAX_SYMLINKS {
        match walk_executable_path(&current)? {
            ExecutableWalk::File(resolved) => {
                let metadata = fs::symlink_metadata(&resolved).ok()?;
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return None;
                }
                let mode = metadata.permissions().mode();
                if mode & 0o111 == 0 || mode & 0o022 != 0 {
                    return None;
                }
                if crate::account_authority::reject_owner_and_mode(&resolved, &metadata).is_err() {
                    return None;
                }
                return Some(resolved);
            }
            ExecutableWalk::Follow { link, target, rest } => {
                current = normalize_symlink(&link, &target, &rest)?;
            }
        }
    }
    None
}

#[cfg(unix)]
enum ExecutableWalk {
    File(PathBuf),
    Follow {
        link: PathBuf,
        target: PathBuf,
        rest: Vec<OsString>,
    },
}

#[cfg(unix)]
fn walk_executable_path(path: &Path) -> Option<ExecutableWalk> {
    use std::path::Component;

    if !path.is_absolute() {
        return None;
    }
    let components: Vec<_> = path.components().collect();
    let mut current = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        match component {
            Component::RootDir => current.push(component.as_os_str()),
            Component::Normal(name) => current.push(name),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
        let metadata = fs::symlink_metadata(&current).ok()?;
        if metadata.file_type().is_symlink() {
            let target = fs::read_link(&current).ok()?;
            let rest = components[index + 1..]
                .iter()
                .map(|later| later.as_os_str().to_os_string())
                .collect();
            return Some(ExecutableWalk::Follow {
                link: current,
                target,
                rest,
            });
        }
        if crate::account_authority::reject_owner_and_mode(&current, &metadata).is_err() {
            return None;
        }
        let last = index + 1 == components.len();
        if last {
            return metadata.is_file().then_some(ExecutableWalk::File(current));
        }
        if !metadata.is_dir() {
            return None;
        }
    }
    None
}

#[cfg(unix)]
fn normalize_symlink(link: &Path, target: &Path, rest: &[OsString]) -> Option<PathBuf> {
    use std::path::Component;

    let mut names = Vec::new();
    if !target.is_absolute() {
        let parent = link.parent()?;
        for component in parent.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => names.push(name.to_os_string()),
                Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
            }
        }
    }
    for component in target.components() {
        match component {
            Component::RootDir => names.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                names.pop()?;
            }
            Component::Normal(name) => names.push(name.to_os_string()),
            Component::Prefix(_) => return None,
        }
    }
    names.extend(rest.iter().cloned());
    let mut resolved = PathBuf::from(Component::RootDir.as_os_str());
    for name in names {
        resolved.push(name);
    }
    Some(resolved)
}

fn wait_for_exit(child: Child, timeout: Duration) -> bool {
    struct OwnedChild {
        child: Child,
        reaped: bool,
    }
    impl OwnedChild {
        fn terminate(&mut self) {
            #[cfg(unix)]
            if let Ok(pid) = i32::try_from(self.child.id()) {
                // SAFETY: `pid` is the leader of a group created for this child.
                // Signaling the negated id reaches only that group.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if !self.reaped {
                self.terminate();
            }
        }
    }
    let mut owned = OwnedChild {
        child,
        reaped: false,
    };
    let started = Instant::now();
    loop {
        match owned.child.try_wait() {
            Ok(Some(status)) => {
                owned.reaped = true;
                return status.success();
            }
            Ok(None) if started.elapsed() >= timeout => {
                owned.terminate();
                return false;
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                owned.terminate();
                return false;
            }
        }
    }
}

#[cfg(all(test, unix))]
thread_local! {
    static PROGRAM_OVERRIDE: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
pub(crate) struct ProgramOverrideGuard;

#[cfg(all(test, unix))]
impl Drop for ProgramOverrideGuard {
    fn drop(&mut self) {
        PROGRAM_OVERRIDE.with(|slot| *slot.borrow_mut() = None);
    }
}

#[cfg(all(test, unix))]
pub(crate) fn override_vendor_program_for_test(path: PathBuf) -> ProgramOverrideGuard {
    PROGRAM_OVERRIDE.with(|slot| {
        assert!(slot.borrow().is_none(), "nested vendor program override");
        *slot.borrow_mut() = Some(path);
    });
    ProgramOverrideGuard
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn executable(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn report_contains_the_count_and_not_vendor_bytes() {
        let remediation =
            remediation_command("cam-codex-setup", Path::new("/data/CAM 'dir'"), "work");
        let report = format_model_refresh_report(
            "Completed and selected the managed Codex account.\n",
            "setup-complete",
            "work",
            Some(2),
            &remediation,
        );
        assert!(report.starts_with("Completed and selected the managed Codex account.\n"));
        assert!(report.contains("Observed 2 models."));
        assert!(!report.contains("remediation"));
        assert!(!report.contains("FAKE-SECRET"));
        let json: serde_json::Value = serde_json::from_str(report.lines().last().unwrap()).unwrap();
        assert_eq!(json["modelCount"], 2);
        assert_eq!(json["modelObservation"], "observed");
        let warning = format_model_refresh_report("", "refresh-models", "work", None, &remediation);
        assert!(warning.contains("model metadata is still unobserved"));
        assert!(warning.contains(&remediation));
        assert!(remediation.contains("refresh-models work"));
        assert!(remediation.contains("CAM '\"'\"'dir'\"'\"'"));
    }

    #[test]
    fn missing_program_does_not_create_the_cache() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        fs::create_dir(&home).unwrap();
        assert!(!vendor_catalog_exited_zero(&CODEX_CATALOG_COMMAND, &home));
        assert!(!home.join("models_cache.json").exists());
    }

    #[test]
    fn fake_vendor_sees_the_managed_home_and_no_api_keys() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().canonicalize().unwrap().join("home");
        fs::create_dir(&home).unwrap();
        let env_file = root.path().join("env");
        let argv_file = root.path().join("argv");
        let program = root.path().join("codex");
        executable(
            &program,
            &format!(
                "#!/bin/sh\n/usr/bin/env > '{}'\nprintf '%s\\n' \"$@\" > '{}'\nprintf 'VENDOR-STDOUT-SECRET\\n'\nexit 0\n",
                env_file.display(),
                argv_file.display()
            ),
        );
        let _guard = override_vendor_program_for_test(program);
        let exited = vendor_catalog_exited_zero(&CODEX_CATALOG_COMMAND, &home);
        assert!(exited);
        assert!(!home.join("models_cache.json").exists());
        let argv = fs::read_to_string(argv_file).unwrap();
        assert_eq!(argv, "debug\nmodels\n");
        let text = fs::read_to_string(env_file).unwrap();
        assert!(!text.contains("FAKE-openai"));
        assert!(!text.contains("FAKE-xai"));
        assert!(!text.contains("FAKE-grok-auth"));
        for name in ["OPENAI_API_KEY", "XAI_API_KEY", "GROK_AUTH_PATH"] {
            assert!(
                !text
                    .split(['\0', '\n'])
                    .any(|entry| entry.starts_with(&format!("{name}="))),
                "{name} was present"
            );
        }
        assert!(text.contains(&format!("CODEX_HOME={}", home.display())));
        assert!(text.contains(&format!("HOME={}", home.display())));
    }

    #[test]
    fn timed_out_vendor_is_not_success_and_writes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        fs::create_dir(&home).unwrap();
        let program = root.path().join("codex");
        executable(&program, "#!/bin/sh\nsleep 30\n");
        let _guard = override_vendor_program_for_test(program);
        let started = Instant::now();
        let exited = vendor_catalog_exited_zero_within(
            &CODEX_CATALOG_COMMAND,
            &home,
            Duration::from_secs(1),
        );
        assert!(!exited);
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!home.join("models_cache.json").exists());
    }

    #[test]
    fn world_writable_program_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("codex");
        executable(&program, "#!/bin/sh\nexit 0\n");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o722)).unwrap();
        assert!(validated_vendor_program(&program).is_none());
    }

    #[test]
    fn shared_writable_directory_and_symlink_target_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let untrusted = root.path().join("untrusted");
        fs::create_dir(&untrusted).unwrap();
        fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o777)).unwrap();
        let planted = untrusted.join("codex");
        executable(&planted, "#!/bin/sh\nexit 0\n");
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(validated_vendor_program(&planted).is_none());

        let safe = root.path().join("safe");
        fs::create_dir(&safe).unwrap();
        fs::set_permissions(&safe, fs::Permissions::from_mode(0o700)).unwrap();
        let link_to_untrusted = safe.join("codex");
        std::os::unix::fs::symlink(&planted, &link_to_untrusted).unwrap();
        assert!(validated_vendor_program(&link_to_untrusted).is_none());

        let real = safe.join("real");
        executable(&real, "#!/bin/sh\nexit 0\n");
        let link_in_untrusted = untrusted.join("via-link");
        std::os::unix::fs::symlink(&real, &link_in_untrusted).unwrap();
        assert!(validated_vendor_program(&link_in_untrusted).is_none());
        assert!(validated_vendor_program(&real).is_some());
    }
}

#[cfg(test)]
mod effort_metadata_tests {
    use super::*;
    use crate::account_authority::{ModelAccessOutcome, ObservedModel};

    fn model(id: &str, efforts: Option<&[&str]>) -> ObservedModel {
        ObservedModel {
            model_id: id.to_string(),
            supported_efforts: efforts
                .map(|items| items.iter().map(|item| (*item).to_string()).collect()),
            default_effort: None,
            access: ModelAccessOutcome::UnknownAccess,
        }
    }

    fn observed(models: Vec<ObservedModel>) -> CategoryObservation<ModelsObservation> {
        CategoryObservation::observed(ModelsObservation {
            models,
            provenance: None,
        })
    }

    #[test]
    fn models_without_usable_efforts_do_not_count_as_observed() {
        let missing = observed(vec![model("gpt-a", None), model("gpt-b", None)]);
        assert!(observed_model_count(&missing).is_none());
        let unknown = observed(vec![model("gpt-a", Some(&["deep"]))]);
        assert!(observed_model_count(&unknown).is_none());
        let empty = observed(vec![model("gpt-a", Some(&[]))]);
        assert!(observed_model_count(&empty).is_none());
        let mixed = observed(vec![model("gpt-a", Some(&["high"])), model("gpt-b", None)]);
        assert_eq!(observed_model_count(&mixed), Some(1));
        let persistent_only = observed(vec![model("gpt-p", Some(&["persistent"]))]);
        assert!(observed_model_count(&persistent_only).is_none());
        let mixed_persistent = observed(vec![
            model("gpt-a", Some(&["high", "persistent"])),
            model("gpt-p", Some(&["persistent"])),
        ]);
        assert_eq!(observed_model_count(&mixed_persistent), Some(1));
    }
}
