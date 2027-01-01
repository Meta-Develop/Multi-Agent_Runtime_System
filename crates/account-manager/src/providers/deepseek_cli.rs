//! DeepSeek Harness (`dsh`) provider adapter.
//!
//! DeepSeek Harness authenticates via `DEEPSEEK_API_KEY`. Managed accounts
//! store their API key in an owner-only (`0600`) file inside a private (`0700`)
//! `VendorHome` directory (`{data_dir}/accounts/deepseek-cli/{account_id}/api-key`)
//! and never access the OS keychain / `CredentialStore`.
//!
//! # Launch
//!
//! Launches declare `LaunchSpec::set_private_file_secret_env("DEEPSEEK_API_KEY", ...)`
//! so core reads the validated `0600` file directly at spawn time without
//! placing any secret in `plain_environment()` or `CredentialStore`.
//!
//! # Live balance probe
//!
//! `GET https://api.deepseek.com/user/balance` with `Authorization: Bearer <key>`
//! reports `{ "is_available": bool, "balance_infos": [...] }`. The probe never
//! follows redirects, bounds time and response size, holds the key in zeroizing
//! memory, and fails closed (`Ok((Vec::new(), None))`) on any HTTP, transport,
//! or parse error without ever fabricating a number.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    account_id_is_safe, binary_on_path, home_dir, managed_account_dir, ActivationMechanism,
    LaunchSpec, ManagedAccountPlan, ProviderAdapter, StoredAccountRegistry,
};
use crate::account_authority::{
    AuthObservation, CategoryObservation, ModelsObservation, ObservationError, ObservationErrorKind,
};
use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{
    Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
    QuotaSnapshot, QuotaSource, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::paths;
use crate::storage::{CredentialStore, Secret};

pub const PROVIDER_ID: &str = "deepseek-cli";
pub const API_KEY_ENV: &str = "DEEPSEEK_API_KEY";
const API_KEY_FILE: &str = "api-key";
const BALANCE_URL: &str = "https://api.deepseek.com/user/balance";
const MODELS_URL: &str = "https://api.deepseek.com/models";

const MIN_API_KEY_BYTES: usize = 16;
const MAX_API_KEY_BYTES: usize = 4096;
const MAX_PROBE_BYTES: usize = 64 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Injectable balance transport: `(api_key, timeout) -> response body`.
///
/// Errors are fixed, secret-free strings. Production uses a bounded HTTPS
/// client; tests inject a local fake so no network is touched.
pub type BalanceProbe =
    Arc<dyn Fn(&str, Duration) -> std::result::Result<Vec<u8>, String> + Send + Sync>;

/// Injectable models catalog transport: `(api_key, timeout) -> response body`.
pub type ModelsProbe =
    Arc<dyn Fn(&str, Duration) -> std::result::Result<Vec<u8>, String> + Send + Sync>;

#[derive(Default)]
pub struct DeepSeekCliAdapter {
    /// Injected home directory. `None` means the real user home, which is
    /// what production uses; `Some` is a hermetic context (no process
    /// environment, `PATH` lookup, real application directory, or network).
    home: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    working_directory: Option<PathBuf>,
    program: Option<PathBuf>,
    /// Hermetic API key standing in for `DEEPSEEK_API_KEY`.
    api_key: Option<Vec<u8>>,
    balance_probe: Option<BalanceProbe>,
    models_probe: Option<ModelsProbe>,
}

impl std::fmt::Debug for DeepSeekCliAdapter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeepSeekCliAdapter")
            .field("home", &self.home)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl DeepSeekCliAdapter {
    /// Root this adapter at `home` instead of the real user home. Manager
    /// metadata defaults to `{home}/.coding-agent-manager`.
    pub fn with_home(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        Self {
            data_dir: Some(home.join(".coding-agent-manager")),
            working_directory: Some(home.clone()),
            home: Some(home),
            ..Self::default()
        }
    }

    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(data_dir.into());
        self
    }

    pub fn with_working_directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.working_directory = Some(directory.into());
        self
    }

    /// Replace `dsh` with an executable fixture.
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Hermetic stand-in for `DEEPSEEK_API_KEY`.
    #[doc(hidden)]
    pub fn with_test_api_key(mut self, api_key: &str) -> Self {
        self.api_key = Some(api_key.as_bytes().to_vec());
        self
    }

    /// Inject the balance probe transport. Without one, a hermetic adapter
    /// never touches the network.
    #[doc(hidden)]
    pub fn with_balance_probe(mut self, probe: BalanceProbe) -> Self {
        self.balance_probe = Some(probe);
        self
    }

    /// Inject the models catalog transport. Without one, a hermetic adapter
    /// never touches the network.
    #[doc(hidden)]
    pub fn with_models_probe(mut self, probe: ModelsProbe) -> Self {
        self.models_probe = Some(probe);
        self
    }

    fn can_probe_models(&self) -> bool {
        self.models_probe.is_some()
            || super::catalog_refresh::allows_live_model_catalog_fetch(
                self.home.as_deref(),
                self.data_dir.as_deref(),
            )
    }

    fn fetch_and_cache_models(&self, data_dir: &Path, home: &Path) -> Option<ModelsObservation> {
        if !self.can_probe_models() {
            return None;
        }
        let key_bytes = read_private_api_key(data_dir, home).ok()??;
        let key_str = std::str::from_utf8(&key_bytes).ok()?;
        let body = match &self.models_probe {
            Some(probe) => probe(key_str, PROBE_TIMEOUT),
            None => super::catalog_refresh::http_openai_models_probe(
                MODELS_URL,
                key_str,
                &[],
                PROBE_TIMEOUT,
            ),
        }
        .ok()?;
        let observed = super::catalog_refresh::parse_openai_models_response_at(
            &body,
            OffsetDateTime::now_utc(),
        )?;
        super::catalog_refresh::write_model_catalog_cache_atomic(home, PROVIDER_ID, &observed)
            .ok()?;
        Some(observed)
    }

    fn resolved_home(&self) -> Option<PathBuf> {
        self.home.clone().or_else(home_dir)
    }

    fn documented_config_files(home: &Path) -> [PathBuf; 2] {
        let root = home.join(".dsh");
        [root.join("config.json"), root.join("settings.json")]
    }

    fn has_documented_config_file(&self) -> bool {
        self.resolved_home().is_some_and(|home| {
            Self::documented_config_files(&home)
                .iter()
                .any(|path| path.is_file())
        })
    }

    fn has_dsh_binary(&self) -> bool {
        match self.home.as_deref() {
            Some(home) => injected_binary(home, "dsh").is_some(),
            None => binary_on_path_for_platform("dsh"),
        }
    }

    fn program(&self) -> PathBuf {
        self.program.clone().unwrap_or_else(|| PathBuf::from("dsh"))
    }

    fn resolved_data_dir(&self) -> Option<PathBuf> {
        self.data_dir.clone().or_else(|| {
            if self.home.is_some() {
                None
            } else {
                paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf())
            }
        })
    }

    fn require_data_dir(&self) -> Result<PathBuf> {
        let directory = self
            .resolved_data_dir()
            .ok_or_else(|| config_write("application data directory unavailable"))?;
        if !directory.is_absolute() {
            return Err(config_write(
                "application data directory is not an absolute path",
            ));
        }
        Ok(directory)
    }

    fn resolved_working_directory(&self) -> Result<PathBuf> {
        let directory = match &self.working_directory {
            Some(directory) => directory.clone(),
            None => std::env::current_dir().map_err(|error| {
                config_write(format!(
                    "launch working directory unavailable ({})",
                    error.kind()
                ))
            })?,
        };
        if !directory.is_absolute() {
            return Err(config_write("launch working directory is not absolute"));
        }
        let metadata = fs::symlink_metadata(&directory).map_err(|error| {
            config_write(format!(
                "launch working directory cannot be inspected ({})",
                error.kind()
            ))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(config_write(
                "launch working directory is not a non-symlink directory",
            ));
        }
        Ok(directory)
    }

    fn stored_accounts(&self) -> Result<Vec<StoredAccountMetadata>> {
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(Vec::new());
        };
        let registry_path = paths::stored_accounts_path(&data_dir);
        if matches!(
            fs::symlink_metadata(&registry_path),
            Err(error) if error.kind() == io::ErrorKind::NotFound
        ) {
            return Ok(Vec::new());
        }
        let registry = StoredAccountRegistry::new(registry_path);
        Ok(registry
            .load()?
            .into_iter()
            .filter(|account| account.provider_id == PROVIDER_ID)
            .collect())
    }

    /// Import an API key from the injected test key or `DEEPSEEK_API_KEY`.
    /// Error text never echoes key material.
    fn import_api_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        let bytes: Option<Zeroizing<Vec<u8>>> = if let Some(injected) = &self.api_key {
            Some(Zeroizing::new(injected.clone()))
        } else if self.home.is_none() {
            std::env::var_os(API_KEY_ENV)
                .filter(|value| !value.is_empty())
                .and_then(|value| value.into_string().ok())
                .map(|value| Zeroizing::new(value.into_bytes()))
        } else {
            None
        };
        let Some(bytes) = bytes.filter(|bytes| !bytes.is_empty()) else {
            return Err(config_write(format!(
                "{API_KEY_ENV} is not set for this native process"
            )));
        };
        validate_api_key_bytes(&bytes)?;
        Ok(bytes)
    }
}

fn config_write(reason: impl Into<String>) -> Error {
    Error::ConfigWrite {
        provider: PROVIDER_ID.to_string(),
        reason: reason.into(),
    }
}

fn config_read(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: PROVIDER_ID.to_string(),
        reason: reason.into(),
    }
}

/// A DeepSeek API key must be 16..=4096 bytes of printable ASCII-graphic
/// characters.
fn validate_api_key_bytes(bytes: &[u8]) -> Result<()> {
    let valid = (MIN_API_KEY_BYTES..=MAX_API_KEY_BYTES).contains(&bytes.len())
        && bytes.iter().all(|byte| byte.is_ascii_graphic());
    if valid {
        Ok(())
    } else {
        Err(config_write(
            "the DeepSeek API key is not a valid 16..=4096-byte ASCII-graphic token",
        ))
    }
}

fn validate_metadata(account: &StoredAccountMetadata) -> Result<()> {
    if account.provider_id != PROVIDER_ID {
        return Err(Error::UnknownProvider(account.provider_id.clone()));
    }
    if !account_id_is_safe(&account.id) {
        return Err(config_write(
            "account id is not a safe managed path component",
        ));
    }
    if account.auth_kind != AuthKind::ApiKey
        || account.material != StoredAccountMaterial::VendorHome
    {
        return Err(config_write(
            "stored account metadata does not match the DeepSeek Harness lifecycle",
        ));
    }
    Ok(())
}

fn validate_directory(path: &Path, label: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| config_write(format!("{label} cannot be inspected ({})", error.kind())))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(config_write(format!(
            "{label} is not a non-symlink directory"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(config_write(format!("{label} is not owner-only")));
        }
    }
    Ok(())
}

fn ensure_private_managed_home(data_dir: &Path, home: &Path) -> Result<()> {
    let accounts = data_dir.join("accounts");
    let provider = accounts.join(PROVIDER_ID);
    for (directory, label) in [
        (data_dir, "application data directory"),
        (accounts.as_path(), "managed accounts directory"),
        (provider.as_path(), "DeepSeek Harness provider directory"),
        (home, "managed DeepSeek Harness home"),
    ] {
        match fs::symlink_metadata(directory) {
            Ok(_) => validate_directory(directory, label)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fsx::create_dir_all_private(directory)?;
                validate_directory(directory, label)?;
            }
            Err(error) => {
                return Err(config_write(format!(
                    "{label} cannot be inspected ({})",
                    error.kind()
                )))
            }
        }
    }
    Ok(())
}

fn validate_managed_home_ancestors(data_dir: &Path, home: &Path) -> Result<()> {
    let accounts = data_dir.join("accounts");
    let provider = accounts.join(PROVIDER_ID);
    for (directory, label) in [
        (data_dir, "application data directory"),
        (accounts.as_path(), "managed accounts directory"),
        (provider.as_path(), "DeepSeek Harness provider directory"),
        (home, "managed DeepSeek Harness home"),
    ] {
        validate_directory(directory, label)?;
    }
    Ok(())
}

fn validate_existing_api_key_slot(home: &Path) -> Result<()> {
    let key_path = home.join(API_KEY_FILE);
    match fs::symlink_metadata(&key_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(config_write(
                    "managed DeepSeek API key is not a regular non-symlink file",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(config_write("managed DeepSeek API key is not owner-only"));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(config_write(format!(
            "managed DeepSeek API key cannot be inspected ({})",
            error.kind()
        ))),
    }
}

fn write_private_api_key(data_dir: &Path, home: &Path, key: &[u8]) -> Result<()> {
    validate_api_key_bytes(key)?;
    ensure_private_managed_home(data_dir, home)?;
    validate_existing_api_key_slot(home)?;
    fsx::write_atomic(&home.join(API_KEY_FILE), key)
}

fn read_private_api_key(data_dir: &Path, home: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let accounts = data_dir.join("accounts");
    let provider = accounts.join(PROVIDER_ID);
    for (directory, label) in [
        (data_dir, "application data directory"),
        (accounts.as_path(), "managed accounts directory"),
        (provider.as_path(), "DeepSeek Harness provider directory"),
        (home, "managed DeepSeek Harness home"),
    ] {
        match fs::symlink_metadata(directory) {
            Ok(_) => validate_directory(directory, label)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(config_read(format!(
                    "{label} cannot be inspected ({})",
                    error.kind()
                )))
            }
        }
    }
    let path = home.join(API_KEY_FILE);
    let link_meta = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(config_read(format!(
                "managed DeepSeek API key cannot be inspected ({})",
                error.kind()
            )))
        }
    };
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(config_read(
            "managed DeepSeek API key is not a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if link_meta.permissions().mode() & 0o077 != 0 {
            return Err(config_read("managed DeepSeek API key is not owner-only"));
        }
    }
    if usize::try_from(link_meta.len()).map_or(true, |len| {
        !(MIN_API_KEY_BYTES..=MAX_API_KEY_BYTES).contains(&len)
    }) {
        return Err(config_read(
            "managed DeepSeek API key does not meet size bounds",
        ));
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(&path).map_err(|error| {
        config_read(format!(
            "managed DeepSeek API key cannot be opened ({})",
            error.kind()
        ))
    })?;
    let fd_meta = file.metadata().map_err(|error| {
        config_read(format!(
            "managed DeepSeek API key cannot be verified ({})",
            error.kind()
        ))
    })?;
    if !fd_meta.is_file() {
        return Err(config_read(
            "managed DeepSeek API key is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(config_read(
                "managed DeepSeek API key changed while opening",
            ));
        }
        if fd_meta.permissions().mode() & 0o077 != 0 {
            return Err(config_read("managed DeepSeek API key is not owner-only"));
        }
    }
    #[cfg(windows)]
    {
        let file_identity = file
            .try_clone()
            .and_then(same_file::Handle::from_file)
            .map_err(|error| {
                config_read(format!(
                    "managed DeepSeek API key identity cannot be verified ({})",
                    error.kind()
                ))
            })?;
        let path_identity = same_file::Handle::from_path(&path).map_err(|error| {
            config_read(format!(
                "managed DeepSeek API key identity cannot be rechecked ({})",
                error.kind()
            ))
        })?;
        if file_identity != path_identity {
            return Err(config_read(
                "managed DeepSeek API key changed while opening",
            ));
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_API_KEY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            config_read(format!(
                "managed DeepSeek API key cannot be read ({})",
                error.kind()
            ))
        })?;
    validate_api_key_bytes(&bytes).map_err(|_| {
        config_read("managed DeepSeek API key is not a valid 16..=4096-byte ASCII-graphic token")
    })?;
    Ok(Some(bytes))
}

fn injected_binary(home: &Path, binary: &str) -> Option<PathBuf> {
    let path = home.join(".local").join("bin").join(binary);
    if path.is_file() {
        return Some(path);
    }
    #[cfg(target_os = "windows")]
    {
        let path = home
            .join(".local")
            .join("bin")
            .join(format!("{binary}.exe"));
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn binary_on_path_for_platform(binary: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        binary_on_path(binary) || binary_on_path(&format!("{binary}.exe"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        binary_on_path(binary)
    }
}

// ---------------------------------------------------------------------------
// Live balance probe (`GET https://api.deepseek.com/user/balance`)
// ---------------------------------------------------------------------------

async fn read_bounded_body(
    mut response: reqwest::Response,
) -> std::result::Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "the DeepSeek balance response could not be read".to_string())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_PROBE_BYTES {
            return Err("the DeepSeek balance response exceeded the size limit".to_string());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn fetch_balance(api_key: Zeroizing<String>) -> std::result::Result<Vec<u8>, String> {
    let header = Zeroizing::new(format!("Bearer {}", api_key.as_str()));
    let mut authorization = reqwest::header::HeaderValue::from_str(&header)
        .map_err(|_| "the DeepSeek API key is not a valid header value".to_string())?;
    authorization.set_sensitive(true);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| "could not build the HTTPS client".to_string())?;
    let response = client
        .get(BALANCE_URL)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| "the DeepSeek balance request failed".to_string())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "the DeepSeek balance request returned HTTP {}",
            response.status().as_u16()
        ));
    }
    read_bounded_body(response).await
}

fn http_balance_probe(api_key: &str, timeout: Duration) -> std::result::Result<Vec<u8>, String> {
    let api_key = Zeroizing::new(api_key.to_string());
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("deepseek-balance-probe".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "could not start the balance-probe runtime".to_string())
                .and_then(|runtime| {
                    runtime.block_on(async {
                        tokio::time::timeout(timeout, fetch_balance(api_key))
                            .await
                            .map_err(|_| "the DeepSeek balance request timed out".to_string())
                            .and_then(|result| result)
                    })
                });
            let _ = sender.send(result);
        })
        .map_err(|_| "could not start the balance probe".to_string())?;
    receiver
        .recv_timeout(timeout + Duration::from_millis(500))
        .map_err(|_| "the DeepSeek balance request timed out".to_string())?
}

fn parse_non_negative_decimal(value: &Value) -> Option<f64> {
    let parsed = match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                return None;
            }
            trimmed.parse::<f64>().ok()?
        }
        Value::Number(number) => number.as_f64()?,
        _ => return None,
    };
    (parsed.is_finite() && parsed >= 0.0).then_some(parsed)
}

fn parse_currency(value: &Value) -> Option<String> {
    let raw = value.as_str()?.trim();
    if raw.is_empty() || raw.len() > 16 || !raw.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(raw.to_ascii_uppercase())
}

/// Parse DeepSeek's `GET /user/balance` payload.
///
/// Fails closed (`Ok((Vec::new(), None))`) on malformed JSON, oversize input,
/// missing `is_available`, or missing balance details when `is_available` is
/// `true`. Never fabricates numbers.
pub fn parse_deepseek_balance(
    account_id: &str,
    account_incarnation: Option<&str>,
    bytes: &[u8],
    now: OffsetDateTime,
) -> (Vec<QuotaSnapshot>, Option<String>) {
    if bytes.is_empty() || bytes.len() > MAX_PROBE_BYTES {
        return (Vec::new(), None);
    }
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(bytes) else {
        return (Vec::new(), None);
    };
    let Some(is_available) = root.get("is_available").and_then(Value::as_bool) else {
        return (Vec::new(), None);
    };
    let Ok(captured_at) = now.format(&Rfc3339) else {
        return (Vec::new(), None);
    };

    let mut primary: Option<(String, f64)> = None;
    if let Some(entries) = root.get("balance_infos").and_then(Value::as_array) {
        for entry in entries {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let Some(currency) = obj.get("currency").and_then(parse_currency) else {
                continue;
            };
            let Some(total_balance) = obj
                .get("total_balance")
                .and_then(parse_non_negative_decimal)
            else {
                continue;
            };
            if currency == "USD" {
                primary = Some((currency, total_balance));
                break;
            }
            if primary.is_none() {
                primary = Some((currency, total_balance));
            }
        }
    }

    if !is_available {
        return (
            vec![QuotaSnapshot {
                account_id: account_id.to_string(),
                model: None,
                utilization: 1.0,
                window_label: Some("balance".to_string()),
                resets_at: None,
                captured_at,
                source: QuotaSource::Api,
                account_incarnation: account_incarnation.map(str::to_owned),
            }],
            None,
        );
    }

    let Some((currency, total_balance)) = primary else {
        return (Vec::new(), None);
    };

    if total_balance <= 0.0 {
        return (
            vec![QuotaSnapshot {
                account_id: account_id.to_string(),
                model: None,
                utilization: 1.0,
                window_label: Some("balance".to_string()),
                resets_at: None,
                captured_at,
                source: QuotaSource::Api,
                account_incarnation: account_incarnation.map(str::to_owned),
            }],
            None,
        );
    }

    let plan_label = Some(format!("{currency} {total_balance:.2} available"));
    (
        vec![QuotaSnapshot {
            account_id: account_id.to_string(),
            model: None,
            utilization: 0.0,
            window_label: Some("balance".to_string()),
            resets_at: None,
            captured_at,
            source: QuotaSource::Api,
            account_incarnation: account_incarnation.map(str::to_owned),
        }],
        plan_label,
    )
}

impl ProviderAdapter for DeepSeekCliAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "DeepSeek Harness".to_string(),
            vendor: "DeepSeek".to_string(),
            auth_kinds: vec![AuthKind::ApiKey],
            maturity: Maturity::Experimental,
            install_state: self.detect(),
            capabilities: vec![
                ProviderCapability::AddAccount,
                ProviderCapability::SwitchAccount,
                ProviderCapability::DeleteAccount,
                ProviderCapability::LaunchTool,
            ],
        }
    }

    fn config_paths(&self) -> Vec<PathBuf> {
        let mut config_paths = Vec::new();
        if let Some(home) = self.resolved_home() {
            config_paths.extend(Self::documented_config_files(&home));
        }
        if let Some(data_dir) = self.resolved_data_dir() {
            if let Ok(accounts) = self.stored_accounts() {
                for account in accounts
                    .iter()
                    .filter(|account| account.material == StoredAccountMaterial::VendorHome)
                {
                    let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
                    config_paths.push(home.join(API_KEY_FILE));
                }
            }
        }
        config_paths
    }

    fn detect(&self) -> InstallState {
        if self.has_dsh_binary() || self.has_documented_config_file() {
            InstallState::Installed
        } else {
            InstallState::NotInstalled
        }
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        let mut accounts: Vec<Account> = self
            .stored_accounts()?
            .into_iter()
            .map(|stored| {
                let binding_matches = stored.auth_kind == AuthKind::ApiKey
                    && stored.material == StoredAccountMaterial::VendorHome;
                let complete = stored.state == StoredAccountState::Complete && binding_matches;
                Account {
                    id: stored.id,
                    provider_id: PROVIDER_ID.to_string(),
                    label: stored.label,
                    masked_identity: None,
                    auth_kind: stored.auth_kind,
                    is_active: false,
                    is_selected_for_launch: complete && stored.is_selected,
                    is_stored: true,
                    is_incomplete: !complete,
                    expires_at: None,
                    account_incarnation: Some(stored.account_incarnation),
                }
            })
            .collect();
        accounts.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(accounts)
    }

    fn activation_mechanism(&self) -> ActivationMechanism {
        ActivationMechanism::LaunchEnvironment
    }

    fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(account.id.clone()));
        }
        let cwd = self.resolved_working_directory()?;
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        if read_private_api_key(&data_dir, &home)?.is_none() {
            return Err(config_write("managed DeepSeek API key is missing"));
        }
        Ok(LaunchSpec::new(self.program())
            .current_dir(cwd)
            .credential_environment_inputs([API_KEY_ENV])
            .set_private_file_secret_env(API_KEY_ENV, home.join(API_KEY_FILE)))
    }

    fn managed_account_plan(&self) -> Option<ManagedAccountPlan> {
        Some(ManagedAccountPlan {
            auth_kind: AuthKind::ApiKey,
            material: StoredAccountMaterial::VendorHome,
        })
    }

    fn provision_stored_account(&self, account: &StoredAccountMetadata) -> Result<Option<Secret>> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_write(
                "only an unselected pending DeepSeek Harness account can be provisioned",
            ));
        }
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        let key = self.import_api_key()?;
        write_private_api_key(&data_dir, &home, &key)?;
        Ok(None)
    }

    fn validate_stored_account_delete(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        match fs::symlink_metadata(&home) {
            Ok(_) => {
                validate_managed_home_ancestors(&data_dir, &home)?;
                validate_existing_api_key_slot(&home)?;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(config_write(format!(
                "managed DeepSeek Harness home cannot be inspected ({})",
                error.kind()
            ))),
        }
    }

    fn cleanup_managed_account_dir(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        let data_dir = self.require_data_dir()?;
        super::remove_managed_account_dir_safe(&data_dir, PROVIDER_ID, &account.id)
    }

    fn delete_account(&self, account_id: &str) -> Result<()> {
        if !account_id_is_safe(account_id) {
            return Err(config_write(
                "account id is not a safe managed path component; refusing to remove a managed directory",
            ));
        }
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, account_id);
        let accounts_root = data_dir.join("accounts").join(PROVIDER_ID);
        if home == accounts_root {
            return Err(config_write(
                "refusing to remove the DeepSeek Harness provider accounts tree",
            ));
        }
        match fs::symlink_metadata(&home) {
            Ok(_) => validate_managed_home_ancestors(&data_dir, &home)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Error::UnknownAccount(account_id.to_string()));
            }
            Err(error) => {
                return Err(config_write(format!(
                    "managed DeepSeek Harness home cannot be inspected ({})",
                    error.kind()
                )));
            }
        }
        fs::remove_dir_all(&home).map_err(|error| {
            config_write(format!(
                "managed DeepSeek Harness home could not be removed ({})",
                error.kind()
            ))
        })?;
        if fs::symlink_metadata(&home).is_ok() {
            return Err(config_write(
                "managed DeepSeek Harness home still exists after removal",
            ));
        }
        Ok(())
    }

    fn activate_account(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("deepseek-cli::activate_account"))
    }

    fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
        Ok(Vec::new())
    }

    fn quota_and_plan_for_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        let none = || Ok((Vec::new(), None));
        if validate_metadata(account).is_err() || account.state != StoredAccountState::Complete {
            return none();
        }
        // A hermetic adapter never touches the network unless given a probe.
        if self.home.is_some() && self.balance_probe.is_none() {
            return none();
        }
        let mut timeout = PROBE_TIMEOUT;
        if let Some(deadline) = deadline {
            match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) if !remaining.is_zero() => timeout = timeout.min(remaining),
                _ => return none(),
            }
        }
        let Ok(data_dir) = self.require_data_dir() else {
            return none();
        };
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        let Ok(Some(key_bytes)) = read_private_api_key(&data_dir, &home) else {
            return none();
        };
        let Ok(key_str) = std::str::from_utf8(&key_bytes) else {
            return none();
        };
        let body = match &self.balance_probe {
            Some(probe) => probe(key_str, timeout),
            None => http_balance_probe(key_str, timeout),
        };
        let Ok(body) = body else {
            return none();
        };
        Ok(parse_deepseek_balance(
            &account.id,
            Some(account.account_incarnation.as_str()),
            &body,
            OffsetDateTime::now_utc(),
        ))
    }

    fn observe_models_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<CategoryObservation<ModelsObservation>> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return Err(config_read(
                "model metadata requires a complete managed DeepSeek Harness account",
            ));
        }
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        match fs::symlink_metadata(&home) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(CategoryObservation::unknown());
            }
            _ => {}
        }
        if let Err(error) = validate_managed_home_ancestors(&data_dir, &home) {
            return Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(&error),
            ));
        }
        let cache_path = home.join(super::catalog_refresh::MODEL_CATALOG_CACHE_FILE);
        match super::catalog_refresh::read_bounded_model_catalog_cache(&cache_path) {
            Ok(None) => match self.fetch_and_cache_models(&data_dir, &home) {
                Some(models) => Ok(CategoryObservation::observed(models)),
                None => Ok(CategoryObservation::unknown()),
            },
            Ok(Some(bytes)) => {
                match super::catalog_refresh::parse_model_catalog_cache_at(
                    &bytes,
                    OffsetDateTime::now_utc(),
                ) {
                    Some(models) => {
                        let is_stale = models.provenance.as_ref().is_some_and(|p| p.stale);
                        if is_stale {
                            if let Some(fresh) = self.fetch_and_cache_models(&data_dir, &home) {
                                return Ok(CategoryObservation::observed(fresh));
                            }
                        }
                        Ok(CategoryObservation::observed(models))
                    }
                    None => {
                        if let Some(fresh) = self.fetch_and_cache_models(&data_dir, &home) {
                            return Ok(CategoryObservation::observed(fresh));
                        }
                        Ok(CategoryObservation::failed(ObservationError {
                            kind: ObservationErrorKind::ConfigRead,
                            message:
                                "managed DeepSeek model_catalog_cache.json has invalid catalog metadata"
                                    .to_string(),
                        }))
                    }
                }
            }
            Err(_) => Ok(CategoryObservation::failed(ObservationError {
                kind: ObservationErrorKind::ConfigRead,
                message: "managed DeepSeek model_catalog_cache.json failed bounded no-follow read"
                    .to_string(),
            })),
        }
    }

    fn observe_auth_for_account(
        &self,
        account: &StoredAccountMetadata,
        _credential_store: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        if let Err(error) = validate_metadata(account) {
            return Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(&error),
            ));
        }
        let data_dir = match self.require_data_dir() {
            Ok(dir) => dir,
            Err(error) => {
                return Ok(CategoryObservation::failed(
                    super::observe::observation_error_from_core(&error),
                ));
            }
        };
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        match read_private_api_key(&data_dir, &home) {
            Ok(Some(_)) => Ok(CategoryObservation::observed(AuthObservation {
                auth_kind: account.auth_kind,
                masked_identity: None,
                expires_at: None,
            })),
            Ok(None) => Ok(CategoryObservation::unknown()),
            Err(error) => Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(&error),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_dsh_directory_is_not_install_evidence() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join(".dsh")).expect("mkdir .dsh");
        let adapter = DeepSeekCliAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::NotInstalled);
    }

    #[test]
    fn dsh_config_file_is_install_evidence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dsh = dir.path().join(".dsh");
        fs::create_dir_all(&dsh).expect("mkdir .dsh");
        fs::write(dsh.join("config.json"), b"{}").expect("write config");
        let adapter = DeepSeekCliAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::Installed);
    }
}
