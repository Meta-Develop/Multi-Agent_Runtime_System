//! Mistral Vibe CLI (`vibe`) adapter.
//!
//! Vibe keeps its state in `$VIBE_HOME` (default `~/.vibe`) [verified-source,
//! `src/runtime_adapter/vibe.rs` in the orchestrator crate]: `oidc_tokens.json`
//! (OAuth/OIDC session), `whoami_cache.json`, `model_catalog_cache.json`.
//!
//! Two account kinds are managed:
//!
//! - **OAuth (`VendorHome`)** — one isolated `VIBE_HOME` per account below the
//!   application data directory. Login runs `vibe --setup` with `VIBE_HOME`
//!   pointing at it; a launch sets `VIBE_HOME` to it and removes any inherited
//!   `MISTRAL_API_KEY` so an ambient key cannot override the selected account.
//!   This adapter never rewrites, refreshes or deletes `oidc_tokens.json`.
//! - **API key (`VendorHome`)** — the key is stored atomically with `0600`
//!   permissions at `{data_dir}/accounts/vibe-cli/{id}/api-key` inside a
//!   private `0700` managed directory (no OS keychain access); a launch injects
//!   it as `MISTRAL_API_KEY` via `LaunchSpec::set_private_file_secret_env` at
//!   spawn time. Vibe prefers an explicit API key over any OIDC session, so
//!   `VIBE_HOME` is left as the operator configured it. Legacy
//!   `CredentialStore`-backed API-key accounts remain readable, observable,
//!   launchable, and deletable.
//!
//! Live quota (OAuth accounts only) is the monthly Vibe subscription budget from
//! Mistral's `/v1/billing/budget` (+ best-effort `/v1/billing/subscription`).
//! The probe reads the account's `oidc_tokens.json` read-only, contacts only the
//! pinned Mistral API origins (a tampered `whoami_cache.json` cannot redirect
//! the bearer), never follows redirects, bounds time and response size, and
//! holds the token in zeroizing memory. Every failure yields an empty vector.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    account_id_is_safe, binary_on_path, home_dir, managed_account_dir, ActivationMechanism,
    LaunchSpec, ManagedAccountPlan, PendingOAuthHomePlan, PreparedPendingOAuthHome,
    ProviderAdapter, StoredAccountRegistry,
};
use crate::account_authority::{
    model_has_selectable_efforts, validate_observed_models, AuthObservation, CategoryObservation,
    ModelAccessOutcome, ModelCatalogProvenance, ModelCatalogSourceKind, ModelsObservation,
    ObservationError, ObservationErrorKind, ObservedModel,
};
use crate::error::{Error, Result};
use crate::model::{
    Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
    QuotaSnapshot, QuotaSource, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::storage::{CredentialStore, Secret, SecretRef};
use crate::{fsx, paths};

const PROVIDER_ID: &str = "vibe-cli";
/// Stable id of the read-only row for the operator's own on-disk OIDC session.
const AMBIENT_ACCOUNT_ID: &str = "vibe-cli-on-disk";
const API_KEY_ENV: &str = "MISTRAL_API_KEY";
const API_KEY_FILE: &str = "api-key";
const MAX_API_KEY_BYTES: usize = 4096;
const HOME_ENV: &str = "VIBE_HOME";
const TOKEN_STORE_ENV: &str = "VIBE_TOKEN_STORE";
const TOKEN_STORE_FILE: &str = "file";
const CLI_OIDC_ENABLED_ENV: &str = "VIBE_CLI_OIDC_ENABLED";
const MAX_SHEBANG_BYTES: usize = 1024;
const REFRESH_OIDC_SCRIPT: &str = "import asyncio\ntry:\n    from vibe.setup.auth._oidc_runtime import _resolve_id_token\nexcept ImportError:\n    from vibe.setup.auth._oidc_service import OidcService\n    asyncio.run(OidcService.from_env().access_tokens(force_refresh=True))\nelse:\n    _resolve_id_token()\n";
const FORCE_REFRESH_OIDC_SCRIPT: &str = "import asyncio; from vibe.setup.auth._oidc_service import OidcService; asyncio.run(OidcService.from_env().access_tokens(force_refresh=True))";
const HEADLESS_OIDC_SCRIPT: &str = r#"import asyncio, os, pathlib, signal, sys, webbrowser
webbrowser.open = lambda *a, **kw: True
from vibe.setup.auth._oidc_service import OidcService

async def main() -> int:
    service = OidcService.from_env()
    attempt = await service.start(flow="browser")
    loop = asyncio.get_running_loop()
    def _on_signal() -> None:
        if attempt.task is not None and not attempt.task.done():
            attempt.task.cancel()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _on_signal)
        except (NotImplementedError, ValueError):
            pass
    try:
        deadline = loop.time() + 30.0
        while attempt.authorization_url is None:
            if attempt.task is None or attempt.task.done():
                break
            if loop.time() >= deadline:
                await service.cancel(attempt.attempt_id)
                print("vibe oidc authorization url timeout", file=sys.stderr, flush=True)
                return 1
            await asyncio.sleep(0.05)
        if attempt.authorization_url:
            print(attempt.authorization_url, flush=True)
        if attempt.task is not None:
            await attempt.task
    except asyncio.CancelledError:
        await service.cancel(attempt.attempt_id)
        return 130
    vibe_home = os.environ.get("VIBE_HOME", "")
    tokens_path = pathlib.Path(vibe_home) / "oidc_tokens.json" if vibe_home else None
    if attempt.status == "completed" and tokens_path is not None and tokens_path.is_file():
        return 0
    reason = attempt.error_reason or attempt.status
    print(f"vibe oidc login failed ({reason})", file=sys.stderr, flush=True)
    return 1

raise SystemExit(asyncio.run(main()))
"#;
const TOKENS_FILE: &str = "oidc_tokens.json";
const WHOAMI_FILE: &str = "whoami_cache.json";
const MODELS_CACHE_FILE: &str = "model_catalog_cache.json";
/// Bound for local auth files and live billing responses.
const MAX_PROBE_BYTES: usize = 64 * 1024;
/// Bound for structural validation of the token file (never sent anywhere).
const MAX_TOKEN_FILE_BYTES: usize = 1024 * 1024;
/// Bound for Vibe's managed `model_catalog_cache.json`.
const MAX_MODEL_CATALOG_BYTES: usize = 4 * 1024 * 1024;
const MAX_MODEL_CATALOG_MODELS: usize = 512;
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const DEFAULT_API_BASE: &str = "https://api.mistral.ai";
/// Canonical Mistral API origins the billing probe may contact.
const ALLOWED_API_ORIGINS: [&str; 3] = [
    "https://api.mistral.ai",
    "https://api.eu.mistral.ai",
    "https://api.us.mistral.ai",
];
/// Vibe's OIDC token entry key inside `oidc_tokens.json` envelopes.
const OIDC_TOKENS_ENTRY: &str = "cli-oidc:v1:tokens";
/// Cache key written when CAM persists a live `/v1/models` observation.
const CAM_MODELS_CACHE_KEY: &str = "cam:v1:models";
/// Fallback selectable reasoning efforts when Mistral's `/v1/models` entries
/// do not carry explicit thinking/reasoning effort metadata.
const DEFAULT_VIBE_SUPPORTED_EFFORTS: [&str; 3] = ["low", "medium", "high"];
const DEFAULT_VIBE_EFFORT: &str = "high";

type LoginRunner = fn(&Path) -> io::Result<i32>;

/// Bodies returned by a billing probe: `/v1/billing/budget` and, best effort,
/// `/v1/billing/subscription`.
pub type BillingBodies = (Vec<u8>, Option<Vec<u8>>);

/// Injectable billing transport: `(api_base, bearer, timeout) -> bodies`.
///
/// `api_base` has already passed the origin allowlist. Production uses a
/// bounded HTTPS client; tests inject a local fake so no network is touched.
pub type BillingProbe = Arc<dyn Fn(&str, &str, Duration) -> Option<BillingBodies> + Send + Sync>;

/// Injectable models catalog transport: `(api_base, bearer, timeout) -> body`.
///
/// `api_base` has already passed the origin allowlist. Production uses a
/// bounded HTTPS client against `{api_base}/v1/models`; tests inject a local
/// fake so no network is touched.
pub type ModelsProbe = Arc<dyn Fn(&str, &str, Duration) -> Option<Vec<u8>> + Send + Sync>;

#[derive(Default)]
pub struct VibeCliAdapter {
    /// Injected user home. `Some` is a hermetic context: no process
    /// environment, `PATH` lookup, real application directory or network.
    home: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    working_directory: Option<PathBuf>,
    program: Option<PathBuf>,
    login_runner: Option<LoginRunner>,
    /// Hermetic API key standing in for the native process `MISTRAL_API_KEY`.
    api_key: Option<Vec<u8>>,
    billing_probe: Option<BillingProbe>,
    models_probe: Option<ModelsProbe>,
}

impl std::fmt::Debug for VibeCliAdapter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VibeCliAdapter")
            .field("home", &self.home)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl VibeCliAdapter {
    /// Root all state below `home` and ignore the process environment. Manager
    /// metadata defaults to `{home}/.coding-agent-manager`; the ambient Vibe
    /// home is `{home}/.vibe`.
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

    /// Replace `vibe` with an executable fixture (fixed arguments preserved).
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Complete an isolated login without an interactive CLI in tests.
    pub fn with_login_runner(mut self, runner: LoginRunner) -> Self {
        self.login_runner = Some(runner);
        self
    }

    /// Hermetic stand-in for the native `MISTRAL_API_KEY` import.
    #[doc(hidden)]
    pub fn with_test_api_key(mut self, key: &str) -> Self {
        self.api_key = Some(key.as_bytes().to_vec());
        self
    }

    /// Inject the billing transport. Without one, a hermetic adapter never
    /// touches the network.
    #[doc(hidden)]
    pub fn with_billing_probe(mut self, probe: BillingProbe) -> Self {
        self.billing_probe = Some(probe);
        self
    }

    /// Inject the models catalog transport. Without one, a hermetic adapter
    /// never touches the network.
    #[doc(hidden)]
    pub fn with_models_probe(mut self, probe: ModelsProbe) -> Self {
        self.models_probe = Some(probe);
        self
    }

    pub(crate) fn clone_for_login_task(&self) -> Self {
        Self {
            home: self.home.clone(),
            data_dir: self.data_dir.clone(),
            working_directory: self.working_directory.clone(),
            program: self.program.clone(),
            login_runner: self.login_runner,
            api_key: self.api_key.clone(),
            billing_probe: self.billing_probe.clone(),
            models_probe: self.models_probe.clone(),
        }
    }

    fn validate_pending_oauth_account(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_write(
                "only an unselected pending Vibe account can begin OAuth login",
            ));
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(config_write(
                "Vibe OAuth login requires an OAuth pending account",
            ));
        }
        Ok(())
    }

    pub(crate) fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_pending_oauth_account(account)?;
        let home = self.managed_home(account)?;
        let _operation = HomeOperationGuard::acquire(&home)?;
        ensure_private_managed_home(&self.resolved_data_dir()?, &home)?;
        match fs::symlink_metadata(home.join(TOKENS_FILE)) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(config_write(
                        "managed Vibe OIDC tokens are not a regular non-symlink file",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(config_write(format!(
                    "managed Vibe OIDC tokens cannot be inspected ({})",
                    error.kind()
                )))
            }
        }
        Ok(PreparedPendingOAuthHome {
            path: home,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }

    pub(crate) fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        validate_metadata(account)?;
        if account.state == StoredAccountState::Deleting {
            return Err(config_write(
                "cannot re-authenticate a Vibe account that is being deleted",
            ));
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(config_write("Vibe OAuth login requires an OAuth account"));
        }
        let home = self.managed_home(account)?;
        let _operation = HomeOperationGuard::acquire(&home)?;
        ensure_private_managed_home(&self.resolved_data_dir()?, &home)?;
        Ok(PreparedPendingOAuthHome {
            path: home,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }

    pub(crate) async fn run_pending_oauth_login(
        &self,
        home: &Path,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<crate::login::LoginUrlHandoff>,
    ) -> std::result::Result<(), super::OAuthLoginRunError> {
        if *cancel.borrow() {
            return Err(super::OAuthLoginRunError::Cancelled);
        }
        if plan == PendingOAuthHomePlan::RecoveredExistingMarker {
            return Ok(());
        }
        let _operation =
            HomeOperationGuard::acquire(home).map_err(super::OAuthLoginRunError::Failed)?;
        if let Some(handoff) = handoff {
            if self.login_runner.is_none() {
                if self.home.is_some() {
                    return Err(super::OAuthLoginRunError::Failed(config_write(
                        "refusing a native authorization handoff against an injected home",
                    )));
                }
                let command = self.build_oauth_handoff_command(home);
                return crate::login::run_vendor_oauth_handoff(
                    command,
                    PROVIDER_ID,
                    cancel,
                    handoff,
                )
                .await;
            }
        }
        let adapter = self.clone_for_login_task();
        let home = home.to_path_buf();
        let result = tokio::task::spawn_blocking(move || adapter.run_login(&home)).await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(super::OAuthLoginRunError::Failed(error)),
            Err(_) => Err(super::OAuthLoginRunError::Failed(config_write(
                "Vibe login task failed",
            ))),
        }
    }

    fn build_oauth_handoff_command(&self, home: &Path) -> Command {
        let program = self.program();
        let mut command = if let Some(python) = resolve_vibe_python_interpreter(&program) {
            let mut cmd = Command::new(python);
            cmd.args(["-u", "-c", HEADLESS_OIDC_SCRIPT]);
            cmd
        } else {
            let mut cmd = Command::new(program);
            cmd.arg("--setup");
            cmd
        };
        command
            .env(HOME_ENV, home)
            .env(TOKEN_STORE_ENV, TOKEN_STORE_FILE)
            .env(CLI_OIDC_ENABLED_ENV, "1")
            .env_remove(API_KEY_ENV)
            .current_dir(home);
        command
    }

    pub(crate) fn finish_pending_oauth_login(&self, home: &Path) -> Result<()> {
        let _operation = HomeOperationGuard::acquire(home)?;
        gate_managed_home(home, true)
    }

    fn ambient_home(&self) -> Option<PathBuf> {
        if let Some(home) = &self.home {
            return Some(home.join(".vibe"));
        }
        if let Some(explicit) = std::env::var_os(HOME_ENV).filter(|value| !value.is_empty()) {
            return Some(PathBuf::from(explicit));
        }
        home_dir().map(|home| home.join(".vibe"))
    }

    fn resolved_data_dir(&self) -> Result<PathBuf> {
        let directory = self.data_dir.clone().or_else(|| {
            if self.home.is_some() {
                None
            } else {
                paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf())
            }
        });
        let directory =
            directory.ok_or_else(|| config_write("application data directory unavailable"))?;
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

    fn managed_home(&self, account: &StoredAccountMetadata) -> Result<PathBuf> {
        validate_metadata(account)?;
        if account.material != StoredAccountMaterial::VendorHome {
            return Err(config_write(
                "only a vendor-home Vibe account owns a managed directory",
            ));
        }
        Ok(managed_account_dir(
            &self.resolved_data_dir()?,
            PROVIDER_ID,
            &account.id,
        ))
    }

    fn program(&self) -> PathBuf {
        self.program
            .clone()
            .unwrap_or_else(|| PathBuf::from("vibe"))
    }

    fn stored_accounts(&self) -> Result<Vec<StoredAccountMetadata>> {
        let Some(data_dir) = self.data_dir.clone().or_else(|| {
            if self.home.is_some() {
                None
            } else {
                paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf())
            }
        }) else {
            return Ok(Vec::new());
        };
        let registry_path = paths::stored_accounts_path(&data_dir);
        // Listing is read-only: an absent registry holds no accounts, and
        // loading it would create the data directory and its lock file.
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

    fn import_api_key(&self) -> Result<Secret> {
        let bytes = match (&self.home, &self.api_key) {
            (Some(_), key) => key.clone(),
            (None, _) => std::env::var(API_KEY_ENV).ok().map(String::into_bytes),
        }
        .filter(|bytes| !bytes.is_empty());
        let Some(bytes) = bytes else {
            return Err(Error::CredentialStoreUnavailable(
                "MISTRAL_API_KEY is not set for this native process".to_string(),
            ));
        };
        let valid = bytes.len() <= MAX_API_KEY_BYTES
            && std::str::from_utf8(&bytes)
                .is_ok_and(|text| !text.chars().any(|c| c.is_whitespace() || c.is_control()));
        if !valid {
            return Err(Error::CredentialStoreUnavailable(
                "MISTRAL_API_KEY is not a valid header-safe key".to_string(),
            ));
        }
        Ok(Secret::new(bytes))
    }

    fn run_login(&self, managed_home: &Path) -> Result<()> {
        let status = if let Some(runner) = self.login_runner {
            runner(managed_home).map_err(|error| {
                config_write(format!("vibe setup could not start ({})", error.kind()))
            })?
        } else {
            Command::new(self.program())
                .arg("--setup")
                .current_dir(self.resolved_working_directory()?)
                .env(HOME_ENV, managed_home)
                .env(TOKEN_STORE_ENV, TOKEN_STORE_FILE)
                .env(CLI_OIDC_ENABLED_ENV, "1")
                .env_remove(API_KEY_ENV)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .map_err(|error| {
                    config_write(format!("vibe setup could not start ({})", error.kind()))
                })?
                .code()
                .unwrap_or(-1)
        };
        if status != 0 {
            return Err(config_write(format!(
                "vibe setup exited unsuccessfully (status {status})"
            )));
        }
        Ok(())
    }

    /// One bounded billing observation for a complete OAuth account.
    ///
    /// `Ok(None)` is "no signal" for every operational failure; only a
    /// metadata/binding mismatch is an error.
    fn budget_for_account(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<Option<VibeBudget>> {
        validate_metadata(account)?;
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
            || account.state != StoredAccountState::Complete
        {
            return Ok(None);
        }
        let home = self.managed_home(account)?;
        let mut timeout = PROBE_TIMEOUT;
        if let Some(deadline) = deadline {
            match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) if !remaining.is_zero() => timeout = timeout.min(remaining),
                _ => return Ok(None),
            }
        }
        let Ok(_operation) = HomeOperationGuard::acquire(&home) else {
            return Ok(None);
        };
        if validate_directory(&home, "managed Vibe home").is_err() {
            return Ok(None);
        }
        Ok(self.probe_budget(&home, timeout))
    }

    fn refresh_oidc_tokens(
        &self,
        vibe_home: &Path,
        timeout: Duration,
        force_refresh: bool,
    ) -> bool {
        if self.home.is_some()
            || self.billing_probe.is_some()
            || self.models_probe.is_some()
            || timeout.is_zero()
        {
            return false;
        }
        let Some(python) = resolve_vibe_python_interpreter(&self.program()) else {
            return false;
        };
        let script = if force_refresh {
            FORCE_REFRESH_OIDC_SCRIPT
        } else {
            REFRESH_OIDC_SCRIPT
        };
        let Ok(mut child) = Command::new(python)
            .args(["-c", script])
            .current_dir(vibe_home)
            .env(HOME_ENV, vibe_home)
            .env(TOKEN_STORE_ENV, TOKEN_STORE_FILE)
            .env(CLI_OIDC_ENABLED_ENV, "1")
            .env_remove(API_KEY_ENV)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let deadline = Instant::now() + timeout.min(PROBE_TIMEOUT);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        let _ = child.kill();
                        let _ = child.wait();
                        return false;
                    };
                    std::thread::sleep(remaining.min(Duration::from_millis(25)));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        }
    }

    fn probe_budget(&self, vibe_home: &Path, timeout: Duration) -> Option<VibeBudget> {
        let deadline = Instant::now() + timeout;
        let can_refresh = self.home.is_none() && self.billing_probe.is_none();
        let mut bearer = read_bearer(vibe_home)?;
        let mut refreshed = false;

        if bearer_is_expired(&bearer) {
            if !can_refresh || !bearer.has_refresh_token {
                return None;
            }
            let remaining = deadline.checked_duration_since(Instant::now())?;
            if remaining.is_zero() || !self.refresh_oidc_tokens(vibe_home, remaining, false) {
                return None;
            }
            refreshed = true;
            bearer = read_bearer(vibe_home)?;
            if bearer_is_expired(&bearer) {
                return None;
            }
        }
        let api_base = resolve_api_base(vibe_home)?;
        let (budget, subscription) = match &self.billing_probe {
            Some(probe) => {
                let remaining = deadline.checked_duration_since(Instant::now())?;
                if remaining.is_zero() {
                    return None;
                }
                probe(&api_base, bearer.token.as_str(), remaining)?
            }
            None if self.home.is_some() => return None,
            None => {
                let remaining = deadline.checked_duration_since(Instant::now())?;
                if remaining.is_zero() {
                    return None;
                }
                match http_billing_probe(&api_base, &bearer, remaining) {
                    HttpProbeOutcome::Ok(bodies) => bodies,
                    HttpProbeOutcome::Unauthorized if !refreshed && bearer.has_refresh_token => {
                        let refresh_remaining = deadline.checked_duration_since(Instant::now())?;
                        if refresh_remaining.is_zero()
                            || !self.refresh_oidc_tokens(vibe_home, refresh_remaining, true)
                        {
                            return None;
                        }
                        let refreshed_bearer = read_bearer(vibe_home)?;
                        if bearer_is_expired(&refreshed_bearer) {
                            return None;
                        }
                        let retry_remaining = deadline.checked_duration_since(Instant::now())?;
                        if retry_remaining.is_zero() {
                            return None;
                        }
                        match http_billing_probe(&api_base, &refreshed_bearer, retry_remaining) {
                            HttpProbeOutcome::Ok(bodies) => bodies,
                            HttpProbeOutcome::Unauthorized | HttpProbeOutcome::Failed => {
                                return None
                            }
                        }
                    }
                    HttpProbeOutcome::Unauthorized | HttpProbeOutcome::Failed => return None,
                }
            }
        };
        parse_vibe_billing_budget(&budget, subscription.as_deref())
    }

    fn can_probe_models(&self) -> bool {
        self.models_probe.is_some()
            || super::catalog_refresh::allows_live_model_catalog_fetch(
                self.home.as_deref(),
                self.data_dir.as_deref(),
            )
    }

    fn probe_models(
        &self,
        vibe_home: &Path,
        timeout: Duration,
    ) -> Option<(ModelsObservation, i64)> {
        if !self.can_probe_models() {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let can_refresh = self.models_probe.is_none()
            && super::catalog_refresh::allows_live_model_catalog_fetch(
                self.home.as_deref(),
                self.data_dir.as_deref(),
            );
        let mut bearer = read_bearer(vibe_home)?;
        let mut refreshed = false;

        if bearer_is_expired(&bearer) {
            if !can_refresh || !bearer.has_refresh_token {
                return None;
            }
            let remaining = deadline.checked_duration_since(Instant::now())?;
            if remaining.is_zero() || !self.refresh_oidc_tokens(vibe_home, remaining, false) {
                return None;
            }
            refreshed = true;
            bearer = read_bearer(vibe_home)?;
            if bearer_is_expired(&bearer) {
                return None;
            }
        }
        let api_base = resolve_api_base(vibe_home)?;
        let body = match &self.models_probe {
            Some(probe) => {
                let remaining = deadline.checked_duration_since(Instant::now())?;
                if remaining.is_zero() {
                    return None;
                }
                probe(&api_base, bearer.token.as_str(), remaining)?
            }
            None if !can_refresh => return None,
            None => {
                let remaining = deadline.checked_duration_since(Instant::now())?;
                if remaining.is_zero() {
                    return None;
                }
                match http_models_probe(&api_base, &bearer, remaining) {
                    HttpModelsOutcome::Ok(body) => body,
                    HttpModelsOutcome::Unauthorized if !refreshed && bearer.has_refresh_token => {
                        let refresh_remaining = deadline.checked_duration_since(Instant::now())?;
                        if refresh_remaining.is_zero()
                            || !self.refresh_oidc_tokens(vibe_home, refresh_remaining, true)
                        {
                            return None;
                        }
                        let refreshed_bearer = read_bearer(vibe_home)?;
                        if bearer_is_expired(&refreshed_bearer) {
                            return None;
                        }
                        let retry_remaining = deadline.checked_duration_since(Instant::now())?;
                        if retry_remaining.is_zero() {
                            return None;
                        }
                        match http_models_probe(&api_base, &refreshed_bearer, retry_remaining) {
                            HttpModelsOutcome::Ok(body) => body,
                            HttpModelsOutcome::Unauthorized | HttpModelsOutcome::Failed => {
                                return None;
                            }
                        }
                    }
                    HttpModelsOutcome::Unauthorized | HttpModelsOutcome::Failed => return None,
                }
            }
        };
        let now_ts = OffsetDateTime::now_utc().unix_timestamp();
        let now = OffsetDateTime::from_unix_timestamp(now_ts).ok()?;
        let observed = parse_vibe_api_models_observation(&body, now)?;
        Some((observed, now_ts))
    }

    fn fetch_and_cache_models(&self, home: &Path) -> Result<Option<ModelsObservation>> {
        if !self.can_probe_models() {
            return Ok(None);
        }
        let Ok(_operation) = HomeOperationGuard::acquire(home) else {
            return Ok(None);
        };
        if validate_directory(home, "managed Vibe home").is_err() {
            return Ok(None);
        }
        let Some((observed, stored_at_timestamp)) = self.probe_models(home, PROBE_TIMEOUT) else {
            return Ok(None);
        };
        persist_vibe_model_catalog_cache(home, &observed, stored_at_timestamp)?;
        Ok(Some(observed))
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

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_bare_command_name(path: &Path) -> bool {
    let mut components = path.components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

fn resolve_executable_path_in(program: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if program.as_os_str().is_empty() {
        return None;
    }
    if program.is_absolute() {
        return is_executable_file(program).then(|| program.to_path_buf());
    }
    if !is_bare_command_name(program) {
        return None;
    }
    let path_env = path_env?;
    for directory in std::env::split_paths(path_env) {
        if directory.as_os_str().is_empty() || !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn read_shebang_line(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buffer = Vec::new();
    file.take(MAX_SHEBANG_BYTES as u64 + 1)
        .read_to_end(&mut buffer)
        .ok()?;
    if !buffer.starts_with(b"#!") {
        return None;
    }
    let end = match buffer.iter().position(|byte| *byte == b'\n') {
        Some(index) if index <= MAX_SHEBANG_BYTES => index,
        Some(_) => return None,
        None if buffer.len() >= MAX_SHEBANG_BYTES => return None,
        None => buffer.len(),
    };
    let line = std::str::from_utf8(&buffer[..end]).ok()?;
    Some(line.trim_end_matches('\r').to_string())
}

fn is_python_binary_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    if stem == "python" || stem == "python3" {
        return true;
    }
    let Some(minor) = stem.strip_prefix("python3.") else {
        return false;
    };
    let digits = minor.strip_suffix('t').unwrap_or(minor);
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
}

fn parse_python_shebang_in(first_line: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let body = first_line.strip_prefix("#!")?.trim();
    if body.is_empty() {
        return None;
    }
    let direct_path = Path::new(body);
    if direct_path.is_absolute()
        && is_python_binary_name(direct_path)
        && is_executable_file(direct_path)
    {
        return Some(direct_path.to_path_buf());
    }
    let mut tokens = body.split_ascii_whitespace();
    let first = tokens.next()?;
    let first_path = Path::new(first);
    if !first_path.is_absolute() {
        return None;
    }
    if is_python_binary_name(first_path) {
        return is_executable_file(first_path).then(|| first_path.to_path_buf());
    }
    let is_env = first_path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "env");
    if !is_env || !is_executable_file(first_path) {
        return None;
    }
    while let Some(token) = tokens.next() {
        if token == "-S" {
            continue;
        }
        let target = if token == "--" {
            tokens.next()?
        } else if token.starts_with('-') {
            return None;
        } else {
            token
        };
        let candidate = Path::new(target);
        if (!candidate.is_absolute() && !is_bare_command_name(candidate))
            || !is_python_binary_name(candidate)
        {
            return None;
        }
        return resolve_executable_path_in(candidate, path_env);
    }
    None
}

fn resolve_vibe_python_interpreter_in(program: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let executable = resolve_executable_path_in(program, path_env)?;
    let shebang = read_shebang_line(&executable)?;
    parse_python_shebang_in(&shebang, path_env)
}

fn resolve_vibe_python_interpreter(program: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH");
    resolve_vibe_python_interpreter_in(program, path_env.as_deref())
}

fn validate_metadata(account: &StoredAccountMetadata) -> Result<()> {
    if account.provider_id != PROVIDER_ID {
        return Err(Error::UnknownProvider(account.provider_id.clone()));
    }
    if !account_id_is_safe(&account.id) || account.id == AMBIENT_ACCOUNT_ID {
        return Err(config_write(
            "account id is not a safe managed path component",
        ));
    }
    let matches_oauth = account.auth_kind == AuthKind::OAuth
        && account.material == StoredAccountMaterial::VendorHome;
    let matches_api_key = account.auth_kind == AuthKind::ApiKey
        && matches!(
            account.material,
            StoredAccountMaterial::VendorHome | StoredAccountMaterial::CredentialStore
        );
    if !matches_oauth && !matches_api_key {
        return Err(config_write(
            "stored account metadata does not match a Vibe lifecycle",
        ));
    }
    Ok(())
}

fn validate_api_key_bytes(bytes: &[u8]) -> Result<()> {
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_API_KEY_BYTES
        && std::str::from_utf8(bytes)
            .is_ok_and(|text| !text.chars().any(|c| c.is_whitespace() || c.is_control()));
    if valid {
        Ok(())
    } else {
        Err(Error::CredentialStoreUnavailable(
            "MISTRAL_API_KEY is not a valid header-safe key".to_string(),
        ))
    }
}

fn validate_existing_api_key_slot(home: &Path) -> Result<()> {
    let key_path = home.join(API_KEY_FILE);
    match fs::symlink_metadata(&key_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(config_write(
                    "managed Vibe API key is not a regular non-symlink file",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(config_write("managed Vibe API key is not owner-only"));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(config_write(format!(
            "managed Vibe API key cannot be inspected ({})",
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
        (provider.as_path(), "Vibe provider directory"),
        (home, "managed Vibe home"),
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
                "managed Vibe API key cannot be inspected ({})",
                error.kind()
            )))
        }
    };
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(config_read(
            "managed Vibe API key is not a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if link_meta.permissions().mode() & 0o077 != 0 {
            return Err(config_read("managed Vibe API key is not owner-only"));
        }
    }
    if usize::try_from(link_meta.len()).map_or(true, |len| len == 0 || len > MAX_API_KEY_BYTES) {
        return Err(config_read(
            "managed Vibe API key does not meet size bounds",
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
            "managed Vibe API key cannot be opened ({})",
            error.kind()
        ))
    })?;
    let fd_meta = file.metadata().map_err(|error| {
        config_read(format!(
            "managed Vibe API key cannot be verified ({})",
            error.kind()
        ))
    })?;
    if !fd_meta.is_file() {
        return Err(config_read("managed Vibe API key is not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(config_read("managed Vibe API key changed while opening"));
        }
        if fd_meta.permissions().mode() & 0o077 != 0 {
            return Err(config_read("managed Vibe API key is not owner-only"));
        }
    }
    #[cfg(windows)]
    {
        let file_identity = file
            .try_clone()
            .and_then(same_file::Handle::from_file)
            .map_err(|error| {
                config_read(format!(
                    "managed Vibe API key identity cannot be verified ({})",
                    error.kind()
                ))
            })?;
        let path_identity = same_file::Handle::from_path(&path).map_err(|error| {
            config_read(format!(
                "managed Vibe API key identity cannot be rechecked ({})",
                error.kind()
            ))
        })?;
        if file_identity != path_identity {
            return Err(config_read("managed Vibe API key changed while opening"));
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_API_KEY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            config_read(format!(
                "managed Vibe API key cannot be read ({})",
                error.kind()
            ))
        })?;
    validate_api_key_bytes(&bytes)
        .map_err(|_| config_read("managed Vibe API key is not a valid header-safe key"))?;
    Ok(Some(bytes))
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
        (provider.as_path(), "Vibe provider directory"),
        (home, "managed Vibe home"),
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

/// Read a bounded regular non-symlink file; `Ok(None)` when absent. The buffer
/// is zeroized on drop because it may hold bearer tokens.
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if usize::try_from(metadata.len()).map_or(true, |len| len > max_bytes) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(max_bytes as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(bytes))
}

/// Structure and permissions of the OIDC token file; values are never exposed.
fn validate_oidc_tokens(home: &Path) -> Result<()> {
    let path = home.join(TOKENS_FILE);
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        config_write(format!(
            "managed Vibe OIDC tokens cannot be inspected ({})",
            error.kind()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(config_write(
            "managed Vibe OIDC tokens are not a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(config_write("managed Vibe OIDC tokens are not owner-only"));
        }
    }
    let bytes = read_bounded_regular_file(&path, MAX_TOKEN_FILE_BYTES)
        .map_err(|error| {
            config_write(format!(
                "managed Vibe OIDC tokens cannot be read ({})",
                error.kind()
            ))
        })?
        .ok_or_else(|| config_write("managed Vibe OIDC tokens are missing"))?;
    match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(object)) if !object.is_empty() => Ok(()),
        _ => Err(config_write(
            "managed Vibe OIDC tokens are not a non-empty JSON object",
        )),
    }
}

fn gate_managed_home(home: &Path, require_tokens: bool) -> Result<()> {
    validate_directory(home, "managed Vibe home")?;
    if require_tokens {
        validate_oidc_tokens(home)?;
    }
    Ok(())
}

fn ambient_tokens_present(vibe_home: &Path) -> bool {
    match fs::symlink_metadata(vibe_home.join(TOKENS_FILE)) {
        Ok(metadata) => !metadata.file_type().is_symlink() && metadata.is_file(),
        Err(_) => false,
    }
}

static ACTIVE_HOME_OPERATIONS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

struct HomeOperationGuard {
    home: PathBuf,
}

impl HomeOperationGuard {
    fn acquire(home: &Path) -> Result<Self> {
        let mut active = active_home_operations()?;
        if !active.insert(home.to_path_buf()) {
            return Err(config_write(
                "another manager operation is already using this Vibe home",
            ));
        }
        Ok(Self {
            home: home.to_path_buf(),
        })
    }
}

impl Drop for HomeOperationGuard {
    fn drop(&mut self) {
        if let Ok(mut active) = active_home_operations() {
            active.remove(&self.home);
        }
    }
}

fn active_home_operations() -> Result<MutexGuard<'static, HashSet<PathBuf>>> {
    ACTIVE_HOME_OPERATIONS
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .map_err(|_| config_write("Vibe home operation lock is poisoned"))
}

// ---------------------------------------------------------------------------
// Billing probe
// ---------------------------------------------------------------------------

const MAX_TENANT_HEADER_BYTES: usize = 256;
const ORGANIZATION_ID_HEADER: &str = "x-external-organization-id";
const WORKSPACE_ID_HEADER: &str = "x-external-workspace-id";

/// Bearer token plus optional expiry (seconds) and tenant identifiers read
/// from `oidc_tokens.json`.
struct Bearer {
    token: Zeroizing<String>,
    expires_at_secs: Option<f64>,
    has_refresh_token: bool,
    organization_id: Option<String>,
    workspace_id: Option<String>,
}

fn read_bearer(vibe_home: &Path) -> Option<Bearer> {
    let token_bytes =
        read_bounded_regular_file(&vibe_home.join(TOKENS_FILE), MAX_PROBE_BYTES).ok()??;
    let token_root: Value = serde_json::from_slice(&token_bytes).ok()?;
    drop(token_bytes);
    extract_bearer(&token_root)
}

fn bearer_is_expired(bearer: &Bearer) -> bool {
    bearer
        .expires_at_secs
        .is_some_and(|expires_at| expires_at <= OffsetDateTime::now_utc().unix_timestamp() as f64)
}

fn validate_tenant_header(value: Option<&Value>) -> Option<String> {
    let raw = value.and_then(Value::as_str)?.trim();
    if raw.is_empty()
        || raw.len() > MAX_TENANT_HEADER_BYTES
        || !raw.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(raw.to_string())
}

fn validate_bearer_header_value(raw: &[u8]) -> bool {
    !raw.is_empty()
        && !raw.first().is_some_and(u8::is_ascii_whitespace)
        && !raw.last().is_some_and(u8::is_ascii_whitespace)
        && raw
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
}

fn parse_expiry_secs(raw: &Value) -> Option<f64> {
    let value = raw
        .as_f64()
        .filter(|value| value.is_finite() && *value > 0.0)?;
    // Tolerate millisecond epochs.
    let secs = if value > 1.0e11 {
        value / 1000.0
    } else {
        value
    };
    secs.is_finite().then_some(secs)
}

fn bearer_from_token_object(object: &Map<String, Value>) -> Option<Bearer> {
    let selected_id_token = match object.get("id_token") {
        Some(Value::String(raw)) => {
            if !raw
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            {
                return None;
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if validate_bearer_header_value(trimmed.as_bytes()) {
                Some(trimmed)
            } else {
                return None;
            }
        }
        None | Some(Value::Null) => None,
        Some(_) => return None,
    };
    let (token, raw_expiry) = match selected_id_token {
        Some(id_token) => {
            let expiry = match object.get("id_token_expires_at") {
                None | Some(Value::Null) => object.get("expires_at"),
                some => some,
            };
            (id_token, expiry)
        }
        None => {
            let access_token = match object.get("access_token") {
                Some(Value::String(raw)) => {
                    if !raw
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
                    {
                        return None;
                    }
                    let trimmed = raw.trim();
                    if validate_bearer_header_value(trimmed.as_bytes()) {
                        trimmed
                    } else {
                        return None;
                    }
                }
                None | Some(_) => return None,
            };
            (access_token, object.get("expires_at"))
        }
    };
    let expires_at_secs = match raw_expiry {
        None | Some(Value::Null) => None,
        Some(raw) => Some(parse_expiry_secs(raw)?),
    };
    let has_refresh_token = object
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty());
    let tenant = object.get("tenant").and_then(Value::as_object);
    let organization_id = tenant.and_then(|map| validate_tenant_header(map.get("organization_id")));
    let workspace_id = tenant.and_then(|map| validate_tenant_header(map.get("workspace_id")));
    Some(Bearer {
        token: Zeroizing::new(token.to_string()),
        expires_at_secs,
        has_refresh_token,
        organization_id,
        workspace_id,
    })
}

fn bearer_from_candidate(value: &Value) -> Option<Bearer> {
    match value {
        Value::Object(object) => bearer_from_token_object(object),
        Value::String(text) => {
            let text = Zeroizing::new(text.clone());
            match serde_json::from_str::<Value>(&text).ok()? {
                Value::Object(object) => bearer_from_token_object(&object),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Extract the bearer from a flat document or a Vibe envelope. Token text never
/// reaches an error or log.
fn extract_bearer(root: &Value) -> Option<Bearer> {
    if let Some(bearer) = root.as_object().and_then(bearer_from_token_object) {
        return Some(bearer);
    }
    root.get(OIDC_TOKENS_ENTRY)
        .and_then(bearer_from_candidate)
        .or_else(|| {
            root.get("entries")
                .and_then(|entries| entries.get(OIDC_TOKENS_ENTRY))
                .and_then(bearer_from_candidate)
        })
}

fn whoami_api_base(root: &Value) -> Option<&str> {
    if let Some(base) = root
        .get("payload")
        .and_then(|payload| payload.get("api_base"))
        .and_then(Value::as_str)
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
                .and_then(Value::as_i64)
                .unwrap_or(i64::MIN);
            Some((stored_at, key.as_str(), base))
        })
        .max()
        .map(|(_, _, base)| base)
}

/// Validate an advertised API base against the canonical Mistral origins.
///
/// Only the exact origins in [`ALLOWED_API_ORIGINS`] are accepted (scheme and
/// host case-insensitive; optional trailing `/`, `/v1`, or `/v1/`), so a
/// tampered `whoami_cache.json` can never redirect the bearer to another host,
/// port, or path. Returns the canonical origin without a trailing slash.
pub fn validate_api_base(raw: &str) -> Option<String> {
    const SCHEME: &str = "https://";
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_at_checked(SCHEME.len())?;
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if !scheme.eq_ignore_ascii_case(SCHEME) || !matches!(path, "" | "/" | "/v1" | "/v1/") {
        return None;
    }
    ALLOWED_API_ORIGINS
        .iter()
        .find(|origin| origin[SCHEME.len()..].eq_ignore_ascii_case(host))
        .map(|origin| (*origin).to_string())
}

fn resolve_api_base(vibe_home: &Path) -> Option<String> {
    match read_bounded_regular_file(&vibe_home.join(WHOAMI_FILE), MAX_PROBE_BYTES).ok()? {
        Some(bytes) => {
            let root: Value = serde_json::from_slice(&bytes).ok()?;
            match whoami_api_base(&root) {
                Some(raw) => validate_api_base(raw),
                None => Some(DEFAULT_API_BASE.to_string()),
            }
        }
        None => Some(DEFAULT_API_BASE.to_string()),
    }
}

enum BoundedGetOutcome {
    Ok(Vec<u8>),
    Unauthorized,
    Failed,
}

enum HttpProbeOutcome {
    Ok(BillingBodies),
    Unauthorized,
    Failed,
}

enum HttpModelsOutcome {
    Ok(Vec<u8>),
    Unauthorized,
    Failed,
}

async fn get_bounded(
    client: &reqwest::Client,
    url: &str,
    authorization: &reqwest::header::HeaderValue,
    organization_id: Option<&reqwest::header::HeaderValue>,
    workspace_id: Option<&reqwest::header::HeaderValue>,
    max_bytes: usize,
) -> BoundedGetOutcome {
    let mut request = client
        .get(url)
        .header(reqwest::header::AUTHORIZATION, authorization.clone())
        .header(reqwest::header::ACCEPT, "application/json");
    if let Some(org_id) = organization_id {
        request = request.header(ORGANIZATION_ID_HEADER, org_id.clone());
    }
    if let Some(ws_id) = workspace_id {
        request = request.header(WORKSPACE_ID_HEADER, ws_id.clone());
    }
    let Ok(mut response) = request.send().await else {
        return BoundedGetOutcome::Failed;
    };
    if response.status() == reqwest::StatusCode::UNAUTHORIZED {
        return BoundedGetOutcome::Unauthorized;
    }
    if response.status() != reqwest::StatusCode::OK {
        return BoundedGetOutcome::Failed;
    }
    let mut body = Vec::new();
    while let Some(chunk) = match response.chunk().await {
        Ok(chunk) => chunk,
        Err(_) => return BoundedGetOutcome::Failed,
    } {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return BoundedGetOutcome::Failed;
        }
        body.extend_from_slice(&chunk);
    }
    BoundedGetOutcome::Ok(body)
}

async fn fetch_billing(
    api_base: String,
    token: Zeroizing<String>,
    organization_id: Option<String>,
    workspace_id: Option<String>,
) -> HttpProbeOutcome {
    let header = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let Ok(mut authorization) = reqwest::header::HeaderValue::from_str(&header) else {
        return HttpProbeOutcome::Failed;
    };
    authorization.set_sensitive(true);
    let org_header = organization_id
        .as_deref()
        .and_then(|value| reqwest::header::HeaderValue::from_str(value).ok());
    let ws_header = workspace_id
        .as_deref()
        .and_then(|value| reqwest::header::HeaderValue::from_str(value).ok());
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
    else {
        return HttpProbeOutcome::Failed;
    };
    let budget = match get_bounded(
        &client,
        &format!("{api_base}/v1/billing/budget"),
        &authorization,
        org_header.as_ref(),
        ws_header.as_ref(),
        MAX_PROBE_BYTES,
    )
    .await
    {
        BoundedGetOutcome::Ok(body) => body,
        BoundedGetOutcome::Unauthorized => return HttpProbeOutcome::Unauthorized,
        BoundedGetOutcome::Failed => return HttpProbeOutcome::Failed,
    };
    let subscription = match get_bounded(
        &client,
        &format!("{api_base}/v1/billing/subscription"),
        &authorization,
        org_header.as_ref(),
        ws_header.as_ref(),
        MAX_PROBE_BYTES,
    )
    .await
    {
        BoundedGetOutcome::Ok(body) => Some(body),
        BoundedGetOutcome::Unauthorized | BoundedGetOutcome::Failed => None,
    };
    HttpProbeOutcome::Ok((budget, subscription))
}

async fn fetch_models(
    api_base: String,
    token: Zeroizing<String>,
    organization_id: Option<String>,
    workspace_id: Option<String>,
) -> HttpModelsOutcome {
    let header = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let Ok(mut authorization) = reqwest::header::HeaderValue::from_str(&header) else {
        return HttpModelsOutcome::Failed;
    };
    authorization.set_sensitive(true);
    let org_header = organization_id
        .as_deref()
        .and_then(|value| reqwest::header::HeaderValue::from_str(value).ok());
    let ws_header = workspace_id
        .as_deref()
        .and_then(|value| reqwest::header::HeaderValue::from_str(value).ok());
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
    else {
        return HttpModelsOutcome::Failed;
    };
    match get_bounded(
        &client,
        &format!("{api_base}/v1/models"),
        &authorization,
        org_header.as_ref(),
        ws_header.as_ref(),
        MAX_MODEL_CATALOG_BYTES,
    )
    .await
    {
        BoundedGetOutcome::Ok(body) => HttpModelsOutcome::Ok(body),
        BoundedGetOutcome::Unauthorized => HttpModelsOutcome::Unauthorized,
        BoundedGetOutcome::Failed => HttpModelsOutcome::Failed,
    }
}

/// Production billing transport. Runs on a dedicated thread with a private
/// current-thread runtime so it is safe to call from any context.
fn http_billing_probe(api_base: &str, bearer: &Bearer, timeout: Duration) -> HttpProbeOutcome {
    let api_base = api_base.to_string();
    let token = Zeroizing::new(bearer.token.as_str().to_string());
    let organization_id = bearer.organization_id.clone();
    let workspace_id = bearer.workspace_id.clone();
    let (sender, receiver) = mpsc::channel();
    if std::thread::Builder::new()
        .name("vibe-usage-probe".into())
        .spawn(move || {
            let result = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(async {
                    match tokio::time::timeout(
                        timeout,
                        fetch_billing(api_base, token, organization_id, workspace_id),
                    )
                    .await
                    {
                        Ok(outcome) => outcome,
                        Err(_) => HttpProbeOutcome::Failed,
                    }
                }),
                Err(_) => HttpProbeOutcome::Failed,
            };
            let _ = sender.send(result);
        })
        .is_err()
    {
        return HttpProbeOutcome::Failed;
    }
    receiver
        .recv_timeout(timeout + Duration::from_millis(500))
        .unwrap_or(HttpProbeOutcome::Failed)
}

/// Production models catalog transport. Runs on a dedicated thread with a
/// private current-thread runtime so it is safe to call from any context.
fn http_models_probe(api_base: &str, bearer: &Bearer, timeout: Duration) -> HttpModelsOutcome {
    let api_base = api_base.to_string();
    let token = Zeroizing::new(bearer.token.as_str().to_string());
    let organization_id = bearer.organization_id.clone();
    let workspace_id = bearer.workspace_id.clone();
    let (sender, receiver) = mpsc::channel();
    if std::thread::Builder::new()
        .name("vibe-models-probe".into())
        .spawn(move || {
            let result = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(async {
                    match tokio::time::timeout(
                        timeout,
                        fetch_models(api_base, token, organization_id, workspace_id),
                    )
                    .await
                    {
                        Ok(outcome) => outcome,
                        Err(_) => HttpModelsOutcome::Failed,
                    }
                }),
                Err(_) => HttpModelsOutcome::Failed,
            };
            let _ = sender.send(result);
        })
        .is_err()
    {
        return HttpModelsOutcome::Failed;
    }
    receiver
        .recv_timeout(timeout + Duration::from_millis(500))
        .unwrap_or(HttpModelsOutcome::Failed)
}

/// One parsed monthly Vibe subscription budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VibeBudget {
    /// Remaining monthly budget in basis points (`0..=10_000`).
    pub remaining_basis_points: u16,
    pub reset_time: Option<String>,
    /// Whether pay-as-you-go overage is enabled for the account.
    pub payg_enabled: bool,
    pub plan_name: Option<String>,
}

fn bounded_object(bytes: &[u8]) -> Option<Map<String, Value>> {
    if bytes.is_empty() || bytes.len() > MAX_PROBE_BYTES {
        return None;
    }
    match serde_json::from_slice::<Value>(bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

fn short_text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty() && text.len() <= 64)
        .map(str::to_string)
}

/// Parse Vibe's `/v1/billing/budget` (and optional `/v1/billing/subscription`)
/// bodies. `None` means no monthly Vibe budget exists or the budget body is
/// malformed (fail closed). A malformed optional subscription body is ignored
/// rather than discarding a valid budget.
pub fn parse_vibe_billing_budget(
    budget_bytes: &[u8],
    subscription_bytes: Option<&[u8]>,
) -> Option<VibeBudget> {
    let root = bounded_object(budget_bytes)?;
    let budget = root.get("vibe_budget")?.as_object()?;
    let initial_budget = budget.get("initial_budget").and_then(Value::as_f64)?;
    if !initial_budget.is_finite() || initial_budget <= 0.0 {
        return None;
    }
    let usage_percentage = budget.get("usage_percentage").and_then(Value::as_f64)?;
    if !usage_percentage.is_finite() || usage_percentage < 0.0 {
        return None;
    }
    let used_basis_points = (usage_percentage.clamp(0.0, 100.0) * 100.0).round() as u16;
    let subscription = subscription_bytes.and_then(bounded_object);
    let payg_enabled = budget
        .get("payg_enabled")
        .and_then(Value::as_bool)
        .or_else(|| {
            subscription
                .as_ref()
                .and_then(|map| map.get("vibe_payg_enabled"))
                .and_then(Value::as_bool)
        })
        .unwrap_or(false);
    Some(VibeBudget {
        remaining_basis_points: 10_000_u16.saturating_sub(used_basis_points),
        reset_time: short_text(budget.get("reset_at")),
        payg_enabled,
        plan_name: subscription
            .as_ref()
            .and_then(|map| short_text(map.get("plan_name"))),
    })
}

fn plan_label(budget: &VibeBudget) -> Option<String> {
    let name = budget.plan_name.as_ref()?;
    Some(if budget.payg_enabled {
        format!("{name} (PAYG)")
    } else {
        name.clone()
    })
}

fn normalize_reset_at(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if OffsetDateTime::parse(trimmed, &Rfc3339).is_ok() {
        return Some(trimmed.to_string());
    }
    if trimmed.len() == 10
        && trimmed.as_bytes()[4] == b'-'
        && trimmed.as_bytes()[7] == b'-'
        && trimmed
            .bytes()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit())
    {
        let candidate = format!("{trimmed}T00:00:00Z");
        return OffsetDateTime::parse(&candidate, &Rfc3339)
            .ok()
            .map(|_| candidate);
    }
    if trimmed.len() >= 19
        && matches!(trimmed.as_bytes()[10], b'T' | b't')
        && !trimmed.ends_with(['Z', 'z'])
    {
        let candidate = format!("{trimmed}Z");
        if OffsetDateTime::parse(&candidate, &Rfc3339).is_ok() {
            return Some(candidate);
        }
    }
    None
}

fn budget_snapshot(account: &StoredAccountMetadata, budget: &VibeBudget) -> Option<QuotaSnapshot> {
    let captured_at = OffsetDateTime::now_utc().format(&Rfc3339).ok()?;
    let used = 1.0 - f32::from(budget.remaining_basis_points) / 10_000.0;
    Some(QuotaSnapshot {
        account_id: account.id.clone(),
        model: None,
        // The included monthly budget. Pay-as-you-go overage is not a number
        // this signal can express; it is surfaced through the plan label.
        utilization: used.clamp(0.0, 1.0),
        window_label: Some("monthly".to_string()),
        resets_at: budget.reset_time.as_deref().and_then(normalize_reset_at),
        captured_at,
        source: QuotaSource::Api,
        account_incarnation: Some(account.account_incarnation.clone()),
    })
}

fn is_known_vibe_effort(value: &str) -> bool {
    matches!(
        value,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
    )
}

fn validate_vibe_model_id(raw: &str) -> Option<&str> {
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

/// Parse a bounded managed `model_catalog_cache.json` into a validated
/// [`ModelsObservation`]. Returns `None` on malformed, empty, or duplicate
/// payloads without exposing opaque account cache keys.
pub fn parse_vibe_model_catalog_observation(bytes: &[u8]) -> Option<ModelsObservation> {
    if bytes.is_empty() || bytes.len() > MAX_MODEL_CATALOG_BYTES {
        return None;
    }
    let root: Value = serde_json::from_slice(bytes).ok()?;
    let map = root.as_object()?;
    let mut selected_entry: Option<(Option<i64>, &str, &Vec<Value>)> = None;
    for (key, value) in map {
        let Some(entry) = value.as_object() else {
            continue;
        };
        let Some(raw_models) = entry
            .get("payload")
            .and_then(Value::as_object)
            .and_then(|payload| payload.get("models"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        let stored_at = entry.get("stored_at_timestamp").and_then(Value::as_i64);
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
    let (stored_at_timestamp, _, raw_models) = selected_entry?;
    if raw_models.is_empty() || raw_models.len() > MAX_MODEL_CATALOG_MODELS {
        return None;
    }
    let mut seen_ids = HashSet::new();
    let mut models = Vec::with_capacity(raw_models.len());
    for raw_model in raw_models {
        let object = raw_model.as_object()?;
        let id = validate_vibe_model_id(object.get("id")?.as_str()?)?.to_string();
        if !seen_ids.insert(id.clone()) {
            return None;
        }
        let mut efforts = Vec::new();
        let parameters = object.get("parameters").and_then(Value::as_object);
        if let Some(raw_efforts) = parameters
            .and_then(|params| params.get("reasoning"))
            .and_then(Value::as_array)
        {
            for item in raw_efforts {
                if let Some(raw_effort) = item.as_str() {
                    let normalized = raw_effort.trim().to_ascii_lowercase();
                    if is_known_vibe_effort(&normalized) && !efforts.contains(&normalized) {
                        efforts.push(normalized);
                    }
                }
            }
        }
        let default_effort = parameters
            .and_then(|params| params.get("default_reasoning"))
            .or_else(|| object.get("default_effort"))
            .and_then(Value::as_str)
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|normalized| efforts.iter().any(|effort| effort == normalized));
        models.push(ObservedModel {
            model_id: id,
            supported_efforts: (!efforts.is_empty()).then_some(efforts),
            default_effort,
            access: ModelAccessOutcome::UnknownAccess,
        });
    }
    models.sort_by(|left, right| left.model_id.cmp(&right.model_id));
    let fetched_at = stored_at_timestamp
        .and_then(|ts| OffsetDateTime::from_unix_timestamp(ts).ok())
        .and_then(|dt| dt.format(&Rfc3339).ok());
    let observed = ModelsObservation {
        models,
        provenance: Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::ManagedHomeCache,
            fetched_at,
            client_version: None,
            stale: false,
            principal_binding: None,
            access_basis: None,
        }),
    };
    validate_observed_models(&observed).ok()?;
    Some(observed)
}

fn extract_api_model_efforts(object: &Map<String, Value>) -> (Vec<String>, Option<String>) {
    let parameters = object.get("parameters").and_then(Value::as_object);
    let raw_efforts = parameters
        .and_then(|params| params.get("reasoning"))
        .and_then(Value::as_array)
        .or_else(|| object.get("thinking_levels").and_then(Value::as_array))
        .or_else(|| object.get("supported_efforts").and_then(Value::as_array))
        .or_else(|| object.get("reasoning_efforts").and_then(Value::as_array));

    let mut efforts = Vec::new();
    if let Some(raw_efforts) = raw_efforts {
        for item in raw_efforts {
            if let Some(raw_effort) = item.as_str() {
                let normalized = raw_effort.trim().to_ascii_lowercase();
                if is_known_vibe_effort(&normalized) && !efforts.contains(&normalized) {
                    efforts.push(normalized);
                }
            }
        }
    }

    if !efforts.is_empty() {
        let explicit_default = object
            .get("default_effort")
            .or_else(|| object.get("default_thinking_level"))
            .or_else(|| parameters.and_then(|params| params.get("default_reasoning")))
            .and_then(Value::as_str)
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|normalized| efforts.iter().any(|effort| effort == normalized));
        let default_effort = explicit_default.or_else(|| {
            ["high", "medium"]
                .into_iter()
                .find(|candidate| efforts.iter().any(|effort| effort == candidate))
                .map(str::to_string)
                .or_else(|| efforts.first().cloned())
        });
        return (efforts, default_effort);
    }

    (
        DEFAULT_VIBE_SUPPORTED_EFFORTS
            .iter()
            .map(|effort| (*effort).to_string())
            .collect(),
        Some(DEFAULT_VIBE_EFFORT.to_string()),
    )
}

/// Parse Mistral's OpenAI-compatible `GET /v1/models` response into a
/// validated [`ModelsObservation`]. Skips malformed or duplicate model entries
/// and fails closed (`None`) when the payload is invalid or yields zero valid
/// models.
fn parse_vibe_api_models_observation(
    bytes: &[u8],
    now: OffsetDateTime,
) -> Option<ModelsObservation> {
    if bytes.is_empty() || bytes.len() > MAX_MODEL_CATALOG_BYTES {
        return None;
    }
    let root: Value = serde_json::from_slice(bytes).ok()?;
    let data = root.as_object()?.get("data")?.as_array()?;
    if data.is_empty() {
        return None;
    }
    let mut seen_ids = HashSet::new();
    let mut models = Vec::with_capacity(data.len().min(MAX_MODEL_CATALOG_MODELS));
    for raw_model in data {
        let Some(object) = raw_model.as_object() else {
            continue;
        };
        let Some(raw_id) = object.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(valid_id) = validate_vibe_model_id(raw_id) else {
            continue;
        };
        let id = valid_id.to_string();
        if !seen_ids.insert(id.clone()) {
            continue;
        }
        let (supported_efforts, default_effort) = extract_api_model_efforts(object);
        models.push(ObservedModel {
            model_id: id,
            supported_efforts: Some(supported_efforts),
            default_effort,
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

fn serialize_vibe_model_catalog_cache(
    observed: &ModelsObservation,
    stored_at_timestamp: i64,
) -> Option<Vec<u8>> {
    let models: Vec<Value> = observed
        .models
        .iter()
        .map(|model| {
            let mut entry = Map::new();
            entry.insert("id".to_string(), Value::String(model.model_id.clone()));
            if let Some(efforts) = &model.supported_efforts {
                let mut parameters = Map::new();
                parameters.insert(
                    "reasoning".to_string(),
                    Value::Array(efforts.iter().cloned().map(Value::String).collect()),
                );
                if let Some(default_effort) = &model.default_effort {
                    parameters.insert(
                        "default_reasoning".to_string(),
                        Value::String(default_effort.clone()),
                    );
                }
                entry.insert("parameters".to_string(), Value::Object(parameters));
            }
            Value::Object(entry)
        })
        .collect();
    let mut payload = Map::new();
    payload.insert("models".to_string(), Value::Array(models));
    let mut cache_entry = Map::new();
    cache_entry.insert(
        "stored_at_timestamp".to_string(),
        Value::Number(stored_at_timestamp.into()),
    );
    cache_entry.insert("payload".to_string(), Value::Object(payload));
    let mut root = Map::new();
    root.insert(CAM_MODELS_CACHE_KEY.to_string(), Value::Object(cache_entry));
    let bytes = serde_json::to_vec(&Value::Object(root)).ok()?;
    if bytes.len() > MAX_MODEL_CATALOG_BYTES {
        return None;
    }
    parse_vibe_model_catalog_observation(&bytes)?;
    Some(bytes)
}

fn persist_vibe_model_catalog_cache(
    home: &Path,
    observed: &ModelsObservation,
    stored_at_timestamp: i64,
) -> Result<()> {
    validate_directory(home, "managed Vibe home")?;
    let path = home.join(MODELS_CACHE_FILE);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(config_write(
                "managed Vibe model_catalog_cache.json is not a regular non-symlink file",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(config_write(format!(
                "managed Vibe model_catalog_cache.json cannot be inspected ({})",
                error.kind()
            )));
        }
    }
    let bytes =
        serialize_vibe_model_catalog_cache(observed, stored_at_timestamp).ok_or_else(|| {
            config_write("managed Vibe model catalog cache serialization failed validation")
        })?;
    fsx::write_atomic(&path, &bytes)
}

impl ProviderAdapter for VibeCliAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "Mistral Vibe".to_string(),
            vendor: "Mistral AI".to_string(),
            auth_kinds: vec![AuthKind::OAuth, AuthKind::ApiKey],
            // Isolated `VIBE_HOME`, key injection and billing parsing are
            // implemented; no live vendor run has qualified them.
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
        if let Some(ambient) = self.ambient_home() {
            config_paths.push(ambient.join(TOKENS_FILE));
            config_paths.push(ambient.join(WHOAMI_FILE));
        }
        if let Ok(data_dir) = self.resolved_data_dir() {
            if let Ok(accounts) = self.stored_accounts() {
                for account in accounts
                    .iter()
                    .filter(|account| account.material == StoredAccountMaterial::VendorHome)
                {
                    let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
                    if account.auth_kind == AuthKind::ApiKey {
                        config_paths.push(home.join(API_KEY_FILE));
                    } else {
                        config_paths.push(home.join(TOKENS_FILE));
                        config_paths.push(home.join(WHOAMI_FILE));
                    }
                }
            }
        }
        config_paths
    }

    fn detect(&self) -> InstallState {
        let has_home = self.ambient_home().is_some_and(|home| home.is_dir());
        // A hermetic adapter must not consult the real `PATH`.
        let has_binary = self.home.is_none() && binary_on_path("vibe");
        if has_binary || has_home {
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
                let binding_matches = matches!(
                    (stored.auth_kind, stored.material),
                    (AuthKind::OAuth, StoredAccountMaterial::VendorHome)
                        | (AuthKind::ApiKey, StoredAccountMaterial::VendorHome)
                        | (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore)
                );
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
        if let Some(ambient) = self.ambient_home() {
            if ambient_tokens_present(&ambient)
                && !accounts
                    .iter()
                    .any(|account| account.id == AMBIENT_ACCOUNT_ID)
            {
                accounts.push(Account {
                    id: AMBIENT_ACCOUNT_ID.to_string(),
                    provider_id: PROVIDER_ID.to_string(),
                    label: "On-disk Vibe session (not manager-stored)".to_string(),
                    masked_identity: None,
                    auth_kind: AuthKind::OAuth,
                    is_active: false,
                    is_selected_for_launch: false,
                    is_stored: false,
                    is_incomplete: false,
                    expires_at: None,
                    account_incarnation: None,
                });
            }
        }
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
        if account.auth_kind == AuthKind::ApiKey {
            if account.material == StoredAccountMaterial::VendorHome {
                let data_dir = self.resolved_data_dir()?;
                let home = self.managed_home(account)?;
                let _operation = HomeOperationGuard::acquire(&home)?;
                if read_private_api_key(&data_dir, &home)?.is_none() {
                    return Err(config_write("managed Vibe API key is missing"));
                }
                return Ok(LaunchSpec::new(self.program())
                    .current_dir(cwd)
                    .credential_environment_inputs([API_KEY_ENV])
                    .set_private_file_secret_env(API_KEY_ENV, home.join(API_KEY_FILE)));
            }
            return Ok(LaunchSpec::new(self.program())
                .current_dir(cwd)
                .credential_environment_inputs([API_KEY_ENV])
                .set_secret_env(API_KEY_ENV));
        }
        let home = self.managed_home(account)?;
        let _operation = HomeOperationGuard::acquire(&home)?;
        gate_managed_home(&home, true)?;
        Ok(LaunchSpec::new(self.program())
            .current_dir(cwd)
            .credential_environment_inputs([API_KEY_ENV])
            .set_plain_env(HOME_ENV, home.as_os_str())
            .set_plain_env(TOKEN_STORE_ENV, TOKEN_STORE_FILE)
            .remove_env(API_KEY_ENV))
    }

    fn managed_account_plan(&self) -> Option<ManagedAccountPlan> {
        Some(ManagedAccountPlan {
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
        })
    }

    fn managed_account_plan_for(&self, auth_kind: AuthKind) -> Option<ManagedAccountPlan> {
        match auth_kind {
            AuthKind::OAuth => Some(ManagedAccountPlan {
                auth_kind: AuthKind::OAuth,
                material: StoredAccountMaterial::VendorHome,
            }),
            AuthKind::ApiKey => Some(ManagedAccountPlan {
                auth_kind: AuthKind::ApiKey,
                material: StoredAccountMaterial::VendorHome,
            }),
            AuthKind::Unknown => None,
        }
    }

    fn provision_stored_account(&self, account: &StoredAccountMetadata) -> Result<Option<Secret>> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_write(
                "only an unselected pending Vibe account can be provisioned",
            ));
        }
        if account.auth_kind == AuthKind::ApiKey {
            if account.material == StoredAccountMaterial::VendorHome {
                let data_dir = self.resolved_data_dir()?;
                let home = self.managed_home(account)?;
                let _operation = HomeOperationGuard::acquire(&home)?;
                let secret = self.import_api_key()?;
                write_private_api_key(&data_dir, &home, secret.expose())?;
                return Ok(None);
            }
            return self.import_api_key().map(Some);
        }
        let home = self.managed_home(account)?;
        let _operation = HomeOperationGuard::acquire(&home)?;
        ensure_private_managed_home(&self.resolved_data_dir()?, &home)?;
        match fs::symlink_metadata(home.join(TOKENS_FILE)) {
            Ok(_) => {
                // Recovery seam: revalidate without spending a second login.
                gate_managed_home(&home, true)?;
                return Ok(None);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(config_write(format!(
                    "managed Vibe OIDC tokens cannot be inspected ({})",
                    error.kind()
                )))
            }
        }
        self.run_login(&home)?;
        gate_managed_home(&home, true)?;
        Ok(None)
    }

    fn validate_stored_account_delete(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        if account.material == StoredAccountMaterial::CredentialStore {
            // Core deletes the stored secret; there is no vendor file.
            return Ok(());
        }
        let home = self.managed_home(account)?;
        match fs::symlink_metadata(&home) {
            Ok(_) => {
                let _operation = HomeOperationGuard::acquire(&home)?;
                gate_managed_home(&home, false)?;
                if account.auth_kind == AuthKind::ApiKey {
                    validate_existing_api_key_slot(&home)?;
                }
                Ok(())
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && account.state == StoredAccountState::Pending =>
            {
                Ok(())
            }
            Err(error) => Err(config_write(format!(
                "managed Vibe home cannot be inspected ({})",
                error.kind()
            ))),
        }
    }

    fn cleanup_managed_account_dir(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        if account.material != StoredAccountMaterial::VendorHome {
            return Ok(());
        }
        let data_dir = self.resolved_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        let _operation = HomeOperationGuard::acquire(&home)?;
        super::remove_managed_account_dir_safe(&data_dir, PROVIDER_ID, &account.id)
    }

    fn activate_account(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("vibe-cli::activate_account"))
    }

    /// Provider-wide quota is empty: the billing signal is attributed to an
    /// isolated managed account through [`Self::quota_for_account`] only.
    fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
        Ok(Vec::new())
    }

    fn quota_for_account(&self, account: &StoredAccountMetadata) -> Result<Vec<QuotaSnapshot>> {
        Ok(self
            .budget_for_account(account, None)?
            .and_then(|budget| budget_snapshot(account, &budget))
            .into_iter()
            .collect())
    }

    fn plan_label_for_account(&self, account: &StoredAccountMetadata) -> Result<Option<String>> {
        Ok(self
            .budget_for_account(account, None)?
            .and_then(|budget| plan_label(&budget)))
    }

    fn quota_and_plan_for_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        // One billing probe feeds both fields.
        let Some(budget) = self.budget_for_account(account, deadline)? else {
            return Ok((Vec::new(), None));
        };
        let snapshots: Vec<QuotaSnapshot> = budget_snapshot(account, &budget).into_iter().collect();
        let label = if snapshots.is_empty() {
            None
        } else {
            plan_label(&budget)
        };
        Ok((snapshots, label))
    }

    fn observe_models_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<CategoryObservation<ModelsObservation>> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return Err(config_write(
                "model metadata requires a complete managed Vibe account",
            ));
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Ok(CategoryObservation::unknown());
        }
        let home = self.managed_home(account)?;
        match fs::symlink_metadata(&home) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(CategoryObservation::unknown());
            }
            _ => {}
        }
        if let Err(error) = validate_directory(&home, "managed Vibe home") {
            return Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(&error),
            ));
        }
        let path = home.join(MODELS_CACHE_FILE);
        match read_bounded_regular_file(&path, MAX_MODEL_CATALOG_BYTES) {
            Ok(None) => match self.fetch_and_cache_models(&home) {
                Ok(Some(models)) => Ok(CategoryObservation::observed(models)),
                Ok(None) => Ok(CategoryObservation::unknown()),
                Err(error) => Ok(CategoryObservation::failed(
                    super::observe::observation_error_from_core(&error),
                )),
            },
            Ok(Some(bytes)) => match parse_vibe_model_catalog_observation(&bytes) {
                Some(models) => {
                    if models.models.iter().any(model_has_selectable_efforts)
                        || !self.can_probe_models()
                    {
                        Ok(CategoryObservation::observed(models))
                    } else {
                        match self.fetch_and_cache_models(&home) {
                            Ok(Some(refreshed)) => Ok(CategoryObservation::observed(refreshed)),
                            Ok(None) | Err(_) => Ok(CategoryObservation::observed(models)),
                        }
                    }
                }
                None => {
                    if self.can_probe_models() {
                        if let Ok(Some(refreshed)) = self.fetch_and_cache_models(&home) {
                            return Ok(CategoryObservation::observed(refreshed));
                        }
                    }
                    Ok(CategoryObservation::failed(ObservationError {
                        kind: ObservationErrorKind::ConfigRead,
                        message:
                            "managed Vibe model_catalog_cache.json has invalid catalog metadata"
                                .to_string(),
                    }))
                }
            },
            Err(_) => Ok(CategoryObservation::failed(ObservationError {
                kind: ObservationErrorKind::ConfigRead,
                message: "managed Vibe model_catalog_cache.json failed bounded no-follow read"
                    .to_string(),
            })),
        }
    }

    fn observe_auth_for_account(
        &self,
        account: &StoredAccountMetadata,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        if let Err(error) = validate_metadata(account) {
            return Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(&error),
            ));
        }
        if account.auth_kind == AuthKind::ApiKey {
            if account.material == StoredAccountMaterial::VendorHome {
                let data_dir = match self.resolved_data_dir() {
                    Ok(dir) => dir,
                    Err(error) => {
                        return Ok(CategoryObservation::failed(
                            super::observe::observation_error_from_core(&error),
                        ));
                    }
                };
                let home = match self.managed_home(account) {
                    Ok(home) => home,
                    Err(error) => {
                        return Ok(CategoryObservation::failed(
                            super::observe::observation_error_from_core(&error),
                        ));
                    }
                };
                return match read_private_api_key(&data_dir, &home) {
                    Ok(Some(_)) => Ok(CategoryObservation::observed(AuthObservation {
                        auth_kind: AuthKind::ApiKey,
                        masked_identity: None,
                        expires_at: None,
                    })),
                    Ok(None) => Ok(CategoryObservation::unknown()),
                    Err(error) => Ok(CategoryObservation::failed(
                        super::observe::observation_error_from_core(&error),
                    )),
                };
            }
            let Some(store) = credential_store else {
                return Ok(CategoryObservation::unknown());
            };
            return match store.get(&SecretRef::for_account(PROVIDER_ID, &account.id))? {
                Some(_) => Ok(CategoryObservation::observed(AuthObservation {
                    auth_kind: AuthKind::ApiKey,
                    masked_identity: None,
                    expires_at: None,
                })),
                None => Ok(CategoryObservation::unknown()),
            };
        }
        let home = match self.managed_home(account) {
            Ok(home) => home,
            Err(error) => {
                return Ok(CategoryObservation::failed(
                    super::observe::observation_error_from_core(&error),
                ))
            }
        };
        if !ambient_tokens_present(&home) {
            return Ok(CategoryObservation::unknown());
        }
        match validate_oidc_tokens(&home) {
            Ok(()) => Ok(CategoryObservation::observed(AuthObservation {
                auth_kind: AuthKind::OAuth,
                masked_identity: None,
                expires_at: None,
            })),
            Err(error) => Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(&error),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(usage: &str, reset_at: &str, payg: Option<bool>) -> Vec<u8> {
        let payg = payg
            .map(|flag| format!(r#","payg_enabled":{flag}"#))
            .unwrap_or_default();
        format!(
            r#"{{"vibe_budget":{{"initial_budget":1000,"usage_percentage":{usage},"reset_at":"{reset_at}"{payg}}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn budget_maps_remaining_reset_plan_and_payg() {
        let parsed = parse_vibe_billing_budget(
            &budget("42.5", "2027-01-01T00:00:00Z", None),
            Some(br#"{"plan_name":"Pro","vibe_payg_enabled":true}"#),
        )
        .expect("budget");
        assert_eq!(parsed.remaining_basis_points, 5_750);
        assert_eq!(parsed.reset_time.as_deref(), Some("2027-01-01T00:00:00Z"));
        assert!(parsed.payg_enabled);
        assert_eq!(plan_label(&parsed).as_deref(), Some("Pro (PAYG)"));
    }

    #[test]
    fn exhausted_budget_and_clamping() {
        let parsed = parse_vibe_billing_budget(&budget("137", "2027-01-01T00:00:00Z", None), None)
            .expect("budget");
        assert_eq!(parsed.remaining_basis_points, 0);
        assert!(!parsed.payg_enabled);
    }

    #[test]
    fn absent_zero_negative_and_malformed_bodies_fail_closed() {
        assert!(parse_vibe_billing_budget(br#"{}"#, None).is_none());
        assert!(parse_vibe_billing_budget(br#"{"vibe_budget":null}"#, None).is_none());
        assert!(parse_vibe_billing_budget(
            br#"{"vibe_budget":{"initial_budget":0,"usage_percentage":10}}"#,
            None
        )
        .is_none());
        assert!(
            parse_vibe_billing_budget(&budget("-1", "2027-01-01T00:00:00Z", None), None).is_none()
        );
        assert!(parse_vibe_billing_budget(b"[]", None).is_none());
        assert!(parse_vibe_billing_budget(b"", None).is_none());
        assert!(parse_vibe_billing_budget(&vec![b' '; MAX_PROBE_BYTES + 1], None).is_none());
    }

    #[test]
    fn malformed_subscription_does_not_discard_a_valid_budget() {
        let parsed = parse_vibe_billing_budget(
            &budget("10", "2027-01-01T00:00:00Z", None),
            Some(b"{broken"),
        )
        .expect("budget survives");
        assert_eq!(parsed.plan_name, None);
    }

    #[test]
    fn api_base_accepts_only_canonical_mistral_origins() {
        for ok in [
            "https://api.mistral.ai",
            "HTTPS://API.EU.MISTRAL.AI/",
            "https://api.us.mistral.ai/v1",
            " https://api.mistral.ai/v1/ ",
        ] {
            assert!(validate_api_base(ok).is_some(), "{ok}");
        }
        for bad in [
            "http://api.mistral.ai",
            "https://api.mistral.ai.evil.example",
            "https://evil.example/api.mistral.ai",
            "https://api.mistral.ai:8443",
            "https://api.mistral.ai/v2",
            "https://user@api.mistral.ai",
            "",
        ] {
            assert!(validate_api_base(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn bearer_supports_flat_and_envelope_layouts() {
        let flat: Value = serde_json::from_str(r#"{"access_token":"t1","expires_at":1.8e12}"#)
            .expect("flat json");
        let bearer = extract_bearer(&flat).expect("flat");
        assert_eq!(bearer.token.as_str(), "t1");
        assert_eq!(bearer.expires_at_secs, Some(1.8e9));
        assert_eq!(bearer.organization_id, None);
        assert_eq!(bearer.workspace_id, None);
        let envelope: Value =
            serde_json::from_str(r#"{"cli-oidc:v1:tokens":"{\"access_token\":\"t2\"}"}"#)
                .expect("envelope json");
        assert_eq!(extract_bearer(&envelope).expect("env").token.as_str(), "t2");
        assert!(extract_bearer(&serde_json::json!({"refresh_token":"r"})).is_none());
    }

    #[test]
    fn bearer_extracts_and_validates_tenant_headers() {
        let vibe_323_envelope: Value = serde_json::json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": serde_json::json!({
                    "access_token": "FAKE-vibe-access",
                    "expires_at": 4_102_444_800.0,
                    "tenant": {
                        "selection": "default",
                        "organization_id": "  org_12345-abc  ",
                        "workspace_id": "ws_67890-def"
                    }
                }).to_string()
            }
        });
        let bearer = extract_bearer(&vibe_323_envelope).expect("vibe 3.2.3 envelope");
        assert_eq!(bearer.token.as_str(), "FAKE-vibe-access");
        assert_eq!(bearer.organization_id.as_deref(), Some("org_12345-abc"));
        assert_eq!(bearer.workspace_id.as_deref(), Some("ws_67890-def"));

        // Invalid tenant headers fail closed to None without panicking or dropping the bearer.
        let oversized = "a".repeat(MAX_TENANT_HEADER_BYTES + 1);
        for bad in [
            serde_json::json!(""),
            serde_json::json!("   "),
            serde_json::json!("org with space"),
            serde_json::json!("org\r\nX-Injected: 1"),
            serde_json::json!("org\u{0000}null"),
            serde_json::json!("org_日本語"),
            serde_json::json!(oversized),
            serde_json::json!(12345),
        ] {
            let doc = serde_json::json!({
                "access_token": "FAKE-ok",
                "tenant": {
                    "organization_id": bad,
                    "workspace_id": bad
                }
            });
            let extracted = extract_bearer(&doc).expect("valid bearer with bad tenant");
            assert_eq!(extracted.organization_id, None, "must reject {bad}");
            assert_eq!(extracted.workspace_id, None, "must reject {bad}");
        }
    }

    #[test]
    fn budget_parser_handles_real_edu_live_response() {
        let budget_body = br#"{"vibe_budget":{"usage_percentage":96.900384444,"initial_budget":150.0,"reset_at":"2027-01-01T00:00:00Z","payg_enabled":false}}"#;
        let sub_body = br#"{"plan_name":"EDU","vibe_payg_enabled":false}"#;
        let parsed = parse_vibe_billing_budget(budget_body, Some(sub_body)).expect("EDU budget");
        assert_eq!(parsed.remaining_basis_points, 310);
        assert_eq!(parsed.reset_time.as_deref(), Some("2027-01-01T00:00:00Z"));
        assert!(!parsed.payg_enabled);
        assert_eq!(parsed.plan_name.as_deref(), Some("EDU"));
        assert_eq!(plan_label(&parsed).as_deref(), Some("EDU"));
    }

    #[cfg(unix)]
    #[test]
    fn prepare_pending_oauth_home_rejects_symlinked_or_non_private_ancestors_on_recovery() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        fn pending_account() -> StoredAccountMetadata {
            StoredAccountMetadata {
                id: "work".to_string(),
                provider_id: PROVIDER_ID.to_string(),
                label: "Work".to_string(),
                auth_kind: AuthKind::OAuth,
                state: StoredAccountState::Pending,
                material: StoredAccountMaterial::VendorHome,
                is_selected: false,
                account_incarnation: "inc-1".to_string(),
            }
        }

        fn set_private_dir(path: &Path) {
            fs::create_dir_all(path).expect("mkdir");
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        }

        fn write_private_tokens(path: &Path) {
            fs::write(path, br#"{"access_token":"FAKE-vibe-token"}"#).expect("write tokens");
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let account = pending_account();

        // 1. Symlinked managed home directory on recovery must be rejected.
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let provider_dir = data.join("accounts").join(PROVIDER_ID);
            let outside = dir.path().join("outside-home");
            set_private_dir(&data);
            set_private_dir(&data.join("accounts"));
            set_private_dir(&provider_dir);
            set_private_dir(&outside);
            write_private_tokens(&outside.join(TOKENS_FILE));
            symlink(&outside, provider_dir.join("work")).expect("symlink home");

            let adapter = VibeCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            assert!(adapter.prepare_pending_oauth_home(&account).is_err());
        }

        // 2. Group/world-accessible ancestor directory on recovery must be rejected.
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let provider_dir = data.join("accounts").join(PROVIDER_ID);
            let home = managed_account_dir(&data, PROVIDER_ID, "work");
            set_private_dir(&data);
            set_private_dir(&data.join("accounts"));
            set_private_dir(&provider_dir);
            set_private_dir(&home);
            write_private_tokens(&home.join(TOKENS_FILE));
            fs::set_permissions(&provider_dir, fs::Permissions::from_mode(0o755))
                .expect("chmod 755");

            let adapter = VibeCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            assert!(adapter.prepare_pending_oauth_home(&account).is_err());
        }

        // 3. Real private ancestors with an existing token file still require
        // interactive OAuth (never silently skipping OAuth on a leftover home).
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let home = managed_account_dir(&data, PROVIDER_ID, "work");
            set_private_dir(&data);
            set_private_dir(&data.join("accounts"));
            set_private_dir(&data.join("accounts").join(PROVIDER_ID));
            set_private_dir(&home);
            write_private_tokens(&home.join(TOKENS_FILE));

            let adapter = VibeCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            let prepared = adapter
                .prepare_pending_oauth_home(&account)
                .expect("valid prepare");
            assert_eq!(prepared.plan, PendingOAuthHomePlan::NeedsInteractiveOAuth);
        }
    }

    #[cfg(unix)]
    #[test]
    fn shebang_parser_resolves_python_wrappers_and_ignores_non_python_binaries() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = tempfile::tempdir().expect("tempdir");
        let python = dir.path().join("python3.14");
        fs::write(&python, b"#!/bin/sh\nexit 0\n").expect("write fake python");
        fs::set_permissions(&python, fs::Permissions::from_mode(0o700)).expect("chmod");

        let direct_wrapper = dir.path().join("vibe-direct");
        fs::write(
            &direct_wrapper,
            format!("#!{}\nimport sys\n", python.display()),
        )
        .expect("write direct wrapper");
        fs::set_permissions(&direct_wrapper, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(
            resolve_vibe_python_interpreter(&direct_wrapper),
            Some(python.clone())
        );

        let symlink_wrapper = dir.path().join("vibe-link");
        symlink(&direct_wrapper, &symlink_wrapper).expect("symlink wrapper");
        assert_eq!(
            resolve_vibe_python_interpreter(&symlink_wrapper),
            Some(python.clone())
        );

        let shell_wrapper = dir.path().join("vibe-sh");
        fs::write(&shell_wrapper, b"#!/bin/sh\nexit 0\n").expect("write shell wrapper");
        fs::set_permissions(&shell_wrapper, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(resolve_vibe_python_interpreter(&shell_wrapper), None);

        let native_binary = dir.path().join("vibe-elf");
        fs::write(&native_binary, b"\x7fELF\x02\x01\x01\x00").expect("write native binary");
        fs::set_permissions(&native_binary, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(resolve_vibe_python_interpreter(&native_binary), None);

        let missing_python = dir.path().join("vibe-missing-py");
        fs::write(
            &missing_python,
            format!("#!{}/does-not-exist/python3\n", dir.path().display()),
        )
        .expect("write missing python wrapper");
        fs::set_permissions(&missing_python, fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(resolve_vibe_python_interpreter(&missing_python), None);

        // Verify direct command construction uses python -u -c when resolved,
        // and falls back to `vibe --setup` when not.
        let home = dir.path().join("vibe-home");
        fs::create_dir_all(&home).expect("mkdir");
        let py_adapter = VibeCliAdapter::default().with_program(&direct_wrapper);
        let py_cmd = py_adapter.build_oauth_handoff_command(&home);
        assert_eq!(py_cmd.get_program(), python.as_os_str());
        let py_args: Vec<_> = py_cmd.get_args().collect();
        assert_eq!(py_args.len(), 3);
        assert_eq!(py_args[0], "-u");
        assert_eq!(py_args[1], "-c");
        let py_envs: Vec<_> = py_cmd.get_envs().collect();
        assert!(py_envs.contains(&(
            std::ffi::OsStr::new("VIBE_TOKEN_STORE"),
            Some(std::ffi::OsStr::new("file"))
        )));
        assert!(py_envs.contains(&(
            std::ffi::OsStr::new("VIBE_CLI_OIDC_ENABLED"),
            Some(std::ffi::OsStr::new("1"))
        )));
        assert!(py_envs.contains(&(std::ffi::OsStr::new("MISTRAL_API_KEY"), None)));

        let sh_adapter = VibeCliAdapter::default().with_program(&shell_wrapper);
        let sh_cmd = sh_adapter.build_oauth_handoff_command(&home);
        assert_eq!(sh_cmd.get_program(), shell_wrapper.as_os_str());
        let sh_args: Vec<_> = sh_cmd.get_args().collect();
        assert_eq!(sh_args, vec![std::ffi::OsStr::new("--setup")]);
    }

    #[test]
    fn python_binary_name_accepts_only_python_interpreters() {
        for ok in [
            "python",
            "python3",
            "python3.14",
            "python3.14t",
            "python.exe",
            "python3.exe",
            "python3.14.exe",
            "python3.14t.exe",
            "PYTHON3.12T.EXE",
        ] {
            assert!(is_python_binary_name(Path::new(ok)), "must accept {ok}");
        }
        for bad in [
            "python3.14-config",
            "python3.foo",
            "python3.",
            "python3.t",
            "python3.14tt",
            "python2",
            "python3-config",
            "sh",
        ] {
            assert!(!is_python_binary_name(Path::new(bad)), "must reject {bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn shebang_resolution_enforces_absolute_paths_env_allowlist_spaces_and_line_cap() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");

        let python3 = bin_dir.join("python3");
        fs::write(&python3, b"#!/bin/sh\nexit 0\n").expect("write python3");
        fs::set_permissions(&python3, fs::Permissions::from_mode(0o700)).expect("chmod");

        let python_config = bin_dir.join("python3.14-config");
        fs::write(&python_config, b"#!/bin/sh\nexit 0\n").expect("write python3.14-config");
        fs::set_permissions(&python_config, fs::Permissions::from_mode(0o700)).expect("chmod");

        let fake_env = bin_dir.join("env");
        fs::write(&fake_env, b"#!/bin/sh\nexit 0\n").expect("write env");
        fs::set_permissions(&fake_env, fs::Permissions::from_mode(0o700)).expect("chmod");

        let path_env = std::env::join_paths([Path::new(""), Path::new("."), bin_dir.as_path()])
            .expect("join PATH");

        let write_wrapper = |name: &str, content: &[u8]| -> PathBuf {
            let path = dir.path().join(name);
            fs::write(&path, content).expect("write wrapper");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod");
            path
        };

        // 1. Accept `#!/.../env python3`, `#!/.../env -S python3`, and `#!/.../env -- python3`.
        for (name, shebang) in [
            ("vibe-env", format!("#!{} python3\n", fake_env.display())),
            (
                "vibe-env-s",
                format!("#!{} -S python3\n", fake_env.display()),
            ),
            (
                "vibe-env-dd",
                format!("#!{} -- python3\n", fake_env.display()),
            ),
        ] {
            let wrapper = write_wrapper(name, shebang.as_bytes());
            assert_eq!(
                resolve_vibe_python_interpreter_in(&wrapper, Some(path_env.as_os_str())),
                Some(python3.clone()),
                "must accept {name}"
            );
        }

        // 2. Accept absolute interpreter path containing spaces.
        let spaced_dir = dir.path().join("my venv dir");
        fs::create_dir_all(&spaced_dir).expect("mkdir spaced");
        let spaced_python = spaced_dir.join("python3.14");
        fs::write(&spaced_python, b"#!/bin/sh\nexit 0\n").expect("write spaced python");
        fs::set_permissions(&spaced_python, fs::Permissions::from_mode(0o700)).expect("chmod");
        let spaced_wrapper = write_wrapper(
            "vibe-spaced",
            format!("#!{}\nimport sys\n", spaced_python.display()).as_bytes(),
        );
        assert_eq!(
            resolve_vibe_python_interpreter_in(&spaced_wrapper, Some(path_env.as_os_str())),
            Some(spaced_python)
        );

        // 3. Reject relative shebang paths and relative env targets.
        for (name, shebang) in [
            ("vibe-rel-dot", "#!./python3\n".to_string()),
            ("vibe-rel-bare", "#!python3\n".to_string()),
            ("vibe-rel-env", "#!env python3\n".to_string()),
            (
                "vibe-env-rel-target",
                format!("#!{} ./python3\n", fake_env.display()),
            ),
        ] {
            let wrapper = write_wrapper(name, shebang.as_bytes());
            assert_eq!(
                resolve_vibe_python_interpreter_in(&wrapper, Some(path_env.as_os_str())),
                None,
                "must reject {name}"
            );
        }

        // 4. Reject non-absolute PATH entries when resolving bare command names.
        let relative_path = std::env::join_paths([Path::new("."), Path::new("relative/bin")])
            .expect("join relative PATH");
        let env_wrapper = write_wrapper(
            "vibe-env-rel-path",
            format!("#!{} python3\n", fake_env.display()).as_bytes(),
        );
        assert_eq!(
            resolve_vibe_python_interpreter_in(&env_wrapper, Some(relative_path.as_os_str())),
            None
        );
        assert_eq!(
            resolve_executable_path_in(Path::new("./python3"), Some(path_env.as_os_str())),
            None
        );

        // 5. Reject python3.14-config and unknown/argument-taking env flags (`-u`).
        let config_wrapper = write_wrapper(
            "vibe-py-config",
            format!("#!{}\n", python_config.display()).as_bytes(),
        );
        assert_eq!(
            resolve_vibe_python_interpreter_in(&config_wrapper, Some(path_env.as_os_str())),
            None
        );
        let env_u_wrapper = write_wrapper(
            "vibe-env-u",
            format!("#!{} -u python3\n", fake_env.display()).as_bytes(),
        );
        assert_eq!(
            resolve_vibe_python_interpreter_in(&env_u_wrapper, Some(path_env.as_os_str())),
            None
        );

        // 6. Fail closed on oversized no-newline shebang lines (>= MAX_SHEBANG_BYTES without '\n').
        let mut oversized = format!("#!{} ", python3.display()).into_bytes();
        oversized.resize(MAX_SHEBANG_BYTES, b'a');
        let oversized_wrapper = write_wrapper("vibe-oversized", &oversized);
        assert_eq!(read_shebang_line(&oversized_wrapper), None);
        assert_eq!(
            resolve_vibe_python_interpreter_in(&oversized_wrapper, Some(path_env.as_os_str())),
            None
        );
    }

    #[test]
    fn budget_snapshot_normalizes_reset_at_formats_and_rejects_invalid() {
        let account = StoredAccountMetadata {
            id: "work".to_string(),
            provider_id: PROVIDER_ID.to_string(),
            label: "Work".to_string(),
            auth_kind: AuthKind::OAuth,
            state: StoredAccountState::Complete,
            material: StoredAccountMaterial::VendorHome,
            is_selected: true,
            account_incarnation: "inc-1".to_string(),
        };

        let cases = [
            ("2027-02-01", Some("2027-02-01T00:00:00Z")),
            ("2027-02-01T12:34:56", Some("2027-02-01T12:34:56Z")),
            ("2027-02-01T12:34:56.789", Some("2027-02-01T12:34:56.789Z")),
            ("2027-02-01T00:00:00Z", Some("2027-02-01T00:00:00Z")),
            (
                "2027-02-01T09:00:00+09:00",
                Some("2027-02-01T09:00:00+09:00"),
            ),
            ("", None),
            ("not-a-date", None),
            ("2027-02-30", None),
            ("2027-13-01", None),
            ("2027-02-01T25:00:00", None),
            ("2027-02-01 12:34:56", None),
        ];

        for (raw, expected) in cases {
            assert_eq!(normalize_reset_at(raw).as_deref(), expected, "raw={raw:?}");
            let budget = VibeBudget {
                remaining_basis_points: 7_500,
                reset_time: Some(raw.to_string()),
                payg_enabled: false,
                plan_name: None,
            };
            let snapshot = budget_snapshot(&account, &budget).expect("snapshot");
            assert_eq!(
                snapshot.resets_at.as_deref(),
                expected,
                "snapshot raw={raw:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hermetic_expired_token_with_refresh_stays_offline_while_valid_token_probes() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let home = managed_account_dir(&data, PROVIDER_ID, "work");
        for path in [
            data.as_path(),
            &data.join("accounts"),
            &data.join("accounts").join(PROVIDER_ID),
            home.as_path(),
        ] {
            fs::create_dir_all(path).expect("mkdir");
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        }

        // Fake python interpreter that would leave a marker if ever spawned.
        let marker = dir.path().join("refresh-spawned");
        let fake_python = dir.path().join("python3");
        fs::write(
            &fake_python,
            format!("#!/bin/sh\ntouch {}\nexit 0\n", marker.display()),
        )
        .expect("write fake python");
        fs::set_permissions(&fake_python, fs::Permissions::from_mode(0o700)).expect("chmod");
        let fake_vibe = dir.path().join("vibe");
        fs::write(&fake_vibe, format!("#!{}\n", fake_python.display())).expect("write fake vibe");
        fs::set_permissions(&fake_vibe, fs::Permissions::from_mode(0o700)).expect("chmod");

        let probe_calls = Arc::new(AtomicUsize::new(0));
        let probe_calls_clone = Arc::clone(&probe_calls);
        let probe: BillingProbe = Arc::new(move |_api_base, _bearer, _timeout| {
            probe_calls_clone.fetch_add(1, Ordering::SeqCst);
            Some((budget("25", "2027-02-01", None), None))
        });

        let account = StoredAccountMetadata {
            id: "work".to_string(),
            provider_id: PROVIDER_ID.to_string(),
            label: "Work".to_string(),
            auth_kind: AuthKind::OAuth,
            state: StoredAccountState::Complete,
            material: StoredAccountMaterial::VendorHome,
            is_selected: true,
            account_incarnation: "inc-1".to_string(),
        };

        let adapter = VibeCliAdapter::with_home(dir.path().join("user"))
            .with_data_dir(&data)
            .with_program(&fake_vibe)
            .with_billing_probe(probe);

        let tokens_path = home.join(TOKENS_FILE);
        // Expired access token with a non-empty refresh_token must stay offline in hermetic mode.
        fs::write(
            &tokens_path,
            br#"{"access_token":"FAKE-expired","refresh_token":"FAKE-refresh","expires_at":1000000.0}"#,
        )
        .expect("write expired tokens");
        fs::set_permissions(&tokens_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");

        let expired_snapshots = adapter
            .quota_for_account(&account)
            .expect("expired quota call");
        assert!(expired_snapshots.is_empty());
        assert_eq!(probe_calls.load(Ordering::SeqCst), 0);
        assert!(
            !marker.exists(),
            "hermetic mode must never spawn refresh helper"
        );

        // Valid non-expired token probes normally and normalizes date-only reset_at.
        fs::write(
            &tokens_path,
            br#"{"access_token":"FAKE-valid","refresh_token":"FAKE-refresh","expires_at":4102444800.0}"#,
        )
        .expect("write valid tokens");
        fs::set_permissions(&tokens_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");

        let valid_snapshots = adapter
            .quota_for_account(&account)
            .expect("valid quota call");
        assert_eq!(valid_snapshots.len(), 1);
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
        assert!(
            !marker.exists(),
            "hermetic mode must never spawn refresh helper"
        );
        assert!((valid_snapshots[0].utilization - 0.25).abs() < 1e-5);
        assert_eq!(
            valid_snapshots[0].resets_at.as_deref(),
            Some("2027-02-01T00:00:00Z")
        );
    }

    #[test]
    fn bearer_prefers_id_token_and_id_token_expires_at_in_oidc_envelope() {
        let envelope: Value = serde_json::json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": serde_json::json!({
                    "access_token": "FAKE-vibe-access-token",
                    "expires_at": 4_200_000_000.0,
                    "id_token": "  FAKE-vibe-id-token  ",
                    "id_token_expires_at": 4_102_444_800.0,
                    "refresh_token": "FAKE-vibe-refresh-token",
                    "tenant": {
                        "organization_id": "org_abc",
                        "workspace_id": "ws_xyz"
                    }
                }).to_string()
            }
        });
        let bearer = extract_bearer(&envelope).expect("oidc envelope bearer");
        assert_eq!(bearer.token.as_str(), "FAKE-vibe-id-token");
        assert_eq!(bearer.expires_at_secs, Some(4_102_444_800.0));
        assert!(bearer.has_refresh_token);
        assert_eq!(bearer.organization_id.as_deref(), Some("org_abc"));
        assert_eq!(bearer.workspace_id.as_deref(), Some("ws_xyz"));
        assert!(!bearer_is_expired(&bearer));

        // When id_token_expires_at is absent or null, id_token falls back to expires_at.
        let id_token_null_expiry: Value = serde_json::json!({
            "cli-oidc:v1:tokens": serde_json::json!({
                "access_token": "FAKE-vibe-access-token",
                "expires_at": 4_102_444_800.0,
                "id_token": "FAKE-vibe-id-token-no-exp",
                "id_token_expires_at": null
            }).to_string()
        });
        let bearer_null_exp = extract_bearer(&id_token_null_expiry).expect("null id expiry");
        assert_eq!(bearer_null_exp.token.as_str(), "FAKE-vibe-id-token-no-exp");
        assert_eq!(bearer_null_exp.expires_at_secs, Some(4_102_444_800.0));
    }

    #[test]
    fn bearer_falls_back_to_access_token_when_id_token_is_absent_or_empty() {
        for id_token_entry in [
            None,
            Some(serde_json::json!(null)),
            Some(serde_json::json!("   ")),
        ] {
            let mut inner = serde_json::json!({
                "access_token": "FAKE-vibe-access-only",
                "expires_at": 4_102_444_800.0,
                "id_token_expires_at": 1_000_000.0
            });
            if let Some(value) = id_token_entry {
                inner
                    .as_object_mut()
                    .expect("inner object")
                    .insert("id_token".to_string(), value);
            }
            let envelope = serde_json::json!({
                "version": 1,
                "entries": {
                    "cli-oidc:v1:tokens": inner.to_string()
                }
            });
            let bearer = extract_bearer(&envelope).expect("access_token fallback");
            assert_eq!(bearer.token.as_str(), "FAKE-vibe-access-only");
            assert_eq!(bearer.expires_at_secs, Some(4_102_444_800.0));
            assert!(!bearer_is_expired(&bearer));
        }
    }

    #[test]
    fn id_token_expiry_triggers_bearer_is_expired_even_when_access_token_is_fresh() {
        let envelope: Value = serde_json::json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": serde_json::json!({
                    "access_token": "FAKE-vibe-access-fresh",
                    "expires_at": 4_102_444_800.0,
                    "id_token": "FAKE-vibe-id-expired",
                    "id_token_expires_at": 1_000_000.0,
                    "refresh_token": "FAKE-vibe-refresh"
                }).to_string()
            }
        });
        let bearer = extract_bearer(&envelope).expect("expired id_token bearer");
        assert_eq!(bearer.token.as_str(), "FAKE-vibe-id-expired");
        assert_eq!(bearer.expires_at_secs, Some(1_000_000.0));
        assert!(bearer_is_expired(&bearer));
    }

    #[test]
    fn bearer_rejects_non_string_and_header_unsafe_id_token_fail_closed() {
        for bad_id_token in [
            serde_json::json!(12345),
            serde_json::json!(true),
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!("FAKE-id\r\nX-Injected: 1"),
            serde_json::json!("FAKE-id\u{0000}null"),
            serde_json::json!("FAKE-id\r\n"),
            serde_json::json!("\r\n"),
            serde_json::json!("FAKE-id\u{0007}ctl"),
            serde_json::json!("FAKE-id\u{007f}del"),
            serde_json::json!("FAKE-id日本語"),
        ] {
            let flat = serde_json::json!({
                "access_token": "FAKE-vibe-valid-access",
                "expires_at": 4_102_444_800.0,
                "id_token": bad_id_token,
                "id_token_expires_at": 4_102_444_800.0
            });
            assert!(
                extract_bearer(&flat).is_none(),
                "flat doc must fail closed for bad id_token={bad_id_token}"
            );

            let envelope = serde_json::json!({
                "version": 1,
                "entries": {
                    "cli-oidc:v1:tokens": flat.to_string()
                }
            });
            assert!(
                extract_bearer(&envelope).is_none(),
                "envelope must fail closed for bad id_token={bad_id_token}"
            );
        }

        // Header-unsafe or non-string access_token in access_token-only mode also fails closed.
        for bad_access_token in [
            serde_json::json!(12345),
            serde_json::json!(true),
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!("FAKE-acc\r\nX-Injected: 1"),
            serde_json::json!("FAKE-acc\u{0000}null"),
            serde_json::json!("FAKE-acc\u{0007}ctl"),
            serde_json::json!("FAKE-acc日本語"),
        ] {
            let doc = serde_json::json!({
                "access_token": bad_access_token,
                "expires_at": 4_102_444_800.0
            });
            assert!(
                extract_bearer(&doc).is_none(),
                "must fail closed for bad access_token={bad_access_token}"
            );
        }
    }

    #[test]
    fn bearer_rejects_malformed_non_null_expiry_fail_closed() {
        for bad_expiry in [
            serde_json::json!("not-a-number"),
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!({}),
            serde_json::json!([]),
            serde_json::json!(true),
        ] {
            // Malformed non-null id_token_expires_at must fail closed even when expires_at is valid.
            let id_token_doc = serde_json::json!({
                "access_token": "FAKE-vibe-access",
                "expires_at": 4_102_444_800.0,
                "id_token": "FAKE-vibe-id",
                "id_token_expires_at": bad_expiry
            });
            assert!(
                extract_bearer(&id_token_doc).is_none(),
                "flat doc must fail closed for bad id_token_expires_at={bad_expiry}"
            );
            let id_token_envelope = serde_json::json!({
                "version": 1,
                "entries": {
                    "cli-oidc:v1:tokens": id_token_doc.to_string()
                }
            });
            assert!(
                extract_bearer(&id_token_envelope).is_none(),
                "envelope must fail closed for bad id_token_expires_at={bad_expiry}"
            );

            // Null id_token_expires_at falling back to malformed expires_at must also fail closed.
            let id_token_fallback_bad = serde_json::json!({
                "access_token": "FAKE-vibe-access",
                "expires_at": bad_expiry,
                "id_token": "FAKE-vibe-id",
                "id_token_expires_at": null
            });
            assert!(
                extract_bearer(&id_token_fallback_bad).is_none(),
                "must fail closed when id_token falls back to bad expires_at={bad_expiry}"
            );

            // Malformed non-null expires_at in access_token-only mode must fail closed.
            let access_only_doc = serde_json::json!({
                "access_token": "FAKE-vibe-access",
                "expires_at": bad_expiry
            });
            assert!(
                extract_bearer(&access_only_doc).is_none(),
                "access_token-only doc must fail closed for bad expires_at={bad_expiry}"
            );
        }
    }

    #[cfg(unix)]
    fn setup_private_vibe_home(data: &Path, account_id: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let home = managed_account_dir(data, PROVIDER_ID, account_id);
        for path in [
            data,
            &data.join("accounts"),
            &data.join("accounts").join(PROVIDER_ID),
            home.as_path(),
        ] {
            fs::create_dir_all(path).expect("mkdir");
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        }
        home
    }

    #[cfg(unix)]
    fn write_private_file(path: &Path, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt;

        fs::write(path, bytes).expect("write private file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }

    #[cfg(unix)]
    fn complete_oauth_account(id: &str) -> StoredAccountMetadata {
        StoredAccountMetadata {
            id: id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            label: "Work".to_string(),
            auth_kind: AuthKind::OAuth,
            state: StoredAccountState::Complete,
            material: StoredAccountMaterial::VendorHome,
            is_selected: true,
            account_incarnation: "inc-1".to_string(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn observe_models_fetches_via_probe_persists_private_cache_and_reuses_disk_offline() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::account_authority::vm_bridge::VmCamCatalog;
        use crate::account_authority::{
            AccountObserveResult, ObservationOutcome, SelectedAccountBinding,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let home = setup_private_vibe_home(&data, "work");
        let oidc_envelope = serde_json::json!({
            "version": 1,
            "entries": {
                "cli-oidc:v1:tokens": serde_json::json!({
                    "access_token": "FAKE-vibe-access",
                    "expires_at": 4_200_000_000.0,
                    "id_token": "FAKE-vibe-id-token",
                    "id_token_expires_at": 4_102_444_800.0,
                    "refresh_token": "FAKE-vibe-refresh",
                    "tenant": {
                        "organization_id": "org-123",
                        "workspace_id": "ws-456"
                    }
                }).to_string()
            }
        });
        write_private_file(
            &home.join(TOKENS_FILE),
            &serde_json::to_vec(&oidc_envelope).expect("encode tokens"),
        );
        write_private_file(
            &home.join(WHOAMI_FILE),
            br#"{"payload":{"api_base":"https://api.eu.mistral.ai/v1"}}"#,
        );

        let cache_path = home.join(MODELS_CACHE_FILE);
        assert!(!cache_path.exists());

        let probe_calls = Arc::new(AtomicUsize::new(0));
        let seen_requests = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let probe_calls_clone = Arc::clone(&probe_calls);
        let seen_requests_clone = Arc::clone(&seen_requests);
        let probe: ModelsProbe = Arc::new(move |api_base, bearer, _timeout| {
            probe_calls_clone.fetch_add(1, Ordering::SeqCst);
            seen_requests_clone
                .lock()
                .expect("seen lock")
                .push((api_base.to_string(), bearer.to_string()));
            Some(
                serde_json::to_vec(&serde_json::json!({
                    "object": "list",
                    "data": [
                        {"id": "devstral-2", "object": "model", "owned_by": "mistralai"},
                        {"id": "devstral-2", "object": "model"},
                        {"id": "../malicious-escape"},
                        42,
                        {
                            "id": "mistral-large-latest",
                            "object": "model",
                            "thinking_levels": ["minimal", "medium", "max"]
                        }
                    ]
                }))
                .expect("serialize /v1/models"),
            )
        });

        let account = complete_oauth_account("work");
        let adapter = VibeCliAdapter::with_home(dir.path().join("user"))
            .with_data_dir(&data)
            .with_models_probe(probe);

        let first = adapter
            .observe_models_for_account(&account)
            .expect("first observe");
        assert_eq!(first.outcome, ObservationOutcome::Observed);
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *seen_requests.lock().expect("seen lock"),
            vec![(
                "https://api.eu.mistral.ai".to_string(),
                "FAKE-vibe-id-token".to_string()
            )]
        );

        let first_models = first.content.clone().expect("observed models");
        assert!(validate_observed_models(&first_models).is_ok());
        assert_eq!(first_models.models.len(), 2);
        assert_eq!(first_models.models[0].model_id, "devstral-2");
        assert_eq!(
            first_models.models[0].supported_efforts.as_deref(),
            Some(&["low".to_string(), "medium".to_string(), "high".to_string()][..])
        );
        assert_eq!(
            first_models.models[0].default_effort.as_deref(),
            Some("high")
        );
        assert_eq!(first_models.models[1].model_id, "mistral-large-latest");
        assert_eq!(
            first_models.models[1].supported_efforts.as_deref(),
            Some(
                &[
                    "minimal".to_string(),
                    "medium".to_string(),
                    "max".to_string()
                ][..]
            )
        );
        assert_eq!(
            first_models.models[1].default_effort.as_deref(),
            Some("medium")
        );
        assert!(first_models.models.iter().all(model_has_selectable_efforts));
        let provenance = first_models.provenance.as_ref().expect("provenance");
        assert_eq!(
            provenance.source_kind,
            ModelCatalogSourceKind::ManagedHomeCache
        );
        assert!(!provenance.stale);
        assert!(provenance.fetched_at.is_some());
        assert!(provenance.principal_binding.is_none());
        assert!(provenance.access_basis.is_none());

        // Persisted cache file must exist as a regular 0600 file.
        let metadata = fs::symlink_metadata(&cache_path).expect("cache metadata");
        assert!(metadata.is_file() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        // VmCamCatalog::from_observation must accept the observed catalog cleanly.
        let binding = SelectedAccountBinding {
            provider_id: PROVIDER_ID.to_string(),
            account_id: account.id.clone(),
            account_incarnation: account.account_incarnation.clone(),
            selection_revision: 1,
        };
        let observe_result = AccountObserveResult {
            binding: binding.clone(),
            observed_at: provenance.fetched_at.clone().expect("fetched_at rfc3339"),
            auth: None,
            models: Some(first.clone()),
            quota: None,
        };
        let vm_catalog = VmCamCatalog::from_observation("auth-1", &binding, &observe_result)
            .expect("vm catalog from live observation");
        let selectable: Vec<&str> = vm_catalog.selectable_model_ids().collect();
        assert_eq!(selectable, vec!["devstral-2", "mistral-large-latest"]);

        // Calling again on the probe-equipped adapter hits disk cache without re-probing.
        let cached_same_adapter = adapter
            .observe_models_for_account(&account)
            .expect("cached observe on same adapter");
        assert_eq!(cached_same_adapter, first);
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

        // A second adapter WITHOUT any probe reads the persisted cache completely offline.
        let offline_adapter =
            VibeCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
        let second = offline_adapter
            .observe_models_for_account(&account)
            .expect("offline cached observe");
        assert_eq!(second.outcome, ObservationOutcome::Observed);
        assert_eq!(second.content, Some(first_models));
    }

    #[cfg(unix)]
    #[test]
    fn observe_models_malformed_or_empty_probe_body_fails_closed_without_writing_cache() {
        use crate::account_authority::ObservationOutcome;

        let bad_payloads: [Option<Vec<u8>>; 6] = [
            None,
            Some(Vec::new()),
            Some(b"{not-json".to_vec()),
            Some(br#"{"data":[]}"#.to_vec()),
            Some(br#"{"data":[{"id":"../bad"},{"id":"   "},123]}"#.to_vec()),
            Some(br#"{"models":[{"id":"devstral-2"}]}"#.to_vec()),
        ];

        for (index, payload) in bad_payloads.into_iter().enumerate() {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let home = setup_private_vibe_home(&data, "work");
            write_private_file(
                &home.join(TOKENS_FILE),
                br#"{"access_token":"FAKE-vibe-valid","expires_at":4102444800.0}"#,
            );

            let probe: ModelsProbe = Arc::new(move |_api_base, _bearer, _timeout| payload.clone());
            let adapter = VibeCliAdapter::with_home(dir.path().join("user"))
                .with_data_dir(&data)
                .with_models_probe(probe);
            let account = complete_oauth_account("work");

            let observed = adapter
                .observe_models_for_account(&account)
                .expect("observe bad payload");
            assert_eq!(
                observed.outcome,
                ObservationOutcome::Unknown,
                "case {index} must fail closed"
            );
            assert!(
                !home.join(MODELS_CACHE_FILE).exists(),
                "case {index} must never write a corrupt cache file"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn observe_models_hermetic_without_probe_stays_offline_and_returns_unknown() {
        use std::os::unix::fs::PermissionsExt;

        use crate::account_authority::ObservationOutcome;

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let home = setup_private_vibe_home(&data, "work");

        // Fake python interpreter that would leave a marker if ever spawned.
        let marker = dir.path().join("refresh-spawned");
        let fake_python = dir.path().join("python3");
        fs::write(
            &fake_python,
            format!("#!/bin/sh\ntouch {}\nexit 0\n", marker.display()),
        )
        .expect("write fake python");
        fs::set_permissions(&fake_python, fs::Permissions::from_mode(0o700)).expect("chmod");
        let fake_vibe = dir.path().join("vibe");
        fs::write(&fake_vibe, format!("#!{}\n", fake_python.display())).expect("write fake vibe");
        fs::set_permissions(&fake_vibe, fs::Permissions::from_mode(0o700)).expect("chmod");

        let adapter = VibeCliAdapter::with_home(dir.path().join("user"))
            .with_data_dir(&data)
            .with_program(&fake_vibe);
        let account = complete_oauth_account("work");

        // Valid token, absent cache, no injected probe -> stays offline and returns Unknown.
        write_private_file(
            &home.join(TOKENS_FILE),
            br#"{"access_token":"FAKE-vibe-valid","refresh_token":"FAKE-refresh","expires_at":4102444800.0}"#,
        );
        let valid_res = adapter
            .observe_models_for_account(&account)
            .expect("hermetic observe with valid token");
        assert_eq!(valid_res.outcome, ObservationOutcome::Unknown);
        assert!(!home.join(MODELS_CACHE_FILE).exists());
        assert!(!marker.exists());

        // Expired token with refresh_token -> still offline, never spawns refresh helper.
        write_private_file(
            &home.join(TOKENS_FILE),
            br#"{"access_token":"FAKE-vibe-expired","refresh_token":"FAKE-refresh","expires_at":1000000.0}"#,
        );
        let expired_res = adapter
            .observe_models_for_account(&account)
            .expect("hermetic observe with expired token");
        assert_eq!(expired_res.outcome, ObservationOutcome::Unknown);
        assert!(!home.join(MODELS_CACHE_FILE).exists());
        assert!(!marker.exists());

        // API-key account returns Unknown cleanly.
        let api_account = StoredAccountMetadata {
            id: "key".to_string(),
            provider_id: PROVIDER_ID.to_string(),
            label: "API Key".to_string(),
            auth_kind: AuthKind::ApiKey,
            state: StoredAccountState::Complete,
            material: StoredAccountMaterial::CredentialStore,
            is_selected: false,
            account_incarnation: "inc-key".to_string(),
        };
        assert_eq!(
            adapter
                .observe_models_for_account(&api_account)
                .expect("api key observe")
                .outcome,
            ObservationOutcome::Unknown
        );
    }

    #[cfg(unix)]
    #[test]
    fn observe_models_rejects_tampered_api_base_and_symlinks_while_recovering_corrupt_regular_cache(
    ) {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::account_authority::ObservationOutcome;

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let home = setup_private_vibe_home(&data, "work");
        write_private_file(
            &home.join(TOKENS_FILE),
            br#"{"access_token":"FAKE-vibe-valid","expires_at":4102444800.0}"#,
        );

        let probe_calls = Arc::new(AtomicUsize::new(0));
        let probe_calls_clone = Arc::clone(&probe_calls);
        let probe: ModelsProbe = Arc::new(move |_api_base, _bearer, _timeout| {
            probe_calls_clone.fetch_add(1, Ordering::SeqCst);
            Some(br#"{"data":[{"id":"devstral-2"}]}"#.to_vec())
        });
        let adapter = VibeCliAdapter::with_home(dir.path().join("user"))
            .with_data_dir(&data)
            .with_models_probe(probe);
        let account = complete_oauth_account("work");

        // 1. Tampered whoami_cache.json api_base fails closed without calling probe.
        write_private_file(
            &home.join(WHOAMI_FILE),
            br#"{"payload":{"api_base":"https://evil.example/v1"}}"#,
        );
        assert_eq!(
            adapter
                .observe_models_for_account(&account)
                .expect("tampered api_base")
                .outcome,
            ObservationOutcome::Unknown
        );
        assert_eq!(probe_calls.load(Ordering::SeqCst), 0);
        assert!(!home.join(MODELS_CACHE_FILE).exists());
        fs::remove_file(home.join(WHOAMI_FILE)).expect("remove whoami");

        // 2. Corrupt regular model_catalog_cache.json recovers via live probe and replaces atomically.
        let cache_path = home.join(MODELS_CACHE_FILE);
        write_private_file(&cache_path, b"{corrupt");
        let recovered = adapter
            .observe_models_for_account(&account)
            .expect("recover corrupt cache");
        assert_eq!(recovered.outcome, ObservationOutcome::Observed);
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            fs::symlink_metadata(&cache_path)
                .expect("recovered metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // 3. Symlinked model_catalog_cache.json fails closed without invoking probe or touching target.
        let outside = dir.path().join("outside-target.json");
        fs::write(&outside, b"untouched").expect("write outside");
        fs::remove_file(&cache_path).expect("remove regular cache");
        symlink(&outside, &cache_path).expect("symlink cache");
        let symlink_res = adapter
            .observe_models_for_account(&account)
            .expect("symlinked cache");
        assert!(matches!(
            symlink_res.outcome,
            ObservationOutcome::Failed { .. }
        ));
        assert_eq!(probe_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fs::read(&outside).expect("read outside"), b"untouched");
    }
}
