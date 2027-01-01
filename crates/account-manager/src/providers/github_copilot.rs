//! GitHub Copilot CLI adapter (`copilot`, npm `@github/copilot`).
//!
//! Evidence is `docs/research/github-copilot.md` (research PR 498).
//!
//! Detect surfaces `[verified-docs]`:
//!
//! - the `copilot` binary (not the retired `gh copilot` extension)
//! - `~/.copilot/config.json` (application state; may hold plaintext tokens)
//! - `~/.copilot/settings.json` (user-editable settings)
//!
//! An empty `~/.copilot` directory is **not** install evidence. Other tools
//! can reuse that directory name `[inferred]`. This adapter never parses
//! `config.json`, never opens the Copilot keychain entry and never runs `gh`.
//!
//! # Managed accounts
//!
//! Managed accounts are isolated per account; no secret reaches the metadata
//! registry, an error or a log:
//!
//! - **OAuth (`VendorHome`)** — a GitHub OAuth device flow
//!   ([`run_github_device_flow`]) run natively; the verification URI and user
//!   code go to stderr (or caller-managed handoff) and the token is written
//!   atomically with `0600` permissions to `{data_dir}/accounts/github-copilot/{id}/oauth-token`
//!   inside a private `0700` managed directory (no OS keychain access).
//! - **API key (`VendorHome`)** — a token (OAuth or fine-grained PAT)
//!   imported from the native process environment (`COPILOT_GITHUB_TOKEN`,
//!   then `GH_TOKEN`, then `GITHUB_TOKEN`) and stored atomically with `0600`
//!   permissions at `{data_dir}/accounts/github-copilot/{id}/api-key` inside a
//!   private `0700` managed directory (no OS keychain access). Raw tokens are
//!   never accepted as arguments.
//!
//! Legacy `CredentialStore`-backed OAuth and API-key accounts remain readable,
//! observable, launchable, and deletable, and legacy OAuth accounts can be
//! upgraded in place to `VendorHome` via re-authentication without touching
//! the keychain.
//!
//! A launch runs `copilot` with the stored token injected as
//! `COPILOT_GITHUB_TOKEN` (highest documented precedence `[verified-docs]`)
//! and `GH_TOKEN` / `GITHUB_TOKEN` removed, so no ambient variable overrides
//! the selected account.
//!
//! # Live quota
//!
//! `GET https://api.github.com/copilot_internal/user` with the account's own
//! token returns the plan and per-bucket quota (`quota_snapshots`, same shape
//! CodexBar consumes `[inferred]`: the endpoint is undocumented and may
//! change, so parsing fails closed and never fabricates a number). The probe
//! never follows redirects, bounds time and response size, holds the token in
//! zeroizing memory and contacts only the pinned GitHub API origin.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    account_id_is_safe, binary_on_path, home_dir, managed_account_dir, ActivationMechanism,
    LaunchSpec, ManagedAccountPlan, OAuthLoginRunError, PendingOAuthHomePlan,
    PreparedPendingOAuthHome, ProviderAdapter, StoredAccountRegistry, LOGIN_DEADLINE,
};
use crate::account_authority::{
    AuthObservation, CategoryObservation, ModelsObservation, ObservationError, ObservationErrorKind,
};
use crate::error::{Error, Result};
use crate::fsx;
use crate::login::{
    valid_device_user_code, vendor_authorization_url, ActiveLoginAuthorization, LoginAuthorization,
    LoginUrlHandoff,
};
use crate::model::{
    Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
    QuotaSnapshot, QuotaSource, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::paths;
use crate::storage::{CredentialStore, Secret, SecretRef};

const PROVIDER_ID: &str = "github-copilot";
/// Owner-only (`0600`) OAuth token file stored inside a `VendorHome` managed directory.
const OAUTH_TOKEN_FILE: &str = "oauth-token";
/// Owner-only (`0600`) API-key file stored inside a `VendorHome` managed directory.
const API_KEY_FILE: &str = "api-key";
/// Official Copilot CLI token variable (highest documented precedence).
const TOKEN_ENV: &str = "COPILOT_GITHUB_TOKEN";
const GH_TOKEN_ENV: &str = "GH_TOKEN";
const GITHUB_TOKEN_ENV: &str = "GITHUB_TOKEN";
/// Environment variables searched, in order, when importing a token.
pub const TOKEN_IMPORT_ENV: [&str; 3] = [TOKEN_ENV, GH_TOKEN_ENV, GITHUB_TOKEN_ENV];
/// Bound for the live usage response and every device-flow response.
const MAX_PROBE_BYTES: usize = 64 * 1024;
/// Longest token accepted for storage.
const MAX_TOKEN_BYTES: usize = 4096;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const USER_URL: &str = "https://api.github.com/copilot_internal/user";
const USER_AGENT: &str = "GithubCopilot/1.0";
const API_VERSION: &str = "2022-11-28";

/// Public GitHub OAuth app client id used by Copilot editor plugins. It is an
/// identifier, not a secret `[inferred]`; override with
/// [`CLIENT_ID_ENV`] to use another OAuth app.
pub const DEFAULT_CLIENT_ID: &str = "Iv1.b507a08c87ecfe98";
/// Environment override for the device-flow OAuth client id.
pub const CLIENT_ID_ENV: &str = "MARS_GITHUB_COPILOT_CLIENT_ID";
const DEVICE_CODE_URL: &str = "https://github.com/login/device/code";
const ACCESS_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const DEVICE_SCOPE: &str = "read:user";
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const DEVICE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Injectable usage transport: `(token, timeout) -> response body`.
///
/// Errors are fixed, secret-free strings. Production uses a bounded HTTPS
/// client; tests inject a local fake so no network is touched.
pub type QuotaRunner =
    Arc<dyn Fn(&str, Duration) -> std::result::Result<Vec<u8>, String> + Send + Sync>;

/// Injectable models catalog transport: `(token, timeout) -> response body`.
pub type ModelsProbe =
    Arc<dyn Fn(&str, Duration) -> std::result::Result<Vec<u8>, String> + Send + Sync>;

/// Injectable device-flow runner standing in for [`run_github_device_flow`].
pub type DeviceFlowRunner =
    Arc<dyn Fn() -> std::result::Result<Zeroizing<String>, String> + Send + Sync>;

/// Injectable device-flow HTTP form-POST transport: `(url, fields) -> response body`.
pub type DeviceFlowTransport =
    Arc<dyn Fn(&str, &[(&str, &str)]) -> std::result::Result<Vec<u8>, String> + Send + Sync>;

/// Injectable credential-store factory for hermetic pending-OAuth tests.
pub type CredentialStoreFactory = Arc<dyn Fn() -> Result<Box<dyn CredentialStore>> + Send + Sync>;

#[derive(Default)]
pub struct GithubCopilotAdapter {
    /// Injected home directory. `None` means the real user home, which is
    /// what production uses; tests pass a `tempfile::TempDir` path so no
    /// test can read a developer's real credentials (`apps/desktop/docs/TESTING.md` §4).
    /// `Some` is a hermetic context: no process environment, `PATH` lookup,
    /// real application directory or network.
    home: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    working_directory: Option<PathBuf>,
    program: Option<PathBuf>,
    /// Hermetic token standing in for the native process environment.
    token: Option<Vec<u8>>,
    device_flow: Option<DeviceFlowRunner>,
    device_flow_transport: Option<DeviceFlowTransport>,
    quota_runner: Option<QuotaRunner>,
    models_probe: Option<ModelsProbe>,
    #[allow(dead_code)]
    credential_store_factory: Option<CredentialStoreFactory>,
}

impl std::fmt::Debug for GithubCopilotAdapter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GithubCopilotAdapter")
            .field("home", &self.home)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl GithubCopilotAdapter {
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

    /// Replace `copilot` with an executable fixture.
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Hermetic stand-in for the native token-environment import.
    #[doc(hidden)]
    pub fn with_test_token(mut self, token: &str) -> Self {
        self.token = Some(token.as_bytes().to_vec());
        self
    }

    /// Hermetic stand-in for the interactive OAuth device flow.
    #[doc(hidden)]
    pub fn with_device_flow_runner(mut self, runner: DeviceFlowRunner) -> Self {
        self.device_flow = Some(runner);
        self
    }

    /// Hermetic stand-in for the device-flow HTTPS form-POST transport.
    #[doc(hidden)]
    pub fn with_device_flow_transport(mut self, transport: DeviceFlowTransport) -> Self {
        self.device_flow_transport = Some(transport);
        self
    }

    /// Inject the credential store factory used by async pending-OAuth login.
    #[doc(hidden)]
    pub fn with_credential_store_factory(mut self, factory: CredentialStoreFactory) -> Self {
        self.credential_store_factory = Some(factory);
        self
    }

    /// Inject the usage transport. Without one, a hermetic adapter never
    /// touches the network.
    #[doc(hidden)]
    pub fn with_quota_runner(mut self, runner: QuotaRunner) -> Self {
        self.quota_runner = Some(runner);
        self
    }

    /// Inject the models catalog transport. Without one, a hermetic adapter
    /// never touches the network.
    #[doc(hidden)]
    pub fn with_models_probe(mut self, probe: ModelsProbe) -> Self {
        self.models_probe = Some(probe);
        self
    }

    /// Clone adapter configuration for a background login task.
    pub(crate) fn clone_for_login_task(&self) -> Self {
        Self {
            home: self.home.clone(),
            data_dir: self.data_dir.clone(),
            working_directory: self.working_directory.clone(),
            program: self.program.clone(),
            token: self.token.clone(),
            device_flow: self.device_flow.clone(),
            device_flow_transport: self.device_flow_transport.clone(),
            quota_runner: self.quota_runner.clone(),
            models_probe: self.models_probe.clone(),
            credential_store_factory: self.credential_store_factory.clone(),
        }
    }

    fn can_probe_models(&self) -> bool {
        self.models_probe.is_some()
            || super::catalog_refresh::allows_live_model_catalog_fetch(
                self.home.as_deref(),
                self.data_dir.as_deref(),
            )
    }

    fn fetch_and_cache_models(
        &self,
        account: &StoredAccountMetadata,
        home: &Path,
    ) -> Option<ModelsObservation> {
        if !self.can_probe_models() {
            return None;
        }
        let store = if account.material == StoredAccountMaterial::CredentialStore
            && super::catalog_refresh::allows_live_model_catalog_fetch(
                self.home.as_deref(),
                self.data_dir.as_deref(),
            ) {
            crate::storage::default_store().ok()
        } else {
            None
        };
        let token = self.load_account_token(account, store.as_deref()).ok()??;
        let body = match &self.models_probe {
            Some(probe) => probe(token.as_str(), PROBE_TIMEOUT),
            None => {
                let secret = Secret::new(token.as_bytes().to_vec());
                fetch_copilot_models_with_exchange(&secret, None, PROBE_TIMEOUT)
            }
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

    fn validate_pending_oauth_account(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_write(
                "only an unselected pending GitHub Copilot account can begin OAuth login",
            ));
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(config_write(
                "GitHub Copilot OAuth login requires a VendorHome OAuth pending account",
            ));
        }
        Ok(())
    }

    /// Prepare a pending GitHub Copilot OAuth login in an isolated `0700` `VendorHome`
    /// directory (never touching the OS credential store / keychain).
    pub(crate) fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_pending_oauth_account(account)?;
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        ensure_private_managed_home(&data_dir, &home)?;
        let plan = match read_private_oauth_token(&data_dir, &home)? {
            Some(_) => PendingOAuthHomePlan::RecoveredExistingMarker,
            None => PendingOAuthHomePlan::NeedsInteractiveOAuth,
        };
        Ok(PreparedPendingOAuthHome { path: home, plan })
    }

    /// Prepare an existing GitHub Copilot account for in-place OAuth
    /// re-authentication, always running a fresh device flow and storing the
    /// token in `VendorHome` without opening the OS credential store.
    ///
    /// Accepts both `VendorHome` and legacy `CredentialStore` OAuth accounts so
    /// legacy accounts upgrade cleanly on re-authentication.
    pub(crate) fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        validate_metadata(account)?;
        if account.state == StoredAccountState::Deleting {
            return Err(config_write(
                "cannot re-authenticate a GitHub Copilot account that is being deleted",
            ));
        }
        if account.auth_kind != AuthKind::OAuth {
            return Err(config_write(
                "GitHub Copilot OAuth login requires an OAuth account",
            ));
        }
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        ensure_private_managed_home(&data_dir, &home)?;
        validate_existing_token_slot(&home)?;
        Ok(PreparedPendingOAuthHome {
            path: home,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }

    /// Verify that a valid `0600` OAuth token file is stored in `VendorHome`.
    pub(crate) fn finish_pending_oauth_login(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        if account.auth_kind != AuthKind::OAuth {
            return Err(config_write(
                "GitHub Copilot OAuth login requires an OAuth account",
            ));
        }
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        read_private_oauth_token(&data_dir, &home)?
            .ok_or_else(|| {
                config_write("GitHub Copilot OAuth login finished without storing a token")
            })
            .map(|_| ())
    }

    /// Whether valid OAuth token material is present in `VendorHome` for this account.
    pub(crate) fn has_oauth_material(&self, account: &StoredAccountMetadata) -> bool {
        let Ok(data_dir) = self.require_data_dir() else {
            return false;
        };
        if !account_id_is_safe(&account.id) {
            return false;
        }
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        matches!(read_private_oauth_token(&data_dir, &home), Ok(Some(_)))
    }

    /// Run cancellable GitHub OAuth device flow and persist the token atomically
    /// with `0600` permissions in `VendorHome` (never touching `CredentialStore`).
    pub(crate) async fn run_pending_oauth_login(
        &self,
        account: &StoredAccountMetadata,
        plan: PendingOAuthHomePlan,
        mut cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<LoginUrlHandoff>,
    ) -> std::result::Result<(), OAuthLoginRunError> {
        if *cancel.borrow() {
            return Err(OAuthLoginRunError::Cancelled);
        }
        if plan == PendingOAuthHomePlan::RecoveredExistingMarker {
            return Ok(());
        }
        let secret = if let Some(runner) = self
            .device_flow
            .clone()
            .filter(|_| self.device_flow_transport.is_none())
        {
            let mut task = tokio::task::spawn_blocking(move || runner());
            let token = tokio::select! {
                biased;
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return Err(OAuthLoginRunError::Cancelled);
                    }
                    match task.await {
                        Ok(Ok(token)) => token,
                        Ok(Err(message)) => return Err(OAuthLoginRunError::Failed(config_write(message))),
                        Err(_) => return Err(OAuthLoginRunError::Failed(config_write("GitHub Copilot login task failed"))),
                    }
                }
                result = &mut task => {
                    match result {
                        Ok(Ok(token)) => token,
                        Ok(Err(message)) => return Err(OAuthLoginRunError::Failed(config_write(message))),
                        Err(_) => return Err(OAuthLoginRunError::Failed(config_write("GitHub Copilot login task failed"))),
                    }
                }
            };
            validate_token_bytes(token.as_bytes()).map_err(OAuthLoginRunError::Failed)?;
            Secret::new(token.as_bytes().to_vec())
        } else {
            let Some(handoff) = handoff.as_ref() else {
                return Err(OAuthLoginRunError::Failed(config_write(
                    "GitHub Copilot device login requires caller-managed authorization handoff",
                )));
            };
            if self.device_flow_transport.is_none() && self.home.is_some() {
                return Err(OAuthLoginRunError::Failed(config_write(
                    "OAuth device flow is unavailable in a hermetic context",
                )));
            }
            let from_env = if self.home.is_none() {
                std::env::var(CLIENT_ID_ENV).ok()
            } else {
                None
            };
            let client_id = from_env
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .unwrap_or(DEFAULT_CLIENT_ID);
            if client_id.len() > 128 || !client_id.chars().all(|c| c.is_ascii_graphic()) {
                return Err(OAuthLoginRunError::Failed(config_write(format!(
                    "{CLIENT_ID_ENV} is not a valid OAuth client id"
                ))));
            }
            drive_device_flow_cancellable(
                client_id,
                self.device_flow_transport.clone(),
                &mut cancel,
                handoff,
            )
            .await?
        };

        if *cancel.borrow() {
            return Err(OAuthLoginRunError::Cancelled);
        }
        let adapter = self.clone_for_login_task();
        let account_id = account.id.clone();
        tokio::task::spawn_blocking(move || {
            let data_dir = adapter.require_data_dir()?;
            let home = managed_account_dir(&data_dir, PROVIDER_ID, &account_id);
            write_private_oauth_token(&data_dir, &home, secret.expose())
        })
        .await
        .map_err(|_| {
            OAuthLoginRunError::Failed(config_write("GitHub Copilot token storage task failed"))
        })?
        .map_err(OAuthLoginRunError::Failed)?;
        Ok(())
    }

    fn resolved_home(&self) -> Option<PathBuf> {
        self.home.clone().or_else(home_dir)
    }

    fn documented_config_files(home: &Path) -> [PathBuf; 2] {
        let root = home.join(".copilot");
        [root.join("config.json"), root.join("settings.json")]
    }

    fn has_documented_config_file(&self) -> bool {
        self.resolved_home().is_some_and(|home| {
            Self::documented_config_files(&home)
                .iter()
                .any(|path| path.is_file())
        })
    }

    fn has_copilot_binary(&self) -> bool {
        match self.home.as_deref() {
            Some(home) => injected_binary(home, "copilot").is_some(),
            None => binary_on_path_for_platform("copilot"),
        }
    }

    fn program(&self) -> PathBuf {
        self.program
            .clone()
            .unwrap_or_else(|| PathBuf::from("copilot"))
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

    fn load_account_token(
        &self,
        account: &StoredAccountMetadata,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<Option<Zeroizing<String>>> {
        validate_metadata(account)?;
        match account.material {
            StoredAccountMaterial::VendorHome => {
                let data_dir = self.require_data_dir()?;
                let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
                let file_name = private_token_file_name(account.auth_kind);
                let Some(bytes) = read_private_token(&data_dir, &home, file_name)? else {
                    return Ok(None);
                };
                let text = std::str::from_utf8(&bytes).map_err(|_| {
                    config_read("the stored GitHub Copilot token is not valid UTF-8")
                })?;
                Ok(Some(Zeroizing::new(text.to_string())))
            }
            StoredAccountMaterial::CredentialStore => {
                let Some(store) = credential_store else {
                    return Ok(None);
                };
                let Some(secret) = store.get(&SecretRef::for_account(PROVIDER_ID, &account.id))?
                else {
                    return Ok(None);
                };
                let token = Zeroizing::new(
                    std::str::from_utf8(secret.expose())
                        .map_err(|_| {
                            Error::CredentialStoreUnavailable(
                                "the stored GitHub token is not valid UTF-8".to_string(),
                            )
                        })?
                        .to_string(),
                );
                Ok(Some(token))
            }
        }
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

    /// Import a token from the native process environment (or the hermetic
    /// stand-in). The failure text never contains token material.
    fn import_token(&self) -> Result<Secret> {
        let bytes: Option<Zeroizing<Vec<u8>>> = if self.home.is_some() {
            self.token.clone().map(Zeroizing::new)
        } else {
            TOKEN_IMPORT_ENV.iter().find_map(|name| {
                std::env::var_os(name)
                    .filter(|value| !value.is_empty())
                    .and_then(|value| value.into_string().ok())
                    .map(|value| Zeroizing::new(value.into_bytes()))
            })
        };
        let Some(bytes) = bytes.filter(|bytes| !bytes.is_empty()) else {
            return Err(Error::CredentialStoreUnavailable(format!(
                "none of {} is set for this native process",
                TOKEN_IMPORT_ENV.join(", ")
            )));
        };
        validate_token_bytes(&bytes)?;
        Ok(Secret::new(bytes.to_vec()))
    }

    fn run_device_flow(&self) -> Result<Secret> {
        let token = match &self.device_flow {
            Some(runner) => runner(),
            None if self.home.is_some() => {
                return Err(config_write(
                    "OAuth device flow is unavailable in a hermetic context",
                ))
            }
            None => run_github_device_flow(None),
        }
        .map_err(config_write)?;
        validate_token_bytes(token.as_bytes())?;
        Ok(Secret::new(token.as_bytes().to_vec()))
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

/// A token must be one printable ASCII header-safe word.
fn validate_token_bytes(bytes: &[u8]) -> Result<()> {
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_TOKEN_BYTES
        && bytes.iter().all(|byte| byte.is_ascii_graphic());
    if valid {
        Ok(())
    } else {
        Err(Error::CredentialStoreUnavailable(
            "the GitHub token is not a valid header-safe token".to_string(),
        ))
    }
}

fn private_token_file_name(auth_kind: AuthKind) -> &'static str {
    match auth_kind {
        AuthKind::ApiKey => API_KEY_FILE,
        AuthKind::OAuth | AuthKind::Unknown => OAUTH_TOKEN_FILE,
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
    let matches_lifecycle = matches!(
        (account.auth_kind, account.material),
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome)
            | (AuthKind::OAuth, StoredAccountMaterial::CredentialStore)
            | (AuthKind::ApiKey, StoredAccountMaterial::VendorHome)
            | (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore)
    );
    if !matches_lifecycle {
        return Err(config_write(
            "stored account metadata does not match a GitHub Copilot lifecycle",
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
        (provider.as_path(), "GitHub Copilot provider directory"),
        (home, "managed GitHub Copilot home"),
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
        (provider.as_path(), "GitHub Copilot provider directory"),
        (home, "managed GitHub Copilot home"),
    ] {
        validate_directory(directory, label)?;
    }
    Ok(())
}

fn validate_existing_token_slot(home: &Path) -> Result<()> {
    validate_existing_token_file(home, OAUTH_TOKEN_FILE)
}

fn validate_existing_token_file(home: &Path, file_name: &str) -> Result<()> {
    let token_path = home.join(file_name);
    match fs::symlink_metadata(&token_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(config_write(
                    "managed GitHub Copilot token is not a regular non-symlink file",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(config_write(
                        "managed GitHub Copilot token is not owner-only",
                    ));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(config_write(format!(
            "managed GitHub Copilot token cannot be inspected ({})",
            error.kind()
        ))),
    }
}

fn write_private_oauth_token(data_dir: &Path, home: &Path, token: &[u8]) -> Result<()> {
    write_private_token(data_dir, home, OAUTH_TOKEN_FILE, token)
}

fn write_private_token(data_dir: &Path, home: &Path, file_name: &str, token: &[u8]) -> Result<()> {
    validate_token_bytes(token)?;
    ensure_private_managed_home(data_dir, home)?;
    validate_existing_token_file(home, file_name)?;
    fsx::write_atomic(&home.join(file_name), token)
}

fn read_private_oauth_token(data_dir: &Path, home: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    read_private_token(data_dir, home, OAUTH_TOKEN_FILE)
}

fn read_private_token(
    data_dir: &Path,
    home: &Path,
    file_name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let accounts = data_dir.join("accounts");
    let provider = accounts.join(PROVIDER_ID);
    for (directory, label) in [
        (data_dir, "application data directory"),
        (accounts.as_path(), "managed accounts directory"),
        (provider.as_path(), "GitHub Copilot provider directory"),
        (home, "managed GitHub Copilot home"),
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
    let path = home.join(file_name);
    let link_meta = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(config_read(format!(
                "managed GitHub Copilot OAuth token cannot be inspected ({})",
                error.kind()
            )))
        }
    };
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(config_read(
            "managed GitHub Copilot OAuth token is not a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if link_meta.permissions().mode() & 0o077 != 0 {
            return Err(config_read(
                "managed GitHub Copilot OAuth token is not owner-only",
            ));
        }
    }
    if usize::try_from(link_meta.len()).map_or(true, |len| len > MAX_TOKEN_BYTES) {
        return Err(config_read(
            "managed GitHub Copilot OAuth token exceeds size limit",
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
            "managed GitHub Copilot OAuth token cannot be opened ({})",
            error.kind()
        ))
    })?;
    let fd_meta = file.metadata().map_err(|error| {
        config_read(format!(
            "managed GitHub Copilot OAuth token cannot be verified ({})",
            error.kind()
        ))
    })?;
    if !fd_meta.is_file() {
        return Err(config_read(
            "managed GitHub Copilot OAuth token is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(config_read(
                "managed GitHub Copilot OAuth token changed while opening",
            ));
        }
        if fd_meta.permissions().mode() & 0o077 != 0 {
            return Err(config_read(
                "managed GitHub Copilot OAuth token is not owner-only",
            ));
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_TOKEN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            config_read(format!(
                "managed GitHub Copilot OAuth token cannot be read ({})",
                error.kind()
            ))
        })?;
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(config_read(
            "managed GitHub Copilot OAuth token exceeds size limit",
        ));
    }
    validate_token_bytes(&bytes)?;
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
// OAuth device flow
// ---------------------------------------------------------------------------

/// Form-POST transport: `(url, fields) -> response body`.
type FormPost<'a> = dyn FnMut(&str, &[(&str, &str)]) -> std::result::Result<Vec<u8>, String> + 'a;

fn device_object(bytes: &[u8]) -> std::result::Result<Map<String, Value>, String> {
    if bytes.is_empty() || bytes.len() > MAX_PROBE_BYTES {
        return Err("GitHub returned an empty or oversize device-flow response".to_string());
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err("GitHub returned a malformed device-flow response".to_string()),
    }
}

/// An OAuth error code reduced to a safe identifier (`[a-z_]`, bounded).
fn oauth_error_code(map: &Map<String, Value>) -> Option<String> {
    let code = map.get("error")?.as_str()?;
    let safe: String = code
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '_')
        .take(40)
        .collect();
    Some(if safe.is_empty() {
        "unknown_error".to_string()
    } else {
        safe
    })
}

/// Drive the device flow over an injected transport.
///
/// Time is a virtual clock advanced only by `sleep`, so the flow is fully
/// deterministic under test. `announce(verification_uri, user_code)` shows the
/// user what to enter; neither value is a secret.
fn drive_device_flow(
    post: &mut FormPost<'_>,
    sleep: &mut dyn FnMut(Duration),
    announce: &mut dyn FnMut(&str, &str),
    client_id: &str,
) -> std::result::Result<Zeroizing<String>, String> {
    let start = device_object(&post(
        DEVICE_CODE_URL,
        &[("client_id", client_id), ("scope", DEVICE_SCOPE)],
    )?)?;
    if let Some(code) = oauth_error_code(&start) {
        return Err(format!("GitHub refused the device authorization ({code})"));
    }
    let device_code = Zeroizing::new(
        start
            .get("device_code")
            .and_then(Value::as_str)
            .filter(|code| !code.is_empty() && code.len() <= 1024)
            .ok_or("GitHub returned no device code")?
            .to_string(),
    );
    let user_code = start
        .get("user_code")
        .and_then(Value::as_str)
        .filter(|code| {
            !code.is_empty() && code.len() <= 64 && code.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or("GitHub returned no user code")?;
    let verification_uri = start
        .get("verification_uri")
        .and_then(Value::as_str)
        .filter(|uri| {
            uri.starts_with("https://")
                && uri.len() <= 256
                && uri.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or("GitHub returned no usable verification URI")?;
    let expires_in = start
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(900)
        .clamp(60, 1800);
    let mut interval = start
        .get("interval")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .clamp(1, 60);
    announce(verification_uri, user_code);

    let mut waited = 0u64;
    loop {
        if waited.saturating_add(interval) > expires_in {
            return Err("the GitHub device code expired before authorization".to_string());
        }
        sleep(Duration::from_secs(interval));
        waited += interval;
        let reply = device_object(&post(
            ACCESS_TOKEN_URL,
            &[
                ("client_id", client_id),
                ("device_code", device_code.as_str()),
                ("grant_type", DEVICE_GRANT),
            ],
        )?)?;
        if let Some(token) = reply
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
        {
            return Ok(Zeroizing::new(token.to_string()));
        }
        match oauth_error_code(&reply).as_deref() {
            Some("authorization_pending") => {}
            Some("slow_down") => {
                interval = reply
                    .get("interval")
                    .and_then(Value::as_u64)
                    .map_or(interval + 5, |next| next.max(interval + 1))
                    .min(60);
            }
            Some("expired_token") => {
                return Err("the GitHub device code expired before authorization".to_string())
            }
            Some("access_denied") => {
                return Err("the GitHub device authorization was denied".to_string())
            }
            Some(code) => return Err(format!("GitHub device authorization failed ({code})")),
            None => return Err("GitHub returned no token and no error".to_string()),
        }
    }
}

/// Run a GitHub OAuth device flow and return the access token.
///
/// `client_id` defaults to `MARS_GITHUB_COPILOT_CLIENT_ID`, then
/// [`DEFAULT_CLIENT_ID`]. The verification URI and user code are printed to
/// stderr; the token is returned in zeroizing memory and never printed.
pub fn run_github_device_flow(
    client_id: Option<&str>,
) -> std::result::Result<Zeroizing<String>, String> {
    let from_env = std::env::var(CLIENT_ID_ENV).ok();
    let client_id = client_id
        .or(from_env.as_deref())
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .unwrap_or(DEFAULT_CLIENT_ID);
    if client_id.len() > 128 || !client_id.chars().all(|c| c.is_ascii_graphic()) {
        return Err(format!("{CLIENT_ID_ENV} is not a valid OAuth client id"));
    }
    drive_device_flow(
        &mut http_form_post,
        &mut std::thread::sleep,
        &mut |uri, code| {
            eprintln!("To sign in to GitHub Copilot, open {uri} and enter the code {code}");
            eprintln!("Waiting for authorization (Ctrl-C to cancel)...");
        },
        client_id,
    )
}

/// Production device-flow transport, limited to the two pinned GitHub URLs.
fn http_form_post(url: &str, fields: &[(&str, &str)]) -> std::result::Result<Vec<u8>, String> {
    if url != DEVICE_CODE_URL && url != ACCESS_TOKEN_URL {
        return Err("refusing a device-flow request to an unpinned URL".to_string());
    }
    let url = url.to_string();
    let fields: Vec<(String, Zeroizing<String>)> = fields
        .iter()
        .map(|(key, value)| ((*key).to_string(), Zeroizing::new((*value).to_string())))
        .collect();
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("copilot-device-flow".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "could not start the device-flow runtime".to_string())
                .and_then(|runtime| {
                    runtime.block_on(async {
                        tokio::time::timeout(DEVICE_REQUEST_TIMEOUT, post_form(url, fields))
                            .await
                            .map_err(|_| "the GitHub device-flow request timed out".to_string())
                            .and_then(|result| result)
                    })
                });
            let _ = sender.send(result);
        })
        .map_err(|_| "could not start the device-flow request".to_string())?;
    receiver
        .recv_timeout(DEVICE_REQUEST_TIMEOUT + Duration::from_millis(500))
        .map_err(|_| "the GitHub device-flow request timed out".to_string())?
}

async fn post_form(
    url: String,
    fields: Vec<(String, Zeroizing<String>)>,
) -> std::result::Result<Vec<u8>, String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| "could not build the HTTPS client".to_string())?;
    let form: Vec<(&str, &str)> = fields
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let response = client
        .post(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|_| "the GitHub device-flow request failed".to_string())?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!(
            "the GitHub device-flow request returned HTTP {}",
            status.as_u16()
        ));
    }
    read_bounded_body(response).await
}

async fn device_flow_post_cancellable(
    url: &'static str,
    fields: Vec<(String, Zeroizing<String>)>,
    transport: Option<&DeviceFlowTransport>,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> std::result::Result<Vec<u8>, OAuthLoginRunError> {
    if *cancel.borrow() {
        return Err(OAuthLoginRunError::Cancelled);
    }
    if url != DEVICE_CODE_URL && url != ACCESS_TOKEN_URL {
        return Err(OAuthLoginRunError::Failed(config_write(
            "refusing a device-flow request to an unpinned URL",
        )));
    }
    if let Some(transport) = transport {
        let transport = Arc::clone(transport);
        let mut handle = tokio::task::spawn_blocking(move || {
            let borrowed: Vec<(&str, &str)> = fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            transport(url, &borrowed)
        });
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return Err(OAuthLoginRunError::Cancelled);
                }
                match handle.await {
                    Ok(Ok(bytes)) => Ok(bytes),
                    Ok(Err(message)) => Err(OAuthLoginRunError::Failed(config_write(message))),
                    Err(_) => Err(OAuthLoginRunError::Failed(config_write(
                        "the GitHub device-flow request failed",
                    ))),
                }
            }
            result = &mut handle => {
                match result {
                    Ok(Ok(bytes)) => Ok(bytes),
                    Ok(Err(message)) => Err(OAuthLoginRunError::Failed(config_write(message))),
                    Err(_) => Err(OAuthLoginRunError::Failed(config_write(
                        "the GitHub device-flow request failed",
                    ))),
                }
            }
        }
    } else {
        let mut req = std::pin::pin!(tokio::time::timeout(
            DEVICE_REQUEST_TIMEOUT,
            post_form(url.to_string(), fields),
        ));
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return Err(OAuthLoginRunError::Cancelled);
                }
                req.await
                    .map_err(|_| OAuthLoginRunError::Failed(config_write(
                        "the GitHub device-flow request timed out",
                    )))?
                    .map_err(|message| OAuthLoginRunError::Failed(config_write(message)))
            }
            result = &mut req => {
                result
                    .map_err(|_| OAuthLoginRunError::Failed(config_write(
                        "the GitHub device-flow request timed out",
                    )))?
                    .map_err(|message| OAuthLoginRunError::Failed(config_write(message)))
            }
        }
    }
}

async fn drive_device_flow_cancellable(
    client_id: &str,
    transport: Option<DeviceFlowTransport>,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    handoff: &LoginUrlHandoff,
) -> std::result::Result<Secret, OAuthLoginRunError> {
    let start_bytes = device_flow_post_cancellable(
        DEVICE_CODE_URL,
        vec![
            (
                "client_id".to_string(),
                Zeroizing::new(client_id.to_string()),
            ),
            (
                "scope".to_string(),
                Zeroizing::new(DEVICE_SCOPE.to_string()),
            ),
        ],
        transport.as_ref(),
        cancel,
    )
    .await?;
    let start = device_object(&start_bytes)
        .map_err(|message| OAuthLoginRunError::Failed(config_write(message)))?;
    if let Some(code) = oauth_error_code(&start) {
        return Err(OAuthLoginRunError::Failed(config_write(format!(
            "GitHub refused the device authorization ({code})"
        ))));
    }
    let device_code = Zeroizing::new(
        start
            .get("device_code")
            .and_then(Value::as_str)
            .filter(|code| !code.is_empty() && code.len() <= 1024)
            .ok_or_else(|| {
                OAuthLoginRunError::Failed(config_write("GitHub returned no device code"))
            })?
            .to_string(),
    );
    let user_code = start
        .get("user_code")
        .and_then(Value::as_str)
        .filter(|code| valid_device_user_code(code))
        .ok_or_else(|| {
            OAuthLoginRunError::Failed(config_write("GitHub returned no usable user code"))
        })?;
    let verification_uri = start
        .get("verification_uri")
        .and_then(Value::as_str)
        .and_then(|uri| vendor_authorization_url(PROVIDER_ID, uri))
        .ok_or_else(|| {
            OAuthLoginRunError::Failed(config_write("GitHub returned no usable verification URI"))
        })?;
    let expires_in = start
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(900)
        .clamp(60, 1800);
    let mut interval = start
        .get("interval")
        .and_then(Value::as_u64)
        .unwrap_or(5)
        .clamp(1, 60);

    let flow_duration = Duration::from_secs(expires_in).min(LOGIN_DEADLINE);
    let deadline = Instant::now() + flow_duration;
    let expires_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from((now + flow_duration).as_millis()).ok());

    if !handoff.publish(ActiveLoginAuthorization {
        public: LoginAuthorization {
            authorization_url: verification_uri,
            user_code: Some(user_code.to_string()),
            expires_at_unix_ms,
        },
        valid_until: deadline,
    }) {
        return Err(OAuthLoginRunError::Cancelled);
    }

    loop {
        if *cancel.borrow() {
            return Err(OAuthLoginRunError::Cancelled);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(OAuthLoginRunError::Failed(config_write(
                "the GitHub device code expired before authorization",
            )));
        }
        let sleep_duration =
            Duration::from_secs(interval).min(deadline.saturating_duration_since(now));
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return Err(OAuthLoginRunError::Cancelled);
                }
            }
            _ = tokio::time::sleep(sleep_duration) => {}
        }
        if *cancel.borrow() {
            return Err(OAuthLoginRunError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(OAuthLoginRunError::Failed(config_write(
                "the GitHub device code expired before authorization",
            )));
        }
        let reply_bytes = device_flow_post_cancellable(
            ACCESS_TOKEN_URL,
            vec![
                (
                    "client_id".to_string(),
                    Zeroizing::new(client_id.to_string()),
                ),
                ("device_code".to_string(), device_code.clone()),
                (
                    "grant_type".to_string(),
                    Zeroizing::new(DEVICE_GRANT.to_string()),
                ),
            ],
            transport.as_ref(),
            cancel,
        )
        .await?;
        let reply = device_object(&reply_bytes)
            .map_err(|message| OAuthLoginRunError::Failed(config_write(message)))?;
        if let Some(token) = reply
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
        {
            validate_token_bytes(token.as_bytes()).map_err(OAuthLoginRunError::Failed)?;
            return Ok(Secret::new(token.as_bytes().to_vec()));
        }
        match oauth_error_code(&reply).as_deref() {
            Some("authorization_pending") => {}
            Some("slow_down") => {
                interval = reply
                    .get("interval")
                    .and_then(Value::as_u64)
                    .map_or(interval + 5, |next| next.max(interval + 1))
                    .min(60);
            }
            Some("expired_token") => {
                return Err(OAuthLoginRunError::Failed(config_write(
                    "the GitHub device code expired before authorization",
                )));
            }
            Some("access_denied") => {
                return Err(OAuthLoginRunError::Failed(config_write(
                    "the GitHub device authorization was denied",
                )));
            }
            Some(code) => {
                return Err(OAuthLoginRunError::Failed(config_write(format!(
                    "GitHub device authorization failed ({code})"
                ))));
            }
            None => {
                return Err(OAuthLoginRunError::Failed(config_write(
                    "GitHub returned no token and no error",
                )));
            }
        }
    }
}

async fn read_bounded_body(
    mut response: reqwest::Response,
) -> std::result::Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "the GitHub response could not be read".to_string())?
    {
        if body.len().saturating_add(chunk.len()) > MAX_PROBE_BYTES {
            return Err("the GitHub response exceeded the size limit".to_string());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// Live usage probe
// ---------------------------------------------------------------------------

async fn fetch_user(token: Zeroizing<String>) -> std::result::Result<Vec<u8>, String> {
    let header = Zeroizing::new(format!("token {}", token.as_str()));
    let mut authorization = reqwest::header::HeaderValue::from_str(&header)
        .map_err(|_| "the GitHub token is not a valid header value".to_string())?;
    authorization.set_sensitive(true);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| "could not build the HTTPS client".to_string())?;
    let response = client
        .get(USER_URL)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::USER_AGENT, USER_AGENT)
        .header("X-GitHub-Api-Version", API_VERSION)
        .send()
        .await
        .map_err(|_| "the GitHub Copilot usage request failed".to_string())?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "the GitHub Copilot usage request returned HTTP {}",
            response.status().as_u16()
        ));
    }
    read_bounded_body(response).await
}

/// Production usage transport. Runs on a dedicated thread with a private
/// current-thread runtime so it is safe to call from any context.
fn http_quota_probe(token: &str, timeout: Duration) -> std::result::Result<Vec<u8>, String> {
    let token = Zeroizing::new(token.to_string());
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("copilot-usage-probe".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "could not start the usage-probe runtime".to_string())
                .and_then(|runtime| {
                    runtime.block_on(async {
                        tokio::time::timeout(timeout, fetch_user(token))
                            .await
                            .map_err(|_| "the GitHub Copilot usage request timed out".to_string())
                            .and_then(|result| result)
                    })
                });
            let _ = sender.send(result);
        })
        .map_err(|_| "could not start the usage probe".to_string())?;
    receiver
        .recv_timeout(timeout + Duration::from_millis(500))
        .map_err(|_| "the GitHub Copilot usage request timed out".to_string())?
}

fn plan_display(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let key = raw.to_ascii_lowercase();
    let named = match key.as_str() {
        "free" | "free_limited_copilot" | "copilot_free" => "Copilot Free",
        "individual" | "pro" | "copilot_pro" => "Copilot Pro",
        "individual_pro" | "pro_plus" | "pro+" | "copilot_pro_plus" => "Copilot Pro+",
        "business" | "copilot_business" => "Copilot Business",
        "enterprise" | "copilot_enterprise" => "Copilot Enterprise",
        _ => {
            // Unknown plan: surface the vendor string, but only if printable.
            return raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' ' | '+' | '.'))
                .then(|| raw.to_string());
        }
    };
    Some(named.to_string())
}

/// Normalise a reset marker: an RFC 3339 timestamp, or a `YYYY-MM-DD` date
/// taken as midnight UTC. Anything else is dropped, never guessed.
fn normalized_reset(value: &Value) -> Option<String> {
    let text = value.as_str()?.trim();
    let candidate = if text.len() == 10 {
        let shaped = text.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            _ => byte.is_ascii_digit(),
        });
        if !shaped {
            return None;
        }
        format!("{text}T00:00:00Z")
    } else {
        text.to_string()
    };
    OffsetDateTime::parse(&candidate, &Rfc3339)
        .is_ok()
        .then_some(candidate)
}

fn bucket_snapshot(
    account_id: &str,
    name: &str,
    utilization: f64,
    resets_at: Option<&String>,
    captured_at: &str,
) -> QuotaSnapshot {
    QuotaSnapshot {
        account_id: account_id.to_string(),
        model: Some(name.to_string()),
        utilization: utilization.clamp(0.0, 1.0) as f32,
        window_label: Some("monthly".to_string()),
        resets_at: resets_at.cloned(),
        captured_at: captured_at.to_string(),
        source: QuotaSource::Api,
        account_incarnation: None,
    }
}

fn finite_number(value: Option<&Value>) -> Option<f64> {
    value.and_then(Value::as_f64).filter(|n| n.is_finite())
}

/// Parse GitHub's `GET /copilot_internal/user` payload.
///
/// Returns bounded per-bucket monthly snapshots plus a plan label. Buckets
/// reported as `unlimited` have no meaningful utilization and are skipped, as
/// is any bucket without a finite, in-range remaining percentage. Legacy
/// `monthly_quotas` / `limited_user_quotas` are used only for buckets the
/// modern `quota_snapshots` did not cover. Oversize or malformed input fails
/// closed; no number is ever invented.
pub fn parse_copilot_user_quota(
    account_id: &str,
    bytes: &[u8],
    now: OffsetDateTime,
) -> std::result::Result<(Vec<QuotaSnapshot>, Option<String>), String> {
    if bytes.is_empty() || bytes.len() > MAX_PROBE_BYTES {
        return Err("the Copilot usage response is empty or too large".to_string());
    }
    let Value::Object(root) = serde_json::from_slice::<Value>(bytes)
        .map_err(|_| "the Copilot usage response is not valid JSON".to_string())?
    else {
        return Err("the Copilot usage response is not a JSON object".to_string());
    };
    let captured_at = now
        .format(&Rfc3339)
        .map_err(|_| "could not format the capture time".to_string())?;
    let plan = root
        .get("copilot_plan")
        .and_then(Value::as_str)
        .and_then(plan_display);
    let reset = root
        .get("quota_reset_date_utc")
        .and_then(normalized_reset)
        .or_else(|| root.get("quota_reset_date").and_then(normalized_reset));

    let mut snapshots: Vec<QuotaSnapshot> = Vec::new();
    match root.get("quota_snapshots") {
        None | Some(Value::Null) => {}
        Some(Value::Object(buckets)) => {
            for (name, bucket) in buckets {
                let Some(bucket) = bucket.as_object() else {
                    continue;
                };
                if bucket.get("unlimited").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                let remaining_percent =
                    finite_number(bucket.get("percent_remaining")).or_else(|| {
                        let entitlement = finite_number(bucket.get("entitlement"))?;
                        let remaining = finite_number(bucket.get("remaining"))?;
                        (entitlement > 0.0).then(|| remaining / entitlement * 100.0)
                    });
                let Some(percent) = remaining_percent.filter(|p| (0.0..=100.0).contains(p)) else {
                    continue;
                };
                snapshots.push(bucket_snapshot(
                    account_id,
                    name,
                    1.0 - percent / 100.0,
                    reset.as_ref(),
                    &captured_at,
                ));
            }
        }
        Some(_) => return Err("the Copilot quota snapshots are malformed".to_string()),
    }

    if let (Some(Value::Object(totals)), Some(Value::Object(remaining))) =
        (root.get("monthly_quotas"), root.get("limited_user_quotas"))
    {
        let legacy_reset = reset.clone().or_else(|| {
            root.get("limited_user_reset_date")
                .and_then(normalized_reset)
        });
        for (name, total) in totals {
            if snapshots
                .iter()
                .any(|snapshot| snapshot.model.as_deref() == Some(name.as_str()))
            {
                continue;
            }
            let (Some(total), Some(left)) = (
                finite_number(Some(total)),
                finite_number(remaining.get(name)),
            ) else {
                continue;
            };
            if total <= 0.0 || !(0.0..=total).contains(&left) {
                continue;
            }
            snapshots.push(bucket_snapshot(
                account_id,
                name,
                1.0 - left / total,
                legacy_reset.as_ref(),
                &captured_at,
            ));
        }
    }
    Ok((snapshots, plan))
}

pub(crate) fn fetch_copilot_models_with_exchange(
    github_token: &Secret,
    exchange_url_override: Option<&str>,
    timeout: Duration,
) -> std::result::Result<Vec<u8>, String> {
    let start = Instant::now();
    let exchanged = crate::account_authority::vm_relay::exchange_copilot_session_token_blocking(
        github_token,
        exchange_url_override,
        timeout,
    )
    .map_err(|_| "the GitHub Copilot session token exchange failed".to_string())?;
    let remaining = timeout
        .checked_sub(start.elapsed())
        .filter(|d| !d.is_zero())
        .unwrap_or_else(|| Duration::from_secs(2));
    let session_token = std::str::from_utf8(exchanged.token.expose())
        .map_err(|_| "the exchanged Copilot session token is not UTF-8".to_string())?;
    let models_url = format!("{}models", exchanged.api_base_url);
    super::catalog_refresh::http_openai_models_probe(
        &models_url,
        session_token,
        &[
            ("Copilot-Integration-Id", "vscode-chat"),
            ("Editor-Version", "vscode/1.99.0"),
        ],
        remaining,
    )
}

impl ProviderAdapter for GithubCopilotAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "GitHub Copilot".to_string(),
            vendor: "GitHub".to_string(),
            auth_kinds: vec![AuthKind::OAuth, AuthKind::ApiKey],
            // Token storage, launch injection and the usage parser are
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
                    config_paths.push(home.join(private_token_file_name(account.auth_kind)));
                }
            }
        }
        config_paths
    }

    fn detect(&self) -> InstallState {
        if self.has_copilot_binary() || self.has_documented_config_file() {
            InstallState::Installed
        } else {
            InstallState::NotInstalled
        }
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        // Only manager-stored accounts are listed. `config.json` is never
        // parsed, the keychain is never opened and `copilot` is never run.
        let mut accounts: Vec<Account> = self
            .stored_accounts()?
            .into_iter()
            .map(|stored| {
                let binding_matches = matches!(
                    (stored.auth_kind, stored.material),
                    (AuthKind::OAuth, StoredAccountMaterial::VendorHome)
                        | (AuthKind::OAuth, StoredAccountMaterial::CredentialStore)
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
        if account.material == StoredAccountMaterial::VendorHome {
            let data_dir = self.require_data_dir()?;
            let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
            let file_name = private_token_file_name(account.auth_kind);
            if read_private_token(&data_dir, &home, file_name)?.is_none() {
                return Err(config_write("managed GitHub Copilot token is missing"));
            }
            return Ok(LaunchSpec::new(self.program())
                .current_dir(cwd)
                .credential_environment_inputs(TOKEN_IMPORT_ENV)
                .set_private_file_secret_env(TOKEN_ENV, home.join(file_name))
                .remove_env(GH_TOKEN_ENV)
                .remove_env(GITHUB_TOKEN_ENV));
        }
        Ok(LaunchSpec::new(self.program())
            .current_dir(cwd)
            .credential_environment_inputs(TOKEN_IMPORT_ENV)
            // The stored token takes the highest-precedence variable; the
            // lower-precedence ones are removed so no ambient token wins.
            .set_secret_env(TOKEN_ENV)
            .remove_env(GH_TOKEN_ENV)
            .remove_env(GITHUB_TOKEN_ENV))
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
                "only an unselected pending GitHub Copilot account can be provisioned",
            ));
        }
        match (account.auth_kind, account.material) {
            (AuthKind::ApiKey, StoredAccountMaterial::VendorHome) => {
                let data_dir = self.require_data_dir()?;
                let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
                let secret = self.import_token()?;
                write_private_token(&data_dir, &home, API_KEY_FILE, secret.expose())?;
                Ok(None)
            }
            (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
                self.import_token().map(Some)
            }
            (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
                let data_dir = self.require_data_dir()?;
                let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
                ensure_private_managed_home(&data_dir, &home)?;
                if read_private_oauth_token(&data_dir, &home)?.is_some() {
                    return Ok(None);
                }
                let secret = self.run_device_flow()?;
                write_private_oauth_token(&data_dir, &home, secret.expose())?;
                Ok(None)
            }
            (AuthKind::OAuth, StoredAccountMaterial::CredentialStore) => {
                self.run_device_flow().map(Some)
            }
            _ => Err(config_write(
                "stored account metadata does not match a GitHub Copilot lifecycle",
            )),
        }
    }

    fn validate_stored_account_delete(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        if account.material == StoredAccountMaterial::CredentialStore {
            return Ok(());
        }
        let data_dir = self.require_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        match fs::symlink_metadata(&home) {
            Ok(_) => {
                validate_managed_home_ancestors(&data_dir, &home)?;
                validate_existing_token_file(&home, private_token_file_name(account.auth_kind))?;
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(config_write(format!(
                "managed GitHub Copilot home cannot be inspected ({})",
                error.kind()
            ))),
        }
    }

    fn cleanup_managed_account_dir(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_metadata(account)?;
        if account.material != StoredAccountMaterial::VendorHome {
            return Ok(());
        }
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
                "refusing to remove the GitHub Copilot provider accounts tree",
            ));
        }
        match fs::symlink_metadata(&home) {
            Ok(_) => validate_managed_home_ancestors(&data_dir, &home)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(Error::UnknownAccount(account_id.to_string()));
            }
            Err(error) => {
                return Err(config_write(format!(
                    "managed GitHub Copilot home cannot be inspected ({})",
                    error.kind()
                )));
            }
        }
        fs::remove_dir_all(&home).map_err(|error| {
            config_write(format!(
                "managed GitHub Copilot home could not be removed ({})",
                error.kind()
            ))
        })?;
        if fs::symlink_metadata(&home).is_ok() {
            return Err(config_write(
                "managed GitHub Copilot home still exists after removal",
            ));
        }
        Ok(())
    }

    fn activate_account(&self, _account_id: &str) -> Result<()> {
        Err(Error::NotImplemented("github-copilot::activate_account"))
    }

    /// Provider-wide quota is empty: the usage signal belongs to a stored
    /// account and needs its credential, see
    /// [`Self::quota_and_plan_for_account_with_store_and_deadline`].
    fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
        Ok(Vec::new())
    }

    fn quota_and_plan_for_account_with_store_and_deadline(
        &self,
        account: &StoredAccountMetadata,
        credential_store: Option<&dyn CredentialStore>,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        let none = || Ok((Vec::new(), None));
        validate_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return none();
        }
        // A hermetic adapter never touches the network unless it was given a
        // transport.
        if self.home.is_some() && self.quota_runner.is_none() {
            return none();
        }
        let mut timeout = PROBE_TIMEOUT;
        if let Some(deadline) = deadline {
            match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) if !remaining.is_zero() => timeout = timeout.min(remaining),
                _ => return none(),
            }
        }
        let Some(token) = self.load_account_token(account, credential_store)? else {
            return none();
        };
        let body = match &self.quota_runner {
            Some(runner) => runner(token.as_str(), timeout),
            None => http_quota_probe(token.as_str(), timeout),
        }
        .map_err(config_read)?;
        let (mut snapshots, plan) =
            parse_copilot_user_quota(&account.id, &body, OffsetDateTime::now_utc())
                .map_err(config_read)?;
        for snapshot in &mut snapshots {
            snapshot.account_incarnation = Some(account.account_incarnation.clone());
        }
        Ok((snapshots, plan))
    }

    fn observe_models_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<CategoryObservation<ModelsObservation>> {
        validate_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return Err(config_read(
                "model metadata requires a complete managed GitHub Copilot account",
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
            Ok(None) => match self.fetch_and_cache_models(account, &home) {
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
                            if let Some(fresh) = self.fetch_and_cache_models(account, &home) {
                                return Ok(CategoryObservation::observed(fresh));
                            }
                        }
                        Ok(CategoryObservation::observed(models))
                    }
                    None => {
                        if let Some(fresh) = self.fetch_and_cache_models(account, &home) {
                            return Ok(CategoryObservation::observed(fresh));
                        }
                        Ok(CategoryObservation::failed(ObservationError {
                            kind: ObservationErrorKind::ConfigRead,
                            message:
                                "managed GitHub Copilot model_catalog_cache.json has invalid catalog metadata"
                                    .to_string(),
                        }))
                    }
                }
            }
            Err(_) => Ok(CategoryObservation::failed(ObservationError {
                kind: ObservationErrorKind::ConfigRead,
                message:
                    "managed GitHub Copilot model_catalog_cache.json failed bounded no-follow read"
                        .to_string(),
            })),
        }
    }

    fn observe_auth_for_account(
        &self,
        account: &StoredAccountMetadata,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        match self.load_account_token(account, credential_store) {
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
    use super::ProviderAdapter;
    use super::*;
    use std::fs;
    use std::path::Path;

    fn write_file(path: &Path, contents: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, contents).expect("write");
    }

    #[test]
    fn with_home_resolves_config_paths_under_the_injected_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        let paths = adapter.config_paths();

        assert_eq!(
            paths,
            vec![
                dir.path().join(".copilot").join("config.json"),
                dir.path().join(".copilot").join("settings.json"),
            ]
        );
        for path in paths {
            assert!(
                path.is_absolute(),
                "{path} must be absolute",
                path = path.display()
            );
            assert!(
                path.starts_with(dir.path()),
                "{path} escaped the injected home {home}",
                path = path.display(),
                home = dir.path().display()
            );
        }
    }

    #[test]
    fn detect_installed_when_config_json_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_file(&dir.path().join(".copilot").join("config.json"), b"{}");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::Installed);
    }

    #[test]
    fn detect_installed_when_settings_json_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_file(&dir.path().join(".copilot").join("settings.json"), b"{}");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::Installed);
    }

    #[test]
    fn detect_installed_when_injected_copilot_binary_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_file(&dir.path().join(".local").join("bin").join("copilot"), b"");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::Installed);
    }

    #[test]
    fn detect_not_installed_on_empty_home() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::NotInstalled);
    }

    #[test]
    fn detect_not_installed_on_empty_copilot_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join(".copilot")).expect("mkdir .copilot");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::NotInstalled);
    }

    #[test]
    fn detect_does_not_treat_an_injected_gh_binary_as_copilot() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_file(&dir.path().join(".local").join("bin").join("gh"), b"");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        assert_eq!(adapter.detect(), InstallState::NotInstalled);
    }

    #[test]
    fn list_accounts_is_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_file(
            &dir.path().join(".copilot").join("config.json"),
            b"not-json loggedInUsers",
        );
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        let accounts = adapter.list_accounts().expect("list_accounts");
        assert!(accounts.is_empty());
    }

    #[test]
    fn activate_account_is_not_implemented() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        let error = adapter
            .activate_account("any")
            .expect_err("activate_account");
        assert!(matches!(
            error,
            Error::NotImplemented("github-copilot::activate_account")
        ));
    }

    // ---- OAuth device flow over an injected transport ----------------------

    type Request = (String, Vec<(String, String)>);

    /// Replays `replies` in order and records every request and every sleep.
    struct Script {
        replies: std::collections::VecDeque<std::result::Result<Vec<u8>, String>>,
        requests: Vec<Request>,
        sleeps: Vec<Duration>,
        announced: Vec<(String, String)>,
    }

    impl Script {
        fn new(replies: &[&str]) -> Self {
            Self {
                replies: replies
                    .iter()
                    .map(|reply| Ok(reply.as_bytes().to_vec()))
                    .collect(),
                requests: Vec::new(),
                sleeps: Vec::new(),
                announced: Vec::new(),
            }
        }

        fn run(&mut self, client_id: &str) -> std::result::Result<Zeroizing<String>, String> {
            let replies = std::cell::RefCell::new(&mut self.replies);
            let requests = std::cell::RefCell::new(&mut self.requests);
            let sleeps = std::cell::RefCell::new(&mut self.sleeps);
            let announced = std::cell::RefCell::new(&mut self.announced);
            drive_device_flow(
                &mut |url, fields| {
                    requests.borrow_mut().push((
                        url.to_string(),
                        fields
                            .iter()
                            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                            .collect(),
                    ));
                    replies
                        .borrow_mut()
                        .pop_front()
                        .unwrap_or_else(|| Err("script exhausted".to_string()))
                },
                &mut |duration| sleeps.borrow_mut().push(duration),
                &mut |uri, code| {
                    announced
                        .borrow_mut()
                        .push((uri.to_string(), code.to_string()))
                },
                client_id,
            )
        }
    }

    const START: &str = r#"{"device_code":"FAKE-device-code","user_code":"ABCD-1234",
        "verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}"#;
    const PENDING: &str = r#"{"error":"authorization_pending"}"#;
    const GRANTED: &str = r#"{"access_token":"FAKE-device-flow-token","token_type":"bearer"}"#;

    #[test]
    fn device_flow_polls_until_authorized_and_announces_the_code() {
        let mut script = Script::new(&[START, PENDING, PENDING, GRANTED]);
        let token = script.run("fixture-client").expect("device flow");
        assert_eq!(token.as_str(), "FAKE-device-flow-token");
        assert_eq!(
            script.announced,
            vec![(
                "https://github.com/login/device".to_string(),
                "ABCD-1234".to_string()
            )]
        );
        assert_eq!(script.sleeps, vec![Duration::from_secs(5); 3]);

        let (url, fields) = &script.requests[0];
        assert_eq!(url, DEVICE_CODE_URL);
        assert!(fields.contains(&("client_id".into(), "fixture-client".into())));
        assert!(fields.contains(&("scope".into(), "read:user".into())));
        for (url, fields) in &script.requests[1..] {
            assert_eq!(url, ACCESS_TOKEN_URL);
            assert!(fields.contains(&("device_code".into(), "FAKE-device-code".into())));
            assert!(fields.contains(&(
                "grant_type".into(),
                "urn:ietf:params:oauth:grant-type:device_code".into()
            )));
        }
    }

    #[test]
    fn device_flow_backs_off_on_slow_down() {
        let mut script = Script::new(&[
            START,
            PENDING,
            r#"{"error":"slow_down","interval":12}"#,
            r#"{"error":"slow_down"}"#,
            GRANTED,
        ]);
        script.run("c").expect("device flow");
        assert_eq!(
            script.sleeps,
            vec![
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::from_secs(12),
                Duration::from_secs(17),
            ]
        );
    }

    #[test]
    fn device_flow_stops_on_terminal_errors_without_echoing_remote_text() {
        for (reply, expected) in [
            (r#"{"error":"expired_token"}"#, "expired"),
            (r#"{"error":"access_denied"}"#, "denied"),
            (
                r#"{"error":"incorrect_client_credentials"}"#,
                "incorrect_client_credentials",
            ),
            (r#"{}"#, "no token"),
        ] {
            let mut script = Script::new(&[START, reply]);
            let error = script.run("c").expect_err(reply);
            assert!(error.contains(expected), "{reply}: {error}");
            assert!(!error.contains("FAKE-"), "{error}");
        }
    }

    #[test]
    fn device_flow_gives_up_when_the_virtual_clock_passes_the_expiry() {
        let short = r#"{"device_code":"FAKE-device-code","user_code":"ABCD-1234",
            "verification_uri":"https://github.com/login/device","expires_in":60,"interval":30}"#;
        let mut script = Script::new(&[short, PENDING, PENDING, PENDING]);
        let error = script.run("c").expect_err("expiry");
        assert!(error.contains("expired"), "{error}");
        assert_eq!(script.sleeps.len(), 2, "polls stop at the expiry");
    }

    #[test]
    fn device_flow_rejects_unusable_authorization_responses() {
        for start in [
            r#"{"user_code":"A","verification_uri":"https://github.com/login/device"}"#,
            r#"{"device_code":"d","verification_uri":"https://github.com/login/device"}"#,
            r#"{"device_code":"d","user_code":"A","verification_uri":"http://github.com/login/device"}"#,
            r#"{"error":"unauthorized_client"}"#,
            "not json",
        ] {
            let mut script = Script::new(&[start]);
            assert!(script.run("c").is_err(), "{start}");
            assert!(script.announced.is_empty(), "{start}: announced a bad code");
            assert!(script.sleeps.is_empty(), "{start}: polled a bad code");
        }
        let mut script = Script::new(&[]);
        assert!(script.run("c").is_err(), "transport failure propagates");
    }

    #[test]
    fn the_production_form_transport_refuses_unpinned_urls() {
        for url in [
            "http://github.com/login/device/code",
            "https://evil.example/login/device/code",
            "https://github.com/login/device/code/",
        ] {
            let error = http_form_post(url, &[("client_id", "FAKE-client")]).expect_err(url);
            assert!(error.contains("unpinned"), "{url}: {error}");
        }
    }

    #[test]
    fn hermetic_adapters_never_run_the_real_device_flow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = GithubCopilotAdapter::with_home(dir.path());
        let error = adapter
            .run_device_flow()
            .err()
            .expect("hermetic device flow must refuse");
        assert!(error.to_string().contains("hermetic"), "{error}");
    }

    #[tokio::test]
    async fn pending_oauth_login_without_handoff_fails_closed_before_polling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter =
            GithubCopilotAdapter::with_home(dir.path()).with_device_flow_transport(Arc::new(
                |_url, _fields| panic!("device flow transport must not be polled without handoff"),
            ));
        let account = StoredAccountMetadata {
            provider_id: PROVIDER_ID.to_string(),
            id: "work".to_string(),
            label: "Work".to_string(),
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::CredentialStore,
            state: StoredAccountState::Pending,
            account_incarnation: "a".repeat(32),
            is_selected: false,
        };
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let result = adapter
            .run_pending_oauth_login(
                &account,
                PendingOAuthHomePlan::NeedsInteractiveOAuth,
                cancel_rx,
                None,
            )
            .await;
        match result {
            Err(OAuthLoginRunError::Failed(Error::ConfigWrite { reason, .. })) => {
                assert!(
                    reason.contains("caller-managed authorization handoff"),
                    "unexpected reason: {reason}"
                );
            }
            Err(OAuthLoginRunError::Failed(other)) => {
                panic!("expected ConfigWrite handoff error, got {other:?}");
            }
            Err(OAuthLoginRunError::Cancelled) => {
                panic!("expected fail-closed handoff error, got Cancelled");
            }
            Ok(()) => {
                panic!("expected fail-closed handoff error, got Ok");
            }
        }
    }
}
