//! Gemini CLI (Google) adapter.
//!
//! API-key switching is launch-only: core stores the key in a
//! [`CredentialStore`](crate::storage::CredentialStore), persists only
//! non-secret selection metadata, and sets `GEMINI_API_KEY` on the selected
//! child. No Gemini-owned file is written.
//!
//! OAuth add writes an isolated `GEMINI_CLI_HOME` with Gemini CLI's
//! `oauth_creds.json` / `google_accounts.json` pair via in-app Google
//! loopback, and writes `settings.json` `security.auth.selectedType:
//! oauth-personal` into that isolated home only. This adapter never
//! writes the live `~/.gemini` tree. Listing may include a read-only
//! on-disk OAuth row when live `oauth_creds.json` exists. The effective
//! auth-mode gate follows the pinned first-party source in
//! `docs/research/gemini-cli.md` `[verified-source]`.

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::{
    account_id_is_safe, binary_on_path, home_dir, managed_account_dir, ActivationMechanism,
    LaunchSpec, ManagedAccountPlan, PendingOAuthHomePlan, PreparedPendingOAuthHome,
    ProviderAdapter, StoredAccountRegistry,
};
use crate::account_authority::{AuthObservation, CategoryObservation};
use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{
    Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
    StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::storage::{CredentialStore, Secret, SecretRef};

const PROVIDER_ID: &str = "gemini-cli";
const API_KEY_ENV: &str = "GEMINI_API_KEY";
const HOME_ENV: &str = "GEMINI_CLI_HOME";
const GCA_ENV: &str = "GOOGLE_GENAI_USE_GCA";
const API_KEY_AUTH_TYPE: &str = "gemini-api-key";
const OAUTH_AUTH_TYPE: &str = "oauth-personal";
const AMBIENT_API_KEY_ACCOUNT_ID: &str = "gemini-cli-ambient-api-key";
const LIVE_OAUTH_ACCOUNT_ID: &str = "gemini-cli-on-disk";
/// Pinned Code Assist origin. The bearer token is never sent anywhere else.
const CODE_ASSIST_ORIGIN: &str = "https://cloudcode-pa.googleapis.com";
const MAX_PROBE_BYTES: usize = 64 * 1024;
const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

const REMOVED_AUTH_ENVIRONMENT: &[&str] = &[
    "GOOGLE_GENAI_USE_GCA",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GOOGLE_GEMINI_BASE_URL",
    "GOOGLE_API_KEY",
    "CLOUD_SHELL",
    "GEMINI_CLI_USE_COMPUTE_ADC",
];

const OAUTH_REMOVED_AUTH_ENVIRONMENT: &[&str] = &[
    "GEMINI_API_KEY",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GOOGLE_GEMINI_BASE_URL",
    "GOOGLE_API_KEY",
    "CLOUD_SHELL",
    "GEMINI_CLI_USE_COMPUTE_ADC",
];

type OAuthCompleter = fn(&Path) -> Result<()>;
type QuotaRunner = fn(&Path) -> std::io::Result<Vec<u8>>;

/// `None` is production and reads process state. `Some` is a hermetic test
/// context: every environment-derived value must come from injected fields.
struct InjectedContext {
    data_dir: PathBuf,
    cwd: PathBuf,
    system_settings_path: PathBuf,
    system_defaults_path: PathBuf,
    api_key: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct GeminiCliAdapter {
    /// An injected home wins over `GEMINI_CLI_HOME` and the OS home. The
    /// existing `with_home` contract also activates hermetic environment mode.
    home: Option<PathBuf>,
    injected: Option<InjectedContext>,
    test_program: Option<PathBuf>,
    /// Test seam that writes isolated OAuth files and never opens a browser.
    oauth_completer: Option<OAuthCompleter>,
    /// Optional injectable Code Assist `retrieveUserQuota` probe (stays offline in tests unless set).
    quota_runner: Option<QuotaRunner>,
    /// Hermetic login-service tests: honour cancel via async watch only.
    #[doc(hidden)]
    test_oauth_watch_cancel_driver: bool,
}

impl fmt::Debug for GeminiCliAdapter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeminiCliAdapter")
            .field("home", &self.home)
            .field("injected", &self.injected.as_ref().map(|_| "<hermetic>"))
            .finish()
    }
}

impl GeminiCliAdapter {
    /// Root all test-visible state below `home` and do not inspect any process
    /// environment value. This constructor is also used by the shared adapter
    /// contract suite.
    pub fn with_home(home: impl Into<PathBuf>) -> Self {
        let home = home.into();
        Self {
            injected: Some(InjectedContext {
                data_dir: home.join(".coding-agent-manager"),
                cwd: home.clone(),
                system_settings_path: home.join(".gemini-system/settings.json"),
                system_defaults_path: home.join(".gemini-system/system-defaults.json"),
                api_key: None,
            }),
            home: Some(home),
            test_program: None,
            oauth_completer: None,
            quota_runner: None,
            test_oauth_watch_cancel_driver: false,
        }
    }

    /// Inject a hermetic `retrieveUserQuota` response runner for offline tests.
    pub fn with_quota_runner(mut self, runner: QuotaRunner) -> Self {
        self.quota_runner = Some(runner);
        self
    }

    /// Fully injected constructor for integration fixtures. It deliberately
    /// exists outside `cfg(test)` because Rust integration tests compile the
    /// library as a dependency. Production uses `Default`.
    #[doc(hidden)]
    pub fn with_test_context(
        home: PathBuf,
        data_dir: PathBuf,
        cwd: PathBuf,
        system_settings_path: PathBuf,
        system_defaults_path: PathBuf,
        api_key: Option<&str>,
    ) -> Self {
        Self {
            home: Some(home),
            injected: Some(InjectedContext {
                data_dir,
                cwd,
                system_settings_path,
                system_defaults_path,
                api_key: api_key.map(|value| value.as_bytes().to_vec()),
            }),
            test_program: None,
            oauth_completer: None,
            quota_runner: None,
            test_oauth_watch_cancel_driver: false,
        }
    }

    /// Complete isolated Google sign-in without a browser or the network.
    pub fn with_oauth_completer(mut self, completer: OAuthCompleter) -> Self {
        self.oauth_completer = Some(completer);
        self
    }

    /// Async OAuth fixture for login-service cancellation tests.
    #[doc(hidden)]
    pub fn with_test_oauth_watch_cancel_driver(mut self) -> Self {
        self.test_oauth_watch_cancel_driver = true;
        self.oauth_completer = None;
        self
    }

    /// Replace the fixed `gemini` executable only inside an already-hermetic
    /// test adapter. This is a native test seam, never an IPC input.
    #[doc(hidden)]
    pub fn with_test_program(mut self, program: PathBuf) -> Self {
        if self.injected.is_some() {
            self.test_program = Some(program);
        }
        self
    }

    /// Clone adapter configuration for a background login task.
    pub(crate) fn clone_for_login_task(&self) -> Self {
        Self {
            home: self.home.clone(),
            injected: self.injected.as_ref().map(|context| InjectedContext {
                data_dir: context.data_dir.clone(),
                cwd: context.cwd.clone(),
                system_settings_path: context.system_settings_path.clone(),
                system_defaults_path: context.system_defaults_path.clone(),
                api_key: context.api_key.clone(),
            }),
            test_program: self.test_program.clone(),
            oauth_completer: self.oauth_completer,
            quota_runner: self.quota_runner,
            test_oauth_watch_cancel_driver: self.test_oauth_watch_cancel_driver,
        }
    }

    fn cwd(&self) -> Result<PathBuf> {
        let cwd = match &self.injected {
            Some(context) => context.cwd.clone(),
            None => std::env::current_dir().map_err(|error| Error::ConfigRead {
                provider: PROVIDER_ID.to_string(),
                reason: format!("the launch working directory is unavailable: {error}"),
            })?,
        };
        if !cwd.is_absolute() {
            return Err(config_read("the launch working directory is not absolute"));
        }
        Ok(cwd)
    }

    fn resolved_home_for(&self, cwd: &Path) -> Result<PathBuf> {
        let raw = if let Some(home) = &self.home {
            Some(home.clone())
        } else if let Some(env_home) = std::env::var_os("GEMINI_CLI_HOME") {
            (!env_home.is_empty()).then(|| PathBuf::from(env_home))
        } else {
            home_dir()
        }
        .ok_or_else(|| config_read("the Gemini CLI home directory could not be resolved"))?;
        Ok(absolutize(cwd, raw))
    }

    fn resolved_data_dir(&self) -> Option<PathBuf> {
        match &self.injected {
            Some(context) => Some(context.data_dir.clone()),
            None => crate::paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf()),
        }
    }

    fn settings_paths(&self, cwd: &Path, home: &Path) -> SettingsPaths {
        if let Some(context) = &self.injected {
            return SettingsPaths {
                system_defaults: absolutize(cwd, context.system_defaults_path.clone()),
                user: home.join(".gemini/settings.json"),
                workspace: cwd.join(".gemini/settings.json"),
                system: absolutize(cwd, context.system_settings_path.clone()),
            };
        }

        let (system, system_defaults) = resolve_system_settings_paths(
            cwd,
            std::env::var_os("GEMINI_CLI_SYSTEM_SETTINGS_PATH").as_deref(),
            std::env::var_os("GEMINI_CLI_SYSTEM_DEFAULTS_PATH").as_deref(),
        );
        SettingsPaths {
            system_defaults,
            user: home.join(".gemini/settings.json"),
            workspace: cwd.join(".gemini/settings.json"),
            system,
        }
    }

    fn stored_accounts(&self) -> Result<Vec<StoredAccountMetadata>> {
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(Vec::new());
        };
        let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data_dir));
        Ok(registry
            .load()?
            .into_iter()
            .filter(|account| account.provider_id == PROVIDER_ID)
            .collect())
    }

    fn api_key_is_present(&self) -> bool {
        match &self.injected {
            Some(context) => context
                .api_key
                .as_ref()
                .is_some_and(|bytes| !bytes.is_empty()),
            None => std::env::var_os(API_KEY_ENV).is_some_and(|value| !value.is_empty()),
        }
    }

    fn import_api_key(&self) -> Result<Secret> {
        let bytes = match &self.injected {
            Some(context) => context.api_key.clone(),
            None => std::env::var(API_KEY_ENV).ok().map(String::into_bytes),
        }
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| {
            Error::CredentialStoreUnavailable(
                "GEMINI_API_KEY is not set for this native process".to_string(),
            )
        })?;
        if std::str::from_utf8(&bytes).is_err() {
            return Err(Error::CredentialStoreUnavailable(
                "GEMINI_API_KEY is not valid UTF-8".to_string(),
            ));
        }
        Ok(Secret::new(bytes))
    }

    fn required_data_dir(&self) -> Result<PathBuf> {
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

    fn managed_home(&self, account: &StoredAccountMetadata) -> Result<PathBuf> {
        self.validate_metadata(account)?;
        Ok(managed_account_dir(
            &self.required_data_dir()?,
            PROVIDER_ID,
            &account.id,
        ))
    }

    /// Account-scoped quota. API-key accounts have no quota endpoint. Managed
    /// OAuth accounts probe their own isolated home only.
    fn quota_for_account_until(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<Vec<crate::model::QuotaSnapshot>> {
        if self.quota_runner.is_none() && self.home.is_some() {
            return Ok(Vec::new());
        }
        self.validate_metadata(account)?;
        if account.material != StoredAccountMaterial::VendorHome {
            return Ok(Vec::new());
        }
        let home = self.managed_home(account)?;
        let Some(runner) = self.quota_runner else {
            if account.state != StoredAccountState::Complete
                || validate_directory(&home, "managed Gemini home").is_err()
            {
                return Ok(Vec::new());
            }
            return Ok(live_quota_snapshots(&account.id, &home, deadline));
        };
        let bytes = runner(&home).map_err(|error| {
            config_read(format!("Gemini quota probe failed ({})", error.kind()))
        })?;
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| config_read("Gemini quota probe returned invalid JSON"))?;
        parse_gemini_user_quota_response(&account.id, &payload, time::OffsetDateTime::now_utc())
            .map_err(config_read)
    }

    fn complete_oauth(&self, home: &Path) -> Result<()> {
        if let Some(completer) = self.oauth_completer {
            return completer(home);
        }
        if self.injected.is_some() {
            return Err(config_write(
                "hermetic Gemini OAuth requires an injected completer",
            ));
        }
        super::gemini_oauth::provision_managed_home(home)
    }

    /// Prepare an isolated managed home for a pending OAuth account.
    pub(crate) fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_read(
                "only an unselected pending Gemini account can begin OAuth login",
            ));
        }
        if account.auth_kind != AuthKind::OAuth {
            return Err(config_read(
                "Gemini OAuth login requires an OAuth pending account",
            ));
        }
        let home = self.managed_home(account)?;
        ensure_private_managed_home(&self.required_data_dir()?, &home)?;
        let plan = match fs::symlink_metadata(oauth_creds_path(&home)) {
            Ok(_) => {
                validate_oauth_creds(&home)?;
                super::gemini_oauth::write_managed_oauth_settings(&home)?;
                PendingOAuthHomePlan::RecoveredExistingMarker
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                PendingOAuthHomePlan::NeedsInteractiveOAuth
            }
            Err(error) => {
                return Err(config_write(format!(
                    "managed oauth_creds.json cannot be inspected ({})",
                    error.kind()
                )))
            }
        };
        Ok(PreparedPendingOAuthHome { path: home, plan })
    }

    /// Prepare an existing (or absent) managed home for in-place
    /// re-authentication, always running fresh interactive OAuth.
    pub(crate) fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_metadata(account)?;
        if account.state == StoredAccountState::Deleting {
            return Err(config_read(
                "cannot re-authenticate a Gemini account that is being deleted",
            ));
        }
        if account.auth_kind != AuthKind::OAuth {
            return Err(config_read("Gemini OAuth login requires an OAuth account"));
        }
        let home = self.managed_home(account)?;
        ensure_private_managed_home(&self.required_data_dir()?, &home)?;
        Ok(PreparedPendingOAuthHome {
            path: home,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }

    /// Run OAuth for a prepared managed home. Used by the shared login service.
    pub(crate) async fn run_pending_oauth_login(
        &self,
        home: &Path,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> std::result::Result<(), super::gemini_oauth::OAuthLoginRunError> {
        self.run_pending_oauth_login_inner(home, plan, cancel, None)
            .await
    }

    pub(crate) async fn run_pending_oauth_login_with_handoff(
        &self,
        home: &Path,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: crate::login::LoginUrlHandoff,
    ) -> std::result::Result<(), super::gemini_oauth::OAuthLoginRunError> {
        self.run_pending_oauth_login_inner(home, plan, cancel, Some(handoff))
            .await
    }

    async fn run_pending_oauth_login_inner(
        &self,
        home: &Path,
        plan: PendingOAuthHomePlan,
        mut cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<crate::login::LoginUrlHandoff>,
    ) -> std::result::Result<(), super::gemini_oauth::OAuthLoginRunError> {
        if *cancel.borrow() {
            return Err(super::gemini_oauth::OAuthLoginRunError::Cancelled);
        }
        if plan == PendingOAuthHomePlan::RecoveredExistingMarker {
            return Ok(());
        }
        if self.test_oauth_watch_cancel_driver {
            return super::gemini_oauth::run_test_oauth_cancelled_by_watch(&mut cancel).await;
        }
        if let Some(completer) = self.oauth_completer {
            let home = home.to_path_buf();
            let result = tokio::task::spawn_blocking(move || completer(&home)).await;
            match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(super::gemini_oauth::OAuthLoginRunError::Failed(error)),
                Err(_) => Err(super::gemini_oauth::OAuthLoginRunError::Failed(
                    config_write("Gemini OAuth completer task failed"),
                )),
            }
        } else if self.injected.is_some() {
            Err(super::gemini_oauth::OAuthLoginRunError::Failed(
                config_write("hermetic Gemini OAuth requires an injected completer"),
            ))
        } else {
            super::gemini_oauth::run_managed_oauth_login_with_handoff(home, cancel, handoff).await
        }
    }

    /// Validate OAuth material and overlay managed settings after login succeeds.
    pub(crate) fn finish_pending_oauth_login(&self, home: &Path) -> Result<()> {
        validate_oauth_creds(home)?;
        super::gemini_oauth::write_managed_oauth_settings(home)
    }

    fn provision_oauth_home(&self, account: &StoredAccountMetadata) -> Result<()> {
        let home = self.managed_home(account)?;
        ensure_private_managed_home(&self.required_data_dir()?, &home)?;
        match fs::symlink_metadata(oauth_creds_path(&home)) {
            Ok(_) => {
                validate_oauth_creds(&home)?;
                super::gemini_oauth::write_managed_oauth_settings(&home)?;
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(config_write(format!(
                    "managed oauth_creds.json cannot be inspected ({})",
                    error.kind()
                )))
            }
        }
        self.complete_oauth(&home)?;
        validate_oauth_creds(&home)?;
        super::gemini_oauth::write_managed_oauth_settings(&home)
    }

    fn masked_oauth_identity(&self, account: &StoredAccountMetadata) -> Option<String> {
        let home = self.managed_home(account).ok()?;
        masked_active_email(&google_accounts_path(&home))
    }

    fn validate_effective_auth(&self, cwd: &Path, home: &Path, expected: &str) -> Result<()> {
        let paths = self.settings_paths(cwd, home);
        let system_defaults = read_auth_settings(&paths.system_defaults)?;
        let user = read_auth_settings(&paths.user)?;
        let workspace = if same_location(cwd, home) {
            AuthSettings::default()
        } else {
            read_auth_settings(&paths.workspace)?
        };
        let system = read_auth_settings(&paths.system)?;

        // Workspace trust is intentionally not inferred. Requiring both
        // possible merge outcomes to agree prevents an untrusted workspace
        // override from producing a false allow.
        let mut without_workspace = AuthSettings::default();
        without_workspace.overlay(system_defaults.clone());
        without_workspace.overlay(user.clone());
        without_workspace.overlay(system.clone());

        let mut with_workspace = AuthSettings::default();
        with_workspace.overlay(system_defaults);
        with_workspace.overlay(user);
        with_workspace.overlay(workspace);
        with_workspace.overlay(system);

        validate_auth_outcome(&without_workspace, expected)?;
        validate_auth_outcome(&with_workspace, expected)
    }

    fn validate_metadata(&self, account: &StoredAccountMetadata) -> Result<()> {
        if account.provider_id != PROVIDER_ID {
            return Err(Error::UnknownProvider(account.provider_id.clone()));
        }
        if !account_id_is_safe(&account.id) {
            return Err(config_read(
                "stored account metadata does not match the Gemini lifecycle",
            ));
        }
        let matches_api_key = account.auth_kind == AuthKind::ApiKey
            && account.material == StoredAccountMaterial::CredentialStore;
        let matches_oauth = account.auth_kind == AuthKind::OAuth
            && account.material == StoredAccountMaterial::VendorHome;
        if !matches_api_key && !matches_oauth {
            return Err(config_read(
                "stored account metadata does not match a Gemini lifecycle",
            ));
        }
        if account.id == LIVE_OAUTH_ACCOUNT_ID || account.id == AMBIENT_API_KEY_ACCOUNT_ID {
            return Err(config_read(
                "account id is reserved for an on-disk Gemini identity",
            ));
        }
        Ok(())
    }

    fn live_oauth_row(&self) -> Option<Account> {
        let cwd = self.cwd().ok()?;
        let home = self.resolved_home_for(&cwd).ok()?;
        if !live_oauth_creds_present(&home) {
            return None;
        }
        Some(Account {
            id: LIVE_OAUTH_ACCOUNT_ID.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            label: "On-disk Gemini OAuth (not manager-stored)".to_string(),
            masked_identity: masked_active_email(&google_accounts_path(&home)),
            auth_kind: AuthKind::OAuth,
            // Presence of the live token file is not a claim about an
            // independently launched Gemini process or a file-swap switch.
            is_active: false,
            is_selected_for_launch: false,
            is_stored: false,
            is_incomplete: false,
            expires_at: None,
            account_incarnation: None,
        })
    }

    fn stored_oauth_expiry(&self, account: &StoredAccountMetadata) -> Option<String> {
        if account.auth_kind != AuthKind::OAuth {
            return None;
        }
        let home = self.managed_home(account).ok()?;
        super::gemini_oauth::expiry_rfc3339_from_oauth_creds(&oauth_creds_path(&home))
    }
}

impl ProviderAdapter for GeminiCliAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "Gemini CLI".to_string(),
            vendor: "Google".to_string(),
            auth_kinds: vec![AuthKind::OAuth, AuthKind::ApiKey],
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
        let Ok(cwd) = self.cwd() else {
            return Vec::new();
        };
        let Ok(home) = self.resolved_home_for(&cwd) else {
            return Vec::new();
        };
        let settings = self.settings_paths(&cwd, &home);
        let mut paths = vec![
            home.join(".gemini/projects.json"),
            settings.system_defaults,
            settings.user,
            settings.workspace,
            settings.system,
        ];
        paths.sort();
        paths.dedup();
        paths
    }

    fn detect(&self) -> InstallState {
        let has_config = self
            .cwd()
            .ok()
            .and_then(|cwd| self.resolved_home_for(&cwd).ok())
            .is_some_and(|home| home.join(".gemini").is_dir());
        // Hermetic adapters must not consult the real PATH (or any process
        // environment); their injected config tree is the entire test world.
        let has_binary = self.injected.is_none() && binary_on_path("gemini");
        if has_binary || has_config {
            InstallState::Installed
        } else {
            InstallState::NotInstalled
        }
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        let metadata = self.stored_accounts()?;
        let mut accounts: Vec<Account> = metadata
            .iter()
            .map(|stored| {
                let binding_matches = matches!(
                    (stored.auth_kind, stored.material),
                    (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore)
                        | (AuthKind::OAuth, StoredAccountMaterial::VendorHome)
                );
                let complete = stored.state == StoredAccountState::Complete && binding_matches;
                Account {
                    id: stored.id.clone(),
                    provider_id: PROVIDER_ID.to_string(),
                    label: stored.label.clone(),
                    masked_identity: if stored.auth_kind == AuthKind::OAuth {
                        self.masked_oauth_identity(stored)
                    } else {
                        None
                    },
                    auth_kind: stored.auth_kind,
                    // Manager selection does not claim what an independently
                    // launched Gemini process is currently using.
                    is_active: false,
                    is_selected_for_launch: complete && stored.is_selected,
                    is_stored: true,
                    is_incomplete: !complete,
                    expires_at: self.stored_oauth_expiry(stored),
                    account_incarnation: Some(stored.account_incarnation.clone()),
                }
            })
            .collect();
        if let Some(live) = self.live_oauth_row() {
            if !accounts.iter().any(|account| account.id == live.id) {
                accounts.push(live);
            }
        }
        accounts.sort_by(|left, right| left.id.cmp(&right.id));

        // Keep the old ambient observation only when it cannot be mistaken
        // for one of the manager's durable accounts or a live on-disk OAuth
        // row. No key fragment crosses IPC, and `is_active` stays false
        // because effective cwd/settings are not established by mere
        // environment presence.
        if accounts.is_empty() && self.api_key_is_present() {
            accounts.push(Account {
                id: AMBIENT_API_KEY_ACCOUNT_ID.to_string(),
                provider_id: PROVIDER_ID.to_string(),
                label: "Ambient GEMINI_API_KEY (not manager-stored)".to_string(),
                masked_identity: None,
                auth_kind: AuthKind::ApiKey,
                is_active: false,
                is_selected_for_launch: false,
                is_stored: false,
                is_incomplete: false,
                expires_at: None,
                account_incarnation: None,
            });
        }
        Ok(accounts)
    }

    fn activation_mechanism(&self) -> ActivationMechanism {
        ActivationMechanism::LaunchEnvironment
    }

    fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
        self.validate_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(account.id.clone()));
        }
        let cwd = self.cwd()?;
        if account.auth_kind == AuthKind::OAuth {
            let home = self.managed_home(account)?;
            validate_oauth_creds(&home)?;
            self.validate_effective_auth(&cwd, &home, OAUTH_AUTH_TYPE)?;
            let mut spec = LaunchSpec::new(
                self.test_program
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("gemini")),
            )
            .current_dir(cwd)
            .credential_environment_inputs(OAUTH_REMOVED_AUTH_ENVIRONMENT.iter().copied())
            .set_plain_env(HOME_ENV, home.as_os_str())
            .set_plain_env(GCA_ENV, "true");
            for name in OAUTH_REMOVED_AUTH_ENVIRONMENT {
                spec = spec.remove_env(*name);
            }
            return Ok(spec);
        }

        let home = self.resolved_home_for(&cwd)?;
        self.validate_effective_auth(&cwd, &home, API_KEY_AUTH_TYPE)?;
        let mut spec = LaunchSpec::new(
            self.test_program
                .clone()
                .unwrap_or_else(|| PathBuf::from("gemini")),
        )
        .current_dir(cwd)
        .credential_environment_inputs(
            std::iter::once(API_KEY_ENV).chain(REMOVED_AUTH_ENVIRONMENT.iter().copied()),
        )
        .set_secret_env(API_KEY_ENV);
        for name in REMOVED_AUTH_ENVIRONMENT {
            spec = spec.remove_env(*name);
        }
        Ok(spec)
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
                material: StoredAccountMaterial::CredentialStore,
            }),
            AuthKind::Unknown => None,
        }
    }

    fn provision_stored_account(&self, account: &StoredAccountMetadata) -> Result<Option<Secret>> {
        self.validate_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_read(
                "only an unselected pending Gemini account can be provisioned",
            ));
        }
        if account.auth_kind == AuthKind::OAuth {
            self.provision_oauth_home(account)?;
            return Ok(None);
        }
        self.import_api_key().map(Some)
    }

    fn validate_stored_account_delete(&self, account: &StoredAccountMetadata) -> Result<()> {
        self.validate_metadata(account)?;
        if account.auth_kind != AuthKind::OAuth {
            return Ok(());
        }
        let home = self.managed_home(account)?;
        match fs::symlink_metadata(&home) {
            Ok(_) => validate_directory(&home, "managed Gemini home"),
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && account.state == StoredAccountState::Pending =>
            {
                Ok(())
            }
            Err(error) => Err(config_write(format!(
                "managed Gemini home cannot be inspected ({})",
                error.kind()
            ))),
        }
    }

    fn cleanup_managed_account_dir(&self, account: &StoredAccountMetadata) -> Result<()> {
        self.validate_metadata(account)?;
        if account.material != StoredAccountMaterial::VendorHome {
            return Ok(());
        }
        let data_dir = self.required_data_dir()?;
        super::remove_managed_account_dir_safe(&data_dir, PROVIDER_ID, &account.id)
    }

    fn activate_account(&self, _account_id: &str) -> Result<()> {
        // Environment-selected activation belongs to core. Direct adapter
        // activation would have no child to receive the selected key.
        Err(Error::NotImplemented("gemini-cli::activate_account"))
    }

    fn quota(&self) -> Result<Vec<crate::model::QuotaSnapshot>> {
        let Some(runner) = self.quota_runner else {
            // Hermetic (injected-home) contexts never touch the network.
            if self.home.is_some() {
                return Ok(Vec::new());
            }
            // Production: live Code Assist probe for the on-disk OAuth login.
            // Every failure is "no signal" (`docs/research/gemini-cli.md` §6).
            let Some(home) = self.cwd().and_then(|cwd| self.resolved_home_for(&cwd)).ok() else {
                return Ok(Vec::new());
            };
            return Ok(live_quota_snapshots(LIVE_OAUTH_ACCOUNT_ID, &home, None));
        };
        let home =
            self.home.clone().or_else(home_dir).ok_or_else(|| {
                config_read("home directory is unavailable for Gemini quota probe")
            })?;
        let bytes = runner(&home).map_err(|error| {
            config_read(format!("Gemini quota probe failed ({})", error.kind()))
        })?;
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let payload: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| config_read("Gemini quota probe returned invalid JSON"))?;
        parse_gemini_user_quota_response(
            LIVE_OAUTH_ACCOUNT_ID,
            &payload,
            time::OffsetDateTime::now_utc(),
        )
        .map_err(config_read)
    }

    fn quota_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<Vec<crate::model::QuotaSnapshot>> {
        self.quota_for_account_until(account, None)
    }

    fn quota_and_plan_for_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<(Vec<crate::model::QuotaSnapshot>, Option<String>)> {
        // Code Assist exposes no plan label that is safe to publish (§6a), so
        // the plan stays unknown and only the bounded quota probe runs.
        Ok((self.quota_for_account_until(account, deadline)?, None))
    }

    fn observe_auth_for_account(
        &self,
        account: &StoredAccountMetadata,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        if let Err(error) = self.validate_metadata(account) {
            return Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(&error),
            ));
        }
        match (account.auth_kind, account.material) {
            (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
                let Some(store) = credential_store else {
                    return Ok(CategoryObservation::unknown());
                };
                let key = SecretRef::for_account(PROVIDER_ID, &account.id);
                match store.get(&key)? {
                    Some(_) => Ok(CategoryObservation::observed(AuthObservation {
                        auth_kind: AuthKind::ApiKey,
                        masked_identity: None,
                        expires_at: None,
                    })),
                    None => Ok(CategoryObservation::unknown()),
                }
            }
            (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
                let home = match self.managed_home(account) {
                    Ok(home) => home,
                    Err(error) => {
                        return Ok(CategoryObservation::failed(
                            super::observe::observation_error_from_core(&error),
                        ));
                    }
                };
                if !live_oauth_creds_present(&home) {
                    return Ok(CategoryObservation::unknown());
                }
                if let Err(error) = validate_oauth_creds(&home) {
                    return Ok(CategoryObservation::failed(
                        super::observe::observation_error_from_core(&error),
                    ));
                }
                Ok(CategoryObservation::observed(AuthObservation {
                    auth_kind: AuthKind::OAuth,
                    masked_identity: masked_active_email(&google_accounts_path(&home)),
                    expires_at: self.stored_oauth_expiry(account),
                }))
            }
            _ => Ok(CategoryObservation::unavailable()),
        }
    }
}

/// Parse an authenticated Code Assist `retrieveUserQuota` response (`docs/research/gemini-cli.md` §6).
///
/// Only buckets with an explicit, valid `remainingFraction` in `0.0..=1.0` are accepted;
/// client-synthesized placeholders (such as `limit = 100` without `remainingFraction`) are ignored.
pub fn parse_gemini_user_quota_response(
    account_id: &str,
    payload: &serde_json::Value,
    captured_at: time::OffsetDateTime,
) -> std::result::Result<Vec<crate::model::QuotaSnapshot>, String> {
    use crate::model::{QuotaSnapshot, QuotaSource};
    use time::format_description::well_known::Rfc3339;

    let captured_at_str = captured_at
        .format(&Rfc3339)
        .map_err(|_| "failed to format capture timestamp".to_string())?;
    let Some(buckets) = payload.get("buckets").and_then(serde_json::Value::as_array) else {
        return Ok(Vec::new());
    };

    let mut snapshots = Vec::new();
    for bucket in buckets {
        let Some(object) = bucket.as_object() else {
            return Err("Gemini retrieveUserQuota bucket must be an object".to_string());
        };
        let Some(remaining_fraction) = object
            .get("remainingFraction")
            .and_then(serde_json::Value::as_f64)
        else {
            continue;
        };
        if !remaining_fraction.is_finite() || !(0.0..=1.0).contains(&remaining_fraction) {
            return Err(
                "Gemini retrieveUserQuota remainingFraction must be within 0.0..=1.0".to_string(),
            );
        }
        let utilization = ((1.0 - remaining_fraction).clamp(0.0, 1.0)) as f32;
        let model = object
            .get("modelId")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let window_label = object
            .get("tokenType")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let resets_at = match object.get("resetTime").filter(|v| !v.is_null()) {
            Some(raw) => {
                let text = raw.as_str().ok_or_else(|| {
                    "Gemini retrieveUserQuota resetTime must be a string".to_string()
                })?;
                time::OffsetDateTime::parse(text, &Rfc3339)
                    .map_err(|_| "Gemini retrieveUserQuota resetTime is not RFC3339".to_string())?;
                Some(text.to_owned())
            }
            None => None,
        };
        snapshots.push(QuotaSnapshot {
            account_id: account_id.to_owned(),
            model,
            utilization,
            window_label,
            resets_at,
            captured_at: captured_at_str.clone(),
            source: QuotaSource::Api,
            account_incarnation: None,
        });
    }
    Ok(snapshots)
}

// ---------------------------------------------------------------------------
// Live Code Assist quota probe
// ---------------------------------------------------------------------------

const LOAD_CODE_ASSIST_BODY: &str = r#"{"metadata":{"ideType":"IDE_UNSPECIFIED","platform":"PLATFORM_UNSPECIFIED","pluginType":"GEMINI"}}"#;

/// Bounded, non-following read of a regular file. Token bytes stay zeroized.
fn read_bounded_regular_file(path: &Path, max_bytes: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let metadata = fs::symlink_metadata(path)?;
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
    Ok(bytes)
}

/// Extract a non-expired `access_token` from `oauth_creds.json`. A missing,
/// unreadable, symlinked, oversized, malformed or expired file yields `None`
/// without any network call. A missing `expiry_date` is treated as expired.
fn read_access_token(home: &Path, now: time::OffsetDateTime) -> Option<Zeroizing<String>> {
    let gemini_dir = fs::symlink_metadata(home.join(".gemini")).ok()?;
    if gemini_dir.file_type().is_symlink() || !gemini_dir.is_dir() {
        return None;
    }
    let bytes = read_bounded_regular_file(&oauth_creds_path(home), MAX_PROBE_BYTES).ok()?;
    let root: Value = serde_json::from_slice(&bytes).ok()?;
    drop(bytes);
    let object = root.as_object()?;
    let expiry_ms = object.get("expiry_date").and_then(Value::as_f64)?;
    let now_ms = now.unix_timestamp_nanos() as f64 / 1.0e6;
    if !expiry_ms.is_finite() || expiry_ms <= now_ms {
        return None;
    }
    let token = object
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    Some(Zeroizing::new(token.to_string()))
}

/// `Ok(Some(id))` for a string `cloudaicompanionProject`, `Ok(None)` for valid
/// JSON without one, `Err(())` for a malformed or non-object body.
fn parse_load_code_assist_project(bytes: &[u8]) -> std::result::Result<Option<String>, ()> {
    if bytes.is_empty() || bytes.len() > MAX_PROBE_BYTES {
        return Err(());
    }
    let Value::Object(object) = serde_json::from_slice::<Value>(bytes).map_err(|_| ())? else {
        return Err(());
    };
    Ok(object
        .get("cloudaicompanionProject")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned))
}

async fn post_json_bounded(
    client: &reqwest::Client,
    url: &str,
    authorization: &reqwest::header::HeaderValue,
    body: Vec<u8>,
) -> Option<Vec<u8>> {
    let mut response = client
        .post(url)
        .header(reqwest::header::AUTHORIZATION, authorization.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(body)
        .send()
        .await
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if out.len().saturating_add(chunk.len()) > MAX_PROBE_BYTES {
            return None;
        }
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

/// `loadCodeAssist` then `retrieveUserQuota` against `origin`. Production
/// always passes [`CODE_ASSIST_ORIGIN`]; the parameter is a test seam only.
async fn fetch_user_quota(origin: String, token: Zeroizing<String>) -> Option<Vec<u8>> {
    let header = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let mut authorization = reqwest::header::HeaderValue::from_str(&header).ok()?;
    authorization.set_sensitive(true);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
        .ok()?;
    let loaded = post_json_bounded(
        &client,
        &format!("{origin}/v1internal:loadCodeAssist"),
        &authorization,
        LOAD_CODE_ASSIST_BODY.as_bytes().to_vec(),
    )
    .await?;
    let project = parse_load_code_assist_project(&loaded).ok()?;
    let request = match project {
        Some(project) => serde_json::json!({ "project": project }),
        None => serde_json::json!({}),
    };
    post_json_bounded(
        &client,
        &format!("{origin}/v1internal:retrieveUserQuota"),
        &authorization,
        serde_json::to_vec(&request).ok()?,
    )
    .await
}

/// Blocking wrapper: dedicated thread with a private current-thread runtime so
/// it is safe from any calling context.
fn http_quota_probe(origin: &str, token: &Zeroizing<String>, timeout: Duration) -> Option<Vec<u8>> {
    let origin = origin.to_string();
    let token = Zeroizing::new(token.as_str().to_string());
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("gemini-quota-probe".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()
                .and_then(|runtime| {
                    runtime.block_on(async {
                        tokio::time::timeout(timeout, fetch_user_quota(origin, token))
                            .await
                            .ok()
                            .flatten()
                    })
                });
            let _ = sender.send(result);
        })
        .ok()?;
    receiver
        .recv_timeout(timeout + Duration::from_millis(500))
        .ok()
        .flatten()
}

/// Total probe budget: `min(5s, remaining deadline)`; `None` when exhausted.
fn probe_timeout(deadline: Option<Instant>) -> Option<Duration> {
    match deadline {
        None => Some(MAX_PROBE_TIMEOUT),
        Some(deadline) => deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .map(|remaining| remaining.min(MAX_PROBE_TIMEOUT)),
    }
}

fn probe_snapshots(
    account_id: &str,
    home: &Path,
    origin: &str,
    deadline: Option<Instant>,
) -> Vec<crate::model::QuotaSnapshot> {
    let now = time::OffsetDateTime::now_utc();
    let Some(timeout) = probe_timeout(deadline) else {
        return Vec::new();
    };
    let Some(token) = read_access_token(home, now) else {
        return Vec::new();
    };
    let Some(bytes) = http_quota_probe(origin, &token, timeout) else {
        return Vec::new();
    };
    drop(token);
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|payload| parse_gemini_user_quota_response(account_id, &payload, now).ok())
        .unwrap_or_default()
}

/// Live probe against the pinned Code Assist origin. Fails closed to empty.
fn live_quota_snapshots(
    account_id: &str,
    home: &Path,
    deadline: Option<Instant>,
) -> Vec<crate::model::QuotaSnapshot> {
    probe_snapshots(account_id, home, CODE_ASSIST_ORIGIN, deadline)
}

#[derive(Clone, Default)]
struct AuthSettings {
    selected_type: Option<String>,
    enforced_type: Option<String>,
    use_external: Option<bool>,
}

impl AuthSettings {
    fn overlay(&mut self, later: Self) {
        if later.selected_type.is_some() {
            self.selected_type = later.selected_type;
        }
        if later.enforced_type.is_some() {
            self.enforced_type = later.enforced_type;
        }
        if later.use_external.is_some() {
            self.use_external = later.use_external;
        }
    }
}

struct SettingsPaths {
    system_defaults: PathBuf,
    user: PathBuf,
    workspace: PathBuf,
    system: PathBuf,
}

fn validate_auth_outcome(settings: &AuthSettings, expected: &str) -> Result<()> {
    if expected == API_KEY_AUTH_TYPE {
        if settings.selected_type.as_deref() != Some(API_KEY_AUTH_TYPE) {
            return Err(config_read(
                "effective security.auth.selectedType must be `gemini-api-key`",
            ));
        }
    } else if settings
        .selected_type
        .as_deref()
        .is_some_and(|value| value != expected)
    {
        return Err(config_read(
            "effective security.auth.selectedType conflicts with `oauth-personal`",
        ));
    }
    if settings
        .enforced_type
        .as_deref()
        .is_some_and(|value| value != expected)
    {
        return Err(config_read(format!(
            "effective security.auth.enforcedType conflicts with `{expected}`"
        )));
    }
    if settings.use_external == Some(true) {
        return Err(config_read(
            "effective security.auth.useExternal must not be true",
        ));
    }
    Ok(())
}

fn read_auth_settings(path: &Path) -> Result<AuthSettings> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AuthSettings::default())
        }
        Err(error) => {
            return Err(Error::ConfigRead {
                provider: PROVIDER_ID.to_string(),
                reason: format!("could not read {}: {error}", path.display()),
            })
        }
    };
    let jsonc = strip_json_comments(&raw).map_err(|reason| Error::ConfigRead {
        provider: PROVIDER_ID.to_string(),
        reason: format!(
            "{} is not valid JSON with comments: {reason}",
            path.display()
        ),
    })?;
    let value: Value = serde_json::from_str(&jsonc).map_err(|error| Error::ConfigRead {
        provider: PROVIDER_ID.to_string(),
        reason: format!("{} is not valid settings JSON: {error}", path.display()),
    })?;
    let root = value.as_object().ok_or_else(|| Error::ConfigRead {
        provider: PROVIDER_ID.to_string(),
        reason: format!("{} does not contain a settings object", path.display()),
    })?;
    extract_auth_settings(path, root)
}

fn extract_auth_settings(path: &Path, root: &Map<String, Value>) -> Result<AuthSettings> {
    let Some(security) = root.get("security") else {
        return Ok(AuthSettings::default());
    };
    let security = security
        .as_object()
        .ok_or_else(|| invalid_auth_shape(path, "security"))?;
    let Some(auth) = security.get("auth") else {
        return Ok(AuthSettings::default());
    };
    let auth = auth
        .as_object()
        .ok_or_else(|| invalid_auth_shape(path, "security.auth"))?;
    Ok(AuthSettings {
        selected_type: optional_auth_string(path, auth, "selectedType")?,
        enforced_type: optional_auth_string(path, auth, "enforcedType")?,
        use_external: optional_auth_bool(path, auth, "useExternal")?,
    })
}

fn optional_auth_string(
    path: &Path,
    auth: &Map<String, Value>,
    name: &str,
) -> Result<Option<String>> {
    let Some(value) = auth.get(name) else {
        return Ok(None);
    };
    let value = value
        .as_str()
        .ok_or_else(|| invalid_auth_shape(path, &format!("security.auth.{name}")))?;
    if value.contains('$') {
        return Err(Error::ConfigRead {
            provider: PROVIDER_ID.to_string(),
            reason: format!(
                "{} contains an unresolved environment expression in security.auth.{name}",
                path.display()
            ),
        });
    }
    Ok(Some(value.to_string()))
}

fn optional_auth_bool(path: &Path, auth: &Map<String, Value>, name: &str) -> Result<Option<bool>> {
    let Some(value) = auth.get(name) else {
        return Ok(None);
    };
    value
        .as_bool()
        .map(Some)
        .ok_or_else(|| invalid_auth_shape(path, &format!("security.auth.{name}")))
}

fn invalid_auth_shape(path: &Path, field: &str) -> Error {
    Error::ConfigRead {
        provider: PROVIDER_ID.to_string(),
        reason: format!("{} has unsupported {field} settings", path.display()),
    }
}

/// Strip JSON line/block comments while preserving strings and line breaks.
/// Gemini itself uses `strip-json-comments`; keeping the source length stable
/// preserves useful serde line/column diagnostics.
fn strip_json_comments(input: &str) -> std::result::Result<String, &'static str> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        String,
        LineComment,
        BlockComment,
    }

    let bytes = input.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut state = State::Normal;
    let mut escaped = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied();
        match state {
            State::Normal if byte == b'"' => {
                output.push(byte);
                state = State::String;
            }
            State::Normal if byte == b'/' && next == Some(b'/') => {
                output.extend_from_slice(b"  ");
                state = State::LineComment;
                index += 1;
            }
            State::Normal if byte == b'/' && next == Some(b'*') => {
                output.extend_from_slice(b"  ");
                state = State::BlockComment;
                index += 1;
            }
            State::String => {
                output.push(byte);
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    state = State::Normal;
                }
            }
            State::LineComment if byte == b'\n' || byte == b'\r' => {
                output.push(byte);
                state = State::Normal;
            }
            State::LineComment | State::BlockComment => {
                if state == State::BlockComment && byte == b'*' && next == Some(b'/') {
                    output.extend_from_slice(b"  ");
                    state = State::Normal;
                    index += 1;
                } else if byte == b'\n' || byte == b'\r' {
                    output.push(byte);
                } else {
                    output.push(b' ');
                }
            }
            State::Normal => output.push(byte),
        }
        index += 1;
    }
    match state {
        State::BlockComment => Err("unterminated block comment"),
        State::String => Err("unterminated string"),
        State::Normal | State::LineComment => {
            String::from_utf8(output).map_err(|_| "settings are not UTF-8")
        }
    }
}

fn absolutize(cwd: &Path, path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        cwd.join(path)
    }
}

fn same_location(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// Pinned Gemini source (`settings.ts`) resolves the system settings override
/// first. Unless `GEMINI_CLI_SYSTEM_DEFAULTS_PATH` is explicitly present, its
/// sibling `system-defaults.json` is the defaults source. Relative overrides
/// are interpreted from the exact child cwd, as Node file I/O would do.
pub(crate) fn resolve_system_settings_paths(
    cwd: &Path,
    settings_override: Option<&std::ffi::OsStr>,
    defaults_override: Option<&std::ffi::OsStr>,
) -> (PathBuf, PathBuf) {
    let system = settings_override
        .map(PathBuf::from)
        .unwrap_or_else(default_system_settings_path);
    let system_defaults = defaults_override.map(PathBuf::from).unwrap_or_else(|| {
        system
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .join("system-defaults.json")
    });
    (absolutize(cwd, system), absolutize(cwd, system_defaults))
}

#[cfg(target_os = "macos")]
fn default_system_settings_path() -> PathBuf {
    PathBuf::from("/Library/Application Support/GeminiCli/settings.json")
}

#[cfg(target_os = "windows")]
fn default_system_settings_path() -> PathBuf {
    PathBuf::from(r"C:\ProgramData\gemini-cli\settings.json")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn default_system_settings_path() -> PathBuf {
    PathBuf::from("/etc/gemini-cli/settings.json")
}

fn config_read(reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: PROVIDER_ID.to_string(),
        reason: reason.into(),
    }
}

fn config_write(reason: impl Into<String>) -> Error {
    Error::ConfigWrite {
        provider: PROVIDER_ID.to_string(),
        reason: reason.into(),
    }
}

fn oauth_creds_path(home: &Path) -> PathBuf {
    home.join(".gemini/oauth_creds.json")
}

fn google_accounts_path(home: &Path) -> PathBuf {
    home.join(".gemini/google_accounts.json")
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
        (provider.as_path(), "Gemini provider directory"),
        (home, "managed Gemini home"),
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

/// Presence and type only. Token bytes are never read into errors or logs.
fn live_oauth_creds_present(home: &Path) -> bool {
    match fs::symlink_metadata(oauth_creds_path(home)) {
        Ok(metadata) => !metadata.file_type().is_symlink() && metadata.is_file(),
        Err(_) => false,
    }
}

/// Presence and type only. Token bytes are never read into errors or logs.
fn validate_oauth_creds(home: &Path) -> Result<()> {
    let path = oauth_creds_path(home);
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        config_write(format!(
            "managed oauth_creds.json cannot be inspected ({})",
            error.kind()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(config_write(
            "managed oauth_creds.json is not a regular non-symlink file",
        ));
    }
    Ok(())
}

fn masked_active_email(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;
    let email = value.get("active").and_then(Value::as_str)?;
    super::gemini_oauth::mask_email(email)
}

#[cfg(test)]
mod tests {
    use super::super::{add_managed_account_for, LaunchEnvironment, StoredAccountRegistry};
    use super::*;

    const TEST_KEY: &str = "FAKE-gemini-key-0001";

    fn context(api_key: Option<&str>) -> (tempfile::TempDir, GeminiCliAdapter) {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let cwd = dir.path().join("workspace");
        fs::create_dir_all(home.join(".gemini")).expect("home settings dir");
        fs::create_dir_all(cwd.join(".gemini")).expect("workspace settings dir");
        fs::write(
            home.join(".gemini/settings.json"),
            r#"{"security":{"auth":{"selectedType":"gemini-api-key"}}}"#,
        )
        .expect("settings");
        let adapter = GeminiCliAdapter::with_test_context(
            home,
            data,
            cwd,
            dir.path().join("system/settings.json"),
            dir.path().join("system/system-defaults.json"),
            api_key,
        );
        (dir, adapter)
    }

    fn metadata(id: &str, state: StoredAccountState) -> StoredAccountMetadata {
        StoredAccountMetadata {
            id: id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            label: "Fixture".to_string(),
            auth_kind: AuthKind::ApiKey,
            state,
            material: StoredAccountMaterial::CredentialStore,
            is_selected: false,
            account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
        }
    }

    #[test]
    fn injected_context_never_exposes_key_in_debug_or_account_output() {
        let (_dir, adapter) = context(Some(TEST_KEY));
        assert!(!format!("{adapter:?}").contains(TEST_KEY));
        let accounts = adapter.list_accounts().expect("accounts");
        let output = format!(
            "{:?} {}",
            accounts,
            serde_json::to_string(&accounts).expect("json")
        );
        assert!(!output.contains(TEST_KEY));
        assert!(!output.contains("FAKE-"));
    }

    #[test]
    fn provision_returns_native_secret_only_for_pending_bound_metadata() {
        let (_dir, adapter) = context(Some(TEST_KEY));
        let secret = adapter
            .provision_stored_account(&metadata("work", StoredAccountState::Pending))
            .expect("provision")
            .expect("secret");
        assert_eq!(secret.expose(), TEST_KEY.as_bytes());

        assert!(adapter
            .provision_stored_account(&metadata("work", StoredAccountState::Complete))
            .is_err());
        let mut wrong = metadata("work", StoredAccountState::Pending);
        wrong.provider_id = "other".to_string();
        assert!(adapter.provision_stored_account(&wrong).is_err());
    }

    #[test]
    fn launch_declaration_has_fixed_program_exact_cwd_and_child_only_env() {
        let (_dir, adapter) = context(None);
        let account = metadata("work", StoredAccountState::Complete);
        let spec = adapter.launch_spec(&account).expect("launch spec");

        assert_eq!(spec.program, PathBuf::from("gemini"));
        assert!(spec.args.is_empty());
        assert_eq!(
            spec.working_directory.as_deref(),
            adapter.cwd().ok().as_deref()
        );
        let mut secret = Vec::new();
        let mut removed = Vec::new();
        for entry in spec.environment {
            match entry {
                LaunchEnvironment::SetSecret { name } => secret.push(name),
                LaunchEnvironment::Remove { name } => removed.push(name),
                LaunchEnvironment::SetPlain { name, .. }
                | LaunchEnvironment::SetPrivateFileSecret { name, .. } => {
                    panic!("unexpected public environment {name}")
                }
            }
        }
        assert_eq!(secret, vec![API_KEY_ENV.to_string()]);
        assert_eq!(removed, REMOVED_AUTH_ENVIRONMENT);
    }

    #[test]
    fn system_defaults_are_sibling_unless_explicitly_overridden() {
        let cwd = Path::new("/fixture/workspace");
        let (system, defaults) = resolve_system_settings_paths(
            cwd,
            Some(std::ffi::OsStr::new("policy/settings.json")),
            None,
        );
        assert_eq!(system, cwd.join("policy/settings.json"));
        assert_eq!(defaults, cwd.join("policy/system-defaults.json"));

        let (system, defaults) = resolve_system_settings_paths(
            cwd,
            Some(std::ffi::OsStr::new("policy/settings.json")),
            Some(std::ffi::OsStr::new("defaults/locked.json")),
        );
        assert_eq!(system, cwd.join("policy/settings.json"));
        assert_eq!(defaults, cwd.join("defaults/locked.json"));
    }

    #[test]
    fn settings_precedence_and_workspace_trust_both_fail_closed() {
        let (dir, adapter) = context(None);
        let account = metadata("work", StoredAccountState::Complete);
        let workspace = adapter.cwd().expect("cwd").join(".gemini/settings.json");
        fs::write(
            &workspace,
            r#"{"security":{"auth":{"selectedType":"oauth-personal"}}}"#,
        )
        .expect("workspace settings");
        assert!(adapter.launch_spec(&account).is_err());

        fs::create_dir_all(dir.path().join("system")).expect("system dir");
        fs::write(
            dir.path().join("system/settings.json"),
            r#"{"security":{"auth":{"selectedType":"gemini-api-key","enforcedType":"gemini-api-key"}}}"#,
        )
        .expect("system settings");
        assert!(adapter.launch_spec(&account).is_ok());
    }

    #[test]
    fn json_comments_are_supported_but_malformed_or_dynamic_auth_refuses() {
        let (_dir, adapter) = context(None);
        let account = metadata("work", StoredAccountState::Complete);
        let user = adapter
            .resolved_home_for(&adapter.cwd().expect("cwd"))
            .expect("home")
            .join(".gemini/settings.json");
        fs::write(
            &user,
            "{ // comment\n\"security\": {\"auth\": {\"selectedType\": \"gemini-api-key\"}}}\n",
        )
        .expect("jsonc");
        assert!(adapter.launch_spec(&account).is_ok());

        fs::write(&user, "{ /* unterminated").expect("malformed");
        assert!(adapter.launch_spec(&account).is_err());

        fs::write(
            &user,
            r#"{"security":{"auth":{"selectedType":"${GEMINI_DEFAULT_AUTH_TYPE}"}}}"#,
        )
        .expect("dynamic");
        assert!(adapter.launch_spec(&account).is_err());
    }

    fn oauth_metadata(id: &str, state: StoredAccountState) -> StoredAccountMetadata {
        StoredAccountMetadata {
            id: id.to_string(),
            provider_id: PROVIDER_ID.to_string(),
            label: "Fixture".to_string(),
            auth_kind: AuthKind::OAuth,
            state,
            material: StoredAccountMaterial::VendorHome,
            is_selected: false,
            account_incarnation: "0123456789abcdef0123456789abcdef".to_string(),
        }
    }

    fn write_oauth_files(home: &Path) -> Result<()> {
        super::super::gemini_oauth::write_fake_oauth_home(home, None)
    }

    fn write_oauth_files_with_email(home: &Path) -> Result<()> {
        super::super::gemini_oauth::write_fake_oauth_home(
            home,
            Some("FAKE-user-0001@example.invalid"),
        )
    }

    fn fail_oauth(_home: &Path) -> Result<()> {
        Err(config_write("injected Gemini OAuth completer failed"))
    }

    fn empty_oauth(_home: &Path) -> Result<()> {
        Ok(())
    }

    fn panic_oauth(_home: &Path) -> Result<()> {
        panic!("a structurally complete pending home must not run OAuth again")
    }

    fn oauth_adapter(completer: OAuthCompleter) -> (tempfile::TempDir, GeminiCliAdapter) {
        let (dir, adapter) = context(None);
        (dir, adapter.with_oauth_completer(completer))
    }

    fn registry_for(adapter: &GeminiCliAdapter) -> StoredAccountRegistry {
        StoredAccountRegistry::new(crate::paths::stored_accounts_path(
            &adapter.resolved_data_dir().expect("data dir"),
        ))
    }

    fn assert_no_fake(where_: &str, text: &str) {
        assert!(
            !text.contains("FAKE-"),
            "{where_} leaked fixture secret material: {text}"
        );
    }

    #[test]
    fn oauth_completer_lists_complete_account_without_leaking() {
        let (_dir, adapter) = oauth_adapter(write_oauth_files);
        add_managed_account_for(
            &registry_for(&adapter),
            &adapter,
            "work",
            "Work",
            None,
            Some(AuthKind::OAuth),
        )
        .expect("oauth add");
        let accounts = adapter.list_accounts().expect("list");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].auth_kind, AuthKind::OAuth);
        assert!(accounts[0].is_stored);
        assert!(!accounts[0].is_incomplete);
        assert_eq!(accounts[0].masked_identity, None);
        assert_eq!(
            accounts[0].expires_at.as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        let surfaces = format!(
            "{accounts:?} {}",
            serde_json::to_string(&accounts).expect("json")
        );
        assert_no_fake("oauth list", &surfaces);
        assert!(!format!("{adapter:?}").contains("FAKE-"));
    }

    #[test]
    fn oauth_active_email_is_masked_and_old_is_not_a_second_account() {
        let (_dir, adapter) = oauth_adapter(write_oauth_files_with_email);
        add_managed_account_for(
            &registry_for(&adapter),
            &adapter,
            "work",
            "Work",
            None,
            Some(AuthKind::OAuth),
        )
        .expect("oauth add");
        let accounts = adapter.list_accounts().expect("list");
        assert_eq!(accounts.len(), 1);
        let masked = accounts[0]
            .masked_identity
            .as_deref()
            .expect("masked identity");
        assert!(masked.contains("***@"), "identity was not masked: {masked}");
        assert!(!masked.contains("FAKE-user-0001"));
        assert_ne!(masked, "FAKE-user-0001@example.invalid");
        let surfaces = format!(
            "{accounts:?} {}",
            serde_json::to_string(&accounts).expect("json")
        );
        assert_no_fake("masked oauth list", &surfaces);
        assert!(!surfaces.contains("FAKE-user-0001@example.invalid"));
    }

    #[test]
    fn oauth_failure_or_missing_creds_is_not_complete() {
        let (_dir, adapter) = oauth_adapter(fail_oauth);
        let error = add_managed_account_for(
            &registry_for(&adapter),
            &adapter,
            "work",
            "Work",
            None,
            Some(AuthKind::OAuth),
        )
        .expect_err("failed oauth");
        assert_no_fake("oauth failure", &format!("{error} {error:?}"));
        let accounts = adapter.list_accounts().expect("list pending");
        assert!(accounts.iter().all(|account| account.is_incomplete));
        assert!(accounts
            .iter()
            .all(|account| !account.is_selected_for_launch));

        let (_dir, adapter) = oauth_adapter(empty_oauth);
        let error = add_managed_account_for(
            &registry_for(&adapter),
            &adapter,
            "missing",
            "Missing",
            None,
            Some(AuthKind::OAuth),
        )
        .expect_err("missing creds");
        assert_no_fake("missing creds", &format!("{error} {error:?}"));
        let accounts = adapter.list_accounts().expect("list missing");
        assert!(accounts
            .iter()
            .find(|account| account.id == "missing")
            .is_some_and(|account| account.is_incomplete));
    }

    #[test]
    fn oauth_recovery_revalidates_without_a_second_flow() {
        let (dir, adapter) = oauth_adapter(panic_oauth);
        let home = managed_account_dir(
            &adapter.resolved_data_dir().expect("data dir"),
            PROVIDER_ID,
            "work",
        );
        ensure_private_managed_home(&adapter.resolved_data_dir().expect("data dir"), &home)
            .expect("home");
        write_oauth_files(&home).expect("existing creds");
        let _ = dir;
        adapter
            .provision_stored_account(&oauth_metadata("work", StoredAccountState::Pending))
            .expect("recovery");
        let settings: Value = serde_json::from_slice(
            &fs::read(home.join(".gemini/settings.json")).expect("recovered settings"),
        )
        .expect("settings json");
        assert_eq!(
            settings["security"]["auth"]["selectedType"],
            "oauth-personal"
        );
    }

    #[test]
    fn oauth_add_writes_only_the_managed_directory() {
        let (_dir, adapter) = oauth_adapter(write_oauth_files);
        let home = managed_account_dir(
            &adapter.resolved_data_dir().expect("data dir"),
            PROVIDER_ID,
            "work",
        );
        adapter
            .provision_stored_account(&oauth_metadata("work", StoredAccountState::Pending))
            .expect("provision");
        assert!(oauth_creds_path(&home).is_file());
        let managed_settings: Value = serde_json::from_slice(
            &fs::read(home.join(".gemini/settings.json")).expect("managed settings"),
        )
        .expect("settings json");
        assert_eq!(
            managed_settings["security"]["auth"]["selectedType"],
            "oauth-personal"
        );
        let live = adapter
            .resolved_home_for(&adapter.cwd().expect("cwd"))
            .expect("live home");
        assert!(!oauth_creds_path(&live).exists());
        let live_settings = fs::read_to_string(live.join(".gemini/settings.json")).expect("live");
        assert!(live_settings.contains("gemini-api-key"));
        assert!(!live_settings.contains("oauth-personal"));
    }

    fn write_live_oauth_files(home: &Path, email: Option<&str>) {
        let dir = home.join(".gemini");
        fs::create_dir_all(&dir).expect("live gemini dir");
        fs::write(
            dir.join("oauth_creds.json"),
            br#"{"access_token":"FAKE-live-oauth-access-0001","expiry_date":1700000000000}"#,
        )
        .expect("live creds");
        if let Some(email) = email {
            let document = serde_json::json!({
                "active": email,
                "old": ["FAKE-old-user-0002@example.invalid"]
            });
            fs::write(
                dir.join("google_accounts.json"),
                serde_json::to_vec_pretty(&document).expect("accounts json"),
            )
            .expect("live accounts");
        }
    }

    fn live_tree(home: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        let root = home.join(".gemini");
        let mut entries: Vec<_> = fs::read_dir(&root)
            .expect("live dir")
            .map(|entry| entry.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_file() {
                files.push((
                    path.strip_prefix(home).expect("relative").to_path_buf(),
                    fs::read(&path).expect("read"),
                ));
            }
        }
        files
    }

    #[test]
    fn live_oauth_lists_one_on_disk_row_and_does_not_write() {
        let (_dir, adapter) = context(None);
        let live = adapter
            .resolved_home_for(&adapter.cwd().expect("cwd"))
            .expect("live home");
        write_live_oauth_files(&live, Some("FAKE-user-0001@example.invalid"));
        let before = live_tree(&live);
        let accounts = adapter.list_accounts().expect("list");
        assert_eq!(after_list_ids(&accounts), vec![LIVE_OAUTH_ACCOUNT_ID]);
        assert_eq!(accounts[0].auth_kind, AuthKind::OAuth);
        assert!(!accounts[0].is_stored);
        assert!(!accounts[0].is_selected_for_launch);
        assert!(!accounts[0].is_active);
        assert!(!accounts[0].is_incomplete);
        assert_eq!(accounts[0].expires_at, None);
        let masked = accounts[0]
            .masked_identity
            .as_deref()
            .expect("masked identity");
        assert!(masked.contains("***@"), "identity was not masked: {masked}");
        assert!(!masked.contains("FAKE-user-0001"));
        let surfaces = format!(
            "{accounts:?} {}",
            serde_json::to_string(&accounts).expect("json")
        );
        assert_no_fake("live oauth list", &surfaces);
        assert!(!surfaces.contains("FAKE-old-user-0002@example.invalid"));
        assert_eq!(before, live_tree(&live));
    }

    #[test]
    fn live_oauth_and_stored_oauth_list_as_separate_rows() {
        let (_dir, adapter) = oauth_adapter(write_oauth_files_with_email);
        add_managed_account_for(
            &registry_for(&adapter),
            &adapter,
            "work",
            "Work",
            None,
            Some(AuthKind::OAuth),
        )
        .expect("oauth add");
        let live = adapter
            .resolved_home_for(&adapter.cwd().expect("cwd"))
            .expect("live home");
        write_live_oauth_files(&live, Some("FAKE-live-0003@example.invalid"));
        let accounts = adapter.list_accounts().expect("list");
        assert_eq!(
            after_list_ids(&accounts),
            vec![LIVE_OAUTH_ACCOUNT_ID, "work"]
        );
        let live_row = accounts
            .iter()
            .find(|account| account.id == LIVE_OAUTH_ACCOUNT_ID)
            .expect("live");
        let stored = accounts
            .iter()
            .find(|account| account.id == "work")
            .expect("stored");
        assert!(!live_row.is_stored);
        assert!(stored.is_stored);
        assert_eq!(stored.expires_at.as_deref(), Some("2023-11-14T22:13:20Z"));
        let surfaces = format!(
            "{accounts:?} {}",
            serde_json::to_string(&accounts).expect("json")
        );
        assert_no_fake("live plus stored", &surfaces);
    }

    #[test]
    fn reserved_on_disk_ids_cannot_be_stored() {
        let (_dir, adapter) = oauth_adapter(write_oauth_files);
        let mut live_id = oauth_metadata(LIVE_OAUTH_ACCOUNT_ID, StoredAccountState::Pending);
        assert!(adapter.provision_stored_account(&live_id).is_err());
        live_id.id = AMBIENT_API_KEY_ACCOUNT_ID.to_string();
        assert!(adapter.provision_stored_account(&live_id).is_err());
    }

    fn after_list_ids(accounts: &[Account]) -> Vec<&str> {
        accounts.iter().map(|account| account.id.as_str()).collect()
    }

    #[test]
    fn oauth_launch_spec_sets_home_and_gca_and_removes_competing_auth() {
        let (_dir, adapter) = oauth_adapter(write_oauth_files);
        add_managed_account_for(
            &registry_for(&adapter),
            &adapter,
            "work",
            "Work",
            None,
            Some(AuthKind::OAuth),
        )
        .expect("oauth add");
        let mut account = oauth_metadata("work", StoredAccountState::Complete);
        account.is_selected = true;
        let spec = adapter.launch_spec(&account).expect("oauth launch");
        assert_eq!(spec.program, PathBuf::from("gemini"));
        assert!(spec.args.is_empty());
        assert_eq!(
            spec.working_directory.as_deref(),
            adapter.cwd().ok().as_deref()
        );
        let home = managed_account_dir(
            &adapter.resolved_data_dir().expect("data dir"),
            PROVIDER_ID,
            "work",
        );
        let mut plain = Vec::new();
        let mut removed = Vec::new();
        for entry in spec.environment {
            match entry {
                LaunchEnvironment::SetPlain { name, value } => {
                    plain.push((name, value));
                }
                LaunchEnvironment::Remove { name } => removed.push(name),
                LaunchEnvironment::SetSecret { name }
                | LaunchEnvironment::SetPrivateFileSecret { name, .. } => {
                    panic!("unexpected secret environment {name}")
                }
            }
        }
        assert_eq!(
            plain,
            vec![
                (HOME_ENV.to_string(), home.into_os_string()),
                (GCA_ENV.to_string(), "true".into()),
            ]
        );
        assert_eq!(removed, OAUTH_REMOVED_AUTH_ENVIRONMENT);
        assert!(!removed.iter().any(|name| name == GCA_ENV));
    }

    #[test]
    fn oauth_launch_refuses_conflicting_or_external_auth() {
        let (dir, adapter) = oauth_adapter(write_oauth_files);
        add_managed_account_for(
            &registry_for(&adapter),
            &adapter,
            "work",
            "Work",
            None,
            Some(AuthKind::OAuth),
        )
        .expect("oauth add");
        let account = oauth_metadata("work", StoredAccountState::Complete);
        assert!(adapter.launch_spec(&account).is_ok());

        let workspace = adapter.cwd().expect("cwd").join(".gemini/settings.json");
        fs::write(
            &workspace,
            r#"{"security":{"auth":{"selectedType":"gemini-api-key"}}}"#,
        )
        .expect("workspace api-key");
        assert!(adapter.launch_spec(&account).is_err());

        fs::write(
            &workspace,
            r#"{"security":{"auth":{"selectedType":"oauth-personal"}}}"#,
        )
        .expect("workspace oauth");
        assert!(adapter.launch_spec(&account).is_ok());

        fs::create_dir_all(dir.path().join("system")).expect("system dir");
        fs::write(
            dir.path().join("system/settings.json"),
            r#"{"security":{"auth":{"enforcedType":"gemini-api-key"}}}"#,
        )
        .expect("enforced api-key");
        assert!(adapter.launch_spec(&account).is_err());

        fs::write(
            dir.path().join("system/settings.json"),
            r#"{"security":{"auth":{"selectedType":"oauth-personal","useExternal":true}}}"#,
        )
        .expect("external");
        assert!(adapter.launch_spec(&account).is_err());
    }

    #[test]
    fn default_plan_is_oauth_and_api_key_plan_remains_available() {
        let (_dir, adapter) = context(None);
        let default = adapter.managed_account_plan().expect("default");
        assert_eq!(default.auth_kind, AuthKind::OAuth);
        assert_eq!(default.material, StoredAccountMaterial::VendorHome);
        let api_key = adapter
            .managed_account_plan_for(AuthKind::ApiKey)
            .expect("api-key");
        assert_eq!(api_key.auth_kind, AuthKind::ApiKey);
        assert_eq!(api_key.material, StoredAccountMaterial::CredentialStore);
        assert!(adapter
            .provision_stored_account(&oauth_metadata("work", StoredAccountState::Pending))
            .is_err());
    }

    // -- Live Code Assist quota probe ------------------------------------

    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    const FAR_FUTURE_MS: u64 = 4_102_444_800_000;
    const PROBE_TOKEN: &str = "FAKE-probe-access-token-0001";

    fn probe_home(creds: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        if let Some(creds) = creds {
            fs::create_dir_all(dir.path().join(".gemini")).expect("gemini dir");
            fs::write(dir.path().join(".gemini/oauth_creds.json"), creds).expect("creds");
        }
        dir
    }

    fn valid_creds() -> String {
        format!(
            r#"{{"access_token":"{PROBE_TOKEN}","expiry_date":{FAR_FUTURE_MS},"token_type":"Bearer"}}"#
        )
    }

    fn now() -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc()
    }

    #[test]
    fn load_code_assist_project_extraction() {
        assert_eq!(
            parse_load_code_assist_project(br#"{"cloudaicompanionProject":"proj-123"}"#),
            Ok(Some("proj-123".to_string()))
        );
        assert_eq!(
            parse_load_code_assist_project(br#"{"currentTier":{"id":"free-tier"}}"#),
            Ok(None)
        );
        assert_eq!(
            parse_load_code_assist_project(br#"{"cloudaicompanionProject":"  "}"#),
            Ok(None)
        );
        assert_eq!(
            parse_load_code_assist_project(br#"{"cloudaicompanionProject":{"id":"x"}}"#),
            Ok(None)
        );
        assert!(parse_load_code_assist_project(b"not json").is_err());
        assert!(parse_load_code_assist_project(b"[]").is_err());
        assert!(parse_load_code_assist_project(b"").is_err());
        assert!(parse_load_code_assist_project(&vec![b' '; MAX_PROBE_BYTES + 1]).is_err());
    }

    #[test]
    fn access_token_requires_unexpired_regular_creds() {
        let home = probe_home(Some(&valid_creds()));
        let token = read_access_token(home.path(), now()).expect("token");
        assert_eq!(token.as_str(), PROBE_TOKEN);

        let expired = probe_home(Some(
            r#"{"access_token":"FAKE-x","expiry_date":1700000000000}"#,
        ));
        assert!(read_access_token(expired.path(), now()).is_none());
        let no_expiry = probe_home(Some(r#"{"access_token":"FAKE-x"}"#));
        assert!(read_access_token(no_expiry.path(), now()).is_none());
        let null_expiry = probe_home(Some(r#"{"access_token":"FAKE-x","expiry_date":null}"#));
        assert!(read_access_token(null_expiry.path(), now()).is_none());
        let empty_token = probe_home(Some(&format!(
            r#"{{"access_token":" ","expiry_date":{FAR_FUTURE_MS}}}"#
        )));
        assert!(read_access_token(empty_token.path(), now()).is_none());
        let malformed = probe_home(Some("{"));
        assert!(read_access_token(malformed.path(), now()).is_none());
        let missing = probe_home(None);
        assert!(read_access_token(missing.path(), now()).is_none());
        let oversized = probe_home(Some(&format!(
            r#"{{"access_token":"{}","expiry_date":{FAR_FUTURE_MS}}}"#,
            "A".repeat(MAX_PROBE_BYTES)
        )));
        assert!(read_access_token(oversized.path(), now()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn access_token_rejects_symlinked_creds_and_gemini_dir() {
        let target = probe_home(Some(&valid_creds()));
        let linked_file = probe_home(None);
        fs::create_dir_all(linked_file.path().join(".gemini")).expect("dir");
        std::os::unix::fs::symlink(
            target.path().join(".gemini/oauth_creds.json"),
            linked_file.path().join(".gemini/oauth_creds.json"),
        )
        .expect("symlink file");
        assert!(read_access_token(linked_file.path(), now()).is_none());

        let linked_dir = probe_home(None);
        std::os::unix::fs::symlink(
            target.path().join(".gemini"),
            linked_dir.path().join(".gemini"),
        )
        .expect("symlink dir");
        assert!(read_access_token(linked_dir.path(), now()).is_none());
    }

    #[derive(Clone)]
    struct Canned {
        status: &'static str,
        headers: String,
        body: Vec<u8>,
    }

    fn ok(body: &str) -> Canned {
        Canned {
            status: "200 OK",
            headers: String::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    /// Minimal loopback HTTP/1.1 server answering one canned response per
    /// connection and recording `(request head, body)` pairs.
    struct FakeServer {
        origin: String,
        listener: TcpListener,
        seen: Arc<Mutex<Vec<(String, String)>>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl FakeServer {
        fn start(responses: Vec<Canned>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let origin = format!("http://{}", listener.local_addr().expect("addr"));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let worker = listener.try_clone().expect("clone");
            let log = Arc::clone(&seen);
            let thread = std::thread::spawn(move || {
                for canned in responses {
                    let Ok((mut stream, _)) = worker.accept() else {
                        return;
                    };
                    let Some((head, body)) = read_request(&mut stream) else {
                        return;
                    };
                    log.lock().expect("log").push((head, body));
                    let mut response = format!(
                        "HTTP/1.1 {}\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        canned.status,
                        canned.headers,
                        canned.body.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(&canned.body);
                    let _ = stream.write_all(&response);
                }
            });
            Self {
                origin,
                listener,
                seen,
                thread: Some(thread),
            }
        }

        fn requests(&self) -> Vec<(String, String)> {
            self.seen.lock().expect("log").clone()
        }

        /// Whether any connection is queued that the server never accepted.
        fn untouched(&self) -> bool {
            self.listener.set_nonblocking(true).expect("nonblocking");
            let idle = matches!(
                self.listener.accept(),
                Err(ref error) if error.kind() == io::ErrorKind::WouldBlock
            );
            idle && self.requests().is_empty()
        }
    }

    impl Drop for FakeServer {
        fn drop(&mut self) {
            // Unblock a still-waiting accept, then join.
            if let Some(thread) = self.thread.take() {
                if let Ok(addr) = self.listener.local_addr() {
                    let _ = TcpStream::connect(addr);
                }
                let _ = thread.join();
            }
        }
    }

    fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
        let mut data = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&data[..end]).into_owned();
                let length = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while data.len() < end + 4 + length {
                    let read = stream.read(&mut chunk).ok()?;
                    if read == 0 {
                        return None;
                    }
                    data.extend_from_slice(&chunk[..read]);
                }
                let body = String::from_utf8_lossy(&data[end + 4..end + 4 + length]).into_owned();
                return Some((head, body));
            }
            let read = stream.read(&mut chunk).ok()?;
            if read == 0 {
                return None;
            }
            data.extend_from_slice(&chunk[..read]);
        }
    }

    const QUOTA_BODY: &str = r#"{"buckets":[{"modelId":"gemini-2.5-pro","remainingFraction":0.4,"resetTime":"2027-01-01T00:00:00Z","tokenType":"REQUESTS"}]}"#;

    #[test]
    fn loopback_probe_runs_load_then_quota_with_project() {
        let server = FakeServer::start(vec![
            ok(r#"{"cloudaicompanionProject":"proj-123"}"#),
            ok(QUOTA_BODY),
        ]);
        let home = probe_home(Some(&valid_creds()));
        let snapshots = probe_snapshots("acct", home.path(), &server.origin, None);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].account_id, "acct");
        assert_eq!(snapshots[0].model.as_deref(), Some("gemini-2.5-pro"));
        assert!((snapshots[0].utilization - 0.6).abs() < 1e-6);
        assert_eq!(
            snapshots[0].resets_at.as_deref(),
            Some("2027-01-01T00:00:00Z")
        );

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0]
            .0
            .starts_with("POST /v1internal:loadCodeAssist "));
        assert!(requests[1]
            .0
            .starts_with("POST /v1internal:retrieveUserQuota "));
        for (head, _) in &requests {
            let lower = head.to_ascii_lowercase();
            assert!(lower.contains(&format!(
                "authorization: bearer {}",
                PROBE_TOKEN.to_ascii_lowercase()
            )));
            assert!(lower.contains("content-type: application/json"));
        }
        assert_eq!(requests[0].1, LOAD_CODE_ASSIST_BODY);
        assert_eq!(requests[1].1, r#"{"project":"proj-123"}"#);
    }

    #[test]
    fn loopback_probe_sends_empty_object_without_project() {
        let server = FakeServer::start(vec![ok(r#"{"currentTier":{}}"#), ok(QUOTA_BODY)]);
        let home = probe_home(Some(&valid_creds()));
        let snapshots = probe_snapshots("acct", home.path(), &server.origin, None);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(server.requests()[1].1, "{}");
    }

    #[test]
    fn loopback_probe_fails_closed_on_bad_responses() {
        let home = probe_home(Some(&valid_creds()));
        let cases: Vec<Vec<Canned>> = vec![
            // loadCodeAssist non-200
            vec![Canned {
                status: "500 Internal Server Error",
                headers: String::new(),
                body: b"{}".to_vec(),
            }],
            // loadCodeAssist malformed JSON
            vec![ok("nope")],
            // quota non-200
            vec![
                ok(r#"{"cloudaicompanionProject":"p"}"#),
                Canned {
                    status: "403 Forbidden",
                    headers: String::new(),
                    body: b"{}".to_vec(),
                },
            ],
            // quota malformed JSON
            vec![ok(r#"{"cloudaicompanionProject":"p"}"#), ok("not json")],
            // quota out-of-range fraction
            vec![
                ok(r#"{"cloudaicompanionProject":"p"}"#),
                ok(r#"{"buckets":[{"remainingFraction":7}]}"#),
            ],
            // quota response over the body cap
            vec![
                ok(r#"{"cloudaicompanionProject":"p"}"#),
                Canned {
                    status: "200 OK",
                    headers: String::new(),
                    body: vec![b' '; MAX_PROBE_BYTES + 1],
                },
            ],
        ];
        for responses in cases {
            let server = FakeServer::start(responses);
            assert!(probe_snapshots("acct", home.path(), &server.origin, None).is_empty());
        }
    }

    #[test]
    fn loopback_probe_never_follows_redirects() {
        let target = FakeServer::start(vec![ok(QUOTA_BODY)]);
        let location = format!(
            "Location: {}/v1internal:retrieveUserQuota\r\n",
            target.origin
        );
        let server = FakeServer::start(vec![Canned {
            status: "302 Found",
            headers: location,
            body: Vec::new(),
        }]);
        let home = probe_home(Some(&valid_creds()));
        assert!(probe_snapshots("acct", home.path(), &server.origin, None).is_empty());
        assert!(
            target.untouched(),
            "redirect target must never be contacted"
        );
    }

    #[test]
    fn probe_makes_no_network_call_without_a_usable_token_or_budget() {
        let server = FakeServer::start(vec![ok("{}"), ok("{}")]);
        let expired = probe_home(Some(
            r#"{"access_token":"FAKE-x","expiry_date":1700000000000}"#,
        ));
        assert!(probe_snapshots("acct", expired.path(), &server.origin, None).is_empty());
        let missing = probe_home(None);
        assert!(probe_snapshots("acct", missing.path(), &server.origin, None).is_empty());
        let valid = probe_home(Some(&valid_creds()));
        let spent = Some(Instant::now());
        assert!(probe_snapshots("acct", valid.path(), &server.origin, spent).is_empty());
        assert!(server.untouched());
    }

    #[test]
    fn probe_timeout_is_capped_and_respects_the_deadline() {
        assert_eq!(probe_timeout(None), Some(MAX_PROBE_TIMEOUT));
        let far = Instant::now() + Duration::from_secs(60);
        assert_eq!(probe_timeout(Some(far)), Some(MAX_PROBE_TIMEOUT));
        let near = probe_timeout(Some(Instant::now() + Duration::from_millis(800)))
            .expect("near deadline");
        assert!(near <= Duration::from_millis(800));
        assert_eq!(probe_timeout(Some(Instant::now())), None);
    }

    #[test]
    fn hermetic_adapter_never_probes_and_never_leaks_the_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().to_path_buf();
        fs::create_dir_all(home.join(".gemini")).expect("dir");
        fs::write(home.join(".gemini/oauth_creds.json"), valid_creds()).expect("creds");
        let adapter = GeminiCliAdapter::with_home(&home);
        assert!(adapter.quota().expect("quota").is_empty());
        assert!(!format!("{adapter:?}").contains(PROBE_TOKEN));

        fn failing(_: &Path) -> io::Result<Vec<u8>> {
            Err(io::Error::new(io::ErrorKind::TimedOut, PROBE_TOKEN))
        }
        let adapter = GeminiCliAdapter::with_home(&home).with_quota_runner(failing);
        let error = adapter.quota().expect_err("runner failure");
        assert!(!format!("{error} {error:?}").contains(PROBE_TOKEN));
    }
}
