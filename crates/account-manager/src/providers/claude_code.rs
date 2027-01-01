//! Claude Code (Anthropic) adapter.
//!
//! Observed layout on Linux, Claude Code 2.1.212:
//!
//! - `~/.claude/.credentials.json` [verified-local] — OAuth material under a
//!   `claudeAiOauth` object with the key names `accessToken`, `refreshToken`,
//!   `expiresAt`, `refreshTokenExpiresAt`, `scopes`, `subscriptionType`,
//!   `rateLimitTier`, plus a sibling `organizationUuid`.
//! - `~/.claude.json` [verified-local] — global client state: `oauthAccount`,
//!   `mcpServers`, `projects`, caches, and onboarding flags. Large and rewritten
//!   frequently by the tool.
//! - `~/.claude/settings.json` [verified-local] — user settings.
//! - `~/.claude/` also holds `projects/`, `history.jsonl`, `sessions/`,
//!   `shell-snapshots/`, `plugins/`, and caches [verified-local]. These are
//!   session data, not credentials, and must not be moved by a switch.
//!
//! Identity is split across those first two files (`docs/research/claude-code.md`
//! §5). Isolated add sets `CLAUDE_CONFIG_DIR` and
//! `CLAUDE_SECURESTORAGE_CONFIG_DIR` to the same new managed directory and
//! runs `claude auth login`. A switch copies the stored `claudeAiOauth` and
//! `oauthAccount` objects into the live files and preserves every other
//! top-level member. Maturity stays Experimental: a copied token is not a
//! verified-local vendor-acceptance claim (NFR-8).
//!
//! Which file supplies each `Account` field:
//!
//! - Existence of an account — `.credentials.json`. A missing credentials file
//!   is "no account configured", even when `~/.claude.json` is present (leftover
//!   client state is not a login).
//! - `auth_kind` — presence of a `claudeAiOauth` *object* in `.credentials.json`
//!   [verified-local]. `ANTHROPIC_API_KEY` is an env-only path [verified-docs]
//!   and is never read (NFR-1).
//! - `expires_at` — `claudeAiOauth.expiresAt` when it is a number, recorded as
//!   epoch milliseconds [verified-local]. `refreshTokenExpiresAt` is the refresh
//!   lifetime, not the access expiry, and is left alone. `rateLimitTier` is a
//!   tier name, not an expiry (NFR-8).
//! - `masked_identity` — `organizationUuid` from `.credentials.json` when it is
//!   a string [verified-local], after [`mask_identity`]. It is the only
//!   identity-shaped field whose key and location are in the recorded schema.
//! - Nothing is taken from `oauthAccount` internals for IPC. Listing
//!   tolerates a present-but-unparsable live identity file the same way it
//!   tolerates a missing one. A damaged live credentials file is not treated
//!   as a login; stored copies still list.

#[path = "claude_oauth.rs"]
#[doc(hidden)]
pub mod claude_oauth;
#[path = "claude_switch.rs"]
mod claude_switch;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
#[cfg(any(not(target_os = "macos"), test))]
use std::process::Child;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::{
    account_id_is_safe, ambient_identity_token, binary_on_path, home_dir, managed_account_dir,
    observe_legacy_slot_once, process_named_is_running, ActivationMechanism, AmbientPlanWithOwner,
    LaunchSpec, ManagedAccountPlan, PendingOAuthHomePlan, PreparedPendingOAuthHome,
    ProviderAdapter,
};
use crate::account_authority::{AuthObservation, CategoryObservation, StoredAccountRegistry};
use crate::backup::BackupStore;
use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{
    Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
    QuotaSnapshot, QuotaSource, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::paths;
use crate::storage::{CredentialStore, Secret, SecretRef};
use claude_switch::{ACCOUNT_KEY, OAUTH_KEY};

#[cfg(test)]
use claude_switch::SwitchFault;

/// Application-assigned id for the single on-disk Claude Code identity.
///
/// Claude Code stores one login split across two files [verified-local], so
/// this names that slot rather than echoing `organizationUuid` or anything
/// inside `oauthAccount`. SPEC §4 assigns `Account.id` here so a vendor
/// changing its identifier scheme cannot orphan local state. The same fixture
/// therefore always produces this id.
const ON_DISK_ACCOUNT_ID: &str = "claude-code-on-disk";

#[cfg(test)]
#[derive(Clone)]
struct TestPathHook(std::sync::Arc<dyn Fn(&Path) + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for TestPathHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestPathHook(..)")
    }
}

type ClaudeAmbientLiveSnapshot = ([u8; 32], Option<Vec<u8>>);
type ClaudeLiveUsage = (Vec<QuotaSnapshot>, bool, Option<String>);

/// Hermetic seam for the live usage probe: given a Claude config directory
/// whose `.credentials.json` already passed token validation, return the raw
/// `GET /api/oauth/usage` response body. The bearer token is never handed to
/// the runner.
type QuotaRunner = fn(&Path) -> std::io::Result<Vec<u8>>;

/// Hermetic seam for `claude auth status`: given an optional managed
/// `CLAUDE_CONFIG_DIR` (`None` for the ambient `~/.claude`), return raw stdout
/// bytes from `claude auth status`.
type AuthStatusRunner = fn(Option<&Path>) -> std::io::Result<Vec<u8>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaudeCliAuthStatus {
    masked_identity: Option<String>,
    expires_at: Option<u64>,
    plan_label: Option<String>,
}

const API_KEY_ENV: &str = "ANTHROPIC_API_KEY";
const API_KEY_FILE: &str = "api-key";
const MAX_API_KEY_BYTES: usize = 4096;
const MAX_CLAUDE_USAGE_BYTES: usize = 64 * 1024;
const MAX_CLAUDE_CONTROL_USAGE_BYTES: usize = 512 * 1024;
const MAX_CLAUDE_CREDENTIALS_BYTES: usize = 64 * 1024;
const MAX_CLAUDE_AUTH_STATUS_BYTES: usize = 64 * 1024;
const CLAUDE_USAGE_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(not(target_os = "macos"))]
const CLAUDE_CONTROL_USAGE_TIMEOUT: Duration = Duration::from_secs(8);
const CLAUDE_OAUTH_USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";
const CLAUDE_CONTROL_USAGE_REQUEST_ID: &str = "cam-usage";
#[cfg(not(target_os = "macos"))]
const CLAUDE_CONTROL_USAGE_REQUEST: &[u8] =
    br#"{"type":"control_request","request_id":"cam-usage","request":{"subtype":"get_usage"}}"#;

#[derive(Debug, Default)]
pub struct ClaudeCodeAdapter {
    /// Injected home directory. `None` means the real user home, which is
    /// what production uses; tests pass a `tempfile::TempDir` path so no
    /// test can read a developer's real credentials (`apps/desktop/docs/TESTING.md` §4).
    home: Option<PathBuf>,
    /// Injected application data directory (per-account homes and backups).
    data_dir: Option<PathBuf>,
    /// Override for the running-tool check.
    ///
    /// `None` means inspect the host process table, except when `home` is
    /// injected. `Some(Ok(b))` forces the answer. `Some(Err(()))` forces
    /// the cannot-tell path, which must refuse.
    injected_tool_running: Option<std::result::Result<bool, ()>>,
    /// Override for `claude auth login`. `None` means spawn the real CLI,
    /// except when `home` is injected.
    login_runner: Option<fn(&Path) -> std::io::Result<i32>>,
    /// Override for the live `/api/oauth/usage` probe. `None` means use the
    /// real HTTPS probe, except when `home` is injected (then no probe runs).
    quota_runner: Option<QuotaRunner>,
    /// Override for `claude auth status` when `.credentials.json` is absent.
    /// Used only in hermetic tests; `None` never spawns `claude auth status`
    /// (avoiding macOS Keychain prompts).
    auth_status_runner: Option<AuthStatusRunner>,
    /// Hermetic stand-in for `ANTHROPIC_API_KEY`.
    api_key: Option<Vec<u8>>,
    #[cfg(test)]
    fault: SwitchFault,
    #[cfg(test)]
    legacy_slot_read_hook: Option<TestPathHook>,
    #[cfg(test)]
    ambient_plan_read_hook: Option<TestPathHook>,
    #[cfg(test)]
    managed_plan_read_hook: Option<TestPathHook>,
}

impl ClaudeCodeAdapter {
    /// Root this adapter at `home` instead of the real user home.
    pub fn with_home(home: impl Into<PathBuf>) -> Self {
        Self {
            home: Some(home.into()),
            ..Self::default()
        }
    }

    /// Root per-account homes and backups at `data_dir`.
    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(data_dir.into());
        self
    }

    /// Override the running-tool check.
    pub fn with_tool_running(mut self, running: bool) -> Self {
        self.injected_tool_running = Some(Ok(running));
        self
    }

    /// Drive `claude auth login` with a stub instead of the real CLI.
    pub fn with_login_runner(mut self, runner: fn(&Path) -> std::io::Result<i32>) -> Self {
        self.login_runner = Some(runner);
        self
    }

    /// Drive the live usage probe with a stub instead of the real HTTPS call.
    pub fn with_quota_runner(mut self, runner: QuotaRunner) -> Self {
        self.quota_runner = Some(runner);
        self
    }

    /// Drive `claude auth status` with a stub in hermetic tests.
    pub fn with_auth_status_runner(mut self, runner: AuthStatusRunner) -> Self {
        self.auth_status_runner = Some(runner);
        self
    }

    /// Hermetic stand-in for `ANTHROPIC_API_KEY`.
    #[doc(hidden)]
    pub fn with_test_api_key(mut self, api_key: &str) -> Self {
        self.api_key = Some(api_key.as_bytes().to_vec());
        self
    }

    /// Clone adapter configuration for a background login task.
    pub(crate) fn clone_for_login_task(&self) -> Self {
        Self {
            home: self.home.clone(),
            data_dir: self.data_dir.clone(),
            injected_tool_running: self.injected_tool_running,
            login_runner: self.login_runner,
            quota_runner: self.quota_runner,
            auth_status_runner: self.auth_status_runner,
            api_key: self.api_key.clone(),
            #[cfg(test)]
            fault: self.fault,
            #[cfg(test)]
            legacy_slot_read_hook: self.legacy_slot_read_hook.clone(),
            #[cfg(test)]
            ambient_plan_read_hook: self.ambient_plan_read_hook.clone(),
            #[cfg(test)]
            managed_plan_read_hook: self.managed_plan_read_hook.clone(),
        }
    }

    fn validate_pending_oauth_account(&self, account: &StoredAccountMetadata) -> Result<()> {
        if account.provider_id != self.id() {
            return Err(Error::UnknownProvider(account.provider_id.clone()));
        }
        if !account_id_is_safe(&account.id) {
            return Err(self
                .config_read("stored account metadata does not match the Claude Code lifecycle"));
        }
        if account.id == ON_DISK_ACCOUNT_ID {
            return Err(self
                .config_read("account id is reserved for the live on-disk Claude Code identity"));
        }
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(self.config_read(
                "only an unselected pending Claude Code account can begin OAuth login",
            ));
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(
                self.config_read("Claude Code OAuth login requires an OAuth pending account")
            );
        }
        Ok(())
    }

    fn required_data_dir(&self) -> Result<PathBuf> {
        let directory = self.resolved_data_dir().ok_or_else(|| {
            self.config_write(
                "application data directory is unavailable; cannot create a managed account",
            )
        })?;
        if !directory.is_absolute() {
            return Err(self.config_write("application data directory is not an absolute path"));
        }
        Ok(directory)
    }

    fn managed_oauth_home(&self, account: &StoredAccountMetadata) -> Result<PathBuf> {
        Ok(managed_account_dir(
            &self.required_data_dir()?,
            self.id(),
            &account.id,
        ))
    }

    fn validate_reauth_oauth_account(&self, account: &StoredAccountMetadata) -> Result<()> {
        if account.provider_id != self.id() {
            return Err(Error::UnknownProvider(account.provider_id.clone()));
        }
        if !account_id_is_safe(&account.id) {
            return Err(self
                .config_read("stored account metadata does not match the Claude Code lifecycle"));
        }
        if account.id == ON_DISK_ACCOUNT_ID {
            return Err(self
                .config_read("account id is reserved for the live on-disk Claude Code identity"));
        }
        if account.state == StoredAccountState::Deleting {
            return Err(self.config_read(
                "cannot re-authenticate a Claude Code account that is being deleted",
            ));
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(self.config_read("Claude Code OAuth login requires an OAuth account"));
        }
        Ok(())
    }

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
            return Err(
                self.config_write(format!("{API_KEY_ENV} is not set for this native process"))
            );
        };
        validate_claude_api_key_bytes(&bytes, self.id())?;
        Ok(bytes)
    }

    fn probe_cli_auth_status(&self, managed_dir: Option<&Path>) -> Option<ClaudeCliAuthStatus> {
        if let Some(runner) = self.auth_status_runner {
            let bytes = runner(managed_dir).ok()?;
            return parse_cli_auth_status(&bytes);
        }
        let _ = managed_dir;
        None
    }

    pub(crate) fn has_oauth_material(&self, home: &Path) -> bool {
        let Ok(dir_meta) = fs::symlink_metadata(home) else {
            return false;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return false;
        }
        let paths = claude_switch::stored_paths(home);
        if let Ok(cred_meta) = fs::symlink_metadata(&paths.credentials) {
            return !cred_meta.file_type().is_symlink() && cred_meta.is_file();
        }
        let relay_path = home.join(claude_oauth::RELAY_OAUTH_FILE);
        if let Ok(relay_meta) = fs::symlink_metadata(&relay_path) {
            return !relay_meta.file_type().is_symlink()
                && relay_meta.is_file()
                && read_bounded_regular_credential_bytes(&relay_path)
                    .is_some_and(|bytes| has_usable_claude_oauth_credentials(&bytes));
        }
        let Ok(Some(identity)) =
            claude_switch::read_optional_regular_object(&paths.identity, self.id())
        else {
            return false;
        };
        if self.auth_status_runner.is_some() {
            return self.probe_cli_auth_status(Some(home)).is_some();
        }
        identity_has_oauth_account(&identity)
    }

    fn load_stored_pair(&self, dir: &Path) -> Result<Option<claude_switch::StoredPair>> {
        let dir_meta = match fs::symlink_metadata(dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!("{} ({})", dir.display(), error.kind())));
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(self.config_read(format!("{} is not a regular directory", dir.display())));
        }
        let paths = claude_switch::stored_paths(dir);
        let identity =
            match claude_switch::read_optional_regular_object(&paths.identity, self.id())? {
                Some(object) => object,
                None => return Ok(None),
            };
        let (credentials_path, credentials) =
            match claude_switch::read_optional_regular_object(&paths.credentials, self.id())? {
                Some(object) => (paths.credentials, object),
                None => {
                    let relay_path = dir.join(claude_oauth::RELAY_OAUTH_FILE);
                    match claude_switch::read_optional_regular_object(&relay_path, self.id())? {
                        Some(object) => (relay_path, object),
                        None => return Ok(None),
                    }
                }
            };
        claude_switch::stored_pair_from_objects(
            &credentials,
            &identity,
            &credentials_path,
            &paths.identity,
            self.id(),
        )
        .map(Some)
    }

    /// Prepare an isolated `CLAUDE_CONFIG_DIR` for a pending OAuth account.
    pub(crate) fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_pending_oauth_account(account)?;
        let home = self.managed_oauth_home(account)?;
        let credentials = claude_switch::stored_paths(&home).credentials;
        let relay_oauth = home.join(claude_oauth::RELAY_OAUTH_FILE);
        let plan = match fs::symlink_metadata(&credentials) {
            Ok(_) => {
                self.require_managed_identity(&home)?;
                PendingOAuthHomePlan::RecoveredExistingMarker
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                match fs::symlink_metadata(&relay_oauth) {
                    Ok(_) => {
                        self.require_managed_identity(&home)?;
                        PendingOAuthHomePlan::RecoveredExistingMarker
                    }
                    Err(relay_err) if relay_err.kind() == ErrorKind::NotFound => {
                        self.prepare_managed_dir(&home)?;
                        PendingOAuthHomePlan::NeedsInteractiveOAuth
                    }
                    Err(relay_err) => {
                        return Err(self.config_write(format!(
                            "managed .relay-oauth.json cannot be inspected ({})",
                            relay_err.kind()
                        )));
                    }
                }
            }
            Err(error) => {
                return Err(self.config_write(format!(
                    "managed .credentials.json cannot be inspected ({})",
                    error.kind()
                )));
            }
        };
        Ok(PreparedPendingOAuthHome { path: home, plan })
    }

    /// Prepare an existing (or absent) managed `CLAUDE_CONFIG_DIR` for in-place
    /// re-authentication, always running fresh interactive OAuth.
    pub(crate) fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_reauth_oauth_account(account)?;
        let home = self.managed_oauth_home(account)?;
        self.prepare_managed_dir_for_reauth(&home)?;
        Ok(PreparedPendingOAuthHome {
            path: home,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }

    /// Run `claude auth login` for a prepared isolated config directory.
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
        if self.login_runner.is_none() {
            if self.home.is_some() {
                return Err(super::OAuthLoginRunError::Failed(self.config_write(
                    if handoff.is_some() {
                        "refusing a native authorization handoff against an injected home"
                    } else {
                        "refusing to spawn `claude auth login` against an injected home"
                    },
                )));
            }
            #[cfg(target_os = "macos")]
            {
                return claude_oauth::run_managed_oauth_login_with_handoff(home, cancel, handoff)
                    .await;
            }
            #[cfg(not(target_os = "macos"))]
            {
                let mut command = Command::new("claude");
                command
                    .args(["auth", "login"])
                    .env("CLAUDE_CONFIG_DIR", home)
                    .env("CLAUDE_SECURESTORAGE_CONFIG_DIR", home)
                    .current_dir(home);
                if let Some(handoff) = handoff {
                    return crate::login::run_vendor_oauth_handoff(
                        command,
                        "claude-code",
                        cancel,
                        handoff,
                    )
                    .await;
                }
                return self
                    .run_cancellable_claude_login(command, cancel, super::LOGIN_DEADLINE)
                    .await;
            }
        }
        let adapter = self.clone_for_login_task();
        let home = home.to_path_buf();
        let result = tokio::task::spawn_blocking(move || adapter.run_vendor_login(&home)).await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(super::OAuthLoginRunError::Failed(error)),
            Err(_) => Err(super::OAuthLoginRunError::Failed(
                self.config_write("Claude Code login task failed"),
            )),
        }
    }

    #[cfg(any(not(target_os = "macos"), test))]
    async fn run_cancellable_claude_login(
        &self,
        mut command: Command,
        mut cancel: tokio::sync::watch::Receiver<bool>,
        deadline_duration: Duration,
    ) -> std::result::Result<(), super::OAuthLoginRunError> {
        struct OwnedChild {
            child: Child,
            reaped: bool,
        }
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                if !self.reaped {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                }
            }
        }

        if *cancel.borrow() {
            return Err(super::OAuthLoginRunError::Cancelled);
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command.spawn().map_err(|error| {
            super::OAuthLoginRunError::Failed(self.config_write(format!(
                "could not start `claude auth login` ({})",
                error.kind()
            )))
        })?;
        let mut owned = OwnedChild {
            child,
            reaped: false,
        };
        let deadline = Instant::now() + deadline_duration;
        loop {
            if *cancel.borrow() {
                return Err(super::OAuthLoginRunError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(super::OAuthLoginRunError::Failed(
                    self.config_write("native login deadline expired"),
                ));
            }
            if let Some(status) = owned.child.try_wait().map_err(|_| {
                super::OAuthLoginRunError::Failed(
                    self.config_write("native login state unavailable"),
                )
            })? {
                owned.reaped = true;
                return if status.success() {
                    Ok(())
                } else {
                    Err(super::OAuthLoginRunError::Failed(
                        self.config_write("native login exited unsuccessfully"),
                    ))
                };
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                changed = cancel.changed() => {
                    if changed.is_err() || *cancel.borrow() {
                        return Err(super::OAuthLoginRunError::Cancelled);
                    }
                }
            }
        }
    }

    /// Validate the vendor-issued identity pair after login succeeds.
    pub(crate) fn finish_pending_oauth_login(&self, home: &Path) -> Result<()> {
        self.require_managed_identity(home)
    }

    #[cfg(test)]
    fn with_tool_undetermined(mut self) -> Self {
        self.injected_tool_running = Some(Err(()));
        self
    }

    #[cfg(test)]
    fn with_fault(mut self, fault: SwitchFault) -> Self {
        self.fault = fault;
        self
    }

    fn resolved_home(&self) -> Option<PathBuf> {
        self.home.clone().or_else(home_dir)
    }

    fn config_read(&self, reason: impl Into<String>) -> Error {
        claude_switch::config_read(self.id(), reason)
    }

    fn config_write(&self, reason: impl Into<String>) -> Error {
        claude_switch::config_write(self.id(), reason)
    }

    /// Read a JSON object if the file exists.
    ///
    /// Missing → `Ok(None)`. Present but unreadable, not JSON, or not an
    /// object → `Error::ConfigRead`. Reason strings name the path and the
    /// kind of failure only. The serde error text can echo a token from the
    /// file; never include it (NFR-1).
    fn read_optional_object(&self, path: &Path) -> Result<Option<Map<String, Value>>> {
        claude_switch::read_optional_object(path, self.id())
    }

    fn resolved_data_dir(&self) -> Option<PathBuf> {
        if let Some(dir) = &self.data_dir {
            return Some(dir.clone());
        }
        if let Some(home) = &self.home {
            return Some(home.join(".coding-agent-manager"));
        }
        paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf())
    }

    fn backup_store(&self) -> Result<BackupStore> {
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(
                self.config_write("application data directory is unavailable; no backup root")
            );
        };
        Ok(BackupStore::new(data_dir.join("backups")))
    }

    fn recover_crashed_switch(&self) -> Result<()> {
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(());
        };
        let journal = claude_switch::journal_path(&data_dir);
        match fs::symlink_metadata(&journal) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(self.config_read(format!("{} ({})", journal.display(), error.kind())));
            }
            Ok(_) => {}
        }
        let store = self.backup_store()?;
        claude_switch::recover(&store, &journal, self.id())
    }

    fn tool_is_running(&self) -> Result<bool> {
        match self.injected_tool_running {
            Some(Ok(running)) => return Ok(running),
            Some(Err(())) => {
                return Err(Error::Io(std::io::Error::other(
                    "cannot inspect the process table",
                )));
            }
            None => {}
        }
        if self.home.is_some() {
            return Ok(false);
        }
        process_named_is_running("claude")
    }
}

/// Mask a vendor identifier for display.
///
/// Keeps the last four characters and replaces the rest with a fixed `****`
/// prefix (e.g. `****ab12`). Returns `None` when the value is absent-as-empty
/// or too short to mask without leaving the original essentially intact.
///
/// The only identity-shaped field this adapter will pass in is
/// `organizationUuid` from `.credentials.json` [verified-local]. Callers must
/// never pass a token, a key, or a field whose shape is `[unknown]`.
fn mask_identity(raw: &str) -> Option<String> {
    const VISIBLE: usize = 4;
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= VISIBLE {
        return None;
    }
    let tail: String = chars[chars.len() - VISIBLE..].iter().collect();
    Some(format!("****{tail}"))
}

/// Convert epoch milliseconds to RFC 3339. Returns `None` on overflow or
/// if the instant cannot be formatted; the caller then leaves `expires_at`
/// unset rather than inventing a timestamp (NFR-8).
fn rfc3339_from_epoch_millis(millis: i64) -> Option<String> {
    let seconds = millis.div_euclid(1_000);
    let nanos = u32::try_from(millis.rem_euclid(1_000).saturating_mul(1_000_000)).ok()?;
    time::OffsetDateTime::from_unix_timestamp(seconds)
        .ok()?
        .replace_nanosecond(nanos)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

fn rfc3339_from_epoch_millis_u64(millis: u64) -> Option<String> {
    i64::try_from(millis)
        .ok()
        .and_then(rfc3339_from_epoch_millis)
}

/// Parse non-secret JSON output from `claude auth status`.
///
/// Requires `loggedIn: true` and an OAuth login (`storedClaudeAiLogin: true` or
/// `authMethod: "claude.ai"`). Never stores emails, tokens, or other secrets.
fn parse_cli_auth_status(bytes: &[u8]) -> Option<ClaudeCliAuthStatus> {
    if bytes.is_empty() || bytes.len() > MAX_CLAUDE_AUTH_STATUS_BYTES {
        return None;
    }
    let Value::Object(root) = serde_json::from_slice::<Value>(bytes).ok()? else {
        return None;
    };
    if root.get("loggedIn").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let is_oauth = root.get("storedClaudeAiLogin").and_then(Value::as_bool) == Some(true)
        || root.get("authMethod").and_then(Value::as_str) == Some("claude.ai");
    if !is_oauth {
        return None;
    }
    let masked_identity = root
        .get("storedLoginOrganizationUuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            root.get("orgId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        })
        .and_then(mask_identity);
    let expires_at = root
        .get("loginExpiresAt")
        .and_then(Value::as_str)
        .and_then(|raw| OffsetDateTime::parse(raw.trim(), &Rfc3339).ok())
        .and_then(|dt| u64::try_from(dt.unix_timestamp_nanos() / 1_000_000).ok());
    let plan_label = root
        .get("subscriptionType")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Some(ClaudeCliAuthStatus {
        masked_identity,
        expires_at,
        plan_label,
    })
}

fn identity_has_oauth_account(identity: &Map<String, Value>) -> bool {
    identity
        .get(ACCOUNT_KEY)
        .and_then(Value::as_object)
        .is_some()
}

fn validate_claude_api_key_bytes(bytes: &[u8], provider: &str) -> Result<()> {
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_API_KEY_BYTES
        && bytes.iter().all(|byte| byte.is_ascii_graphic());
    if valid {
        Ok(())
    } else {
        Err(claude_switch::config_write(
            provider,
            "the Anthropic API key is not a valid ASCII-graphic token",
        ))
    }
}

fn validate_claude_private_dir(path: &Path, label: &str, provider: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        claude_switch::config_write(
            provider,
            format!("{label} cannot be inspected ({})", error.kind()),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(claude_switch::config_write(
            provider,
            format!("{label} is not a non-symlink directory"),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(claude_switch::config_write(
                provider,
                format!("{label} is not owner-only"),
            ));
        }
    }
    Ok(())
}

fn ensure_claude_private_managed_home(data_dir: &Path, home: &Path, provider: &str) -> Result<()> {
    let accounts = data_dir.join("accounts");
    let provider_dir = accounts.join(provider);
    for (directory, label) in [
        (data_dir, "application data directory"),
        (accounts.as_path(), "managed accounts directory"),
        (provider_dir.as_path(), "Claude Code provider directory"),
        (home, "managed Claude Code home"),
    ] {
        match fs::symlink_metadata(directory) {
            Ok(_) => validate_claude_private_dir(directory, label, provider)?,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                fsx::create_dir_all_private(directory)?;
                validate_claude_private_dir(directory, label, provider)?;
            }
            Err(error) => {
                return Err(claude_switch::config_write(
                    provider,
                    format!("{label} cannot be inspected ({})", error.kind()),
                ));
            }
        }
    }
    Ok(())
}

fn validate_claude_existing_api_key_slot(home: &Path, provider: &str) -> Result<()> {
    let key_path = home.join(API_KEY_FILE);
    match fs::symlink_metadata(&key_path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(claude_switch::config_write(
                    provider,
                    "managed Claude Code API key is not a regular non-symlink file",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(claude_switch::config_write(
                        provider,
                        "managed Claude Code API key is not owner-only",
                    ));
                }
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(claude_switch::config_write(
            provider,
            format!(
                "managed Claude Code API key cannot be inspected ({})",
                error.kind()
            ),
        )),
    }
}

fn write_claude_private_api_key(
    data_dir: &Path,
    home: &Path,
    key: &[u8],
    provider: &str,
) -> Result<()> {
    validate_claude_api_key_bytes(key, provider)?;
    ensure_claude_private_managed_home(data_dir, home, provider)?;
    validate_claude_existing_api_key_slot(home, provider)?;
    fsx::write_atomic(&home.join(API_KEY_FILE), key)
}

fn read_claude_private_api_key(
    data_dir: &Path,
    home: &Path,
    provider: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    use std::io::Read;

    let accounts = data_dir.join("accounts");
    let provider_dir = accounts.join(provider);
    for (directory, label) in [
        (data_dir, "application data directory"),
        (accounts.as_path(), "managed accounts directory"),
        (provider_dir.as_path(), "Claude Code provider directory"),
        (home, "managed Claude Code home"),
    ] {
        match fs::symlink_metadata(directory) {
            Ok(_) => validate_claude_private_dir(directory, label, provider)
                .map_err(|err| claude_switch::config_read(provider, write_reason(err)))?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(claude_switch::config_read(
                    provider,
                    format!("{label} cannot be inspected ({})", error.kind()),
                ));
            }
        }
    }
    let path = home.join(API_KEY_FILE);
    let link_meta = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(claude_switch::config_read(
                provider,
                format!(
                    "managed Claude Code API key cannot be inspected ({})",
                    error.kind()
                ),
            ));
        }
    };
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return Err(claude_switch::config_read(
            provider,
            "managed Claude Code API key is not a regular non-symlink file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if link_meta.permissions().mode() & 0o077 != 0 {
            return Err(claude_switch::config_read(
                provider,
                "managed Claude Code API key is not owner-only",
            ));
        }
    }
    if usize::try_from(link_meta.len()).map_or(true, |len| len == 0 || len > MAX_API_KEY_BYTES) {
        return Err(claude_switch::config_read(
            provider,
            "managed Claude Code API key does not meet size bounds",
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
        claude_switch::config_read(
            provider,
            format!(
                "managed Claude Code API key cannot be opened ({})",
                error.kind()
            ),
        )
    })?;
    let fd_meta = file.metadata().map_err(|error| {
        claude_switch::config_read(
            provider,
            format!(
                "managed Claude Code API key cannot be verified ({})",
                error.kind()
            ),
        )
    })?;
    if !fd_meta.is_file() {
        return Err(claude_switch::config_read(
            provider,
            "managed Claude Code API key is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fd_meta.dev() != link_meta.dev() || fd_meta.ino() != link_meta.ino() {
            return Err(claude_switch::config_read(
                provider,
                "managed Claude Code API key changed while opening",
            ));
        }
        if fd_meta.permissions().mode() & 0o077 != 0 {
            return Err(claude_switch::config_read(
                provider,
                "managed Claude Code API key is not owner-only",
            ));
        }
    }
    #[cfg(windows)]
    {
        let file_identity = file
            .try_clone()
            .and_then(same_file::Handle::from_file)
            .map_err(|error| {
                claude_switch::config_read(
                    provider,
                    format!(
                        "managed Claude Code API key identity cannot be verified ({})",
                        error.kind()
                    ),
                )
            })?;
        let path_identity = same_file::Handle::from_path(&path).map_err(|error| {
            claude_switch::config_read(
                provider,
                format!(
                    "managed Claude Code API key identity cannot be rechecked ({})",
                    error.kind()
                ),
            )
        })?;
        if file_identity != path_identity {
            return Err(claude_switch::config_read(
                provider,
                "managed Claude Code API key changed while opening",
            ));
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_API_KEY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            claude_switch::config_read(
                provider,
                format!(
                    "managed Claude Code API key cannot be read ({})",
                    error.kind()
                ),
            )
        })?;
    validate_claude_api_key_bytes(&bytes, provider).map_err(|_| {
        claude_switch::config_read(
            provider,
            "managed Claude Code API key is not a valid ASCII-graphic token",
        )
    })?;
    Ok(Some(bytes))
}

#[cfg(not(target_os = "macos"))]
fn reap_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Build an `Account` from a parsed `.credentials.json` object.
///
/// Classification inspects structure only (NFR-1 / threat T2):
/// - `OAuth` when `claudeAiOauth` is an object [verified-local]
/// - otherwise `AuthKind::Unknown`
///
/// Token values, `subscriptionType`, `rateLimitTier`, and `oauthAccount`
/// internals are never copied onto the `Account`.
fn account_from_credentials(
    provider_id: &str,
    account_id: &str,
    label: &str,
    credentials: &Map<String, Value>,
    is_active: bool,
    is_stored: bool,
) -> Account {
    let oauth = credentials.get(OAUTH_KEY).and_then(Value::as_object);
    let auth_kind = if oauth.is_some() {
        AuthKind::OAuth
    } else {
        AuthKind::Unknown
    };
    let expires_at = oauth
        .and_then(|oauth| oauth.get("expiresAt"))
        .and_then(Value::as_i64)
        .and_then(rfc3339_from_epoch_millis);
    let masked_identity = credentials
        .get("organizationUuid")
        .and_then(Value::as_str)
        .and_then(mask_identity);

    Account {
        id: account_id.to_string(),
        provider_id: provider_id.to_string(),
        label: label.to_string(),
        masked_identity,
        auth_kind,
        is_active,
        is_selected_for_launch: false,
        is_stored,
        is_incomplete: false,
        expires_at,
        account_incarnation: None,
    }
}

fn incomplete_account(provider_id: &str, account_id: &str) -> Account {
    Account {
        id: account_id.to_string(),
        provider_id: provider_id.to_string(),
        label: account_id.to_string(),
        masked_identity: None,
        auth_kind: AuthKind::Unknown,
        is_active: false,
        is_selected_for_launch: false,
        is_stored: true,
        is_incomplete: true,
        expires_at: None,
        account_incarnation: None,
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RegisteredSlotBinding {
    incarnation: String,
    state: StoredAccountState,
    is_selected: bool,
    auth_kind: AuthKind,
    material: StoredAccountMaterial,
    label: String,
}

fn registered_binding_for(
    rows: &[StoredAccountMetadata],
    account_id: &str,
) -> Option<RegisteredSlotBinding> {
    rows.iter()
        .find(|row| row.id == account_id)
        .map(|row| RegisteredSlotBinding {
            incarnation: row.account_incarnation.clone(),
            state: row.state,
            is_selected: row.state == StoredAccountState::Complete && row.is_selected,
            auth_kind: row.auth_kind,
            material: row.material,
            label: row.label.clone(),
        })
}

/// Structural check for usable live Claude OAuth authentication material
/// without exposing or echoing secret bytes (FR-5 / NFR-1 / NFR-8).
fn has_usable_claude_oauth_credentials(bytes: &[u8]) -> bool {
    let Ok(Value::Object(root)) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let Some(Value::Object(oauth)) = root.get(OAUTH_KEY) else {
        return false;
    };
    let mut usable = false;
    for field in ["accessToken", "refreshToken"] {
        match oauth.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::String(raw)) if !raw.trim().is_empty() => usable = true,
            Some(_) => return false,
        }
    }
    usable
}

enum ManagedSlot {
    Complete {
        account_id: String,
        pair: claude_switch::StoredPair,
        legacy_token: String,
        registered: Option<RegisteredSlotBinding>,
    },
    CompleteApiKey {
        account_id: String,
        registered: RegisteredSlotBinding,
    },
    CompleteCliStatus {
        account_id: String,
        cli_status: ClaudeCliAuthStatus,
        legacy_token: String,
        registered: Option<RegisteredSlotBinding>,
    },
    Incomplete {
        account_id: String,
        legacy_token: String,
        registered: Option<RegisteredSlotBinding>,
    },
}

impl ManagedSlot {
    fn account_id(&self) -> &str {
        match self {
            Self::Complete { account_id, .. }
            | Self::CompleteApiKey { account_id, .. }
            | Self::CompleteCliStatus { account_id, .. }
            | Self::Incomplete { account_id, .. } => account_id,
        }
    }

    fn registered(&self) -> Option<&RegisteredSlotBinding> {
        match self {
            Self::Complete { registered, .. }
            | Self::CompleteCliStatus { registered, .. }
            | Self::Incomplete { registered, .. } => registered.as_ref(),
            Self::CompleteApiKey { registered, .. } => Some(registered),
        }
    }
}

enum LiveSlot {
    Absent,
    Present {
        credentials: Option<Map<String, Value>>,
        identity: Option<Map<String, Value>>,
        account: Account,
    },
    Damaged(Error),
}

fn write_reason(error: Error) -> String {
    match error {
        Error::ConfigWrite { reason, .. } | Error::ConfigRead { reason, .. } => reason,
        other => other.to_string(),
    }
}

fn leftover_managed_path(dir: &Path) -> PathBuf {
    let mut current = dir.to_path_buf();
    for _ in 0..32 {
        let Ok(mut entries) = fs::read_dir(&current) else {
            return current;
        };
        let Some(Ok(entry)) = entries.next() else {
            return current;
        };
        let child = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&child) else {
            return child;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return child;
        }
        current = child;
    }
    current
}

impl ClaudeCodeAdapter {
    fn read_optional_regular_bytes(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!("{} ({})", path.display(), error.kind())));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(self.config_read(format!("{} is not a regular file", path.display())));
        }
        fs::read(path)
            .map(Some)
            .map_err(|error| self.config_read(format!("{} ({})", path.display(), error.kind())))
    }

    fn observe_consistent_managed_slot(
        &self,
        dir: &Path,
        registry: &StoredAccountRegistry,
        account_id: &str,
    ) -> Result<Option<(super::ObservedLegacySlot, Option<RegisteredSlotBinding>)>> {
        self.observe_consistent_managed_slot_files(
            dir,
            registry,
            account_id,
            &[".credentials.json", ".claude.json"],
        )
    }

    fn observe_consistent_managed_slot_files(
        &self,
        dir: &Path,
        registry: &StoredAccountRegistry,
        account_id: &str,
        files: &[&str],
    ) -> Result<Option<(super::ObservedLegacySlot, Option<RegisteredSlotBinding>)>> {
        for _ in 0..2 {
            let reg_before = registered_binding_for(
                &registry.provider_accounts_snapshot(self.id())?,
                account_id,
            );
            let Some(observed) = observe_legacy_slot_once(dir, files) else {
                return Ok(None);
            };
            #[cfg(test)]
            if let Some(hook) = &self.legacy_slot_read_hook {
                (hook.0)(dir);
            }
            let Some(verified) = observe_legacy_slot_once(dir, files) else {
                return Ok(None);
            };
            let reg_after = registered_binding_for(
                &registry.provider_accounts_snapshot(self.id())?,
                account_id,
            );
            if observed.token == verified.token
                && observed.files == verified.files
                && reg_before == reg_after
            {
                return Ok(Some((observed, reg_before)));
            }
        }
        Ok(None)
    }

    fn live_slot(&self) -> LiveSlot {
        let Some(home) = self.resolved_home() else {
            return LiveSlot::Absent;
        };
        let paths = claude_switch::live_paths(&home);
        let cred_bytes = match fs::read(&paths.credentials) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let Some(cli_status) = self.probe_cli_auth_status(None) else {
                    return LiveSlot::Absent;
                };
                let (identity, id_bytes) = match fs::read(&paths.identity) {
                    Ok(bytes) => {
                        match claude_switch::parse_object_bytes(&bytes, &paths.identity, self.id())
                        {
                            Ok(object) => (Some(object), Some(bytes)),
                            Err(Error::ConfigRead { .. }) => (None, None),
                            Err(error) => return LiveSlot::Damaged(error),
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => (None, None),
                    Err(_) => (None, None),
                };
                let expires_at = cli_status
                    .expires_at
                    .and_then(rfc3339_from_epoch_millis_u64);
                let cli_marker = format!(
                    "cli:{}:{}",
                    cli_status.masked_identity.as_deref().unwrap_or(""),
                    expires_at.as_deref().unwrap_or("")
                );
                let account = Account {
                    id: ON_DISK_ACCOUNT_ID.to_string(),
                    provider_id: self.id().to_string(),
                    label: "Claude Code".to_string(),
                    masked_identity: cli_status.masked_identity,
                    auth_kind: AuthKind::OAuth,
                    is_active: true,
                    is_selected_for_launch: false,
                    is_stored: false,
                    is_incomplete: false,
                    expires_at,
                    account_incarnation: Some(ambient_identity_token(
                        self.id(),
                        &[cli_marker.as_bytes(), id_bytes.as_deref().unwrap_or(&[])],
                    )),
                };
                return LiveSlot::Present {
                    credentials: None,
                    identity,
                    account,
                };
            }
            Err(error) => {
                return LiveSlot::Damaged(self.config_read(format!(
                    "{} ({})",
                    paths.credentials.display(),
                    error.kind()
                )));
            }
        };
        let credentials =
            match claude_switch::parse_object_bytes(&cred_bytes, &paths.credentials, self.id()) {
                Ok(object) => object,
                Err(error) => return LiveSlot::Damaged(error),
            };
        if let Some(oauth) = credentials.get(OAUTH_KEY) {
            if !oauth.is_object() {
                return LiveSlot::Damaged(self.config_read(format!(
                    "{} {OAUTH_KEY} is not an object",
                    paths.credentials.display()
                )));
            }
        }
        let (identity, id_bytes) = match fs::read(&paths.identity) {
            Ok(bytes) => {
                match claude_switch::parse_object_bytes(&bytes, &paths.identity, self.id()) {
                    Ok(object) => (Some(object), Some(bytes)),
                    Err(Error::ConfigRead { .. }) => (None, None),
                    Err(error) => return LiveSlot::Damaged(error),
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => (None, None),
            Err(_) => (None, None),
        };
        let mut account = account_from_credentials(
            self.id(),
            ON_DISK_ACCOUNT_ID,
            "Claude Code",
            &credentials,
            true,
            false,
        );
        account.account_incarnation = Some(ambient_identity_token(
            self.id(),
            &[&cred_bytes, id_bytes.as_deref().unwrap_or(&[])],
        ));
        LiveSlot::Present {
            credentials: Some(credentials),
            identity,
            account,
        }
    }

    /// Enumerate live and stored accounts. A damaged live document is
    /// reported alongside the stored copies rather than hiding them.
    pub fn list_accounts_detailed(&self) -> Result<(Vec<Account>, Option<Error>)> {
        self.recover_crashed_switch()?;
        let (live_credentials, live_identity, live_account, live_error) = match self.live_slot() {
            LiveSlot::Absent => (None, None, None, None),
            LiveSlot::Present {
                credentials,
                identity,
                account,
            } => (credentials, identity, Some(account), None),
            LiveSlot::Damaged(error) => (None, None, None, Some(error)),
        };
        let mut managed = self.managed_slots(live_credentials.as_ref(), live_identity.as_ref())?;
        let managed_has_active = managed.iter().any(|account| account.is_active);

        let mut accounts = Vec::new();
        if let Some(account) = live_account {
            if !managed_has_active {
                accounts.push(account);
            }
        }
        accounts.append(&mut managed);
        Ok((accounts, live_error))
    }

    fn managed_slots(
        &self,
        live_credentials: Option<&Map<String, Value>>,
        live_identity: Option<&Map<String, Value>>,
    ) -> Result<Vec<Account>> {
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(Vec::new());
        };
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data_dir));
        // Propagate registry read failures so a damaged or unmigrated registry
        // never silently falls back to unregistered legacy tokens.
        let _initial_rows = registry.provider_accounts_snapshot(self.id())?;

        for attempt in 0..2 {
            let root = data_dir.join("accounts").join(self.id());
            let mut slots = Vec::new();
            let mut seen_disk_ids = std::collections::HashSet::new();
            match fs::read_dir(&root) {
                Ok(entries) => {
                    for entry in entries {
                        let entry = entry.map_err(|error| {
                            self.config_read(format!("{} ({})", root.display(), error.kind()))
                        })?;
                        let name = entry.file_name();
                        let Some(account_id) = name.to_str() else {
                            continue;
                        };
                        if !account_id_is_safe(account_id) {
                            continue;
                        }
                        let file_type = entry.file_type().map_err(|error| {
                            self.config_read(format!("{} ({})", root.display(), error.kind()))
                        })?;
                        if !file_type.is_dir() {
                            if let Some(binding) = registered_binding_for(
                                &registry.provider_accounts_snapshot(self.id())?,
                                account_id,
                            ) {
                                seen_disk_ids.insert(account_id.to_string());
                                slots.push(ManagedSlot::Incomplete {
                                    account_id: account_id.to_string(),
                                    legacy_token: String::new(),
                                    registered: Some(binding),
                                });
                            }
                            continue;
                        }
                        seen_disk_ids.insert(account_id.to_string());
                        let dir = managed_account_dir(&data_dir, self.id(), account_id);
                        if let Some(binding) = registered_binding_for(
                            &registry.provider_accounts_snapshot(self.id())?,
                            account_id,
                        ) {
                            if binding.auth_kind == AuthKind::ApiKey
                                && binding.material == StoredAccountMaterial::VendorHome
                            {
                                if binding.state == StoredAccountState::Complete
                                    && matches!(
                                        read_claude_private_api_key(&data_dir, &dir, self.id()),
                                        Ok(Some(_))
                                    )
                                {
                                    slots.push(ManagedSlot::CompleteApiKey {
                                        account_id: account_id.to_string(),
                                        registered: binding,
                                    });
                                } else {
                                    slots.push(ManagedSlot::Incomplete {
                                        account_id: account_id.to_string(),
                                        legacy_token: String::new(),
                                        registered: Some(binding),
                                    });
                                }
                                continue;
                            }
                        }
                        let Some((observed, registered)) =
                            self.observe_consistent_managed_slot(&dir, &registry, account_id)?
                        else {
                            if let Some(binding) = registered_binding_for(
                                &registry.provider_accounts_snapshot(self.id())?,
                                account_id,
                            ) {
                                slots.push(ManagedSlot::Incomplete {
                                    account_id: account_id.to_string(),
                                    legacy_token: String::new(),
                                    registered: Some(binding),
                                });
                            }
                            continue;
                        };
                        if let Some(binding) = &registered {
                            if binding.state != StoredAccountState::Complete {
                                slots.push(ManagedSlot::Incomplete {
                                    account_id: account_id.to_string(),
                                    legacy_token: observed.token,
                                    registered,
                                });
                                continue;
                            }
                        }
                        let cred_bytes = observed.files.first().and_then(|bytes| bytes.as_deref());
                        let id_bytes = observed.files.get(1).and_then(|bytes| bytes.as_deref());
                        match (cred_bytes, id_bytes) {
                            (Some(cred), Some(id)) => {
                                match claude_switch::parse_stored_pair_bytes(
                                    cred,
                                    id,
                                    &dir,
                                    self.id(),
                                ) {
                                    Ok(pair) => slots.push(ManagedSlot::Complete {
                                        account_id: account_id.to_string(),
                                        pair,
                                        legacy_token: observed.token,
                                        registered,
                                    }),
                                    Err(_) => slots.push(ManagedSlot::Incomplete {
                                        account_id: account_id.to_string(),
                                        legacy_token: observed.token,
                                        registered,
                                    }),
                                }
                            }
                            (None, Some(id)) => {
                                let identity_path = claude_switch::stored_paths(&dir).identity;
                                if let Some((relay_observed, relay_registered)) = self
                                    .observe_consistent_managed_slot_files(
                                        &dir,
                                        &registry,
                                        account_id,
                                        &[claude_oauth::RELAY_OAUTH_FILE, ".claude.json"],
                                    )?
                                {
                                    if let (Some(relay_cred), Some(relay_id)) = (
                                        relay_observed.files.first().and_then(|b| b.as_deref()),
                                        relay_observed.files.get(1).and_then(|b| b.as_deref()),
                                    ) {
                                        let relay_path = dir.join(claude_oauth::RELAY_OAUTH_FILE);
                                        if let (Ok(cred_obj), Ok(id_obj)) = (
                                            claude_switch::parse_object_bytes(
                                                relay_cred,
                                                &relay_path,
                                                self.id(),
                                            ),
                                            claude_switch::parse_object_bytes(
                                                relay_id,
                                                &identity_path,
                                                self.id(),
                                            ),
                                        ) {
                                            if let Ok(pair) =
                                                claude_switch::stored_pair_from_objects(
                                                    &cred_obj,
                                                    &id_obj,
                                                    &relay_path,
                                                    &identity_path,
                                                    self.id(),
                                                )
                                            {
                                                slots.push(ManagedSlot::Complete {
                                                    account_id: account_id.to_string(),
                                                    pair,
                                                    legacy_token: relay_observed.token,
                                                    registered: relay_registered,
                                                });
                                                continue;
                                            }
                                        }
                                    }
                                }
                                if claude_switch::parse_object_bytes(id, &identity_path, self.id())
                                    .is_ok()
                                {
                                    if let Some(cli_status) = self.probe_cli_auth_status(Some(&dir))
                                    {
                                        slots.push(ManagedSlot::CompleteCliStatus {
                                            account_id: account_id.to_string(),
                                            cli_status,
                                            legacy_token: observed.token,
                                            registered,
                                        });
                                        continue;
                                    }
                                }
                                slots.push(ManagedSlot::Incomplete {
                                    account_id: account_id.to_string(),
                                    legacy_token: observed.token,
                                    registered,
                                });
                            }
                            _ => slots.push(ManagedSlot::Incomplete {
                                account_id: account_id.to_string(),
                                legacy_token: observed.token,
                                registered,
                            }),
                        }
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(self.config_read(format!("{} ({})", root.display(), error.kind())));
                }
            }
            slots.sort_by(|left, right| left.account_id().cmp(right.account_id()));

            // Reconcile EVERY observed row against one single final provider
            // snapshot so concurrent selection switches between slot reads can
            // never surface two launch-selected accounts or stale bindings.
            let final_rows = registry.provider_accounts_snapshot(self.id())?;
            let any_changed = slots.iter().any(|slot| {
                let final_binding = registered_binding_for(&final_rows, slot.account_id());
                slot.registered() != final_binding.as_ref()
            });
            if any_changed && attempt == 0 {
                continue;
            }

            let mut claimed_active = false;
            let mut accounts = Vec::with_capacity(slots.len());
            for slot in slots {
                let final_binding = registered_binding_for(&final_rows, slot.account_id());
                if slot.registered() != final_binding.as_ref() {
                    continue;
                }
                match slot {
                    ManagedSlot::Incomplete {
                        account_id,
                        legacy_token,
                        registered,
                    } => {
                        let mut account = incomplete_account(self.id(), &account_id);
                        if let Some(binding) = registered {
                            account.label = binding.label;
                            account.auth_kind = binding.auth_kind;
                            account.account_incarnation = Some(binding.incarnation);
                        } else {
                            account.account_incarnation = Some(legacy_token);
                        }
                        accounts.push(account);
                    }
                    ManagedSlot::CompleteApiKey {
                        account_id,
                        registered,
                    } => {
                        accounts.push(Account {
                            id: account_id,
                            provider_id: self.id().to_string(),
                            label: registered.label,
                            masked_identity: None,
                            auth_kind: AuthKind::ApiKey,
                            is_active: false,
                            is_selected_for_launch: registered.is_selected,
                            is_stored: true,
                            is_incomplete: false,
                            expires_at: None,
                            account_incarnation: Some(registered.incarnation),
                        });
                    }
                    ManagedSlot::CompleteCliStatus {
                        account_id,
                        cli_status,
                        legacy_token,
                        registered,
                    } => {
                        let mut account = Account {
                            id: account_id.clone(),
                            provider_id: self.id().to_string(),
                            label: account_id,
                            masked_identity: cli_status.masked_identity,
                            auth_kind: AuthKind::OAuth,
                            is_active: false,
                            is_selected_for_launch: false,
                            is_stored: true,
                            is_incomplete: false,
                            expires_at: cli_status
                                .expires_at
                                .and_then(rfc3339_from_epoch_millis_u64),
                            account_incarnation: None,
                        };
                        if let Some(binding) = registered {
                            account.label = binding.label;
                            account.is_selected_for_launch = binding.is_selected;
                            account.account_incarnation = Some(binding.incarnation);
                        } else {
                            account.account_incarnation = Some(legacy_token);
                        }
                        accounts.push(account);
                    }
                    ManagedSlot::Complete {
                        account_id,
                        pair,
                        legacy_token,
                        registered,
                    } => {
                        let is_active = live_credentials.is_some_and(|credentials| {
                            claude_switch::live_matches_stored(credentials, live_identity, &pair)
                        }) && !claimed_active;
                        if is_active {
                            claimed_active = true;
                        }
                        let mut account = account_from_credentials(
                            self.id(),
                            &account_id,
                            &account_id,
                            &pair.credentials,
                            is_active,
                            true,
                        );
                        if let Some(binding) = registered {
                            account.is_selected_for_launch = binding.is_selected;
                            account.account_incarnation = Some(binding.incarnation);
                        } else {
                            account.account_incarnation = Some(legacy_token);
                        }
                        accounts.push(account);
                    }
                }
            }

            // Surface metadata-only registry rows (including interrupted `Deleting`
            // tombstones whose backing directories were already removed) so the UI
            // retains their registered incarnations for idempotent recovery.
            for row in final_rows {
                if seen_disk_ids.contains(&row.id) {
                    continue;
                }
                let dir = managed_account_dir(&data_dir, self.id(), &row.id);
                let dir_absent = matches!(
                    fs::symlink_metadata(&dir),
                    Err(error) if error.kind() == ErrorKind::NotFound
                );
                if row.material == StoredAccountMaterial::CredentialStore
                    && row.state == StoredAccountState::Complete
                {
                    accounts.push(Account {
                        id: row.id,
                        provider_id: self.id().to_string(),
                        label: row.label,
                        masked_identity: None,
                        auth_kind: row.auth_kind,
                        is_active: false,
                        is_selected_for_launch: row.is_selected,
                        is_stored: true,
                        is_incomplete: false,
                        expires_at: None,
                        account_incarnation: Some(row.account_incarnation),
                    });
                } else if dir_absent || row.material == StoredAccountMaterial::CredentialStore {
                    let mut account = incomplete_account(self.id(), &row.id);
                    account.label = row.label;
                    account.auth_kind = row.auth_kind;
                    account.account_incarnation = Some(row.account_incarnation);
                    accounts.push(account);
                }
            }
            accounts.sort_by(|left, right| left.id.cmp(&right.id));
            return Ok(accounts);
        }
        Ok(Vec::new())
    }

    fn prepare_managed_dir(&self, dir: &Path) -> Result<()> {
        match fs::symlink_metadata(dir) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(self.config_write(format!(
                        "{} already exists; refusing to overwrite a managed account directory",
                        dir.display()
                    )));
                }
                if self.slot_holds_identity(dir) {
                    return Err(self.config_write(format!(
                        "{} already exists; refusing to overwrite a managed account directory",
                        dir.display()
                    )));
                }
                return Ok(());
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(self.config_write(format!("{} ({})", dir.display(), error.kind())));
            }
        }
        if let Some(parent) = dir.parent() {
            fsx::create_dir_all_private(parent).map_err(|error| {
                self.config_write(format!("could not create {}: {error}", parent.display()))
            })?;
        }
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        builder.create(dir).map_err(|error| {
            if error.kind() == ErrorKind::AlreadyExists {
                self.config_write(format!(
                    "{} already exists; refusing to overwrite a managed account directory",
                    dir.display()
                ))
            } else {
                self.config_write(format!("could not create {}: {error}", dir.display()))
            }
        })
    }

    fn prepare_managed_dir_for_reauth(&self, dir: &Path) -> Result<()> {
        match fs::symlink_metadata(dir) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(self.config_write(format!(
                        "{} is not a regular managed account directory",
                        dir.display()
                    )));
                }
                return Ok(());
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(self.config_write(format!("{} ({})", dir.display(), error.kind())));
            }
        }
        if let Some(parent) = dir.parent() {
            fsx::create_dir_all_private(parent).map_err(|error| {
                self.config_write(format!("could not create {}: {error}", parent.display()))
            })?;
        }
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        builder.create(dir).map_err(|error| {
            self.config_write(format!("could not create {}: {error}", dir.display()))
        })
    }

    fn slot_holds_identity(&self, dir: &Path) -> bool {
        let paths = claude_switch::stored_paths(dir);
        let relay = dir.join(claude_oauth::RELAY_OAUTH_FILE);
        for path in [paths.credentials, relay, paths.identity] {
            match fs::symlink_metadata(path) {
                Ok(_) => return true,
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(_) => return true,
            }
        }
        false
    }

    fn run_vendor_login(&self, managed_dir: &Path) -> Result<()> {
        let code = match self.login_runner {
            Some(runner) => runner(managed_dir).map_err(|error| {
                self.config_write(format!(
                    "could not start `claude auth login` with CLAUDE_CONFIG_DIR at {} ({})",
                    managed_dir.display(),
                    error.kind()
                ))
            })?,
            None if self.home.is_some() => {
                return Err(self.config_write(
                    "refusing to spawn `claude auth login` against an injected home",
                ));
            }
            None => self.spawn_claude_login(managed_dir)?,
        };
        if code != 0 {
            return Err(self.config_write(format!(
                "`claude auth login` exited with status {code}; CLAUDE_CONFIG_DIR is {}",
                managed_dir.display()
            )));
        }
        Ok(())
    }

    fn spawn_claude_login(&self, managed_dir: &Path) -> Result<i32> {
        let status = Command::new("claude")
            .args(["auth", "login"])
            .env("CLAUDE_CONFIG_DIR", managed_dir)
            .env("CLAUDE_SECURESTORAGE_CONFIG_DIR", managed_dir)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|error| {
                self.config_write(format!(
                    "could not start `claude auth login` with CLAUDE_CONFIG_DIR at {} ({})",
                    managed_dir.display(),
                    error.kind()
                ))
            })?;
        match status.code() {
            Some(code) => Ok(code),
            None => Err(self.config_write(format!(
                "`claude auth login` was terminated by a signal; CLAUDE_CONFIG_DIR is {}",
                managed_dir.display()
            ))),
        }
    }

    fn require_managed_identity(&self, dir: &Path) -> Result<()> {
        let dir_meta = match fs::symlink_metadata(dir) {
            Ok(metadata) => metadata,
            Err(error) => {
                return Err(self.config_write(format!("{} ({})", dir.display(), error.kind())));
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(self.config_write(format!("{} is not a regular directory", dir.display())));
        }
        let paths = claude_switch::stored_paths(dir);
        let identity_meta = match fs::symlink_metadata(&paths.identity) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(self.config_write(format!(
                    "`claude auth login` finished but {} was not created",
                    paths.identity.display()
                )));
            }
            Err(error) => {
                return Err(self.config_write(format!(
                    "{} ({})",
                    paths.identity.display(),
                    error.kind()
                )));
            }
        };
        if identity_meta.file_type().is_symlink() || !identity_meta.is_file() {
            return Err(self.config_write(format!(
                "{} is not a regular file",
                paths.identity.display()
            )));
        }
        claude_switch::read_optional_regular_object(&paths.identity, self.id())?.ok_or_else(
            || {
                self.config_write(format!(
                    "`claude auth login` finished but {} was not created",
                    paths.identity.display()
                ))
            },
        )?;
        match fs::symlink_metadata(&paths.credentials) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(self.config_write(format!(
                        "{} is not a regular file",
                        paths.credentials.display()
                    )));
                }
                self.load_stored_pair(dir)?.ok_or_else(|| {
                    self.config_write(format!(
                        "`claude auth login` finished but {} was not a complete stored pair",
                        dir.display()
                    ))
                })?;
                Ok(())
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let relay_path = dir.join(claude_oauth::RELAY_OAUTH_FILE);
                match fs::symlink_metadata(&relay_path) {
                    Ok(metadata) => {
                        if metadata.file_type().is_symlink() || !metadata.is_file() {
                            return Err(self.config_write(format!(
                                "{} is not a regular file",
                                relay_path.display()
                            )));
                        }
                        self.load_stored_pair(dir)?.ok_or_else(|| {
                            self.config_write(format!(
                                "Claude Code OAuth finished but {} was not a complete stored pair",
                                dir.display()
                            ))
                        })?;
                        Ok(())
                    }
                    Err(relay_err) if relay_err.kind() == ErrorKind::NotFound => {
                        if self.probe_cli_auth_status(Some(dir)).is_some() {
                            return Ok(());
                        }
                        Err(self.config_write(format!(
                            "`claude auth login` finished but {} was not created",
                            paths.credentials.display()
                        )))
                    }
                    Err(relay_err) => Err(self.config_write(format!(
                        "{} ({})",
                        relay_path.display(),
                        relay_err.kind()
                    ))),
                }
            }
            Err(error) => Err(self.config_write(format!(
                "{} ({})",
                paths.credentials.display(),
                error.kind()
            ))),
        }
    }

    fn cleanup_failed_add(&self, dir: &Path, error: Error) -> Error {
        let original = match error {
            Error::ConfigWrite { reason, .. } => reason,
            other => other.to_string(),
        };
        match fs::remove_dir_all(dir) {
            Ok(()) if fs::symlink_metadata(dir).is_err() => self.config_write(original),
            Ok(()) => self.config_write(format!(
                "{original}; could not fully remove {}; credential material may remain at {}",
                dir.display(),
                leftover_managed_path(dir).display()
            )),
            Err(cleanup_error) => self.config_write(format!(
                "{original}; could not fully remove {} ({}); credential material may remain at {}",
                dir.display(),
                cleanup_error.kind(),
                leftover_managed_path(dir).display()
            )),
        }
    }
    fn plan_label_from_identity_file(&self, identity_path: &Path) -> Result<Option<String>> {
        let Some(identity) = self.read_optional_object(identity_path)? else {
            return Ok(None);
        };
        self.plan_label_from_identity_object(&identity, identity_path)
    }

    fn plan_label_from_identity_object(
        &self,
        identity: &Map<String, Value>,
        identity_path: &Path,
    ) -> Result<Option<String>> {
        let Some(oauth_account) = identity.get("oauthAccount") else {
            return Ok(None);
        };
        if oauth_account.is_null() {
            return Ok(None);
        }
        let Some(oauth_account) = oauth_account.as_object() else {
            return Err(self.config_read(format!(
                "{} oauthAccount is not an object",
                identity_path.display()
            )));
        };
        let plan_label = match oauth_account.get("billingType") {
            None | Some(Value::Null) => None,
            Some(Value::String(label)) if !label.trim().is_empty() => {
                Some(label.trim().to_string())
            }
            Some(Value::String(_)) => {
                return Err(self.config_read(format!(
                    "{} oauthAccount.billingType is empty",
                    identity_path.display()
                )));
            }
            Some(_) => {
                return Err(self.config_read(format!(
                    "{} oauthAccount.billingType is not a string",
                    identity_path.display()
                )));
            }
        };
        Ok(plan_label)
    }

    fn ambient_live_snapshot(
        &self,
        paths: &claude_switch::LivePaths,
    ) -> Result<Option<ClaudeAmbientLiveSnapshot>> {
        use sha2::{Digest, Sha256};

        let Some(cred_bytes) = self.read_optional_regular_bytes(&paths.credentials)? else {
            return Ok(None);
        };
        if !has_usable_claude_oauth_credentials(&cred_bytes) {
            return Ok(None);
        }
        let id_bytes = self.read_optional_regular_bytes(&paths.identity)?;
        let mut hasher = Sha256::new();
        hasher.update(b"cam-claude-ambient-plan-v1\0");
        hasher.update((cred_bytes.len() as u64).to_le_bytes());
        hasher.update(Sha256::digest(&cred_bytes));
        match &id_bytes {
            Some(bytes) => {
                hasher.update(b"\0id:present:");
                hasher.update((bytes.len() as u64).to_le_bytes());
                hasher.update(Sha256::digest(bytes));
            }
            None => hasher.update(b"\0id:absent"),
        }
        Ok(Some((hasher.finalize().into(), id_bytes)))
    }

    fn active_ambient_account(&self) -> Result<Option<(String, Option<String>)>> {
        let (accounts, live_error) = self.list_accounts_detailed()?;
        if let Some(error) = live_error {
            return Err(error);
        }
        Ok(accounts
            .into_iter()
            .find(|account| account.is_active)
            .map(|account| (account.id, account.account_incarnation)))
    }

    /// Collect the live Claude `billingType` plan label together with its
    /// atomically verified active owner `(account_id, account_incarnation)`.
    ///
    /// Revalidates live credentials, identity bytes, and active ownership
    /// before and after extraction, discarding the plan if ownership cannot be
    /// established or changes mid-collection.
    pub fn ambient_plan_with_owner(&self) -> Result<AmbientPlanWithOwner> {
        self.recover_crashed_switch()?;
        let Some(home) = self.resolved_home() else {
            return Ok((None, None));
        };
        let paths = claude_switch::live_paths(&home);
        let Some((before_fp, id_bytes)) = self.ambient_live_snapshot(&paths)? else {
            return Ok((None, None));
        };
        let Some((before_id, before_inc)) = self.active_ambient_account()? else {
            return Ok((None, None));
        };
        if before_inc.is_none() {
            return Ok((None, None));
        }
        let plan = match id_bytes {
            Some(bytes) => {
                let identity =
                    claude_switch::parse_object_bytes(&bytes, &paths.identity, self.id())?;
                self.plan_label_from_identity_object(&identity, &paths.identity)?
            }
            None => None,
        };
        #[cfg(test)]
        if let Some(hook) = &self.ambient_plan_read_hook {
            (hook.0)(&home);
        }
        let Some((after_fp, _)) = self.ambient_live_snapshot(&paths)? else {
            return Ok((None, None));
        };
        let Some((after_id, after_inc)) = self.active_ambient_account()? else {
            return Ok((None, None));
        };
        if before_fp != after_fp || before_id != after_id || before_inc != after_inc {
            return Ok((None, None));
        }
        match plan {
            Some(label) => Ok((Some(label), Some((before_id, before_inc)))),
            None => Ok((None, None)),
        }
    }
}

impl ClaudeCodeAdapter {
    /// Probe live usage for one Claude config directory. Every failure
    /// (disabled probe, missing/expired credentials, transport, HTTP, parse)
    /// fails closed to `None`; nothing is fabricated.
    fn live_usage(
        &self,
        config_dir: &Path,
        account_id: &str,
        incarnation: Option<&str>,
        deadline: Option<Instant>,
    ) -> Option<ClaudeLiveUsage> {
        // An injected home is a hermetic test root: never reach the network
        // unless the test also injected a stub runner.
        if self.home.is_some() && self.quota_runner.is_none() {
            return None;
        }
        let remaining = match deadline {
            Some(deadline) => {
                let left = deadline.checked_duration_since(Instant::now())?;
                if left.is_zero() {
                    return None;
                }
                Some(left)
            }
            None => None,
        };
        let now = OffsetDateTime::now_utc();
        let token = match read_claude_oauth_access_token(config_dir, now) {
            Some(token) => Some(token),
            None if self.home.is_none()
                && self.quota_runner.is_none()
                && account_id != ON_DISK_ACCOUNT_ID =>
            {
                let refresh_timeout = match remaining {
                    Some(left) => left.min(claude_oauth::REFRESH_TIMEOUT),
                    None => claude_oauth::REFRESH_TIMEOUT,
                };
                claude_oauth::try_refresh_expired_relay_oauth_blocking(
                    config_dir,
                    None,
                    refresh_timeout,
                )
                .ok()
                .flatten()
            }
            None => None,
        };
        let Some(token) = token else {
            // On macOS, never spawn `claude` as a Keychain-backed usage
            // fallback: reading the "Claude Code-credentials" keychain entry
            // pops a macOS Keychain authorization dialog.
            #[cfg(target_os = "macos")]
            {
                return None;
            }
            #[cfg(not(target_os = "macos"))]
            {
                // Fallback for Keychain-backed Claude Code accounts where
                // `.credentials.json` is absent: query `claude` via the
                // zero-token `get_usage` stream-json control request. Never
                // spawn real `claude` in hermetic or stubbed-runner contexts.
                if self.home.is_some() || self.quota_runner.is_some() {
                    return None;
                }
                let control_timeout = match remaining {
                    Some(left) => left.min(CLAUDE_CONTROL_USAGE_TIMEOUT),
                    None => CLAUDE_CONTROL_USAGE_TIMEOUT,
                };
                let (mut snapshots, extra_usage_enabled, subscription_plan) =
                    run_claude_control_usage_command(config_dir, account_id, now, control_timeout)?;
                for snapshot in &mut snapshots {
                    snapshot.account_incarnation = incarnation.map(str::to_owned);
                }
                return Some((snapshots, extra_usage_enabled, subscription_plan));
            }
        };
        let timeout = match remaining {
            Some(left) => left.min(CLAUDE_USAGE_TIMEOUT),
            None => CLAUDE_USAGE_TIMEOUT,
        };
        let body = match self.quota_runner {
            Some(runner) => {
                drop(token);
                runner(config_dir).ok()?
            }
            None => fetch_claude_oauth_usage(token, timeout)?,
        };
        let (mut snapshots, extra_usage_enabled) =
            parse_claude_oauth_usage_snapshots(account_id, &body, now).ok()?;
        for snapshot in &mut snapshots {
            snapshot.account_incarnation = incarnation.map(str::to_owned);
        }
        Some((snapshots, extra_usage_enabled, None))
    }

    /// Live usage for a complete managed OAuth account, read only from that
    /// account's own managed home (never the ambient `~/.claude`).
    fn managed_live_usage(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<Option<ClaudeLiveUsage>> {
        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
            || account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Ok(None);
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(None);
        };
        let dir = managed_account_dir(&data_dir, self.id(), &account.id);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(self.config_read(format!(
                    "{} is not a managed account directory",
                    dir.display()
                )));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!("{} ({})", dir.display(), error.kind())));
            }
        }
        Ok(self.live_usage(
            &dir,
            &account.id,
            Some(account.account_incarnation.as_str()),
            deadline,
        ))
    }
}

impl ProviderAdapter for ClaudeCodeAdapter {
    fn id(&self) -> &'static str {
        "claude-code"
    }

    fn activation_mechanism(&self) -> ActivationMechanism {
        ActivationMechanism::LaunchEnvironment
    }

    fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
        {
            return Err(
                self.config_read("selected Claude Code account is not a complete managed account")
            );
        }
        let cwd = std::env::current_dir()
            .map_err(|_| self.config_read("launch working directory is unavailable"))?;
        match (account.auth_kind, account.material) {
            (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
                let data_dir = self.resolved_data_dir().ok_or_else(|| {
                    self.config_read("managed Claude Code data directory is unavailable")
                })?;
                if !data_dir.is_absolute() {
                    return Err(
                        self.config_read("managed Claude Code data directory must be absolute")
                    );
                }
                let dir = managed_account_dir(&data_dir, self.id(), &account.id);
                let has_material = if self.load_stored_pair(&dir)?.is_some() {
                    true
                } else {
                    let identity_path = claude_switch::stored_paths(&dir).identity;
                    claude_switch::read_optional_regular_object(&identity_path, self.id())?
                        .is_some()
                        && self.probe_cli_auth_status(Some(&dir)).is_some()
                };
                if !has_material {
                    return Err(Error::UnknownAccount(account.id.clone()));
                }
                Ok(LaunchSpec::new("claude")
                    .current_dir(cwd)
                    .credential_environment_inputs([
                        "ANTHROPIC_API_KEY",
                        "ANTHROPIC_AUTH_TOKEN",
                        "CLAUDE_CODE_OAUTH_TOKEN",
                    ])
                    .set_plain_env("CLAUDE_CONFIG_DIR", dir.as_os_str())
                    .set_plain_env("CLAUDE_SECURESTORAGE_CONFIG_DIR", dir.as_os_str())
                    .remove_env("ANTHROPIC_API_KEY")
                    .remove_env("ANTHROPIC_AUTH_TOKEN")
                    .remove_env("CLAUDE_CODE_OAUTH_TOKEN"))
            }
            (AuthKind::ApiKey, StoredAccountMaterial::VendorHome) => {
                let data_dir = self.resolved_data_dir().ok_or_else(|| {
                    self.config_read("managed Claude Code data directory is unavailable")
                })?;
                if !data_dir.is_absolute() {
                    return Err(
                        self.config_read("managed Claude Code data directory must be absolute")
                    );
                }
                let dir = managed_account_dir(&data_dir, self.id(), &account.id);
                if read_claude_private_api_key(&data_dir, &dir, self.id())?.is_none() {
                    return Err(self.config_write("managed Claude Code API key is missing"));
                }
                Ok(LaunchSpec::new("claude")
                    .current_dir(cwd)
                    .credential_environment_inputs([
                        API_KEY_ENV,
                        "ANTHROPIC_AUTH_TOKEN",
                        "CLAUDE_CODE_OAUTH_TOKEN",
                    ])
                    .set_private_file_secret_env(API_KEY_ENV, dir.join(API_KEY_FILE))
                    .remove_env("ANTHROPIC_AUTH_TOKEN")
                    .remove_env("CLAUDE_CODE_OAUTH_TOKEN"))
            }
            (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
                Ok(LaunchSpec::new("claude")
                    .current_dir(cwd)
                    .credential_environment_inputs([
                        API_KEY_ENV,
                        "ANTHROPIC_AUTH_TOKEN",
                        "CLAUDE_CODE_OAUTH_TOKEN",
                    ])
                    .set_secret_env(API_KEY_ENV)
                    .remove_env("ANTHROPIC_AUTH_TOKEN")
                    .remove_env("CLAUDE_CODE_OAUTH_TOKEN"))
            }
            _ => Err(self.config_read(
                "selected Claude Code account has an unsupported auth/material combination",
            )),
        }
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "Claude Code".to_string(),
            vendor: "Anthropic".to_string(),
            auth_kinds: vec![AuthKind::OAuth, AuthKind::ApiKey],
            // Switching copies vendor-issued objects into the live home.
            // That does not prove the copied credential works against the
            // vendor, so `Supported` would overstate this adapter (NFR-8).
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
        let Some(home) = self.resolved_home() else {
            return Vec::new();
        };
        let claude_dir = home.join(".claude");
        vec![
            home.join(".claude.json"),
            claude_dir.join(".credentials.json"),
            claude_dir.join("settings.json"),
        ]
    }

    fn detect(&self) -> InstallState {
        let has_config = self
            .resolved_home()
            .map(|home| home.join(".claude").is_dir())
            .unwrap_or(false);
        if binary_on_path("claude") || has_config {
            InstallState::Installed
        } else {
            InstallState::NotInstalled
        }
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        self.list_accounts_detailed()
            .map(|(accounts, _live_error)| accounts)
    }

    fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
        // `rateLimitTier` is a tier and cached utilization is not a dependable
        // signal (`docs/research/claude-code.md` section 6); only the verified
        // live `/api/oauth/usage` observation of the ambient login is reported.
        let Some(home) = self.resolved_home() else {
            return Ok(Vec::new());
        };
        Ok(self
            .live_usage(&home.join(".claude"), ON_DISK_ACCOUNT_ID, None, None)
            .map(|(snapshots, _, _)| snapshots)
            .unwrap_or_default())
    }

    fn quota_for_account(&self, account: &StoredAccountMetadata) -> Result<Vec<QuotaSnapshot>> {
        self.managed_live_usage(account, None)
            .map(|usage| usage.map(|(snapshots, _, _)| snapshots).unwrap_or_default())
    }

    fn quota_and_plan_for_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        let Some((snapshots, extra_usage_enabled, fallback_plan)) =
            self.managed_live_usage(account, deadline)?
        else {
            return Ok((Vec::new(), None));
        };
        if snapshots.is_empty() {
            return Ok((snapshots, None));
        }
        let plan = self
            .plan_label_for_account(account)?
            .or(fallback_plan)
            .map(|label| with_extra_usage_label(label, extra_usage_enabled));
        Ok((snapshots, plan))
    }

    fn observe_models_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<
        crate::account_authority::CategoryObservation<crate::account_authority::ModelsObservation>,
    > {
        use crate::account_authority::CategoryObservation;
        #[cfg(unix)]
        use crate::account_authority::{ObservationError, ObservationErrorKind};

        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
        {
            return Err(
                self.config_read("model metadata requires a complete managed Claude Code account")
            );
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Ok(CategoryObservation::unknown());
        }
        #[cfg(not(unix))]
        {
            Ok(CategoryObservation::unavailable())
        }
        #[cfg(unix)]
        {
            let home = self.managed_oauth_home(account)?;
            match read_managed_claude_model_catalog_dir(&home) {
                Ok(None) => Ok(CategoryObservation::unknown()),
                Ok(Some((models, _))) => Ok(CategoryObservation::observed(models)),
                Err(message) => Ok(CategoryObservation::failed(ObservationError {
                    kind: ObservationErrorKind::ConfigRead,
                    message: message.to_string(),
                })),
            }
        }
    }

    fn managed_auxiliary_model_id_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Option<String> {
        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
            || account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return None;
        }
        #[cfg(not(unix))]
        {
            None
        }
        #[cfg(unix)]
        {
            let home = self.managed_oauth_home(account).ok()?;
            let (_, bytes) = read_managed_claude_model_catalog_dir(&home).ok()??;
            managed_auxiliary_model_id_from_catalog(&bytes)
        }
    }

    fn plan_label(&self) -> Result<Option<String>> {
        let Some(home) = self.resolved_home() else {
            return Ok(None);
        };
        self.plan_label_from_identity_file(&home.join(".claude.json"))
    }

    fn ambient_plan_with_owner(&self) -> Result<AmbientPlanWithOwner> {
        ClaudeCodeAdapter::ambient_plan_with_owner(self)
    }

    fn plan_label_for_account(&self, account: &StoredAccountMetadata) -> Result<Option<String>> {
        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
            || account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Ok(None);
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(None);
        };
        let dir = managed_account_dir(&data_dir, self.id(), &account.id);
        let dir_meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!("{} ({})", dir.display(), error.kind())));
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(self.config_read(format!(
                "{} is not a managed account directory",
                dir.display()
            )));
        }
        let identity_path = dir.join(".claude.json");
        match fs::symlink_metadata(&identity_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(
                    self.config_read(format!("{} is not a regular file", identity_path.display()))
                );
            }
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!(
                    "{} ({})",
                    identity_path.display(),
                    error.kind()
                )));
            }
        }
        let creds_path = dir.join(".credentials.json");
        let relay_path = dir.join(claude_oauth::RELAY_OAUTH_FILE);
        let cred_file_name = match fs::symlink_metadata(&creds_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(
                    self.config_read(format!("{} is not a regular file", creds_path.display()))
                );
            }
            Ok(_) => Some(".credentials.json"),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                match fs::symlink_metadata(&relay_path) {
                    Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                        return Err(self.config_read(format!(
                            "{} is not a regular file",
                            relay_path.display()
                        )));
                    }
                    Ok(_) => Some(claude_oauth::RELAY_OAUTH_FILE),
                    Err(relay_err) if relay_err.kind() == ErrorKind::NotFound => None,
                    Err(relay_err) => {
                        return Err(self.config_read(format!(
                            "{} ({})",
                            relay_path.display(),
                            relay_err.kind()
                        )));
                    }
                }
            }
            Err(error) => {
                return Err(self.config_read(format!(
                    "{} ({})",
                    creds_path.display(),
                    error.kind()
                )));
            }
        };
        let Some(cred_file_name) = cred_file_name else {
            if claude_switch::read_optional_regular_object(&identity_path, self.id())?.is_none() {
                return Ok(None);
            }
            return Ok(self
                .probe_cli_auth_status(Some(&dir))
                .and_then(|status| status.plan_label));
        };
        let files: &[&str] = &[cred_file_name, ".claude.json"];
        let Some(before) = observe_legacy_slot_once(&dir, files) else {
            return Ok(None);
        };
        let Some(cred_bytes) = before.files.first().and_then(|bytes| bytes.as_deref()) else {
            return Ok(None);
        };
        if !has_usable_claude_oauth_credentials(cred_bytes) {
            return Ok(None);
        }
        let Some(id_bytes) = before.files.get(1).and_then(|bytes| bytes.as_deref()) else {
            return Ok(None);
        };
        let identity = claude_switch::parse_object_bytes(id_bytes, &identity_path, self.id())?;
        let plan = self.plan_label_from_identity_object(&identity, &identity_path)?;
        #[cfg(test)]
        if let Some(hook) = &self.managed_plan_read_hook {
            (hook.0)(&dir);
        }
        let Some(after) = observe_legacy_slot_once(&dir, files) else {
            return Ok(None);
        };
        let after_usable = after
            .files
            .first()
            .and_then(|bytes| bytes.as_deref())
            .is_some_and(has_usable_claude_oauth_credentials);
        if before.token != after.token || before.files != after.files || !after_usable {
            return Ok(None);
        }
        Ok(plan)
    }

    fn validate_legacy_oauth_enrollment(&self, account_id: &str) -> Result<()> {
        if !account_id_is_safe(account_id) {
            return Err(self.config_read("legacy Claude account id is not a safe path component"));
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_read("managed Claude Code data directory is unavailable"));
        };
        let dir = managed_account_dir(&data_dir, self.id(), account_id);
        let dir_meta = fs::symlink_metadata(&dir)
            .map_err(|error| self.config_read(format!("{} ({})", dir.display(), error.kind())))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(self.config_read(format!(
                "{} is not a managed account directory",
                dir.display()
            )));
        }
        let Some(observed) = observe_legacy_slot_once(&dir, &[".credentials.json", ".claude.json"])
        else {
            return Err(
                self.config_read("managed Claude slot files are not readable regular files")
            );
        };
        let (Some(cred_bytes), Some(id_bytes)) = (
            observed.files.first().and_then(|bytes| bytes.as_deref()),
            observed.files.get(1).and_then(|bytes| bytes.as_deref()),
        ) else {
            return Err(self.config_read("managed Claude slot is incomplete"));
        };
        if !has_usable_claude_oauth_credentials(cred_bytes) {
            return Err(self.config_read(
                "legacy Claude slot does not contain usable OAuth credential material",
            ));
        }
        let _pair = claude_switch::parse_stored_pair_bytes(cred_bytes, id_bytes, &dir, self.id())?;
        Ok(())
    }

    fn activate_account(&self, account_id: &str) -> Result<()> {
        self.recover_crashed_switch()?;

        match self.tool_is_running() {
            Ok(true) => {
                return Err(self.config_write(
                    "Claude Code appears to be running (process name `claude`). \
                     Close Claude Code before switching. Replacing the live \
                     identity pair while the tool is running can leave the \
                     two files inconsistent",
                ));
            }
            Ok(false) => {}
            Err(_) => {
                return Err(self.config_write(
                    "could not determine whether Claude Code is running; \
                     refusing to replace the live identity pair. Close \
                     Claude Code, then retry",
                ));
            }
        }

        if !account_id_is_safe(account_id) {
            return Err(Error::UnknownAccount(account_id.to_string()));
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_write(
                "application data directory is unavailable; cannot locate the account",
            ));
        };
        let dir = managed_account_dir(&data_dir, self.id(), account_id);
        let stored = match self.load_stored_pair(&dir)? {
            Some(pair) => pair,
            None => {
                let paths = claude_switch::stored_paths(&dir);
                let has_identity =
                    claude_switch::read_optional_regular_object(&paths.identity, self.id())?
                        .is_some();
                if has_identity && self.probe_cli_auth_status(Some(&dir)).is_some() {
                    return Err(self.config_write(
                        "macOS Keychain-backed Claude Code accounts do not have a \
                         .credentials.json file; launch this account with isolated \
                         CLAUDE_CONFIG_DIR rather than overwriting the global macOS Keychain",
                    ));
                }
                return Err(Error::UnknownAccount(account_id.to_string()));
            }
        };
        let Some(home) = self.resolved_home() else {
            return Err(self.config_write("home directory is unavailable"));
        };
        let paths = claude_switch::live_paths(&home);
        let live = claude_switch::load_live_for_switch(&paths, self.id())?;
        let next_identity =
            claude_switch::apply_member(&live.identity, ACCOUNT_KEY, stored.account);
        let next_credentials =
            claude_switch::apply_member(&live.credentials, OAUTH_KEY, stored.oauth);

        let store = self.backup_store()?;
        let backup = store.snapshot(self.id(), &self.config_paths())?;
        let journal = claude_switch::journal_path(&data_dir);
        if let Err(error) = claude_switch::write_journal(&journal, &backup, self.id()) {
            let _ = claude_switch::clear_journal(&journal, self.id());
            return Err(error);
        }

        let fail = |reason: String| {
            Err(claude_switch::abort_switch(
                &store,
                &backup,
                &journal,
                self.id(),
                reason,
            ))
        };

        #[cfg(test)]
        if self.fault == SwitchFault::AfterSnapshot {
            return fail("injected failure after snapshot".to_string());
        }

        if let Err(error) =
            claude_switch::write_json_object(&paths.credentials, &next_credentials, self.id())
        {
            return fail(write_reason(error));
        }

        #[cfg(test)]
        if self.fault == SwitchFault::AfterFirstWrite {
            return fail("injected failure after first write".to_string());
        }

        if let Err(error) =
            claude_switch::write_json_object(&paths.identity, &next_identity, self.id())
        {
            return fail(write_reason(error));
        }

        #[cfg(test)]
        if self.fault == SwitchFault::AfterWrite {
            return fail("injected failure after write".to_string());
        }

        if let Err(error) =
            claude_switch::verify_json_object(&paths.credentials, &next_credentials, self.id())
        {
            return fail(write_reason(error));
        }
        if let Err(error) =
            claude_switch::verify_json_object(&paths.identity, &next_identity, self.id())
        {
            return fail(write_reason(error));
        }
        if let Err(error) = claude_switch::clear_journal(&journal, self.id()) {
            return fail(write_reason(error));
        }
        Ok(())
    }

    fn add_account(&self, account_id: &str) -> Result<()> {
        if !account_id_is_safe(account_id) {
            return Err(self.config_write(
                "account id is not a safe path component; refusing to create a managed directory",
            ));
        }
        if account_id == ON_DISK_ACCOUNT_ID {
            return Err(self.config_write(format!(
                "`{account_id}` is reserved for the live on-disk Claude Code identity; \
                 choose a different account id"
            )));
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_write(
                "application data directory is unavailable; cannot create a managed account",
            ));
        };
        let dir = managed_account_dir(&data_dir, self.id(), account_id);
        self.prepare_managed_dir(&dir)?;
        let outcome = self
            .run_vendor_login(&dir)
            .and_then(|()| self.require_managed_identity(&dir));
        if let Err(error) = outcome {
            return Err(self.cleanup_failed_add(&dir, error));
        }
        Ok(())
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
        if account.provider_id != self.id() {
            return Err(Error::UnknownProvider(account.provider_id.clone()));
        }
        if !account_id_is_safe(&account.id) || account.id == ON_DISK_ACCOUNT_ID {
            return Err(self.config_write("account id is not a safe managed path component"));
        }
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(self.config_write(
                "only an unselected pending Claude Code account can be provisioned",
            ));
        }
        match (account.auth_kind, account.material) {
            (AuthKind::ApiKey, StoredAccountMaterial::VendorHome) => {
                let data_dir = self.required_data_dir()?;
                let dir = managed_account_dir(&data_dir, self.id(), &account.id);
                let key = self.import_api_key()?;
                write_claude_private_api_key(&data_dir, &dir, &key, self.id())?;
                Ok(None)
            }
            _ => Err(Error::NotImplemented("provision_stored_account")),
        }
    }

    fn validate_stored_account_delete(&self, account: &StoredAccountMetadata) -> Result<()> {
        if account.provider_id != self.id() || !account_id_is_safe(&account.id) {
            return Err(self.config_write("account metadata is invalid for deletion"));
        }
        if account.material == StoredAccountMaterial::CredentialStore {
            return Ok(());
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_write(
                "application data directory is unavailable; cannot validate deletion",
            ));
        };
        let dir = managed_account_dir(&data_dir, self.id(), &account.id);
        match fs::symlink_metadata(&dir) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(self.config_write(format!(
                        "{} is not a managed account directory",
                        dir.display()
                    )));
                }
                if account.auth_kind == AuthKind::ApiKey {
                    validate_claude_existing_api_key_slot(&dir, self.id())?;
                }
                Ok(())
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(self.config_write(format!("{} ({})", dir.display(), error.kind()))),
        }
    }

    fn cleanup_managed_account_dir(&self, account: &StoredAccountMetadata) -> Result<()> {
        if account.provider_id != self.id() || !account_id_is_safe(&account.id) {
            return Err(self.config_write("account metadata is invalid for deletion"));
        }
        if account.material != StoredAccountMaterial::VendorHome {
            return Ok(());
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_write(
                "application data directory is unavailable; cannot clean up managed account",
            ));
        };
        super::remove_managed_account_dir_safe(&data_dir, self.id(), &account.id)
    }

    fn observe_auth_for_account(
        &self,
        account: &StoredAccountMetadata,
        credential_store: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        if account.provider_id != self.id() || !account_id_is_safe(&account.id) {
            return Ok(CategoryObservation::failed(
                super::observe::observation_error_from_core(
                    &self.config_read("account metadata is invalid for auth observation"),
                ),
            ));
        }
        if account.auth_kind != AuthKind::ApiKey {
            return Ok(super::observe::auth_category_unavailable());
        }
        match account.material {
            StoredAccountMaterial::VendorHome => {
                let Some(data_dir) = self.resolved_data_dir() else {
                    return Ok(CategoryObservation::unknown());
                };
                let dir = managed_account_dir(&data_dir, self.id(), &account.id);
                match read_claude_private_api_key(&data_dir, &dir, self.id()) {
                    Ok(Some(_)) => Ok(CategoryObservation::observed(AuthObservation {
                        auth_kind: AuthKind::ApiKey,
                        masked_identity: None,
                        expires_at: None,
                    })),
                    Ok(None) => Ok(CategoryObservation::unknown()),
                    Err(error) => Ok(CategoryObservation::failed(
                        super::observe::observation_error_from_core(&error),
                    )),
                }
            }
            StoredAccountMaterial::CredentialStore => {
                let Some(store) = credential_store else {
                    return Ok(CategoryObservation::unknown());
                };
                match store.get(&SecretRef::for_account(self.id(), &account.id))? {
                    Some(_) => Ok(CategoryObservation::observed(AuthObservation {
                        auth_kind: AuthKind::ApiKey,
                        masked_identity: None,
                        expires_at: None,
                    })),
                    None => Ok(CategoryObservation::unknown()),
                }
            }
        }
    }

    fn delete_account(&self, account_id: &str) -> Result<()> {
        if !account_id_is_safe(account_id) {
            return Err(self.config_write(
                "account id is not a safe path component; refusing to remove a managed directory",
            ));
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_write(
                "application data directory is unavailable; cannot delete a managed account",
            ));
        };
        let dir = managed_account_dir(&data_dir, self.id(), account_id);
        let accounts_root = data_dir.join("accounts").join(self.id());
        if dir == accounts_root {
            return Err(self.config_write(format!(
                "refusing to remove the provider accounts tree {}",
                accounts_root.display()
            )));
        }

        let metadata = match fs::symlink_metadata(&dir) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(Error::UnknownAccount(account_id.to_string()));
            }
            Err(error) => {
                return Err(self.config_write(format!("{} ({})", dir.display(), error.kind())));
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(self.config_write(format!(
                "{} is not a managed account directory; refusing to remove it",
                dir.display()
            )));
        }

        match fs::remove_dir_all(&dir) {
            Ok(()) => {
                if fs::symlink_metadata(&dir).is_ok() {
                    return Err(self.config_write(format!(
                        "could not fully remove {}; the path is still present",
                        dir.display()
                    )));
                }
                Ok(())
            }
            Err(error) => {
                let leftover = leftover_managed_path(&dir);
                Err(self.config_write(format!(
                    "could not fully remove {} ({}); credential material remains at {}",
                    dir.display(),
                    error.kind(),
                    leftover.display()
                )))
            }
        }
    }
}

fn with_extra_usage_label(label: String, extra_usage_enabled: bool) -> String {
    const SUFFIX: &str = " (extra usage)";
    if extra_usage_enabled && !label.contains(SUFFIX.trim()) {
        format!("{label}{SUFFIX}")
    } else {
        label
    }
}

fn read_bounded_regular_credential_bytes(path: &Path) -> Option<Zeroizing<Vec<u8>>> {
    use std::io::Read;

    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_CLAUDE_CREDENTIALS_BYTES as u64
    {
        return None;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    let file = options.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_CLAUDE_CREDENTIALS_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_CLAUDE_CREDENTIALS_BYTES {
        return None;
    }
    Some(bytes)
}

/// Read the non-expired OAuth bearer from `<config_dir>/.credentials.json` or
/// `<config_dir>/.relay-oauth.json` (preferring a non-expired token, and the
/// fresher expiry if both are valid).
///
/// Rejects symlinks, non-regular and oversized files; `None` on any problem or
/// when `expiresAt` has passed. Token bytes live only in zeroizing buffers and
/// never reach an error or log.
fn read_claude_oauth_access_token(
    config_dir: &Path,
    now: OffsetDateTime,
) -> Option<Zeroizing<String>> {
    let primary = read_bounded_regular_credential_bytes(&config_dir.join(".credentials.json"))
        .and_then(|bytes| claude_oauth_access_token_with_expiry(&bytes, now));
    let relay =
        read_bounded_regular_credential_bytes(&config_dir.join(claude_oauth::RELAY_OAUTH_FILE))
            .and_then(|bytes| claude_oauth_access_token_with_expiry(&bytes, now));
    match (primary, relay) {
        (Some((primary_tok, primary_exp)), Some((relay_tok, relay_exp))) => {
            match (primary_exp, relay_exp) {
                (Some(p_ms), Some(r_ms)) if r_ms > p_ms => Some(relay_tok),
                _ => Some(primary_tok),
            }
        }
        (Some((tok, _)), None) | (None, Some((tok, _))) => Some(tok),
        (None, None) => None,
    }
}

#[cfg(test)]
fn claude_oauth_access_token_from_credentials(
    bytes: &[u8],
    now: OffsetDateTime,
) -> Option<Zeroizing<String>> {
    claude_oauth_access_token_with_expiry(bytes, now).map(|(token, _)| token)
}

fn claude_oauth_access_token_with_expiry(
    bytes: &[u8],
    now: OffsetDateTime,
) -> Option<(Zeroizing<String>, Option<i64>)> {
    #[derive(serde::Deserialize)]
    struct Credentials {
        #[serde(rename = "claudeAiOauth")]
        oauth: Option<OAuth>,
    }
    #[derive(serde::Deserialize)]
    struct OAuth {
        #[serde(rename = "accessToken")]
        access_token: Option<String>,
        #[serde(rename = "expiresAt", default)]
        expires_at: Option<serde_json::Number>,
    }
    let credentials: Credentials = serde_json::from_slice(bytes).ok()?;
    let oauth = credentials.oauth?;
    let token = Zeroizing::new(oauth.access_token?);
    let expires_ms = if let Some(expires_at) = oauth.expires_at {
        let expires_ms = expires_at
            .as_i64()
            .or_else(|| expires_at.as_f64().map(|value| value as i64))?;
        let now_ms = i64::try_from(now.unix_timestamp_nanos() / 1_000_000).ok()?;
        if expires_ms <= now_ms {
            return None;
        }
        Some(expires_ms)
    } else {
        None
    };
    if token.is_empty()
        || token.trim().len() != token.len()
        || token.bytes().any(|byte| byte.is_ascii_control())
    {
        return None;
    }
    Some((token, expires_ms))
}

/// Bounded live probe: pinned URL, no redirects, no retries, capped body.
/// Runs on a dedicated thread with a private runtime so it is safe to call
/// from any context, including inside a Tokio runtime.
fn fetch_claude_oauth_usage(token: Zeroizing<String>, timeout: Duration) -> Option<Vec<u8>> {
    async fn fetch(token: Zeroizing<String>) -> Option<Vec<u8>> {
        let authorization = Zeroizing::new(format!("Bearer {}", token.as_str()));
        let mut header = reqwest::header::HeaderValue::from_str(authorization.as_str()).ok()?;
        header.set_sensitive(true);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .ok()?;
        let mut response = client
            .get(CLAUDE_OAUTH_USAGE_URL)
            .header(reqwest::header::AUTHORIZATION, header)
            .header(reqwest::header::ACCEPT, "application/json")
            .header("anthropic-beta", "oauth-2025-04-20")
            .send()
            .await
            .ok()?;
        if response.status() != reqwest::StatusCode::OK {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len().saturating_add(chunk.len()) > MAX_CLAUDE_USAGE_BYTES {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        Some(body)
    }

    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("claude-usage-probe".into())
        .spawn(move || {
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()
                .and_then(|runtime| {
                    runtime.block_on(async {
                        tokio::time::timeout(timeout, fetch(token))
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

fn parse_claude_usage_window(
    root: &Map<String, Value>,
    key: &str,
    window_label: &str,
    model: Option<&str>,
    account_id: &str,
    captured_at: &str,
) -> std::result::Result<Option<QuotaSnapshot>, String> {
    let Some(raw) = root.get(key).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let object = raw
        .as_object()
        .ok_or_else(|| format!("usage window {key} must be a JSON object"))?;
    let utilization = match object.get("utilization_precise") {
        Some(value) if !value.is_null() => value,
        _ => object.get("utilization").unwrap_or(&Value::Null),
    }
    .as_f64()
    .ok_or_else(|| format!("usage window {key} has no numeric utilization"))?;
    if !utilization.is_finite() || utilization < 0.0 {
        return Err(format!("usage window {key} utilization is out of range"));
    }
    let resets_at = match object.get("resets_at") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            if OffsetDateTime::parse(text, &Rfc3339).is_err() {
                return Err(format!("usage window {key} resets_at is not RFC 3339"));
            }
            Some(text.clone())
        }
        Some(_) => return Err(format!("usage window {key} resets_at must be a string")),
    };
    Ok(Some(QuotaSnapshot {
        account_id: account_id.to_owned(),
        model: model.map(str::to_owned),
        // The endpoint reports percent used; an overspent window is exhausted,
        // not malformed.
        utilization: (utilization / 100.0).clamp(0.0, 1.0) as f32,
        window_label: Some(window_label.to_owned()),
        resets_at,
        captured_at: captured_at.to_owned(),
        source: QuotaSource::Api,
        account_incarnation: None,
    }))
}

fn parse_claude_usage_object(
    account_id: &str,
    root: &Map<String, Value>,
    now: OffsetDateTime,
) -> std::result::Result<(Vec<QuotaSnapshot>, bool), String> {
    let captured_at = now
        .format(&Rfc3339)
        .map_err(|_| "Claude Code usage capture time cannot be formatted".to_string())?;
    let mut snapshots = Vec::new();
    for (key, label, model) in [
        ("five_hour", "5h", None),
        ("seven_day", "7d", None),
        ("seven_day_opus", "7d", Some("opus")),
        ("seven_day_sonnet", "7d", Some("sonnet")),
    ] {
        if let Some(snapshot) =
            parse_claude_usage_window(root, key, label, model, account_id, &captured_at)?
        {
            snapshots.push(snapshot);
        }
    }
    if snapshots.is_empty() {
        return Err("Claude Code usage response contains no subscription windows".to_string());
    }
    let extra_usage_enabled = root
        .get("extra_usage")
        .and_then(|value| value.get("is_enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok((snapshots, extra_usage_enabled))
}

fn normalize_claude_subscription_type(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.bytes().any(|byte| byte.is_ascii_control())
    {
        return None;
    }
    let normalized = match trimmed.to_ascii_lowercase().as_str() {
        "team" => "Team",
        "pro" => "Pro",
        "max" => "Max",
        "enterprise" => "Enterprise",
        "free" => "Free",
        _ => return Some(trimmed.to_owned()),
    };
    Some(normalized.to_owned())
}

/// Parse one stream-json line from `claude`'s zero-token `get_usage` control
/// response. Non-matching lines (such as `system`/`init` events), unavailable
/// rate limits, mismatched request ids, or malformed payloads return `None`.
pub fn parse_claude_control_usage_response(
    account_id: &str,
    line: &[u8],
    now: OffsetDateTime,
) -> Option<(Vec<QuotaSnapshot>, bool, Option<String>)> {
    if line.is_empty() || line.len() > MAX_CLAUDE_CONTROL_USAGE_BYTES {
        return None;
    }
    let Value::Object(root) = serde_json::from_slice::<Value>(line).ok()? else {
        return None;
    };
    if root.get("type").and_then(Value::as_str) != Some("control_response") {
        return None;
    }
    let envelope = root.get("response").and_then(Value::as_object)?;
    if envelope.get("subtype").and_then(Value::as_str) != Some("success") {
        return None;
    }
    if envelope.get("request_id").and_then(Value::as_str) != Some(CLAUDE_CONTROL_USAGE_REQUEST_ID) {
        return None;
    }
    let payload = envelope.get("response").and_then(Value::as_object)?;
    if payload
        .get("rate_limits_available")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return None;
    }
    let rate_limits = payload.get("rate_limits").and_then(Value::as_object)?;
    let (snapshots, extra_usage_enabled) =
        parse_claude_usage_object(account_id, rate_limits, now).ok()?;
    let subscription_plan = payload
        .get("subscription_type")
        .and_then(Value::as_str)
        .and_then(normalize_claude_subscription_type);
    Some((snapshots, extra_usage_enabled, subscription_plan))
}

/// Query live usage via `claude`'s zero-token `get_usage` control request over
/// stream-json on non-macOS hosts. Always kills and reaps the child process as
/// soon as a matching response arrives or on timeout/EOF.
#[cfg(not(target_os = "macos"))]
fn run_claude_control_usage_command(
    config_dir: &Path,
    account_id: &str,
    now: OffsetDateTime,
    timeout: Duration,
) -> Option<ClaudeLiveUsage> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::mpsc;

    if timeout.is_zero() {
        return None;
    }
    let mut command = Command::new("claude");
    command
        .args([
            "--print",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--verbose",
            "--setting-sources",
            "",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("CLAUDE_CONFIG_DIR", config_dir)
        .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN")
        .env_remove("CLAUDE_CODE_OAUTH_TOKEN");
    let mut child = command.spawn().ok()?;
    let Some(mut stdin) = child.stdin.take() else {
        reap_child(&mut child);
        return None;
    };
    let Some(stdout) = child.stdout.take() else {
        drop(stdin);
        reap_child(&mut child);
        return None;
    };
    if stdin.write_all(CLAUDE_CONTROL_USAGE_REQUEST).is_err()
        || stdin.write_all(b"\n").is_err()
        || stdin.flush().is_err()
    {
        drop(stdin);
        reap_child(&mut child);
        return None;
    }
    let (sender, receiver) = mpsc::channel();
    let owned_account_id = account_id.to_owned();
    let reader = std::thread::Builder::new()
        .name("claude-control-usage-reader".into())
        .spawn(move || {
            let mut reader = BufReader::new(stdout.take(MAX_CLAUDE_CONTROL_USAGE_BYTES as u64 + 1));
            let mut total_bytes: usize = 0;
            let mut line = Vec::new();
            let mut parsed = None;
            loop {
                line.clear();
                let Ok(read_bytes) = reader.read_until(b'\n', &mut line) else {
                    break;
                };
                if read_bytes == 0 {
                    break;
                }
                total_bytes = total_bytes.saturating_add(read_bytes);
                if total_bytes > MAX_CLAUDE_CONTROL_USAGE_BYTES {
                    break;
                }
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                if let Some(result) =
                    parse_claude_control_usage_response(&owned_account_id, &line, now)
                {
                    parsed = Some(result);
                    break;
                }
            }
            let _ = sender.send(parsed);
        });
    if reader.is_err() {
        drop(stdin);
        reap_child(&mut child);
        return None;
    }
    let result = receiver.recv_timeout(timeout).ok().flatten();
    drop(stdin);
    reap_child(&mut child);
    result
}

/// Parse a Claude Code `GET /api/oauth/usage` body into verified quota
/// snapshots plus whether pay-as-you-go extra usage is enabled.
///
/// Fails closed with a static, secret-free message on any malformed payload.
pub fn parse_claude_oauth_usage_snapshots(
    account_id: &str,
    bytes: &[u8],
    now: OffsetDateTime,
) -> std::result::Result<(Vec<QuotaSnapshot>, bool), String> {
    if bytes.is_empty() {
        return Err("Claude Code usage response is empty".to_string());
    }
    if bytes.len() > MAX_CLAUDE_USAGE_BYTES {
        return Err(format!(
            "Claude Code usage response exceeds {MAX_CLAUDE_USAGE_BYTES} bytes"
        ));
    }
    let root = match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(root)) => root,
        Ok(_) => return Err("Claude Code usage response must be a JSON object".to_string()),
        Err(_) => return Err("Claude Code usage response is not valid JSON".to_string()),
    };
    parse_claude_usage_object(account_id, &root, now)
}

const MAX_CLAUDE_MODEL_CATALOG_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(unix)]
const MAX_CLAUDE_MODEL_CATALOG_FILES: usize = 64;
#[cfg(unix)]
const MAX_CLAUDE_MODEL_CATALOG_MODELS: usize = 512;

#[cfg(unix)]
fn read_managed_claude_model_catalog_dir(
    managed_home: &Path,
) -> std::result::Result<Option<(crate::account_authority::ModelsObservation, Vec<u8>)>, &'static str>
{
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let cache_dir = managed_home.join("cache");
    let catalog_dir = cache_dir.join("model-catalog");
    for dir in [&cache_dir, &catalog_dir] {
        let meta =
            match fs::symlink_metadata(dir) {
                Ok(meta) => meta,
                Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(
                    "managed Claude Code model catalog directory failed bounded no-follow check",
                ),
            };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("managed Claude Code model catalog directory must not be a symlink");
        }
    }

    let mut json_paths = Vec::new();
    let entries = fs::read_dir(&catalog_dir)
        .map_err(|_| "managed Claude Code model catalog directory could not be read")?;
    for entry in entries {
        let entry = entry
            .map_err(|_| "managed Claude Code model catalog directory entry could not be read")?;
        let path = entry.path();
        if path.extension().and_then(std::ffi::OsStr::to_str) != Some("json") {
            continue;
        }
        json_paths.push(path);
        if json_paths.len() > MAX_CLAUDE_MODEL_CATALOG_FILES {
            return Err("managed Claude Code model catalog directory has too many cache files");
        }
    }
    json_paths.sort();

    let mut freshest: Option<(i64, crate::account_authority::ModelsObservation, Vec<u8>)> = None;
    for path in json_paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| "managed Claude Code model catalog cache failed no-follow inspection")?;
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || meta.len() > MAX_CLAUDE_MODEL_CATALOG_BYTES
        {
            return Err("managed Claude Code model catalog cache failed bounded no-follow check");
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| "managed Claude Code model catalog cache failed bounded no-follow read")?;
        if !file
            .metadata()
            .map_err(|_| "managed Claude Code model catalog cache failed metadata verification")?
            .is_file()
        {
            return Err("managed Claude Code model catalog cache is not a regular file");
        }
        let mut bytes = Vec::new();
        file.take(MAX_CLAUDE_MODEL_CATALOG_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "managed Claude Code model catalog cache failed bounded read")?;
        if bytes.len() as u64 > MAX_CLAUDE_MODEL_CATALOG_BYTES {
            return Err("managed Claude Code model catalog cache exceeded size bound");
        }
        let (fetched_at_ms, observation) = parse_managed_claude_model_catalog(&bytes)
            .map_err(|()| "managed Claude Code model catalog cache has invalid metadata")?;
        let rank = fetched_at_ms.unwrap_or(i64::MIN);
        if freshest
            .as_ref()
            .is_none_or(|(best_rank, _, _)| rank >= *best_rank)
        {
            freshest = Some((rank, observation, bytes));
        }
    }
    Ok(freshest.map(|(_, obs, bytes)| (obs, bytes)))
}

fn is_valid_claude_cached_model_id(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 128
        && model.as_bytes()[0].is_ascii_alphanumeric()
        && model
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':'))
}

#[cfg(unix)]
fn is_known_claude_observed_effort(effort: &str) -> bool {
    matches!(
        effort,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
    )
}

/// Identify the optional auxiliary model of a native Claude model catalog purely
/// from catalog attributes: an `overflow`-section entry that advertises neither
/// thinking nor effort levels. Returns `None` when no entry (or more than one
/// entry, which would be ambiguous) qualifies; never falls back to a slug.
pub fn managed_auxiliary_model_id_from_catalog(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_CLAUDE_MODEL_CATALOG_BYTES {
        return None;
    }
    let root: Value = serde_json::from_slice(bytes).ok()?;
    let models = root
        .get("catalog")?
        .get("config")?
        .get("models")?
        .as_array()?;
    let mut found: Option<&str> = None;
    for entry in models {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        if entry.get("section").and_then(Value::as_str) != Some("overflow") {
            continue;
        }
        let thinking_type = entry
            .get("thinking")
            .and_then(|thinking| thinking.get("type"))
            .and_then(Value::as_str);
        let has_efforts = entry
            .get("thinking")
            .and_then(|thinking| thinking.get("effort_options"))
            .and_then(Value::as_array)
            .is_some_and(|options| !options.is_empty())
            || entry
                .get("runtime")
                .and_then(|runtime| runtime.get("effort_levels"))
                .and_then(Value::as_array)
                .is_some_and(|levels| !levels.is_empty());
        if !matches!(thinking_type, None | Some("none")) || has_efforts {
            continue;
        }
        let id = entry.get("id").and_then(Value::as_str)?;
        if !is_valid_claude_cached_model_id(id) || found.replace(id).is_some() {
            return None;
        }
    }
    found.map(str::to_owned)
}

#[cfg(unix)]
fn parse_managed_claude_model_catalog(
    bytes: &[u8],
) -> std::result::Result<(Option<i64>, crate::account_authority::ModelsObservation), ()> {
    use crate::account_authority::{
        validate_observed_models, ModelAccessOutcome, ModelCatalogProvenance,
        ModelCatalogSourceKind, ModelsObservation, ObservedModel,
    };

    if bytes.is_empty() || bytes.len() as u64 > MAX_CLAUDE_MODEL_CATALOG_BYTES {
        return Err(());
    }
    let root: Value = serde_json::from_slice(bytes).map_err(|_| ())?;
    let object = root.as_object().ok_or(())?;
    let fetched_at_ms = object.get("fetchedAt").and_then(Value::as_i64);
    let fetched_at = fetched_at_ms.and_then(|millis| {
        let nanos = i128::from(millis).checked_mul(1_000_000)?;
        let dt = time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
        dt.format(&time::format_description::well_known::Rfc3339)
            .ok()
    });
    let raw_models = object
        .get("catalog")
        .and_then(Value::as_object)
        .and_then(|catalog| catalog.get("config"))
        .and_then(Value::as_object)
        .and_then(|config| config.get("models"))
        .and_then(Value::as_array)
        .ok_or(())?;
    if raw_models.is_empty() || raw_models.len() > MAX_CLAUDE_MODEL_CATALOG_MODELS {
        return Err(());
    }

    let mut seen_ids = std::collections::BTreeSet::new();
    let mut models = Vec::with_capacity(raw_models.len());
    for raw_model in raw_models {
        let entry = raw_model.as_object().ok_or(())?;
        let model_id = entry.get("id").and_then(Value::as_str).ok_or(())?;
        if !is_valid_claude_cached_model_id(model_id) || !seen_ids.insert(model_id.to_string()) {
            return Err(());
        }
        let mut efforts = Vec::new();
        if let Some(options) = entry
            .get("thinking")
            .and_then(Value::as_object)
            .and_then(|thinking| thinking.get("effort_options"))
            .and_then(Value::as_array)
        {
            for option in options {
                if let Some(raw_effort) = option
                    .as_object()
                    .and_then(|item| item.get("id"))
                    .and_then(Value::as_str)
                {
                    let normalized = raw_effort.trim().to_ascii_lowercase();
                    if is_known_claude_observed_effort(&normalized)
                        && !efforts.contains(&normalized)
                    {
                        efforts.push(normalized);
                    }
                }
            }
        }
        models.push(ObservedModel {
            model_id: model_id.to_string(),
            supported_efforts: (!efforts.is_empty()).then_some(efforts),
            default_effort: None,
            access: ModelAccessOutcome::UnknownAccess,
        });
    }
    models.sort_by(|left, right| left.model_id.cmp(&right.model_id));
    let observation = ModelsObservation {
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
    validate_observed_models(&observation).map_err(|_| ())?;
    Ok((fetched_at_ms, observation))
}

#[cfg(test)]
mod tests {
    use super::claude_switch::{self, SwitchFault};
    use super::ProviderAdapter;
    use super::*;
    use crate::backup::BackupStore;
    use crate::model::ProviderCapability;
    use std::fs;
    use std::path::Path;

    const FIXTURE_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/claude-code");
    const FAKE_PREFIX: &str = "FAKE-";

    fn staged_home(name: &str) -> tempfile::TempDir {
        let src = Path::new(FIXTURE_ROOT).join(name);
        let temp = tempfile::tempdir().expect("tempdir");
        copy_tree(&src, temp.path());
        temp
    }

    fn copy_tree(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap_or_else(|error| {
            panic!("create {}: {error}", dst.display());
        });
        for entry in fs::read_dir(src).unwrap_or_else(|error| {
            panic!("read_dir {}: {error}", src.display());
        }) {
            let entry = entry.expect("dirent");
            let to = dst.join(entry.file_name());
            if entry.file_type().expect("file type").is_dir() {
                copy_tree(&entry.path(), &to);
            } else {
                fs::copy(entry.path(), &to).unwrap_or_else(|error| {
                    panic!(
                        "copy {} -> {}: {error}",
                        entry.path().display(),
                        to.display()
                    );
                });
            }
        }
    }

    fn assert_no_fake(where_: &str, text: &str) {
        assert!(
            !text.contains(FAKE_PREFIX),
            "{where_} leaked fixture secret material: {text}"
        );
    }

    fn write_credentials(home: &Path, body: &str) {
        let dir = home.join(".claude");
        fs::create_dir_all(&dir).expect("mkdir .claude");
        fs::write(dir.join(".credentials.json"), body).expect("write .credentials.json");
    }

    fn write_identity(home: &Path, body: &str) {
        fs::write(home.join(".claude.json"), body).expect("write .claude.json");
    }

    #[test]
    fn with_home_resolves_config_paths_under_the_injected_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = ClaudeCodeAdapter::with_home(dir.path());
        let paths = adapter.config_paths();

        assert!(
            !paths.is_empty(),
            "config_paths must not go silent under an injected home"
        );
        for path in paths {
            assert!(
                path.starts_with(dir.path()),
                "{path} escaped the injected home {home}",
                path = path.display(),
                home = dir.path().display()
            );
        }
    }

    #[test]
    fn mask_identity_keeps_only_the_last_four_characters() {
        assert_eq!(mask_identity("ab12cd34"), Some("****cd34".to_string()));
        assert_eq!(mask_identity("wxyz"), None);
        assert_eq!(mask_identity("abc"), None);
        assert_eq!(mask_identity(""), None);
    }

    #[test]
    fn rfc3339_from_epoch_millis_formats_a_known_instant() {
        assert_eq!(
            rfc3339_from_epoch_millis(1_893_456_000_000).as_deref(),
            Some("2030-01-01T00:00:00Z")
        );
        assert_eq!(rfc3339_from_epoch_millis(i64::MAX), None);
    }

    #[test]
    fn list_accounts_matches_the_full_fixture_expectation() {
        let home = staged_home("home");
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter.list_accounts().expect("list");

        let expected_path = Path::new(FIXTURE_ROOT).join("expected/accounts.json");
        let mut expected: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(&expected_path).expect("expected/accounts.json"),
        )
        .expect("expected json");
        expected[0]["isSelectedForLaunch"] = serde_json::Value::Bool(false);
        let got = serde_json::to_value(&accounts).expect("serialize");
        let ambient_token = accounts[0]
            .account_incarnation
            .as_deref()
            .expect("live on-disk Claude account carries opaque ambient token");
        assert!(
            ambient_token.starts_with("ambient:"),
            "expected ambient: prefix, got {ambient_token}"
        );
        expected[0]["accountIncarnation"] = got[0]["accountIncarnation"].clone();
        assert_eq!(got, expected);

        assert_eq!(accounts.len(), 1);
        assert!(accounts[0].is_active);
        assert_eq!(accounts[0].auth_kind, AuthKind::OAuth);
        assert_eq!(accounts[0].masked_identity.as_deref(), Some("****0001"));
        assert_eq!(
            accounts[0].expires_at.as_deref(),
            Some("2030-01-01T00:00:00Z")
        );
        assert_eq!(accounts[0].id, ON_DISK_ACCOUNT_ID);

        let again = adapter.list_accounts().expect("second list");
        assert_eq!(again[0].id, accounts[0].id);
        assert_eq!(
            again[0].account_incarnation,
            accounts[0].account_incarnation
        );
    }

    #[test]
    fn list_accounts_credentials_only_still_returns_the_account() {
        let home = staged_home("credentials-only");
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter.list_accounts().expect("list");

        // Facts come from `.credentials.json`. A missing identity file is
        // not an error and does not drop the login.
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, ON_DISK_ACCOUNT_ID);
        assert_eq!(accounts[0].auth_kind, AuthKind::OAuth);
        assert_eq!(accounts[0].masked_identity.as_deref(), Some("****0001"));
        assert!(accounts[0].is_active);
        assert_no_fake(
            "credentials-only list_accounts json",
            &serde_json::to_string(&accounts).expect("json"),
        );
    }

    #[test]
    fn list_accounts_identity_only_returns_empty() {
        let home = staged_home("identity-only");
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter
            .list_accounts()
            .expect("leftover ~/.claude.json is not an account");
        assert!(accounts.is_empty());
    }

    #[test]
    fn list_accounts_returns_empty_when_both_files_are_missing() {
        let home = staged_home("missing-files");
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter
            .list_accounts()
            .expect("missing files are not an error");
        assert!(accounts.is_empty());
    }

    #[test]
    fn list_accounts_does_not_guess_malformed_credentials() {
        // Written here rather than stored as a `.json` fixture: Prettier parses
        // tracked `*.json` and refuses this intentionally invalid document.
        let home = tempfile::tempdir().expect("tempdir");
        write_credentials(
            home.path(),
            r#"{this is not json, "accessToken": "FAKE-malformed-token-0001""#,
        );
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let (accounts, live_error) = adapter
            .list_accounts_detailed()
            .expect("stored copies must still list when live credentials are damaged");
        assert!(accounts.is_empty());
        let error = live_error.expect("damaged live credentials must be reported");
        assert!(
            matches!(error, Error::ConfigRead { .. }),
            "expected ConfigRead, got {error:?}"
        );
        assert_no_fake("ConfigRead Display", &error.to_string());
        assert_no_fake("ConfigRead Debug", &format!("{error:?}"));
    }

    #[test]
    fn list_accounts_does_not_guess_malformed_credentials_even_with_identity() {
        // The unused identity file being intact does not license guessing at
        // the credentials document. Malformed bytes written here, not stored
        // as a `.json` fixture (Prettier).
        let home = staged_home("unparsable-credentials");
        write_credentials(
            home.path(),
            r#"{this is not json, "accessToken": "FAKE-malformed-token-0001""#,
        );
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let (accounts, live_error) = adapter
            .list_accounts_detailed()
            .expect("unparsable live credentials must not hide the look");
        assert!(accounts.is_empty());
        let error = live_error.expect("damaged live credentials must be reported");
        assert!(
            matches!(error, Error::ConfigRead { .. }),
            "expected ConfigRead, got {error:?}"
        );
        assert_no_fake("credentials ConfigRead Display", &error.to_string());
        assert_no_fake("credentials ConfigRead Debug", &format!("{error:?}"));
    }

    #[test]
    fn list_accounts_lists_when_identity_file_is_unparsable() {
        // Malformed bytes are written here, not stored as a `.json` fixture:
        // Prettier parses tracked `*.json` and refuses this document.
        let home = staged_home("unparsable-identity");
        write_identity(
            home.path(),
            r#"{this is not json, "userID": "FAKE-user-0001""#,
        );
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter
            .list_accounts()
            .expect("unparsable ~/.claude.json must not hide a valid login");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].id, ON_DISK_ACCOUNT_ID);
        assert_eq!(accounts[0].auth_kind, AuthKind::OAuth);
        assert_eq!(accounts[0].masked_identity.as_deref(), Some("****0001"));
        assert!(accounts[0].is_active);
        assert_no_fake(
            "unparsable-identity list_accounts json",
            &serde_json::to_string(&accounts).expect("json"),
        );
    }

    #[test]
    fn list_accounts_unparsable_identity_only_returns_empty() {
        // Leftover client state is not a login, even when that leftover is
        // damaged. Written here rather than stored as a `.json` fixture.
        let home = staged_home("missing-files");
        write_identity(
            home.path(),
            r#"{this is not json, "userID": "FAKE-user-0001""#,
        );
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter
            .list_accounts()
            .expect("damaged leftover ~/.claude.json is still not an account");
        assert!(accounts.is_empty());
    }

    #[test]
    fn list_accounts_does_not_treat_non_object_claude_ai_oauth_as_a_login() {
        let home = tempfile::tempdir().expect("tempdir");
        write_credentials(
            home.path(),
            r#"{"claudeAiOauth":"FAKE-not-an-object","organizationUuid":"FAKE-organization-uuid-0001"}"#,
        );
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let (accounts, live_error) = adapter
            .list_accounts_detailed()
            .expect("non-object oauth is not a login");
        assert!(accounts.is_empty());
        let error = live_error.expect("non-object oauth must be reported");
        assert!(
            matches!(error, Error::ConfigRead { .. }),
            "expected ConfigRead, got {error:?}"
        );
        assert_no_fake("non-object oauth ConfigRead", &format!("{error} {error:?}"));
    }

    #[test]
    fn list_accounts_never_reads_oauth_account_internals() {
        // `oauthAccount` internals are [unknown] (research §9). A nested
        // email in the identity file must not become `masked_identity`.
        let home = tempfile::tempdir().expect("tempdir");
        write_credentials(
            home.path(),
            r#"{"claudeAiOauth":{"expiresAt":1893456000000},"organizationUuid":"FAKE-organization-uuid-0001"}"#,
        );
        write_identity(
            home.path(),
            r#"{"oauthAccount":{"email":"FAKE-user-0001@example.invalid"},"userID":"FAKE-user-0001"}"#,
        );
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter.list_accounts().expect("list");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].masked_identity.as_deref(), Some("****0001"));
        let json = serde_json::to_string(&accounts).expect("json");
        assert!(
            !json.contains('@'),
            "oauthAccount.email leaked into the account: {json}"
        );
        assert_no_fake("oauthAccount internals", &json);
    }

    #[test]
    fn list_accounts_never_returns_fixture_secret_material() {
        let home = staged_home("home");
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let accounts = adapter.list_accounts().expect("list");

        let credentials = fs::read_to_string(home.path().join(".claude/.credentials.json"))
            .expect(".credentials.json");
        assert!(
            credentials.contains(FAKE_PREFIX),
            "fixture lost its {FAKE_PREFIX} values; the leak grep would be vacuous"
        );

        assert_no_fake(
            "list_accounts json",
            &serde_json::to_string(&accounts).expect("json"),
        );
        assert_no_fake("list_accounts debug", &format!("{accounts:?}"));
        for account in &accounts {
            assert_no_fake("account.id", &account.id);
            assert_no_fake("account.label", &account.label);
            if let Some(identity) = &account.masked_identity {
                assert_no_fake("account.masked_identity", identity);
            }
            if let Some(expires) = &account.expires_at {
                assert_no_fake("account.expires_at", expires);
            }
        }
    }

    #[test]
    fn quota_is_empty_even_when_rate_limit_tier_is_present() {
        let home = staged_home("home");
        let adapter = ClaudeCodeAdapter::with_home(home.path());
        let snapshots = adapter.quota().expect("quota");
        assert!(
            snapshots.is_empty(),
            "rateLimitTier must not be invented into a QuotaSnapshot: {snapshots:?}"
        );
    }

    #[test]
    fn quota_reads_plan_only_from_non_credential_client_state() {
        let home = tempfile::tempdir().expect("tempdir");
        write_credentials(home.path(), "{not valid credential JSON");
        write_identity(home.path(), r#"{"oauthAccount":{"billingType":"pro"}}"#);
        let plan = ClaudeCodeAdapter::with_home(home.path())
            .plan_label()
            .expect("plan lookup must not read .credentials.json");
        assert_eq!(plan.as_deref(), Some("pro"));
    }

    #[test]
    fn quota_rejects_malformed_plan_state_without_echoing_it() {
        let home = tempfile::tempdir().expect("tempdir");
        write_identity(
            home.path(),
            r#"{"oauthAccount":{"billingType":{"value":"FAKE-secret"}}}"#,
        );
        let error = ClaudeCodeAdapter::with_home(home.path())
            .plan_label()
            .expect_err("malformed plan state must fail");
        assert!(matches!(error, Error::ConfigRead { .. }));
        assert_no_fake("quota ConfigRead", &format!("{error} {error:?}"));
    }

    // ---- live /api/oauth/usage probe ------------------------------------

    use std::sync::atomic::{AtomicUsize, Ordering};

    const USAGE_BODY: &str = r#"{
        "five_hour": {"utilization": 42.5, "resets_at": "2027-01-01T05:00:00Z"},
        "seven_day": {"utilization": 10, "resets_at": "2027-01-07T00:00:00+00:00"},
        "seven_day_opus": {"utilization": 80.0, "resets_at": "2027-01-07T00:00:00Z"},
        "seven_day_sonnet": null,
        "extra_usage": {"is_enabled": true, "monthly_limit": 100}
    }"#;

    fn usage_now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("timestamp")
    }

    fn parse(body: &str) -> std::result::Result<(Vec<QuotaSnapshot>, bool), String> {
        parse_claude_oauth_usage_snapshots("acct", body.as_bytes(), usage_now())
    }

    #[test]
    fn usage_parser_maps_windows_models_resets_and_extra_usage() {
        let (snapshots, extra) = parse(USAGE_BODY).expect("parse");
        assert!(extra);
        assert_eq!(snapshots.len(), 3, "null windows are skipped");
        let five = &snapshots[0];
        assert_eq!(five.window_label.as_deref(), Some("5h"));
        assert_eq!(five.model, None);
        assert!((five.utilization - 0.425).abs() < 1e-6);
        assert_eq!(five.resets_at.as_deref(), Some("2027-01-01T05:00:00Z"));
        assert_eq!(five.account_id, "acct");
        assert_eq!(five.source, QuotaSource::Api);
        assert_eq!(five.captured_at, usage_now().format(&Rfc3339).expect("fmt"));
        let seven = &snapshots[1];
        assert_eq!(seven.window_label.as_deref(), Some("7d"));
        assert_eq!(seven.model, None);
        assert!((seven.utilization - 0.10).abs() < 1e-6);
        let opus = &snapshots[2];
        assert_eq!(opus.window_label.as_deref(), Some("7d"));
        assert_eq!(opus.model.as_deref(), Some("opus"));
        assert!((opus.utilization - 0.80).abs() < 1e-6);
    }

    #[test]
    fn usage_parser_maps_sonnet_window_and_defaults_extra_usage_off() {
        let (snapshots, extra) = parse(
            r#"{"seven_day_sonnet":{"utilization":5,"resets_at":null},"five_hour":{"utilization":0}}"#,
        )
        .expect("parse");
        assert!(!extra);
        assert_eq!(snapshots.len(), 2);
        let sonnet = snapshots
            .iter()
            .find(|snapshot| snapshot.model.as_deref() == Some("sonnet"))
            .expect("sonnet");
        assert_eq!(sonnet.window_label.as_deref(), Some("7d"));
        assert_eq!(sonnet.resets_at, None);
    }

    #[test]
    fn usage_parser_clamps_overspent_windows_to_full() {
        let (snapshots, _) =
            parse(r#"{"five_hour":{"utilization":137.2},"seven_day":{"utilization":100}}"#)
                .expect("parse");
        assert!(snapshots
            .iter()
            .all(|snapshot| (snapshot.utilization - 1.0).abs() < f32::EPSILON));
    }

    #[test]
    fn usage_parser_fails_closed_on_malformed_payloads() {
        for body in [
            "",
            "   ",
            "[]",
            "null",
            "{not json",
            "{}",
            r#"{"extra_usage":{"is_enabled":true}}"#,
            r#"{"five_hour":{"utilization":-1}}"#,
            r#"{"five_hour":{"utilization":"12"}}"#,
            r#"{"five_hour":{}}"#,
            r#"{"five_hour":5}"#,
            r#"{"five_hour":{"utilization":1,"resets_at":"tomorrow"}}"#,
            r#"{"five_hour":{"utilization":1,"resets_at":12}}"#,
            r#"{"five_hour":{"utilization":1},"seven_day_opus":{"utilization":-0.5}}"#,
        ] {
            assert!(parse(body).is_err(), "must fail closed: {body:?}");
        }
    }

    #[test]
    fn usage_parser_rejects_oversized_bodies() {
        let mut body = String::from(r#"{"five_hour":{"utilization":1},"pad":""#);
        body.push_str(&"x".repeat(MAX_CLAUDE_USAGE_BYTES));
        body.push_str(r#""}"#);
        assert!(parse(&body).is_err());
    }

    #[test]
    fn usage_parser_errors_never_echo_payload_text() {
        for body in [
            r#"{"five_hour":{"utilization":"FAKE-secret-body"}}"#,
            r#"{"five_hour":{"utilization":1,"resets_at":"FAKE-secret-body"}}"#,
            "FAKE-secret-body",
        ] {
            let error = parse(body).expect_err("malformed");
            assert_no_fake("usage parse error", &error);
        }
    }

    fn write_managed_home(data: &Path, id: &str, token: &str, expires_at: i64, usage: &str) {
        let dir = managed_account_dir(data, "claude-code", id);
        fs::create_dir_all(&dir).expect("managed home");
        fs::write(
            dir.join(".credentials.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"{token}","refreshToken":"FAKE-refresh","expiresAt":{expires_at}}}}}"#
            ),
        )
        .expect("credentials");
        fs::write(
            dir.join(".claude.json"),
            r#"{"oauthAccount":{"billingType":"pro"}}"#,
        )
        .expect("identity");
        fs::write(dir.join("usage-fixture.json"), usage).expect("usage fixture");
    }

    fn oauth_account(id: &str) -> StoredAccountMetadata {
        StoredAccountMetadata {
            id: id.to_string(),
            provider_id: "claude-code".to_string(),
            label: id.to_string(),
            auth_kind: AuthKind::OAuth,
            state: StoredAccountState::Complete,
            material: StoredAccountMaterial::VendorHome,
            is_selected: false,
            account_incarnation: format!("incarnation-{id}"),
        }
    }

    const FAR_FUTURE_MS: i64 = 4_102_444_800_000;

    fn fixture_runner(dir: &Path) -> std::io::Result<Vec<u8>> {
        fs::read(dir.join("usage-fixture.json"))
    }

    static EXPIRED_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn counting_runner(dir: &Path) -> std::io::Result<Vec<u8>> {
        EXPIRED_CALLS.fetch_add(1, Ordering::SeqCst);
        fixture_runner(dir)
    }

    #[test]
    fn injected_home_without_runner_never_probes_and_stays_empty() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().join("data");
        write_managed_home(&data, "acct-a", "FAKE-token-a", FAR_FUTURE_MS, USAGE_BODY);
        write_credentials(
            tmp.path(),
            r#"{"claudeAiOauth":{"accessToken":"FAKE-ambient","expiresAt":4102444800000}}"#,
        );
        let adapter = ClaudeCodeAdapter::with_home(tmp.path()).with_data_dir(&data);
        assert!(adapter.quota().expect("quota").is_empty());
        let account = oauth_account("acct-a");
        assert!(adapter.quota_for_account(&account).expect("q").is_empty());
        let (snapshots, plan) = adapter
            .quota_and_plan_for_account_with_deadline(&account, None)
            .expect("q+plan");
        assert!(snapshots.is_empty());
        assert_eq!(plan, None);
    }

    #[test]
    fn managed_accounts_use_only_their_own_homes_and_plan_gets_extra_usage() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().join("data");
        write_managed_home(&data, "acct-a", "FAKE-token-a", FAR_FUTURE_MS, USAGE_BODY);
        write_managed_home(
            &data,
            "acct-b",
            "FAKE-token-b",
            FAR_FUTURE_MS,
            r#"{"five_hour":{"utilization":7}}"#,
        );
        // Ambient login with a loud, different signal that must never surface.
        let ambient = tmp.path().join(".claude");
        fs::create_dir_all(&ambient).expect("ambient");
        fs::write(
            ambient.join(".credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"FAKE-ambient","expiresAt":4102444800000}}"#,
        )
        .expect("ambient creds");
        fs::write(
            ambient.join("usage-fixture.json"),
            r#"{"five_hour":{"utilization":99}}"#,
        )
        .expect("ambient usage");
        let adapter = ClaudeCodeAdapter::with_home(tmp.path())
            .with_data_dir(&data)
            .with_quota_runner(fixture_runner);

        let (a, plan_a) = adapter
            .quota_and_plan_for_account_with_deadline(&oauth_account("acct-a"), None)
            .expect("a");
        let (b, plan_b) = adapter
            .quota_and_plan_for_account_with_deadline(&oauth_account("acct-b"), None)
            .expect("b");
        assert_eq!(a.len(), 3);
        assert!(a.iter().all(|snapshot| snapshot.account_id == "acct-a"
            && snapshot.account_incarnation.as_deref() == Some("incarnation-acct-a")));
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].account_id, "acct-b");
        assert!((b[0].utilization - 0.07).abs() < 1e-6);
        assert_eq!(plan_a.as_deref(), Some("pro (extra usage)"));
        assert_eq!(plan_b.as_deref(), Some("pro"));
        assert!(!a.iter().chain(&b).any(|s| s.utilization > 0.9));
        assert_eq!(
            adapter
                .quota_for_account(&oauth_account("acct-b"))
                .expect("b only")
                .len(),
            1
        );
    }

    #[test]
    fn expired_missing_or_invalid_credentials_skip_the_probe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().join("data");
        write_managed_home(&data, "acct-old", "FAKE-token", 1_000, USAGE_BODY);
        write_managed_home(
            &data,
            "acct-bad",
            "FAKE-token\\u0001",
            FAR_FUTURE_MS,
            USAGE_BODY,
        );
        let nocreds = managed_account_dir(&data, "claude-code", "acct-none");
        fs::create_dir_all(&nocreds).expect("home without credentials");
        let adapter = ClaudeCodeAdapter::with_home(tmp.path())
            .with_data_dir(&data)
            .with_quota_runner(counting_runner);
        for id in ["acct-old", "acct-bad", "acct-none", "acct-missing-home"] {
            let (snapshots, plan) = adapter
                .quota_and_plan_for_account_with_deadline(&oauth_account(id), None)
                .expect(id);
            assert!(snapshots.is_empty(), "{id}");
            assert_eq!(plan, None, "{id}");
        }
        assert_eq!(EXPIRED_CALLS.load(Ordering::SeqCst), 0);
        // An already-passed deadline never probes either.
        write_managed_home(&data, "acct-ok", "FAKE-token", FAR_FUTURE_MS, USAGE_BODY);
        let past = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        let (snapshots, _) = adapter
            .quota_and_plan_for_account_with_deadline(&oauth_account("acct-ok"), Some(past))
            .expect("expired deadline");
        assert!(snapshots.is_empty());
        assert_eq!(EXPIRED_CALLS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn ineligible_accounts_never_probe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().join("data");
        write_managed_home(&data, "acct-a", "FAKE-token", FAR_FUTURE_MS, USAGE_BODY);
        let adapter = ClaudeCodeAdapter::with_home(tmp.path())
            .with_data_dir(&data)
            .with_quota_runner(fixture_runner);
        let mut pending = oauth_account("acct-a");
        pending.state = StoredAccountState::Pending;
        let mut api_key = oauth_account("acct-a");
        api_key.auth_kind = AuthKind::ApiKey;
        api_key.material = StoredAccountMaterial::CredentialStore;
        let mut foreign = oauth_account("acct-a");
        foreign.provider_id = "codex-cli".to_string();
        for account in [pending, api_key, foreign, oauth_account("../evil")] {
            assert!(adapter.quota_for_account(&account).expect("q").is_empty());
        }
    }

    #[test]
    fn ambient_quota_reads_the_live_home_with_on_disk_id() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ambient = tmp.path().join(".claude");
        fs::create_dir_all(&ambient).expect("ambient");
        fs::write(
            ambient.join(".credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"FAKE-ambient","expiresAt":4102444800000}}"#,
        )
        .expect("creds");
        fs::write(ambient.join("usage-fixture.json"), USAGE_BODY).expect("usage");
        let snapshots = ClaudeCodeAdapter::with_home(tmp.path())
            .with_quota_runner(fixture_runner)
            .quota()
            .expect("quota");
        assert_eq!(snapshots.len(), 3);
        assert!(snapshots
            .iter()
            .all(|snapshot| snapshot.account_id == ON_DISK_ACCOUNT_ID));
    }

    #[test]
    fn runner_failure_or_garbage_fails_closed_without_leaking_secrets() {
        fn failing(_: &Path) -> std::io::Result<Vec<u8>> {
            Err(std::io::Error::other("FAKE-token-leak"))
        }
        fn garbage(_: &Path) -> std::io::Result<Vec<u8>> {
            Ok(br#"{"five_hour":{"utilization":"FAKE-token-leak"}}"#.to_vec())
        }
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().join("data");
        write_managed_home(&data, "acct-a", "FAKE-token", FAR_FUTURE_MS, USAGE_BODY);
        for runner in [failing as QuotaRunner, garbage] {
            let adapter = ClaudeCodeAdapter::with_home(tmp.path())
                .with_data_dir(&data)
                .with_quota_runner(runner);
            let result =
                adapter.quota_and_plan_for_account_with_deadline(&oauth_account("acct-a"), None);
            let (snapshots, plan) = result.expect("fail closed, not an error");
            assert!(snapshots.is_empty());
            assert_eq!(plan, None);
            assert_no_fake("adapter debug", &format!("{adapter:?}"));
        }
    }

    #[test]
    fn credential_reader_rejects_symlinks_oversize_and_non_regular_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let good = r#"{"claudeAiOauth":{"accessToken":"FAKE-token","expiresAt":4102444800000}}"#;
        // Symlink to a valid credentials file.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let linked = tmp.path().join("linked");
            fs::create_dir_all(&linked).expect("linked");
            fs::write(tmp.path().join("real.json"), good).expect("real");
            symlink(
                tmp.path().join("real.json"),
                linked.join(".credentials.json"),
            )
            .expect("symlink");
            assert!(read_claude_oauth_access_token(&linked, usage_now()).is_none());
        }
        // Oversized file.
        let big = tmp.path().join("big");
        fs::create_dir_all(&big).expect("big");
        let padding = " ".repeat(MAX_CLAUDE_CREDENTIALS_BYTES);
        fs::write(big.join(".credentials.json"), format!("{good}{padding}")).expect("big file");
        assert!(read_claude_oauth_access_token(&big, usage_now()).is_none());
        // Directory in place of the file.
        let dir = tmp.path().join("dir");
        fs::create_dir_all(dir.join(".credentials.json")).expect("dir creds");
        assert!(read_claude_oauth_access_token(&dir, usage_now()).is_none());
        // Control group: a plain file works, and expiry is exclusive.
        let ok = tmp.path().join("ok");
        fs::create_dir_all(&ok).expect("ok");
        fs::write(ok.join(".credentials.json"), good).expect("ok file");
        assert_eq!(
            read_claude_oauth_access_token(&ok, usage_now())
                .as_deref()
                .map(String::as_str),
            Some("FAKE-token")
        );
        let expired = OffsetDateTime::from_unix_timestamp(4_102_444_800).expect("ts");
        assert!(read_claude_oauth_access_token(&ok, expired).is_none());
    }

    #[test]
    fn credential_parser_never_echoes_secret_in_failures() {
        for body in [
            r#"{"claudeAiOauth":{"accessToken":"FAKE-token","expiresAt":"soon"}}"#,
            r#"{"claudeAiOauth":{"accessToken":" FAKE-token"}}"#,
            r#"{"claudeAiOauth":{"expiresAt":4102444800000}}"#,
            "FAKE-token not json",
        ] {
            assert!(
                claude_oauth_access_token_from_credentials(body.as_bytes(), usage_now()).is_none(),
                "{body}"
            );
        }
    }

    #[test]
    fn extra_usage_label_is_appended_once_and_only_when_enabled() {
        assert_eq!(with_extra_usage_label("max".into(), false), "max");
        assert_eq!(
            with_extra_usage_label("max".into(), true),
            "max (extra usage)"
        );
        assert_eq!(
            with_extra_usage_label("max (extra usage)".into(), true),
            "max (extra usage)"
        );
    }

    #[test]
    fn descriptor_stays_experimental_after_switch_is_implemented() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = ClaudeCodeAdapter::with_home(dir.path());
        assert_eq!(adapter.descriptor().maturity, Maturity::Experimental);
        assert_eq!(
            adapter.descriptor().capabilities,
            vec![
                ProviderCapability::AddAccount,
                ProviderCapability::SwitchAccount,
                ProviderCapability::DeleteAccount,
                ProviderCapability::LaunchTool,
            ]
        );
        assert!(
            !matches!(
                adapter.activate_account("claude-code-on-disk"),
                Err(Error::NotImplemented(_))
            ),
            "activate_account is implemented; NotImplemented would be a lie"
        );
    }

    const TARGET_ACCOUNT: &str = "acct-work";
    const ADDED_ACCOUNT: &str = "acct-new";
    const SIBLING_ACCOUNT: &str = "acct-keep";
    const LOGIN_SPAWN_OUTPUT: &str = "FAKE-subprocess-output-must-never-appear";

    fn managed_oauth_dir() -> std::path::PathBuf {
        Path::new(FIXTURE_ROOT).join("managed-oauth")
    }

    fn copy_managed_oauth(dir: &Path) {
        let src = managed_oauth_dir();
        fs::create_dir_all(dir).expect("managed dir");
        fs::copy(src.join(".credentials.json"), dir.join(".credentials.json"))
            .expect("copy credentials");
        fs::copy(src.join(".claude.json"), dir.join(".claude.json")).expect("copy identity");
    }

    fn login_writes_managed_oauth(dir: &Path) -> std::io::Result<i32> {
        copy_managed_oauth(dir);
        Ok(0)
    }

    fn login_exits_nonzero(dir: &Path) -> std::io::Result<i32> {
        fs::write(dir.join("partial"), b"incomplete")?;
        Ok(1)
    }

    fn login_ok_without_identity(dir: &Path) -> std::io::Result<i32> {
        fs::write(dir.join("unrelated.txt"), b"no identity pair")?;
        Ok(0)
    }

    fn login_fails_to_start(_dir: &Path) -> std::io::Result<i32> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            LOGIN_SPAWN_OUTPUT,
        ))
    }

    fn login_must_not_run(_dir: &Path) -> std::io::Result<i32> {
        panic!("claude auth login must not run");
    }

    fn login_records_env(dir: &Path) -> std::io::Result<i32> {
        fs::write(dir.join("login-dir.txt"), dir.to_string_lossy().as_bytes())?;
        copy_managed_oauth(dir);
        Ok(0)
    }

    struct SwitchEnv {
        live: tempfile::TempDir,
        data: tempfile::TempDir,
    }

    impl SwitchEnv {
        fn new() -> Self {
            let live = staged_home("switch-live");
            let data = tempfile::tempdir().expect("data dir");
            copy_managed_oauth(
                &data
                    .path()
                    .join("accounts/claude-code")
                    .join(TARGET_ACCOUNT),
            );
            Self { live, data }
        }

        fn adapter(&self) -> ClaudeCodeAdapter {
            ClaudeCodeAdapter::with_home(self.live.path())
                .with_data_dir(self.data.path())
                .with_tool_running(false)
        }

        fn backups(&self) -> BackupStore {
            BackupStore::new(self.data.path().join("backups"))
        }

        fn digest(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
            digest_claude(self.live.path())
        }

        fn live_objects(&self) -> (Map<String, Value>, Map<String, Value>) {
            let paths = claude_switch::live_paths(self.live.path());
            let credentials = ClaudeCodeAdapter::with_home(self.live.path())
                .read_optional_object(&paths.credentials)
                .expect("credentials")
                .expect("credentials present");
            let identity = ClaudeCodeAdapter::with_home(self.live.path())
                .read_optional_object(&paths.identity)
                .expect("identity")
                .expect("identity present");
            (credentials, identity)
        }
    }

    struct AddEnv {
        live: tempfile::TempDir,
        data: tempfile::TempDir,
    }

    impl AddEnv {
        fn new() -> Self {
            Self {
                live: staged_home("switch-live"),
                data: tempfile::tempdir().expect("data dir"),
            }
        }

        fn adapter(&self, runner: fn(&Path) -> std::io::Result<i32>) -> ClaudeCodeAdapter {
            ClaudeCodeAdapter::with_home(self.live.path())
                .with_data_dir(self.data.path())
                .with_login_runner(runner)
        }

        fn managed_dir(&self, account_id: &str) -> PathBuf {
            self.data
                .path()
                .join("accounts")
                .join("claude-code")
                .join(account_id)
        }

        fn digest(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
            digest_claude(self.live.path())
        }

        fn seed_managed(&self, account_id: &str) {
            copy_managed_oauth(&self.managed_dir(account_id));
        }

        fn seed_incomplete(&self, account_id: &str) {
            fs::create_dir_all(self.managed_dir(account_id)).expect("incomplete managed dir");
        }
    }

    fn digest_claude(home: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
        let mut out = std::collections::BTreeMap::new();
        collect_files(home, home, &mut out);
        out
    }

    fn collect_files(
        root: &Path,
        path: &Path,
        out: &mut std::collections::BTreeMap<String, Vec<u8>>,
    ) {
        let metadata = fs::symlink_metadata(path).unwrap_or_else(|error| {
            panic!("digest metadata for {}: {error}", path.display());
        });
        if metadata.is_file() {
            let rel = path.strip_prefix(root).expect("path under home");
            let key = rel
                .iter()
                .map(|component| component.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.insert(key, fs::read(path).expect("digest read"));
        } else if metadata.is_dir() {
            for entry in fs::read_dir(path).expect("digest read_dir") {
                collect_files(root, &entry.expect("dirent").path(), out);
            }
        }
    }

    fn files_except<'a>(
        tree: &'a std::collections::BTreeMap<String, Vec<u8>>,
        skip: &[&str],
    ) -> std::collections::BTreeMap<&'a str, &'a [u8]> {
        tree.iter()
            .filter(|(path, _)| !skip.contains(&path.as_str()))
            .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
            .collect()
    }

    fn digest_brief(tree: &std::collections::BTreeMap<String, Vec<u8>>) -> String {
        tree.iter()
            .map(|(path, bytes)| format!("{path} {}b", bytes.len()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn assert_switch_error_holds_no_secret(error: &Error) {
        assert_no_fake("activate_account Display", &error.to_string());
        assert_no_fake("activate_account Debug", &format!("{error:?}"));
    }

    fn assert_add_error_is_clean(error: &Error) {
        assert_no_fake("add_account Display", &error.to_string());
        assert_no_fake("add_account Debug", &format!("{error:?}"));
        assert!(
            !error.to_string().contains(LOGIN_SPAWN_OUTPUT),
            "add_account Display leaked subprocess output: {error}"
        );
    }

    fn assert_preserved_machine_fields(before: &Map<String, Value>, after: &Map<String, Value>) {
        for key in [
            "userID",
            "machineID",
            "mcpServers",
            "projects",
            "cachedUsageUtilization",
            "futureIdentityKey",
        ] {
            assert_eq!(
                before.get(key),
                after.get(key),
                "machine-scoped field {key} must be preserved"
            );
        }
    }

    #[test]
    fn activate_account_replaces_only_the_allowlisted_objects() {
        let env = SwitchEnv::new();
        let before = env.digest();
        let (before_credentials, before_identity) = env.live_objects();

        env.adapter()
            .activate_account(TARGET_ACCOUNT)
            .expect("switch");

        let after = env.digest();
        let (after_credentials, after_identity) = env.live_objects();
        let stored = claude_switch::load_stored_pair(
            &env.data
                .path()
                .join("accounts/claude-code")
                .join(TARGET_ACCOUNT),
            "claude-code",
        )
        .expect("load stored")
        .expect("stored pair");

        assert_eq!(after_credentials.get(OAUTH_KEY), Some(&stored.oauth));
        assert_eq!(after_identity.get(ACCOUNT_KEY), Some(&stored.account));
        assert_eq!(
            after_credentials.get("organizationUuid"),
            before_credentials.get("organizationUuid")
        );
        assert_eq!(
            after_credentials.get("futureCredentialKey"),
            before_credentials.get("futureCredentialKey")
        );
        assert_preserved_machine_fields(&before_identity, &after_identity);
        assert_eq!(
            files_except(&before, &[".claude/.credentials.json", ".claude.json"]),
            files_except(&after, &[".claude/.credentials.json", ".claude.json"]),
            "every other live-home file must be byte-identical; before={} after={}",
            digest_brief(&before),
            digest_brief(&after)
        );

        let accounts = env.adapter().list_accounts().expect("list after switch");
        let active = accounts
            .iter()
            .find(|account| account.id == TARGET_ACCOUNT)
            .expect("stored account");
        assert!(active.is_active);
        assert!(active.is_stored);
        assert_eq!(active.masked_identity.as_deref(), Some("****0002"));
        assert!(
            accounts
                .iter()
                .all(|account| account.id != ON_DISK_ACCOUNT_ID),
            "matching stored copy must replace the live row"
        );
        let json = serde_json::to_string(&accounts).expect("json");
        assert!(!json.contains('@'), "oauthAccount email leaked: {json}");
        assert_no_fake("list after switch", &json);
        assert!(
            !env.data.path().join("claude-code/switch.journal").exists(),
            "journal must be cleared after a successful switch"
        );
    }

    #[test]
    fn activate_account_writes_a_backup_before_the_first_mutation() {
        let env = SwitchEnv::new();
        let before = env.digest();

        let error = env
            .adapter()
            .with_fault(SwitchFault::AfterSnapshot)
            .activate_account(TARGET_ACCOUNT)
            .expect_err("injected failure after snapshot");
        assert!(
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains("previous account is still active"),
            "unexpected error: {error}"
        );
        assert_switch_error_holds_no_secret(&error);
        assert_eq!(
            before,
            env.digest(),
            "a failure after snapshot must not mutate the live home"
        );
        let listed = env.backups().list().expect("list backups");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].provider_id, "claude-code");
    }

    #[test]
    fn activate_account_restores_both_files_after_a_forced_first_write_failure() {
        let env = SwitchEnv::new();
        let before = env.digest();

        let error = env
            .adapter()
            .with_fault(SwitchFault::AfterFirstWrite)
            .activate_account(TARGET_ACCOUNT)
            .expect_err("injected failure after first write");
        assert!(
            error
                .to_string()
                .contains("previous account is still active"),
            "unexpected error: {error}"
        );
        assert_switch_error_holds_no_secret(&error);
        assert_eq!(
            before,
            env.digest(),
            "restore must return both live files after a mid-pair failure"
        );
    }

    #[test]
    fn activate_account_restores_both_files_after_a_forced_write_failure() {
        let env = SwitchEnv::new();
        let before = env.digest();

        let error = env
            .adapter()
            .with_fault(SwitchFault::AfterWrite)
            .activate_account(TARGET_ACCOUNT)
            .expect_err("injected failure after write");
        assert!(
            error
                .to_string()
                .contains("previous account is still active"),
            "unexpected error: {error}"
        );
        assert_switch_error_holds_no_secret(&error);
        assert_eq!(before, env.digest());
    }

    #[test]
    fn activate_account_rejects_an_unknown_account_without_touching_anything() {
        let env = SwitchEnv::new();
        let before = env.digest();
        let error = env
            .adapter()
            .activate_account("no-such-account")
            .expect_err("unknown account");
        assert!(
            matches!(error, Error::UnknownAccount(ref id) if id == "no-such-account"),
            "expected UnknownAccount, got {error:?}"
        );
        assert_eq!(before, env.digest());
        assert!(!env.data.path().join("backups").exists());
    }

    #[test]
    fn activate_account_rejects_a_path_escape_account_id_without_touching_anything() {
        let env = SwitchEnv::new();
        let before = env.digest();
        let error = env
            .adapter()
            .activate_account("../etc")
            .expect_err("escaped id");
        assert!(
            matches!(error, Error::UnknownAccount(ref id) if id == "../etc"),
            "expected UnknownAccount, got {error:?}"
        );
        assert_eq!(before, env.digest());
        assert!(!env.data.path().join("backups").exists());
    }

    #[test]
    fn activate_account_refuses_while_the_tool_is_running_and_writes_nothing() {
        let env = SwitchEnv::new();
        let before = env.digest();
        let error = env
            .adapter()
            .with_tool_running(true)
            .activate_account(TARGET_ACCOUNT)
            .expect_err("running tool");
        assert!(
            error.to_string().contains("appears to be running"),
            "user must be told what is running: {error}"
        );
        assert_switch_error_holds_no_secret(&error);
        assert_eq!(before, env.digest());
        assert!(!env.data.path().join("backups").exists());
    }

    #[test]
    fn activate_account_refuses_when_it_cannot_tell_whether_the_tool_is_running() {
        let env = SwitchEnv::new();
        let before = env.digest();
        let error = env
            .adapter()
            .with_tool_undetermined()
            .activate_account(TARGET_ACCOUNT)
            .expect_err("cannot tell");
        assert!(
            error.to_string().contains("could not determine"),
            "user must be told the check failed: {error}"
        );
        assert_switch_error_holds_no_secret(&error);
        assert_eq!(before, env.digest());
        assert!(!env.data.path().join("backups").exists());
    }

    #[test]
    fn activate_account_refuses_when_the_live_identity_file_is_missing() {
        let env = SwitchEnv::new();
        fs::remove_file(env.live.path().join(".claude.json")).expect("remove identity");
        let before = env.digest();
        let error = env
            .adapter()
            .activate_account(TARGET_ACCOUNT)
            .expect_err("missing identity");
        assert!(
            error.to_string().contains("refusing to invent"),
            "missing ~/.claude.json must refuse: {error}"
        );
        assert_switch_error_holds_no_secret(&error);
        assert_eq!(before, env.digest());
        assert!(!env.data.path().join("backups").exists());
    }

    #[test]
    fn activate_account_creates_credentials_when_the_live_file_is_missing() {
        let env = SwitchEnv::new();
        fs::remove_file(env.live.path().join(".claude/.credentials.json")).expect("remove creds");
        let (_, before_identity) = {
            let paths = claude_switch::live_paths(env.live.path());
            let identity = ClaudeCodeAdapter::with_home(env.live.path())
                .read_optional_object(&paths.identity)
                .expect("identity")
                .expect("identity present");
            ((), identity)
        };

        env.adapter()
            .activate_account(TARGET_ACCOUNT)
            .expect("switch into empty credentials");

        let (after_credentials, after_identity) = env.live_objects();
        assert_eq!(after_credentials.len(), 1);
        assert!(after_credentials.get(OAUTH_KEY).is_some());
        assert_preserved_machine_fields(&before_identity, &after_identity);
    }

    #[test]
    fn list_accounts_recovers_a_crashed_switch_from_the_journal() {
        let env = SwitchEnv::new();
        let before = env.digest();
        let store = env.backups();
        let paths = claude_switch::live_paths(env.live.path());
        let backup = store
            .snapshot(
                "claude-code",
                &[
                    paths.credentials.clone(),
                    paths.identity.clone(),
                    env.live.path().join(".claude/settings.json"),
                ],
            )
            .expect("snapshot");
        fs::write(
            &paths.credentials,
            r#"{"claudeAiOauth":{"accessToken":"FAKE-partial"}}"#,
        )
        .expect("partial credentials");
        fs::write(
            &paths.identity,
            r#"{"oauthAccount":{},"userID":"FAKE-partial"}"#,
        )
        .expect("partial identity");
        claude_switch::write_journal(
            &claude_switch::journal_path(env.data.path()),
            &backup,
            "claude-code",
        )
        .expect("journal");

        let accounts = env.adapter().list_accounts().expect("recover on list");
        assert_eq!(
            before,
            env.digest(),
            "list_accounts must restore both files from the journaled backup"
        );
        assert!(!env.data.path().join("claude-code/switch.journal").exists());
        assert!(accounts.iter().any(|account| account.is_active));
        assert_no_fake(
            "list after journal recover",
            &serde_json::to_string(&accounts).expect("json"),
        );
    }

    #[test]
    fn add_account_creates_a_managed_directory_and_lists_it() {
        let env = AddEnv::new();
        let before = env.digest();

        env.adapter(login_writes_managed_oauth)
            .add_account(ADDED_ACCOUNT)
            .expect("add");

        let dir = env.managed_dir(ADDED_ACCOUNT);
        assert!(dir.is_dir());
        assert!(dir.join(".credentials.json").is_file());
        assert!(dir.join(".claude.json").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir)
                .expect("managed dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "managed directory must be owner-only");
        }

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list after add");
        let added = accounts
            .iter()
            .find(|account| account.id == ADDED_ACCOUNT)
            .expect("added account");
        assert_eq!(added.auth_kind, AuthKind::OAuth);
        assert_eq!(added.masked_identity.as_deref(), Some("****0002"));
        assert!(!added.is_active);
        assert!(added.is_stored);
        assert!(accounts
            .iter()
            .any(|account| account.id == ON_DISK_ACCOUNT_ID && account.is_active));
        assert_eq!(before, env.digest());
        assert_no_fake(
            "list after add",
            &serde_json::to_string(&accounts).expect("json"),
        );
    }

    #[test]
    fn add_account_sets_both_isolated_config_directories() {
        let env = AddEnv::new();
        env.adapter(login_records_env)
            .add_account(ADDED_ACCOUNT)
            .expect("add");
        let recorded = env.managed_dir(ADDED_ACCOUNT).join("login-dir.txt");
        assert_eq!(
            fs::read_to_string(&recorded).expect("login dir"),
            env.managed_dir(ADDED_ACCOUNT).to_string_lossy()
        );
    }

    #[test]
    fn add_account_removes_the_directory_when_login_exits_nonzero() {
        let env = AddEnv::new();
        env.seed_managed(SIBLING_ACCOUNT);
        let before = env.digest();
        let sibling =
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join(".credentials.json")).expect("sibling");

        let error = env
            .adapter(login_exits_nonzero)
            .add_account(ADDED_ACCOUNT)
            .expect_err("nonzero login");
        assert!(
            error.to_string().contains("exited with status 1"),
            "{error}"
        );
        assert_add_error_is_clean(&error);
        assert!(fs::symlink_metadata(env.managed_dir(ADDED_ACCOUNT)).is_err());
        assert_eq!(
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join(".credentials.json")).expect("sibling"),
            sibling
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn add_account_removes_the_directory_when_login_writes_no_identity_pair() {
        let env = AddEnv::new();
        let error = env
            .adapter(login_ok_without_identity)
            .add_account(ADDED_ACCOUNT)
            .expect_err("missing pair");
        assert!(error.to_string().contains("was not created"), "{error}");
        assert_add_error_is_clean(&error);
        assert!(fs::symlink_metadata(env.managed_dir(ADDED_ACCOUNT)).is_err());
    }

    #[test]
    fn add_account_reports_a_spawn_failure_by_kind_and_path() {
        let env = AddEnv::new();
        let error = env
            .adapter(login_fails_to_start)
            .add_account(ADDED_ACCOUNT)
            .expect_err("spawn");
        assert!(error.to_string().contains("could not start"), "{error}");
        assert!(
            error
                .to_string()
                .contains(&env.managed_dir(ADDED_ACCOUNT).display().to_string()),
            "{error}"
        );
        assert_add_error_is_clean(&error);
        assert!(fs::symlink_metadata(env.managed_dir(ADDED_ACCOUNT)).is_err());
    }

    #[test]
    fn add_account_reuses_an_incomplete_slot_that_holds_no_identity_files() {
        let env = AddEnv::new();
        env.seed_incomplete(ADDED_ACCOUNT);
        env.adapter(login_writes_managed_oauth)
            .add_account(ADDED_ACCOUNT)
            .expect("reuse incomplete");
        assert!(env
            .managed_dir(ADDED_ACCOUNT)
            .join(".credentials.json")
            .is_file());
    }

    #[test]
    fn add_account_refuses_the_live_on_disk_id() {
        let env = AddEnv::new();
        let error = env
            .adapter(login_must_not_run)
            .add_account(ON_DISK_ACCOUNT_ID)
            .expect_err("reserved id");
        assert!(error.to_string().contains("reserved"), "{error}");
        assert_add_error_is_clean(&error);
    }

    #[test]
    fn add_account_refuses_an_unsafe_id_before_creating_anything() {
        let env = AddEnv::new();
        let error = env
            .adapter(login_must_not_run)
            .add_account("../etc")
            .expect_err("unsafe id");
        assert!(
            error.to_string().contains("not a safe path component"),
            "{error}"
        );
        assert_add_error_is_clean(&error);
        assert!(!env.data.path().join("accounts").exists());
    }

    #[test]
    fn add_account_refuses_an_existing_managed_directory_without_changing_it() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT);
        let before =
            fs::read(env.managed_dir(ADDED_ACCOUNT).join(".credentials.json")).expect("before");
        let error = env
            .adapter(login_must_not_run)
            .add_account(ADDED_ACCOUNT)
            .expect_err("exists");
        assert!(error.to_string().contains("already exists"), "{error}");
        assert_eq!(
            fs::read(env.managed_dir(ADDED_ACCOUNT).join(".credentials.json")).expect("after"),
            before
        );
    }

    #[test]
    fn delete_account_removes_the_directory_and_does_not_sign_out() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT);
        env.seed_managed(SIBLING_ACCOUNT);
        let before = env.digest();

        env.adapter(login_must_not_run)
            .delete_account(ADDED_ACCOUNT)
            .expect("delete");

        assert!(fs::symlink_metadata(env.managed_dir(ADDED_ACCOUNT)).is_err());
        assert!(env
            .managed_dir(SIBLING_ACCOUNT)
            .join(".credentials.json")
            .is_file());
        assert_eq!(before, env.digest());
        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list after delete");
        assert!(accounts.iter().all(|account| account.id != ADDED_ACCOUNT));
        assert!(accounts
            .iter()
            .any(|account| account.id == ON_DISK_ACCOUNT_ID && account.is_active));
    }

    #[test]
    fn delete_account_removes_an_incomplete_slot() {
        let env = AddEnv::new();
        env.seed_incomplete(ADDED_ACCOUNT);
        env.adapter(login_must_not_run)
            .delete_account(ADDED_ACCOUNT)
            .expect("delete incomplete");
        assert!(fs::symlink_metadata(env.managed_dir(ADDED_ACCOUNT)).is_err());
    }

    #[test]
    fn activate_account_rejects_an_incomplete_slot_without_touching_the_live_home() {
        let env = AddEnv::new();
        env.seed_incomplete(ADDED_ACCOUNT);
        let before = env.digest();
        let error = env
            .adapter(login_must_not_run)
            .with_tool_running(false)
            .activate_account(ADDED_ACCOUNT)
            .expect_err("incomplete");
        assert!(
            matches!(error, Error::UnknownAccount(ref id) if id == ADDED_ACCOUNT),
            "expected UnknownAccount, got {error:?}"
        );
        assert_eq!(before, env.digest());
        assert!(!env.data.path().join("backups").exists());
    }

    #[test]
    fn delete_account_rejects_an_unknown_id_without_changing_anything() {
        let env = AddEnv::new();
        let error = env
            .adapter(login_must_not_run)
            .delete_account("no-such-account")
            .expect_err("unknown");
        assert!(matches!(error, Error::UnknownAccount(_)));
    }

    #[test]
    fn legacy_listing_never_pairs_predecessor_identity_with_replacement_token() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let slot_dir = data.join("accounts/claude-code/legacy-slot");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"tok-old"},"organizationUuid":"org-old-0001"}"#,
        )
        .expect("write old creds");
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"old@example.com"}}"#,
        )
        .expect("write old identity");

        let token_before = super::super::legacy_slot_identity_token(
            &slot_dir,
            &[".credentials.json", ".claude.json"],
        )
        .expect("token before");

        // Case 1: One-shot replacement mid-listing must retry and yield the
        // replacement's identity paired with the replacement's own token — never
        // the predecessor's masked_identity with the replacement's token.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_hook = Arc::clone(&calls);
        let mut adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |slot| {
            if calls_for_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                fs::remove_dir_all(slot).expect("remove predecessor slot");
                fs::create_dir_all(slot).expect("recreate replacement slot");
                fs::write(
                    slot.join(".credentials.json"),
                    br#"{"claudeAiOauth":{"accessToken":"tok-new"},"organizationUuid":"org-new-9999"}"#,
                )
                .expect("write new creds");
                fs::write(
                    slot.join(".claude.json"),
                    br#"{"oauthAccount":{"emailAddress":"new@example.com"}}"#,
                )
                .expect("write new identity");
            }
        })));

        let accounts = adapter.list_accounts().expect("list during one-shot swap");
        let listed = accounts
            .iter()
            .find(|account| account.id == "legacy-slot")
            .expect("consistent replacement row listed after retry");
        let token_after = super::super::legacy_slot_identity_token(
            &slot_dir,
            &[".credentials.json", ".claude.json"],
        )
        .expect("token after");
        assert_ne!(token_before, token_after);
        assert_eq!(listed.masked_identity.as_deref(), Some("****9999"));
        assert_eq!(
            listed.account_incarnation.as_deref(),
            Some(token_after.as_str())
        );

        // Case 2: Continuous mutation across both verification attempts must
        // discard the unstable slot rather than returning a mismatched row.
        let seq = Arc::new(AtomicUsize::new(0));
        let seq_for_hook = Arc::clone(&seq);
        let mut unstable_adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        unstable_adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |slot| {
            let n = seq_for_hook.fetch_add(1, Ordering::SeqCst);
            fs::write(
                slot.join(".credentials.json"),
                format!(
                    r#"{{"claudeAiOauth":{{"accessToken":"tok-mut-{n}"}},"organizationUuid":"org-mut-{n:04}"}}"#
                ),
            )
            .expect("mutate creds");
        })));
        let unstable_accounts = unstable_adapter
            .list_accounts()
            .expect("list during continuous mutation");
        assert!(
            unstable_accounts
                .iter()
                .all(|account| account.id != "legacy-slot"),
            "continuously mutating legacy slot must be discarded: {unstable_accounts:?}"
        );
    }

    #[test]
    fn ambient_plan_with_owner_verifies_live_identity_and_discards_on_change() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        // Missing credentials with leftover .claude.json must discard orphan plan.
        let orphan_home = tempfile::tempdir().expect("orphan home");
        write_identity(
            orphan_home.path(),
            r#"{"oauthAccount":{"billingType":"max"}}"#,
        );
        let (orphan_plan, orphan_owner) = ClaudeCodeAdapter::with_home(orphan_home.path())
            .ambient_plan_with_owner()
            .expect("orphan plan lookup");
        assert_eq!(orphan_plan, None);
        assert_eq!(orphan_owner, None);

        // Stable live account returns plan and matching opaque ambient owner.
        let live_home = tempfile::tempdir().expect("live home");
        write_credentials(
            live_home.path(),
            r#"{"claudeAiOauth":{"accessToken":"tok-a"},"organizationUuid":"org-aaaa-0001"}"#,
        );
        write_identity(
            live_home.path(),
            r#"{"oauthAccount":{"billingType":"pro"}}"#,
        );
        let adapter = ClaudeCodeAdapter::with_home(live_home.path());
        let listed = adapter.list_accounts().expect("list live");
        let expected_inc = listed[0].account_incarnation.clone();
        assert!(expected_inc
            .as_deref()
            .is_some_and(|inc| inc.starts_with("ambient:")));
        let (plan, owner) = adapter
            .ambient_plan_with_owner()
            .expect("stable ambient plan");
        assert_eq!(plan.as_deref(), Some("pro"));
        assert_eq!(owner, Some((ON_DISK_ACCOUNT_ID.to_string(), expected_inc)));

        // Mid-collection live switch from account A to account B must discard A's plan.
        let switched = Arc::new(AtomicBool::new(false));
        let switched_for_hook = Arc::clone(&switched);
        let mut racing = ClaudeCodeAdapter::with_home(live_home.path());
        racing.ambient_plan_read_hook = Some(TestPathHook(Arc::new(move |home| {
            if !switched_for_hook.swap(true, Ordering::SeqCst) {
                write_credentials(
                    home,
                    r#"{"claudeAiOauth":{"accessToken":"tok-b"},"organizationUuid":"org-bbbb-0002"}"#,
                );
                write_identity(home, r#"{"oauthAccount":{"billingType":"team"}}"#);
            }
        })));
        let (raced_plan, raced_owner) = racing
            .ambient_plan_with_owner()
            .expect("raced ambient plan discards cleanly");
        assert_eq!(raced_plan, None);
        assert_eq!(raced_owner, None);

        // Empty, blank, or malformed credentials alongside a populated .claude.json
        // must never attribute a stale billingType as a verified current plan.
        let unusable_cases = [
            ("empty object", "{}"),
            ("empty oauth object", r#"{"claudeAiOauth":{}}"#),
            (
                "blank access token",
                r#"{"claudeAiOauth":{"accessToken":"   "}}"#,
            ),
            (
                "non-string access token",
                r#"{"claudeAiOauth":{"accessToken":12345}}"#,
            ),
            ("malformed json", "{not valid json"),
        ];
        for (label, payload) in unusable_cases {
            let bad_home = tempfile::tempdir().expect("bad home");
            write_credentials(bad_home.path(), payload);
            write_identity(bad_home.path(), r#"{"oauthAccount":{"billingType":"max"}}"#);
            let (plan, owner) = ClaudeCodeAdapter::with_home(bad_home.path())
                .ambient_plan_with_owner()
                .unwrap_or_else(|error| {
                    panic!("unusable credentials ({label}) must fail closed cleanly: {error}")
                });
            assert_eq!(plan, None, "plan must be discarded for {label}");
            assert_eq!(owner, None, "owner must be absent for {label}");
        }
    }

    #[test]
    fn registered_listing_revalidates_registry_binding_and_surfaces_tombstones_and_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let registry_path = paths::stored_accounts_path(&data);
        let registry = StoredAccountRegistry::new(registry_path.clone());

        registry
            .begin_add(
                "claude-code",
                "work",
                "Work A",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin A");
        let slot_dir = data.join("accounts/claude-code/work");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"tok-a"},"organizationUuid":"org-reg-0001"}"#,
        )
        .expect("write creds A");
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"a@example.com"}}"#,
        )
        .expect("write id A");
        registry
            .complete_add("claude-code", "work")
            .expect("complete A");
        registry
            .select_complete("claude-code", "work")
            .expect("select A");
        let inc_a = registry
            .account("claude-code", "work")
            .expect("account A")
            .account_incarnation;

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_hook = Arc::clone(&calls);
        let reg_path_for_hook = registry_path.clone();
        let mut adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |slot| {
            if calls_for_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                let reg = StoredAccountRegistry::new(reg_path_for_hook.clone());
                let _ = reg
                    .delete_hybrid_under_lock(
                        "claude-code",
                        "work",
                        None,
                        |_| Ok(()),
                        |_| {
                            fs::remove_dir_all(slot)?;
                            Ok(())
                        },
                    )
                    .expect("delete A");
                reg.begin_add(
                    "claude-code",
                    "work",
                    "Work B",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin B");
                fs::create_dir_all(slot).expect("mkdir B");
                fs::write(
                    slot.join(".credentials.json"),
                    br#"{"claudeAiOauth":{"accessToken":"tok-b"},"organizationUuid":"org-reg-9999"}"#,
                )
                .expect("write creds B");
                fs::write(
                    slot.join(".claude.json"),
                    br#"{"oauthAccount":{"emailAddress":"b@example.com"}}"#,
                )
                .expect("write id B");
                reg.complete_add("claude-code", "work").expect("complete B");
            }
        })));

        let accounts = adapter
            .list_accounts()
            .expect("list across registered replacement");
        let work = accounts
            .iter()
            .find(|account| account.id == "work")
            .expect("work listed after retry");
        let inc_b = registry
            .account("claude-code", "work")
            .expect("account B")
            .account_incarnation;
        assert_ne!(inc_a, inc_b);
        assert_eq!(work.masked_identity.as_deref(), Some("****9999"));
        assert_eq!(work.account_incarnation.as_deref(), Some(inc_b.as_str()));
        assert!(
            !work.is_selected_for_launch,
            "replacement B must not inherit predecessor A's selection state"
        );

        // Interrupted deletion tombstone must remain visible with its registered incarnation.
        registry
            .begin_delete("claude-code", "work")
            .expect("mark deleting");
        fs::remove_dir_all(&slot_dir).expect("remove dir simulating crash before final commit");
        let plain_adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        let with_tombstone = plain_adapter
            .list_accounts()
            .expect("list surfaces tombstone");
        let tombstone = with_tombstone
            .iter()
            .find(|account| account.id == "work")
            .expect("missing-material Deleting tombstone must remain visible for recovery");
        assert!(tombstone.is_incomplete);
        assert!(!tombstone.is_selected_for_launch);
        assert_eq!(
            tombstone.account_incarnation.as_deref(),
            Some(inc_b.as_str())
        );

        // Corrupted stored-accounts.json must propagate an error instead of falling back to empty.
        fs::write(&registry_path, b"{not valid json").expect("corrupt registry");
        assert!(
            plain_adapter.list_accounts().is_err(),
            "corrupted registry must fail closed instead of falling back to legacy tokens"
        );
    }

    #[test]
    fn two_slot_selection_switch_during_listing_never_returns_two_selected_accounts() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let registry_path = paths::stored_accounts_path(&data);
        let registry = StoredAccountRegistry::new(registry_path.clone());

        for (id, suffix) in [("acct-a", "0001"), ("acct-b", "0002")] {
            registry
                .begin_add(
                    "claude-code",
                    id,
                    id,
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin");
            let slot_dir = data.join("accounts/claude-code").join(id);
            fs::create_dir_all(&slot_dir).expect("mkdir");
            fs::write(
                slot_dir.join(".credentials.json"),
                format!(
                    r#"{{"claudeAiOauth":{{"accessToken":"tok-{id}"}},"organizationUuid":"org-{suffix}"}}"#
                ),
            )
            .expect("write creds");
            fs::write(
                slot_dir.join(".claude.json"),
                format!(r#"{{"oauthAccount":{{"emailAddress":"{id}@example.com"}}}}"#),
            )
            .expect("write id");
            registry.complete_add("claude-code", id).expect("complete");
        }
        registry
            .select_complete("claude-code", "acct-a")
            .expect("select a");

        let switched = Arc::new(AtomicBool::new(false));
        let switched_for_hook = Arc::clone(&switched);
        let reg_path_for_hook = registry_path.clone();
        let mut adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |_slot| {
            if !switched_for_hook.swap(true, Ordering::SeqCst) {
                let reg = StoredAccountRegistry::new(reg_path_for_hook.clone());
                reg.select_complete("claude-code", "acct-b")
                    .expect("switch to b");
            }
        })));

        let accounts = adapter.list_accounts().expect("list during switch");
        let selected: Vec<&str> = accounts
            .iter()
            .filter(|account| account.is_selected_for_launch)
            .map(|account| account.id.as_str())
            .collect();
        assert_eq!(
            selected,
            vec!["acct-b"],
            "listing must reconcile against one final snapshot and never expose two selected accounts"
        );
    }

    #[test]
    fn managed_plan_requires_usable_stable_oauth_credentials() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let slot_dir = data.join("accounts/claude-code/work");
        fs::create_dir_all(&slot_dir).expect("mkdir");
        fs::write(
            slot_dir.join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"tok-a"}}"#,
        )
        .expect("write creds");
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"billingType":"max"}}"#,
        )
        .expect("write id");

        let account = StoredAccountMetadata {
            id: "work".to_owned(),
            provider_id: "claude-code".to_owned(),
            label: "Work".to_owned(),
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
            state: StoredAccountState::Complete,
            is_selected: true,
            account_incarnation: "inc-1".to_owned(),
        };

        // Mid-read credential change must discard the plan.
        let mutated = Arc::new(AtomicBool::new(false));
        let mutated_for_hook = Arc::clone(&mutated);
        let mut racing = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        racing.managed_plan_read_hook = Some(TestPathHook(Arc::new(move |slot| {
            if !mutated_for_hook.swap(true, Ordering::SeqCst) {
                fs::write(
                    slot.join(".credentials.json"),
                    br#"{"claudeAiOauth":{"accessToken":"tok-b"}}"#,
                )
                .expect("swap creds");
            }
        })));
        assert_eq!(
            racing
                .plan_label_for_account(&account)
                .expect("raced managed plan"),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn launch_spec_rejects_symlinked_credential_files_and_managed_dir() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let slot_dir = data.join("accounts/claude-code/work");
        let decoy_dir = dir.path().join("decoy");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::create_dir_all(&decoy_dir).expect("mkdir decoy");

        let valid_creds = br#"{"claudeAiOauth":{"accessToken":"tok-valid"}}"#;
        let valid_id = br#"{"oauthAccount":{"emailAddress":"valid@example.com"}}"#;
        fs::write(slot_dir.join(".credentials.json"), valid_creds).expect("write slot creds");
        fs::write(slot_dir.join(".claude.json"), valid_id).expect("write slot id");
        fs::write(decoy_dir.join(".credentials.json"), valid_creds).expect("write decoy creds");
        fs::write(decoy_dir.join(".claude.json"), valid_id).expect("write decoy id");

        let account = StoredAccountMetadata {
            id: "work".to_owned(),
            provider_id: "claude-code".to_owned(),
            label: "Work".to_owned(),
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
            state: StoredAccountState::Complete,
            is_selected: true,
            account_incarnation: "inc-1".to_owned(),
        };
        let adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        adapter
            .launch_spec(&account)
            .expect("regular managed files pass launch_spec");

        // Case 1: Symlinked .credentials.json must fail closed.
        fs::remove_file(slot_dir.join(".credentials.json")).expect("rm creds");
        symlink(
            decoy_dir.join(".credentials.json"),
            slot_dir.join(".credentials.json"),
        )
        .expect("symlink creds");
        assert!(matches!(
            adapter.launch_spec(&account),
            Err(Error::ConfigRead { .. })
        ));

        // Case 2: Symlinked .claude.json must fail closed.
        fs::remove_file(slot_dir.join(".credentials.json")).expect("rm creds link");
        fs::write(slot_dir.join(".credentials.json"), valid_creds).expect("restore creds");
        fs::remove_file(slot_dir.join(".claude.json")).expect("rm id");
        symlink(
            decoy_dir.join(".claude.json"),
            slot_dir.join(".claude.json"),
        )
        .expect("symlink id");
        assert!(matches!(
            adapter.launch_spec(&account),
            Err(Error::ConfigRead { .. })
        ));

        // Case 3: Symlinked managed account directory itself must fail closed.
        fs::remove_dir_all(&slot_dir).expect("rm slot dir");
        symlink(&decoy_dir, &slot_dir).expect("symlink slot dir");
        assert!(matches!(
            adapter.launch_spec(&account),
            Err(Error::ConfigRead { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_or_symlinked_registered_claude_slot_stays_visible_as_incomplete() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data));
        let work = registry
            .begin_add(
                "claude-code",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        registry
            .complete_add("claude-code", "work")
            .expect("complete");

        let slot_dir = data.join("accounts/claude-code/work");
        let decoy = dir.path().join("decoy.json");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(&decoy, br#"{"claudeAiOauth":{"accessToken":"tok"}}"#).expect("write decoy");
        symlink(&decoy, slot_dir.join(".credentials.json")).expect("symlink creds");
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"a@example.com"}}"#,
        )
        .expect("write id");

        let adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        let listed = adapter.list_accounts().expect("list unreadable claude");
        let row = listed
            .iter()
            .find(|account| account.id == "work")
            .expect("registered unreadable claude slot must stay visible for deletion recovery");
        assert!(row.is_stored);
        assert!(row.is_incomplete);
        assert!(!row.is_selected_for_launch);
        assert_eq!(
            row.account_incarnation.as_deref(),
            Some(work.account_incarnation.as_str())
        );

        // Replacing the managed slot directory itself with a symlink must also keep
        // the registered account visible as incomplete without following the symlink.
        let decoy_dir = dir.path().join("decoy-slot");
        fs::create_dir_all(&decoy_dir).expect("mkdir decoy slot");
        fs::write(
            decoy_dir.join(".credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"tok-decoy"}}"#,
        )
        .expect("write decoy creds");
        fs::write(
            decoy_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"decoy@example.com"}}"#,
        )
        .expect("write decoy id");
        fs::remove_dir_all(&slot_dir).expect("rm slot dir");
        symlink(&decoy_dir, &slot_dir).expect("symlink slot dir");

        let listed_symlink_dir = adapter.list_accounts().expect("list symlinked claude dir");
        let dir_row = listed_symlink_dir
            .iter()
            .find(|account| account.id == "work")
            .expect("registered symlinked claude slot dir must stay visible for deletion recovery");
        assert!(dir_row.is_stored);
        assert!(dir_row.is_incomplete);
        assert!(!dir_row.is_selected_for_launch);
        assert_eq!(
            dir_row.account_incarnation.as_deref(),
            Some(work.account_incarnation.as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn observe_models_for_account_reads_managed_model_catalog_cache_and_refuses_symlinks() {
        use crate::account_authority::{
            ModelAccessOutcome, ModelCatalogSourceKind, ObservationOutcome,
        };
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        fs::create_dir_all(&home).expect("mkdir home");
        fs::create_dir_all(&data).expect("mkdir data");

        let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data));
        let work = registry
            .begin_add(
                "claude-code",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        registry
            .complete_add("claude-code", "work")
            .expect("complete");
        let slot_dir = data.join("accounts/claude-code/work");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");

        let adapter = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        // Without a managed model catalog cache, observation stays Unknown (even if ambient home has one).
        let ambient_catalog_dir = home.join(".claude/cache/model-catalog");
        fs::create_dir_all(&ambient_catalog_dir).expect("mkdir ambient");
        let sample = serde_json::json!({
            "version": 2,
            "fetchedAt": 1_797_889_531_499i64,
            "catalog": {
                "surface": "cc",
                "config": {
                    "models": [
                        {
                            "id": "claude-opus-5-6",
                            "section": "main",
                            "thinking": {
                                "type": "effort",
                                "effort_options": [{"id": "low"}, {"id": "medium"}, {"id": "high"}, {"id": "xhigh"}, {"id": "max"}]
                            }
                        }
                    ]
                }
            }
        });
        fs::write(
            ambient_catalog_dir.join("ambient.json"),
            serde_json::to_vec(&sample).expect("json"),
        )
        .expect("write ambient");
        let mut complete_account = work.clone();
        complete_account.state = StoredAccountState::Complete;
        let without_managed = adapter
            .observe_models_for_account(&complete_account)
            .expect("observe without managed cache");
        assert_eq!(without_managed.outcome, ObservationOutcome::Unknown);

        // With a managed model catalog cache, observation returns Observed with parsed efforts.
        let managed_catalog_dir = slot_dir.join("cache/model-catalog");
        fs::create_dir_all(&managed_catalog_dir).expect("mkdir managed catalog");
        fs::write(
            managed_catalog_dir.join("managed.json"),
            serde_json::to_vec(&sample).expect("json"),
        )
        .expect("write managed");
        let observed = adapter
            .observe_models_for_account(&complete_account)
            .expect("observe with managed cache");
        assert_eq!(observed.outcome, ObservationOutcome::Observed);
        let content = observed.content.expect("models content");
        assert_eq!(content.models.len(), 1);
        assert_eq!(content.models[0].model_id, "claude-opus-5-6");
        assert_eq!(
            content.models[0].supported_efforts,
            Some(vec![
                "low".to_string(),
                "medium".to_string(),
                "high".to_string(),
                "xhigh".to_string(),
                "max".to_string()
            ])
        );
        assert_eq!(content.models[0].access, ModelAccessOutcome::UnknownAccess);
        assert_eq!(
            content.provenance.expect("provenance").source_kind,
            ModelCatalogSourceKind::ManagedHomeCache
        );

        // Replacing the managed catalog JSON with a symlink fails closed.
        fs::remove_file(managed_catalog_dir.join("managed.json")).expect("rm");
        symlink(
            ambient_catalog_dir.join("ambient.json"),
            managed_catalog_dir.join("managed.json"),
        )
        .expect("symlink");
        let failed = adapter
            .observe_models_for_account(&complete_account)
            .expect("observe symlinked cache");
        assert!(matches!(failed.outcome, ObservationOutcome::Failed { .. }));
    }

    /// The catalog shape Claude Code 2.1 writes, reduced to one model of each kind and
    /// carrying the neighbouring fields that observation must ignore.
    fn native_catalog_fixture() -> serde_json::Value {
        serde_json::json!({
            "version": 2,
            "fetchedAt": 1_797_889_531_499i64,
            "staleAt": 1_797_893_131_499i64,
            "catalog": {
                "surface": "cc",
                "state": {"selected": null},
                "config": {
                    "id": "catalog",
                    "provider_alias_targets": {},
                    "safeguard_fallback_notices": {},
                    "settings_vocabulary": {},
                    "models": [
                        {
                            "id": "claude-opus-5-5",
                            "name": "Opus",
                            "section": "main",
                            "min_claude_code_version": "2.1.0",
                            "thinking": {
                                "type": "effort",
                                "description": "text",
                                "effort_options": [
                                    {"id": "low", "name": "Low"},
                                    {"id": "medium", "name": "Medium", "badge": {"message": "Recommended"}},
                                    {"id": "max", "name": "Max", "tooltip": {"content": "text"}},
                                    {"id": "a-future-level", "name": "Future"}
                                ]
                            },
                            "runtime": {
                                "max_input_tokens": 1_000_000,
                                "effort_levels": ["low", "medium", "max"],
                                "default_effort": "medium"
                            }
                        },
                        {
                            "id": "claude-aux-fixture",
                            "section": "overflow",
                            "auto_permission_mode": "off",
                            "thinking": {"type": "none"},
                            "runtime": {"max_input_tokens": 200_000}
                        },
                        {"id": "claude-future-1", "thinking": {"type": "a-future-type"}}
                    ]
                }
            }
        })
    }

    #[test]
    fn auxiliary_model_is_identified_from_catalog_attributes_only() {
        let aux = |value: &serde_json::Value| {
            managed_auxiliary_model_id_from_catalog(value.to_string().as_bytes())
        };
        // Present: the overflow non-thinking entry, whatever its slug.
        assert_eq!(
            aux(&native_catalog_fixture()).as_deref(),
            Some("claude-aux-fixture")
        );
        let mut renamed = native_catalog_fixture();
        renamed["catalog"]["config"]["models"][1]["id"] = "claude-aux-renamed".into();
        assert_eq!(aux(&renamed).as_deref(), Some("claude-aux-renamed"));
        // Absent: no overflow entry means None, never a hardcoded fallback.
        let mut none = native_catalog_fixture();
        none["catalog"]["config"]["models"]
            .as_array_mut()
            .unwrap()
            .remove(1);
        assert_eq!(aux(&none), None);
        // An overflow entry that thinks or has efforts is not auxiliary.
        let mut thinking = native_catalog_fixture();
        thinking["catalog"]["config"]["models"][1]["thinking"] = serde_json::json!({
            "type": "effort", "effort_options": [{"id": "low"}]
        });
        assert_eq!(aux(&thinking), None);
        // Ambiguous designation fails closed.
        let mut two = native_catalog_fixture();
        let extra = serde_json::json!({
            "id": "claude-aux-two", "section": "overflow", "thinking": {"type": "none"}
        });
        two["catalog"]["config"]["models"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        assert_eq!(aux(&two), None);
        assert_eq!(managed_auxiliary_model_id_from_catalog(b"not json"), None);
    }

    #[cfg(unix)]
    /// Payloads that must never yield a catalog, whatever else they contain.
    fn malformed_catalogs() -> Vec<(&'static str, Vec<u8>)> {
        let with_models = |models: serde_json::Value| {
            let mut root = native_catalog_fixture();
            root["catalog"]["config"]["models"] = models;
            root.to_string().into_bytes()
        };
        let mut truncated = native_catalog_fixture().to_string().into_bytes();
        truncated.pop();
        let mut state_only = native_catalog_fixture();
        state_only["catalog"]
            .as_object_mut()
            .expect("catalog object")
            .remove("config");
        let too_many = (0..=MAX_CLAUDE_MODEL_CATALOG_MODELS)
            .map(|index| serde_json::json!({"id": format!("claude-{index}")}))
            .collect::<Vec<_>>();
        vec![
            ("empty", Vec::new()),
            ("truncated", truncated),
            ("not an object", b"[]".to_vec()),
            ("no config", state_only.to_string().into_bytes()),
            ("models not an array", with_models(serde_json::json!({}))),
            ("no models", with_models(serde_json::json!([]))),
            (
                "model without id",
                with_models(serde_json::json!([{"name": "x"}])),
            ),
            (
                "unsafe id",
                with_models(serde_json::json!([{"id": "--model x"}])),
            ),
            (
                "duplicate id",
                with_models(serde_json::json!([{"id": "claude-a"}, {"id": "claude-a"}])),
            ),
            ("too many models", with_models(serde_json::json!(too_many))),
            (
                "oversized",
                vec![b' '; MAX_CLAUDE_MODEL_CATALOG_BYTES as usize + 1],
            ),
        ]
    }

    #[cfg(unix)]
    #[test]
    fn managed_model_catalog_accepts_the_native_schema_and_refuses_malformed_payloads() {
        let (fetched_at, observed) =
            parse_managed_claude_model_catalog(native_catalog_fixture().to_string().as_bytes())
                .expect("native schema");
        assert_eq!(fetched_at, Some(1_797_889_531_499));
        let models = observed
            .models
            .into_iter()
            .map(|model| (model.model_id, model.supported_efforts))
            .collect::<Vec<_>>();
        let efforts = ["low", "medium", "max"].map(str::to_string).to_vec();
        assert_eq!(
            models,
            [
                ("claude-aux-fixture".to_string(), None),
                ("claude-future-1".to_string(), None),
                ("claude-opus-5-5".to_string(), Some(efforts)),
            ]
        );
        for (case, bytes) in malformed_catalogs() {
            assert!(
                parse_managed_claude_model_catalog(&bytes).is_err(),
                "{case} must fail closed"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn automatic_mode_login_kills_and_reaps_child_on_cancel() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = ClaudeCodeAdapter::with_home(dir.path());
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exec sleep 30"]);
        let start = Instant::now();
        let task = tokio::spawn(async move {
            adapter
                .run_cancellable_claude_login(command, cancel_rx, Duration::from_secs(30))
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_tx.send(true).expect("send cancel");
        let outcome = task.await.expect("join");
        assert!(matches!(
            outcome,
            Err(crate::providers::OAuthLoginRunError::Cancelled)
        ));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "cancel should terminate child promptly"
        );
    }

    #[test]
    fn parse_cli_auth_status_parses_logged_in_and_rejects_non_oauth_or_invalid() {
        let logged_in = br#"{
            "loggedIn": true,
            "authMethod": "claude.ai",
            "apiProvider": "firstParty",
            "configDirectory": "/tmp/accounts/claude-code/Melt",
            "loginExpiresAt": "2027-01-27T00:51:55.310Z",
            "orgId": "11111111-1111-1111-1111-111111111111",
            "subscriptionType": "team",
            "storedClaudeAiLogin": true,
            "planTier": "other",
            "storedLoginOrganizationUuid": "40339d8a-9a18-4646-9800-099ed77cfa86"
        }"#;
        let parsed = parse_cli_auth_status(logged_in).expect("logged in oauth status");
        assert_eq!(parsed.masked_identity.as_deref(), Some("****fa86"));
        assert_eq!(parsed.plan_label.as_deref(), Some("team"));
        assert_eq!(
            parsed
                .expires_at
                .and_then(rfc3339_from_epoch_millis_u64)
                .as_deref(),
            Some("2027-01-27T00:51:55.31Z")
        );

        let fallback_org_id = br#"{
            "loggedIn": true,
            "authMethod": "claude.ai",
            "orgId": "40339d8a-9a18-4646-9800-099ed77c9999",
            "loginExpiresAt": null
        }"#;
        let parsed_fallback = parse_cli_auth_status(fallback_org_id).expect("orgId fallback");
        assert_eq!(parsed_fallback.masked_identity.as_deref(), Some("****9999"));
        assert_eq!(parsed_fallback.expires_at, None);
        assert_eq!(parsed_fallback.plan_label, None);

        let not_logged_in = br#"{
            "loggedIn": false,
            "authMethod": "none",
            "loginExpiresAt": null
        }"#;
        assert_eq!(parse_cli_auth_status(not_logged_in), None);

        let api_key_only = br#"{
            "loggedIn": true,
            "authMethod": "api_key",
            "storedClaudeAiLogin": false
        }"#;
        assert_eq!(parse_cli_auth_status(api_key_only), None);

        assert_eq!(parse_cli_auth_status(b"not-json"), None);
        assert_eq!(parse_cli_auth_status(b""), None);
        assert_eq!(parse_cli_auth_status(b"[]"), None);
    }

    #[test]
    fn cli_auth_status_backed_claude_account_finishes_lists_and_launches_without_credentials_file()
    {
        fn stub_auth_status_runner(managed_dir: Option<&Path>) -> std::io::Result<Vec<u8>> {
            if managed_dir.is_some() {
                Ok(br#"{
                    "loggedIn": true,
                    "authMethod": "claude.ai",
                    "apiProvider": "firstParty",
                    "loginExpiresAt": "2027-01-27T00:51:55.310Z",
                    "orgId": "40339d8a-9a18-4646-9800-099ed77cfa86",
                    "subscriptionType": "team",
                    "storedClaudeAiLogin": true,
                    "storedLoginOrganizationUuid": "40339d8a-9a18-4646-9800-099ed77cfa86"
                }"#
                .to_vec())
            } else {
                Ok(br#"{
                    "loggedIn": true,
                    "authMethod": "claude.ai",
                    "loginExpiresAt": "2028-06-15T12:00:00.000Z",
                    "orgId": "ambient-org-uuid-5678",
                    "subscriptionType": "pro",
                    "storedClaudeAiLogin": true
                }"#
                .to_vec())
            }
        }

        fn stub_logged_out_runner(_managed_dir: Option<&Path>) -> std::io::Result<Vec<u8>> {
            Ok(br#"{"loggedIn":false,"authMethod":"none","loginExpiresAt":null}"#.to_vec())
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        fs::create_dir_all(&home).expect("mkdir home");
        fs::create_dir_all(&data).expect("mkdir data");

        let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data));
        let account = registry
            .begin_add(
                "claude-code",
                "mac-work",
                "Mac Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        let slot_dir = managed_account_dir(&data, "claude-code", "mac-work");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        // Only `.claude.json` is written on disk (macOS Claude Code stores OAuth
        // credentials in Keychain instead of `.credentials.json`).
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"user@example.com"}}"#,
        )
        .expect("write .claude.json");
        assert!(!slot_dir.join(".credentials.json").exists());

        let adapter = ClaudeCodeAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_auth_status_runner(stub_auth_status_runner);

        adapter
            .finish_pending_oauth_login(&slot_dir)
            .expect("finish login with claude auth status delegation");
        assert!(adapter.has_oauth_material(&slot_dir));

        let logged_out_adapter = ClaudeCodeAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_auth_status_runner(stub_logged_out_runner);
        assert!(!logged_out_adapter.has_oauth_material(&slot_dir));
        assert!(logged_out_adapter
            .finish_pending_oauth_login(&slot_dir)
            .is_err());

        registry
            .complete_add("claude-code", "mac-work")
            .expect("complete");

        let listed = adapter.list_accounts().expect("list accounts");
        let ambient = listed
            .iter()
            .find(|item| item.id == ON_DISK_ACCOUNT_ID)
            .expect("ambient live slot listed via claude auth status");
        assert!(ambient.is_active);
        assert!(!ambient.is_stored);
        assert_eq!(ambient.auth_kind, AuthKind::OAuth);
        assert_eq!(ambient.masked_identity.as_deref(), Some("****5678"));
        assert_eq!(ambient.expires_at.as_deref(), Some("2028-06-15T12:00:00Z"));

        let row = listed
            .iter()
            .find(|item| item.id == "mac-work")
            .expect("managed account listed via claude auth status");
        assert!(row.is_stored);
        assert!(!row.is_incomplete);
        assert_eq!(row.auth_kind, AuthKind::OAuth);
        assert_eq!(row.masked_identity.as_deref(), Some("****fa86"));
        assert_eq!(row.expires_at.as_deref(), Some("2027-01-27T00:51:55.31Z"));
        assert_eq!(
            row.account_incarnation.as_deref(),
            Some(account.account_incarnation.as_str())
        );

        let completed = registry
            .complete("claude-code", "mac-work")
            .expect("complete metadata");
        let spec = adapter
            .launch_spec(&completed)
            .expect("launch_spec succeeds without .credentials.json");
        assert_eq!(spec.program, Path::new("claude"));
        let plain_env = spec.plain_environment();
        assert!(plain_env
            .iter()
            .any(|(k, v)| k == "CLAUDE_CONFIG_DIR" && v == slot_dir.as_os_str()));
        assert!(plain_env
            .iter()
            .any(|(k, v)| k == "CLAUDE_SECURESTORAGE_CONFIG_DIR" && v == slot_dir.as_os_str()));

        assert_eq!(
            adapter
                .plan_label_for_account(&completed)
                .expect("plan label"),
            Some("team".to_string())
        );

        let activate_err = adapter
            .activate_account("mac-work")
            .expect_err("keychain-backed account should direct user to isolated launch");
        assert!(
            matches!(activate_err, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {activate_err:?}"
        );
        assert!(
            activate_err.to_string().contains("CLAUDE_CONFIG_DIR"),
            "error should explain isolated launch: {activate_err}"
        );

        // Live usage returns empty snapshots cleanly without touching Keychain.
        assert!(adapter
            .quota_for_account(&completed)
            .expect("quota")
            .is_empty());
        assert!(adapter.quota().expect("ambient quota").is_empty());
    }

    #[test]
    fn parse_claude_control_usage_response_parses_real_payload_and_ignores_other_lines() {
        let now = OffsetDateTime::from_unix_timestamp(1_798_761_600).expect("valid timestamp");
        let valid = br#"{
            "type": "control_response",
            "response": {
                "subtype": "success",
                "request_id": "cam-usage",
                "response": {
                    "rate_limits_available": true,
                    "subscription_type": "team",
                    "rate_limits": {
                        "five_hour": {
                            "utilization": 10,
                            "utilization_precise": 10.3,
                            "resets_at": "2027-01-01T05:00:00Z"
                        },
                        "seven_day": {
                            "utilization": 95,
                            "utilization_precise": 95,
                            "resets_at": "2027-01-07T00:00:00Z"
                        },
                        "seven_day_opus": null,
                        "seven_day_sonnet": null,
                        "extra_usage": {
                            "is_enabled": true
                        }
                    }
                }
            }
        }"#;
        let (snapshots, extra_usage, plan) =
            parse_claude_control_usage_response("mac-work", valid, now)
                .expect("valid control_response");
        assert_eq!(snapshots.len(), 2);
        assert_eq!(snapshots[0].account_id, "mac-work");
        assert_eq!(snapshots[0].window_label.as_deref(), Some("5h"));
        assert!((snapshots[0].utilization - 0.103).abs() < 1e-5);
        assert_eq!(
            snapshots[0].resets_at.as_deref(),
            Some("2027-01-01T05:00:00Z")
        );
        assert_eq!(snapshots[1].window_label.as_deref(), Some("7d"));
        assert!((snapshots[1].utilization - 0.95).abs() < 1e-5);
        assert_eq!(
            snapshots[1].resets_at.as_deref(),
            Some("2027-01-07T00:00:00Z")
        );
        assert!(extra_usage);
        assert_eq!(plan.as_deref(), Some("Team"));

        // Pro and Max subscription_type normalization.
        for (raw, expected) in [("pro", "Pro"), ("max", "Max")] {
            let line = format!(
                r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"cam-usage","response":{{"rate_limits_available":true,"subscription_type":"{raw}","rate_limits":{{"five_hour":{{"utilization_precise":12.5}}}}}}}}}}"#
            );
            let (_, extra, label) =
                parse_claude_control_usage_response("acct", line.as_bytes(), now)
                    .expect("subscription_type");
            assert!(!extra);
            assert_eq!(label.as_deref(), Some(expected));
        }

        // Rejected / ignored cases.
        let ignored_cases: &[&[u8]] = &[
            // Non-control system/init line.
            br#"{"type":"system","subtype":"init","session_id":"abc"}"#,
            // rate_limits_available: false.
            br#"{"type":"control_response","response":{"subtype":"success","request_id":"cam-usage","response":{"rate_limits_available":false,"rate_limits":{"five_hour":{"utilization":10}}}}}"#,
            // Mismatched request_id.
            br#"{"type":"control_response","response":{"subtype":"success","request_id":"other-req","response":{"rate_limits_available":true,"rate_limits":{"five_hour":{"utilization":10}}}}}"#,
            // Non-success subtype.
            br#"{"type":"control_response","response":{"subtype":"error","request_id":"cam-usage","error":"not authenticated"}}"#,
            // Malformed JSON / empty / non-object.
            b"",
            b"{not valid json",
            b"[]",
        ];
        for case in ignored_cases {
            assert!(
                parse_claude_control_usage_response("mac-work", case, now).is_none(),
                "must ignore/reject: {}",
                String::from_utf8_lossy(case)
            );
        }
    }

    #[test]
    fn relay_oauth_file_satisfies_token_read_material_identity_listing_and_launch_without_cli_probe(
    ) {
        static AUTH_STATUS_CALLS: AtomicUsize = AtomicUsize::new(0);
        fn forbidden_auth_status_runner(managed_dir: Option<&Path>) -> std::io::Result<Vec<u8>> {
            if managed_dir.is_some() {
                AUTH_STATUS_CALLS.fetch_add(1, Ordering::SeqCst);
                panic!(
                    "claude auth status / Keychain probe must not run for a managed home when .relay-oauth.json is valid"
                );
            }
            Ok(br#"{"loggedIn":false,"authMethod":"none"}"#.to_vec())
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        fs::create_dir_all(&home).expect("mkdir home");
        fs::create_dir_all(&data).expect("mkdir data");

        let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data));
        let account = registry
            .begin_add(
                "claude-code",
                "mac-relay",
                "Mac Relay",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        let slot_dir = managed_account_dir(&data, "claude-code", "mac-relay");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join(".relay-oauth.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"FAKE-relay-access","refreshToken":"FAKE-relay-refresh","expiresAt":{FAR_FUTURE_MS}}},"organizationUuid":"40339d8a-9a18-4646-9800-099ed77c4321"}}"#
            ),
        )
        .expect("write .relay-oauth.json");
        fs::write(
            slot_dir.join(".claude.json"),
            r#"{"oauthAccount":{"accountUuid":"acct-uuid-1","emailAddress":"user@example.invalid","billingType":"pro"}}"#,
        )
        .expect("write .claude.json");

        // read_claude_oauth_access_token reads `.relay-oauth.json` when `.credentials.json` is absent.
        assert_eq!(
            read_claude_oauth_access_token(&slot_dir, usage_now())
                .as_deref()
                .map(String::as_str),
            Some("FAKE-relay-access")
        );

        // When `.credentials.json` is expired and `.relay-oauth.json` is fresh, prefer `.relay-oauth.json`.
        let both_dir = dir.path().join("both");
        fs::create_dir_all(&both_dir).expect("mkdir both");
        fs::write(
            both_dir.join(".credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"FAKE-expired-cred","expiresAt":1000}}"#,
        )
        .expect("write expired .credentials.json");
        fs::write(
            both_dir.join(".relay-oauth.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"FAKE-fresh-relay","expiresAt":{FAR_FUTURE_MS}}}}}"#
            ),
        )
        .expect("write fresh .relay-oauth.json");
        assert_eq!(
            read_claude_oauth_access_token(&both_dir, usage_now())
                .as_deref()
                .map(String::as_str),
            Some("FAKE-fresh-relay")
        );

        // Symlinked `.relay-oauth.json` is rejected fail-closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let linked = dir.path().join("linked-relay");
            fs::create_dir_all(&linked).expect("mkdir linked");
            symlink(
                slot_dir.join(".relay-oauth.json"),
                linked.join(".relay-oauth.json"),
            )
            .expect("symlink");
            assert!(read_claude_oauth_access_token(&linked, usage_now()).is_none());
        }

        let adapter = ClaudeCodeAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_auth_status_runner(forbidden_auth_status_runner);

        assert!(adapter.has_oauth_material(&slot_dir));
        adapter
            .finish_pending_oauth_login(&slot_dir)
            .expect("require_managed_identity must accept .relay-oauth.json");
        let prepared = adapter
            .prepare_pending_oauth_home(&account)
            .expect("prepare recovers .relay-oauth.json");
        assert_eq!(prepared.plan, PendingOAuthHomePlan::RecoveredExistingMarker);

        registry
            .complete_add("claude-code", "mac-relay")
            .expect("complete");
        let completed = registry
            .complete("claude-code", "mac-relay")
            .expect("complete metadata");

        let listed = adapter.list_accounts().expect("list accounts");
        let row = listed
            .iter()
            .find(|item| item.id == "mac-relay")
            .expect("managed account listed from .relay-oauth.json");
        assert!(row.is_stored);
        assert!(!row.is_incomplete);
        assert_eq!(row.auth_kind, AuthKind::OAuth);
        assert_eq!(row.masked_identity.as_deref(), Some("****4321"));

        let spec = adapter
            .launch_spec(&completed)
            .expect("launch_spec succeeds from .relay-oauth.json");
        assert_eq!(spec.program, Path::new("claude"));

        assert_eq!(
            adapter
                .plan_label_for_account(&completed)
                .expect("plan label"),
            Some("pro".to_string())
        );

        assert_eq!(
            AUTH_STATUS_CALLS.load(Ordering::SeqCst),
            0,
            "auth_status_runner must never be called when .relay-oauth.json is present"
        );
    }

    #[tokio::test]
    async fn native_claude_pkce_oauth_flow_writes_relay_oauth_and_merges_identity() {
        use axum::body::{Body, Bytes};
        use axum::extract::State;
        use axum::http::{HeaderMap, Response, StatusCode};
        use axum::routing::{get, post};
        use axum::Router;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        use std::sync::{Arc, Mutex};

        fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                .unwrap()
        }

        #[derive(Clone)]
        struct ServerState {
            expected_challenge: Arc<Mutex<Option<String>>>,
            expected_state: Arc<Mutex<Option<String>>>,
            expected_redirect: Arc<Mutex<Option<String>>>,
            saw_profile_auth: Arc<Mutex<bool>>,
            fail_profile: bool,
        }

        let state = ServerState {
            expected_challenge: Arc::new(Mutex::new(None)),
            expected_state: Arc::new(Mutex::new(None)),
            expected_redirect: Arc::new(Mutex::new(None)),
            saw_profile_auth: Arc::new(Mutex::new(false)),
            fail_profile: false,
        };

        let app = Router::new()
            .route(
                "/v1/oauth/token",
                post(|State(s): State<ServerState>, raw: Bytes| async move {
                    let body: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                    assert_eq!(body["grant_type"], "authorization_code");
                    assert_eq!(body["client_id"], claude_oauth::CLIENT_ID);
                    assert_eq!(body["code"], "FAKE-auth-code-123");
                    assert_eq!(
                        body["state"].as_str(),
                        s.expected_state.lock().unwrap().as_deref()
                    );
                    assert_eq!(
                        body["redirect_uri"].as_str(),
                        s.expected_redirect.lock().unwrap().as_deref()
                    );
                    let verifier = body["code_verifier"].as_str().expect("code_verifier");
                    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                    assert_eq!(
                        Some(computed.as_str()),
                        s.expected_challenge.lock().unwrap().as_deref()
                    );
                    json_response(
                        StatusCode::OK,
                        serde_json::json!({
                            "access_token": "FAKE-claude-pkce-access-token",
                            "refresh_token": "FAKE-claude-pkce-refresh-token",
                            "expires_in": 3600,
                            "token_type": "Bearer"
                        }),
                    )
                }),
            )
            .route(
                "/api/oauth/profile",
                get(
                    |State(s): State<ServerState>, headers: HeaderMap| async move {
                        if s.fail_profile {
                            return json_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                serde_json::json!({"error": "FAKE-profile-error-secret"}),
                            );
                        }
                        assert_eq!(
                            headers.get("authorization").and_then(|v| v.to_str().ok()),
                            Some("Bearer FAKE-claude-pkce-access-token")
                        );
                        assert_eq!(
                            headers.get("anthropic-beta").and_then(|v| v.to_str().ok()),
                            Some("oauth-2025-04-20")
                        );
                        *s.saw_profile_auth.lock().unwrap() = true;
                        json_response(
                            StatusCode::OK,
                            serde_json::json!({
                                "account": {
                                    "uuid": "acct-uuid-from-profile",
                                    "email": "alice@example.invalid"
                                },
                                "organization": {
                                    "uuid": "org-uuid-from-profile-9876",
                                    "billing_type": "max"
                                }
                            }),
                        )
                    },
                ),
            )
            .with_state(state.clone());

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let managed_home = dir.path().join("managed-acct");
        fs::create_dir_all(&managed_home).expect("mkdir");
        fs::write(
            managed_home.join(".claude.json"),
            r#"{"existingSetting":true,"projects":{"/tmp":{"trust":true}}}"#,
        )
        .expect("seed .claude.json");

        let endpoints = claude_oauth::ClaudeOAuthEndpoints {
            authorize_url: claude_oauth::AUTHORIZE_URL.to_owned(),
            token_url: format!("http://127.0.0.1:{port}/v1/oauth/token"),
            profile_url: format!("http://127.0.0.1:{port}/api/oauth/profile"),
        };

        let (url_tx, url_rx) = tokio::sync::oneshot::channel::<String>();
        let url_slot = Arc::new(Mutex::new(Some(url_tx)));
        let handoff = crate::login::LoginUrlHandoff::new(move |auth| {
            if let Some(active) = auth {
                if let Some(tx) = url_slot.lock().unwrap().take() {
                    let _ = tx.send(active.public.authorization_url);
                }
            }
            true
        });

        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let home_clone = managed_home.clone();
        let login_task = tokio::spawn(async move {
            claude_oauth::run_managed_oauth_login_with_endpoints(
                &home_clone,
                cancel_rx,
                Some(handoff),
                &endpoints,
                Duration::from_secs(15),
            )
            .await
        });

        let auth_url = url_rx.await.expect("published authorize url");
        // Must be accepted verbatim by CAM's strict Claude vendor_authorization_url validator.
        assert_eq!(
            crate::login::vendor_authorization_url("claude-code", &auth_url).as_deref(),
            Some(auth_url.as_str())
        );
        let parsed = reqwest::Url::parse(&auth_url).expect("parse auth url");
        let params: std::collections::HashMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            params.get("client_id").map(String::as_str),
            Some(claude_oauth::CLIENT_ID)
        );
        assert_eq!(
            params.get("response_type").map(String::as_str),
            Some("code")
        );
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(
            params.get("scope").map(String::as_str),
            Some(claude_oauth::SCOPES)
        );

        let oauth_state = params.get("state").expect("state").clone();
        let redirect_uri = params.get("redirect_uri").expect("redirect_uri").clone();
        let challenge = params
            .get("code_challenge")
            .expect("code_challenge")
            .clone();
        *state.expected_state.lock().unwrap() = Some(oauth_state.clone());
        *state.expected_redirect.lock().unwrap() = Some(redirect_uri.clone());
        *state.expected_challenge.lock().unwrap() = Some(challenge);

        let redirect_parsed = reqwest::Url::parse(&redirect_uri).expect("redirect");
        let cb_port = redirect_parsed.port().expect("callback port");
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let cb_resp = client
            .get(format!(
                "http://127.0.0.1:{cb_port}/callback?code=FAKE-auth-code-123&state={oauth_state}"
            ))
            .header("host", format!("localhost:{cb_port}"))
            .send()
            .await
            .expect("callback request");
        assert_eq!(cb_resp.status(), StatusCode::OK);

        assert!(login_task.await.expect("join").is_ok());
        assert!(*state.saw_profile_auth.lock().unwrap());

        // Verify `.relay-oauth.json` contents and 0600 permissions.
        let relay_path = managed_home.join(".relay-oauth.json");
        let identity_path = managed_home.join(".claude.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&relay_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&identity_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let relay_doc: Value =
            serde_json::from_slice(&fs::read(&relay_path).unwrap()).expect("relay json");
        assert_eq!(
            relay_doc["claudeAiOauth"]["accessToken"],
            "FAKE-claude-pkce-access-token"
        );
        assert_eq!(
            relay_doc["claudeAiOauth"]["refreshToken"],
            "FAKE-claude-pkce-refresh-token"
        );
        assert!(relay_doc["claudeAiOauth"]["expiresAt"].as_u64().unwrap() > 1_700_000_000_000);
        assert_eq!(relay_doc["organizationUuid"], "org-uuid-from-profile-9876");

        // Verify `.claude.json` preserved existing keys and merged oauthAccount.
        let identity_doc: Value =
            serde_json::from_slice(&fs::read(&identity_path).unwrap()).expect("identity json");
        assert_eq!(identity_doc["existingSetting"], true);
        assert_eq!(identity_doc["projects"]["/tmp"]["trust"], true);
        assert_eq!(
            identity_doc["oauthAccount"]["accountUuid"],
            "acct-uuid-from-profile"
        );
        assert_eq!(
            identity_doc["oauthAccount"]["emailAddress"],
            "alice@example.invalid"
        );
        assert_eq!(
            identity_doc["oauthAccount"]["organizationUuid"],
            "org-uuid-from-profile-9876"
        );
        assert_eq!(identity_doc["oauthAccount"]["billingType"], "max");

        let adapter = ClaudeCodeAdapter::with_home(dir.path());
        assert!(adapter.has_oauth_material(&managed_home));
        adapter
            .require_managed_identity(&managed_home)
            .expect("require_managed_identity passes after PKCE flow");

        server_task.abort();
    }

    #[tokio::test]
    async fn native_claude_pkce_rejects_state_mismatch_and_handles_profile_fallback_without_leaking_secrets(
    ) {
        use axum::body::Body;
        use axum::http::{Response, StatusCode};
        use axum::routing::{get, post};
        use axum::Router;
        use std::sync::{Arc, Mutex};

        fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                .unwrap()
        }

        let app = Router::new()
            .route(
                "/v1/oauth/token",
                post(|| async {
                    json_response(
                        StatusCode::OK,
                        serde_json::json!({
                            "access_token": "FAKE-fallback-access",
                            "refresh_token": "FAKE-fallback-refresh",
                            "expires_in": 1800
                        }),
                    )
                }),
            )
            .route(
                "/api/oauth/profile",
                get(|| async {
                    json_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        serde_json::json!({"detail": "FAKE-profile-failure-secret"}),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        // 1. State mismatch is rejected cleanly with 400 and no files written or secrets leaked.
        let bad_dir = tempfile::tempdir().expect("tempdir");
        let bad_home = bad_dir.path().join("bad-state");
        fs::create_dir_all(&bad_home).expect("mkdir");
        let endpoints = claude_oauth::ClaudeOAuthEndpoints {
            authorize_url: claude_oauth::AUTHORIZE_URL.to_owned(),
            token_url: format!("http://127.0.0.1:{port}/v1/oauth/token"),
            profile_url: format!("http://127.0.0.1:{port}/api/oauth/profile"),
        };
        let (url_tx, url_rx) = tokio::sync::oneshot::channel::<String>();
        let url_slot = Arc::new(Mutex::new(Some(url_tx)));
        let handoff = crate::login::LoginUrlHandoff::new(move |auth| {
            if let Some(active) = auth {
                if let Some(tx) = url_slot.lock().unwrap().take() {
                    let _ = tx.send(active.public.authorization_url);
                }
            }
            true
        });
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let bad_home_clone = bad_home.clone();
        let endpoints_clone = endpoints.clone();
        let task = tokio::spawn(async move {
            claude_oauth::run_managed_oauth_login_with_endpoints(
                &bad_home_clone,
                cancel_rx,
                Some(handoff),
                &endpoints_clone,
                Duration::from_secs(10),
            )
            .await
        });
        let auth_url = url_rx.await.expect("auth url");
        let parsed = reqwest::Url::parse(&auth_url).expect("parse");
        let redirect_uri = parsed
            .query_pairs()
            .find(|(k, _)| k == "redirect_uri")
            .map(|(_, v)| v.into_owned())
            .expect("redirect_uri");
        let cb_port = reqwest::Url::parse(&redirect_uri).unwrap().port().unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let resp = client
            .get(format!(
                "http://127.0.0.1:{cb_port}/callback?code=FAKE-secret-code&state=FAKE-wrong-state"
            ))
            .header("host", format!("localhost:{cb_port}"))
            .send()
            .await
            .expect("callback");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let outcome = task.await.expect("join");
        let err = match outcome {
            Err(crate::providers::OAuthLoginRunError::Failed(error)) => error,
            other => panic!("expected Failed on state mismatch, got {}", other.is_ok()),
        };
        assert_no_fake("state mismatch error", &format!("{err} {err:?}"));
        assert!(!bad_home.join(".relay-oauth.json").exists());
        assert!(!bad_home.join(".claude.json").exists());

        // 2. Profile failure falls back to a stable non-empty accountUuid and still succeeds.
        let ok_dir = tempfile::tempdir().expect("tempdir");
        let ok_home = ok_dir.path().join("profile-fallback");
        fs::create_dir_all(&ok_home).expect("mkdir");
        let (url_tx2, url_rx2) = tokio::sync::oneshot::channel::<String>();
        let url_slot2 = Arc::new(Mutex::new(Some(url_tx2)));
        let handoff2 = crate::login::LoginUrlHandoff::new(move |auth| {
            if let Some(active) = auth {
                if let Some(tx) = url_slot2.lock().unwrap().take() {
                    let _ = tx.send(active.public.authorization_url);
                }
            }
            true
        });
        let (_cancel_tx2, cancel_rx2) = tokio::sync::watch::channel(false);
        let ok_home_clone = ok_home.clone();
        let task2 = tokio::spawn(async move {
            claude_oauth::run_managed_oauth_login_with_endpoints(
                &ok_home_clone,
                cancel_rx2,
                Some(handoff2),
                &endpoints,
                Duration::from_secs(10),
            )
            .await
        });
        let auth_url2 = url_rx2.await.expect("auth url 2");
        let parsed2 = reqwest::Url::parse(&auth_url2).expect("parse 2");
        let state2 = parsed2
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
            .expect("state 2");
        let redirect2 = parsed2
            .query_pairs()
            .find(|(k, _)| k == "redirect_uri")
            .map(|(_, v)| v.into_owned())
            .expect("redirect 2");
        let cb_port2 = reqwest::Url::parse(&redirect2).unwrap().port().unwrap();
        let resp2 = client
            .get(format!(
                "http://127.0.0.1:{cb_port2}/callback?code=FAKE-code-2&state={state2}"
            ))
            .header("host", format!("localhost:{cb_port2}"))
            .send()
            .await
            .expect("callback 2");
        assert_eq!(resp2.status(), StatusCode::OK);
        assert!(task2.await.expect("join 2").is_ok());

        let identity_doc: Value =
            serde_json::from_slice(&fs::read(ok_home.join(".claude.json")).unwrap())
                .expect("identity");
        let fallback_uuid = identity_doc["oauthAccount"]["accountUuid"]
            .as_str()
            .expect("fallback accountUuid");
        assert!(!fallback_uuid.trim().is_empty());
        assert_no_fake("fallback accountUuid", fallback_uuid);

        let adapter = ClaudeCodeAdapter::with_home(ok_dir.path());
        assert!(adapter.has_oauth_material(&ok_home));
        adapter
            .require_managed_identity(&ok_home)
            .expect("require_managed_identity passes with fallback accountUuid");

        server_task.abort();
    }

    #[test]
    fn legacy_claude_json_only_home_inspects_disk_without_spawning_claude_or_keychain() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        fs::create_dir_all(&home).expect("mkdir home");
        fs::create_dir_all(&data).expect("mkdir data");

        let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data));
        let account = registry
            .begin_add(
                "claude-code",
                "legacy-mac",
                "Legacy Mac",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        registry
            .complete_add("claude-code", "legacy-mac")
            .expect("complete");

        let slot_dir = managed_account_dir(&data, "claude-code", "legacy-mac");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join(".claude.json"),
            br#"{"oauthAccount":{"emailAddress":"user@example.invalid"}}"#,
        )
        .expect("write .claude.json");

        // Adapter with NO auth_status_runner and NO injected home (production path)
        // must inspect disk only, never spawn `claude auth status` or `claude --print`.
        let prod_like = ClaudeCodeAdapter::default().with_data_dir(&data);
        assert!(
            prod_like.probe_cli_auth_status(Some(&slot_dir)).is_none(),
            "probe_cli_auth_status must return None without an injected test runner"
        );
        assert!(
            prod_like.has_oauth_material(&slot_dir),
            ".claude.json with oauthAccount object must be recognized purely on disk"
        );

        // `.claude.json` without `oauthAccount` object is NOT OAuth material.
        let non_oauth_dir = dir.path().join("no-oauth");
        fs::create_dir_all(&non_oauth_dir).expect("mkdir non_oauth");
        fs::write(non_oauth_dir.join(".claude.json"), br#"{"projects":{}}"#)
            .expect("write non-oauth .claude.json");
        assert!(!prod_like.has_oauth_material(&non_oauth_dir));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_dir = dir.path().join("sym-slot");
            fs::create_dir_all(&sym_dir).expect("mkdir sym");
            symlink(slot_dir.join(".claude.json"), sym_dir.join(".claude.json"))
                .expect("symlink .claude.json");
            assert!(
                !prod_like.has_oauth_material(&sym_dir),
                "symlinked .claude.json must be rejected"
            );
        }

        // `list_accounts` lists the legacy `.claude.json`-only account cleanly without spawning `claude`.
        let hermetic = ClaudeCodeAdapter::with_home(&home).with_data_dir(&data);
        let listed = hermetic.list_accounts().expect("list accounts");
        let row = listed
            .iter()
            .find(|item| item.id == "legacy-mac")
            .expect("legacy .claude.json-only account must remain listed");
        assert!(row.is_stored);
        assert_eq!(
            row.account_incarnation.as_deref(),
            Some(account.account_incarnation.as_str())
        );

        // On macOS, `quota_for_account` on a `.claude.json`-only home returns empty
        // immediately without spawning `claude --print --input-format stream-json`.
        #[cfg(target_os = "macos")]
        {
            let completed = registry
                .complete("claude-code", "legacy-mac")
                .expect("complete metadata");
            assert!(prod_like
                .quota_for_account(&completed)
                .expect("macOS quota must fail closed without spawning claude")
                .is_empty());
        }
    }

    #[test]
    fn claude_api_key_account_uses_vendor_home_private_file_without_credential_store() {
        use crate::account_authority::ObservationOutcome;
        use crate::providers::{
            add_managed_account_for, delete_managed_account, launch_spec_for, select_launch_account,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        fs::create_dir_all(&home).expect("mkdir home");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::create_dir_all(&data).expect("mkdir data");
            fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).expect("chmod data");
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&data).expect("mkdir data");

        let registry = StoredAccountRegistry::new(crate::paths::stored_accounts_path(&data));
        let adapter = ClaudeCodeAdapter::with_home(&home)
            .with_data_dir(&data)
            .with_test_api_key("sk-ant-FAKE-unit-test-key-0001");

        let plan = adapter
            .managed_account_plan_for(AuthKind::ApiKey)
            .expect("claude-code manages ApiKey accounts");
        assert_eq!(plan.auth_kind, AuthKind::ApiKey);
        assert_eq!(plan.material, StoredAccountMaterial::VendorHome);

        // Add succeeds with credential_store = None (never touches OS Keychain).
        add_managed_account_for(
            &registry,
            &adapter,
            "api-work",
            "API Work",
            None,
            Some(AuthKind::ApiKey),
        )
        .expect("add claude api-key without CredentialStore");

        let key_path = managed_account_dir(&data, "claude-code", "api-work").join("api-key");
        assert_eq!(
            fs::read(&key_path).expect("read api-key"),
            b"sk-ant-FAKE-unit-test-key-0001"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(key_path.parent().expect("parent"))
                    .expect("dir meta")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&key_path)
                    .expect("file meta")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }

        let listed = adapter.list_accounts().expect("list accounts");
        let row = listed
            .iter()
            .find(|item| item.id == "api-work")
            .expect("api-key row listed");
        assert!(row.is_stored);
        assert!(!row.is_incomplete);
        assert_eq!(row.auth_kind, AuthKind::ApiKey);

        select_launch_account(&registry, &adapter, "api-work").expect("select api-work");
        let metadata = registry
            .complete("claude-code", "api-work")
            .expect("complete metadata");
        assert_eq!(metadata.material, StoredAccountMaterial::VendorHome);

        let spec = launch_spec_for(&adapter, &metadata).expect("launch spec");
        assert!(
            !spec.requires_credential(),
            "VendorHome API-key launch must not require CredentialStore"
        );
        assert!(spec.plain_environment().is_empty());

        let auth = adapter
            .observe_auth_for_account(&metadata, None)
            .expect("observe auth without store");
        assert_eq!(auth.outcome, ObservationOutcome::Observed);
        assert_eq!(
            auth.content.expect("auth content").auth_kind,
            AuthKind::ApiKey
        );

        delete_managed_account(&registry, &adapter, "api-work", None)
            .expect("delete without CredentialStore");
        assert!(registry.account("claude-code", "api-work").is_err());
        assert!(
            !managed_account_dir(&data, "claude-code", "api-work").exists(),
            "delete_managed_account must remove Claude's managed account directory"
        );
    }
}
