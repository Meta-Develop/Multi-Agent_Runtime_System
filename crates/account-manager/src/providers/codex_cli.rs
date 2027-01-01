//! Codex CLI (OpenAI) adapter.
//!
//! Observed layout on Linux, codex-cli 0.144.4:
//!
//! - `~/.codex/auth.json` [verified-local] — top-level `auth_mode`,
//!   `OPENAI_API_KEY` (null while signed in through a ChatGPT plan), a `tokens`
//!   object with `id_token` / `access_token` / `refresh_token` / `account_id`,
//!   and `last_refresh`.
//! - `~/.codex/config.toml` [verified-local] — client configuration including
//!   per-project `[projects."<path>"]` trust entries.
//!
//! Because `auth.json` is a single self-contained document, Codex is the
//! cleanest switching target of the initial five: a switch is a validated
//! replacement of that one file. `CODEX_HOME` relocates the whole directory
//! [verified-docs], which gives a second, less invasive switching strategy.

pub mod device_setup;

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{
    account_id_is_safe, ambient_identity_token, binary_on_path, home_dir, managed_account_dir,
    observe_legacy_slot_once, process_named_is_running, resolve_binary_on_path,
    ActivationMechanism, LaunchSpec, ManagedAccountPlan, PendingOAuthHomePlan,
    PreparedPendingOAuthHome, ProviderAdapter,
};
use crate::backup::{BackupId, BackupStore};
use crate::error::{Error, Result};
use crate::fsx;
use crate::model::{
    Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
    StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::paths;

/// Application-assigned id for the single on-disk Codex identity.
///
/// Codex stores exactly one identity in one flat document [verified-local], so
/// this names that slot rather than echoing a vendor identifier. SPEC §4
/// assigns `Account.id` here so a vendor changing `tokens.account_id` cannot
/// orphan local state. The same fixture therefore always produces this id.
const ON_DISK_ACCOUNT_ID: &str = "codex-cli-on-disk";

type CodexQuotaRunner = fn(&Path) -> std::io::Result<Vec<u8>>;

#[cfg(test)]
#[derive(Clone)]
struct TestPathHook(std::sync::Arc<dyn Fn(&Path) + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for TestPathHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestPathHook(..)")
    }
}

/// Outcome of a verified managed Codex quota probe, carrying the backing
/// `auth.json` SHA-256 fingerprint so callers can invalidate cached predecessor
/// observations whenever credentials disappear or change.
#[derive(Debug)]
pub enum ManagedQuotaObservation {
    Verified {
        snapshots: Vec<crate::model::QuotaSnapshot>,
        plan_label: Option<String>,
        auth_fingerprint: [u8; 32],
    },
    Unverified,
}

/// Ambient Codex quota observation paired with its atomically verified active
/// owner `(account_id, account_incarnation)`.
#[derive(Debug, Default)]
pub struct AmbientQuotaObservation {
    pub snapshots: Vec<crate::model::QuotaSnapshot>,
    pub plan_label: Option<String>,
    pub owner: Option<(String, Option<String>)>,
}

#[derive(Debug, Default)]
pub struct CodexCliAdapter {
    /// Injected home directory. `None` means the real user home, which is
    /// what production uses; tests pass a `tempfile::TempDir` path so no
    /// test can read a developer's real credentials (`apps/desktop/docs/TESTING.md` §4).
    home: Option<PathBuf>,
    /// Injected application data directory (per-account homes and backups).
    /// `None` in production means `paths::project_dirs`; tests pass a
    /// `TempDir` so a switch never writes into the developer's real
    /// application-data directory (`apps/desktop/docs/TESTING.md` §4).
    data_dir: Option<PathBuf>,
    /// Override for the running-tool check.
    ///
    /// `None` means inspect the host process table, except when `home` is
    /// injected — a fixture home is not the host's Codex, so the host
    /// process table is ignored. `Some(Ok(b))` forces the answer.
    /// `Some(Err(()))` forces the cannot-tell path, which must refuse.
    injected_tool_running: Option<std::result::Result<bool, ()>>,
    /// Override for `codex login`. `None` means spawn the real CLI, except
    /// when `home` is injected — a fixture home is not a reason to open a
    /// browser against a real account (`apps/desktop/docs/TESTING.md` §4). Tests pass a
    /// stub so a real login never runs.
    login_runner: Option<fn(&Path) -> std::io::Result<i32>>,
    /// Override for non-interactive `codex app-server` rate-limit observation.
    /// `None` with an injected `home` stays strictly offline and returns no signal.
    quota_runner: Option<CodexQuotaRunner>,
    /// Override executable path for bounded subprocess probe tests.
    quota_program: Option<PathBuf>,
    /// Allow live `codex app-server` rate-limit probes when `data_dir` was bound
    /// to a production authority root (as opposed to a hermetic test fixture).
    allow_live_probe_for_data_dir: bool,
    /// Hermetic login-service tests: honour cancel via async watch only.
    #[doc(hidden)]
    test_oauth_watch_cancel_driver: bool,
    #[cfg(test)]
    fault: SwitchFault,
    #[cfg(test)]
    legacy_slot_read_hook: Option<TestPathHook>,
}

/// Test-only injection that fires during `activate_account`.
///
/// Production builds do not carry this field. The public API has no fault
/// hook; unit tests use it to pin backup-before-write and restore-on-failure
/// (`apps/desktop/docs/TESTING.md` §2, `NFR-4`).
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SwitchFault {
    #[default]
    None,
    AfterSnapshot,
    AfterWrite,
}

impl CodexCliAdapter {
    /// Root this adapter at `home` instead of the real user home.
    pub fn with_home(home: impl Into<PathBuf>) -> Self {
        Self {
            home: Some(home.into()),
            ..Self::default()
        }
    }

    /// Root per-account homes and backups at `data_dir`.
    ///
    /// Production leaves this unset and uses `paths::project_dirs`. Tests
    /// pass a `TempDir` so the snapshot never lands in the developer's
    /// real application-data directory.
    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(data_dir.into());
        self.allow_live_probe_for_data_dir = false;
        self
    }

    /// Root managed account reads and live account-scoped rate-limit probes at
    /// an explicit authority `data_dir` without falling back to default app dirs.
    pub fn for_authority_root(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: Some(data_dir.into()),
            allow_live_probe_for_data_dir: true,
            ..Self::default()
        }
    }

    /// Override the running-tool check.
    ///
    /// Detecting Codex by process name is approximate (see
    /// [`Self::tool_is_running`]). Tests force the answer so the host's
    /// `codex app-server` cannot make a fixture switch refuse, and so the
    /// refusal path can be exercised without spawning a real Codex.
    pub fn with_tool_running(mut self, running: bool) -> Self {
        self.injected_tool_running = Some(Ok(running));
        self
    }

    /// Drive `codex login` with a stub instead of the real CLI.
    ///
    /// The stub receives the managed `CODEX_HOME` path and returns an exit
    /// code (or a spawn-style I/O error). Tests use this so add-account
    /// never opens a browser or touches a real account.
    pub fn with_login_runner(mut self, runner: fn(&Path) -> std::io::Result<i32>) -> Self {
        self.login_runner = Some(runner);
        self
    }

    /// Async OAuth fixture for login-service cancellation tests.
    #[doc(hidden)]
    pub fn with_test_oauth_watch_cancel_driver(mut self) -> Self {
        self.test_oauth_watch_cancel_driver = true;
        self.login_runner = None;
        self
    }

    /// Inject a hermetic rate-limit probe for offline tests.
    pub fn with_quota_runner(mut self, runner: CodexQuotaRunner) -> Self {
        self.quota_runner = Some(runner);
        self
    }

    /// Inject an explicit executable path for bounded subprocess deadline tests.
    #[doc(hidden)]
    pub fn with_quota_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.quota_program = Some(program.into());
        self
    }

    /// Structural authentication validator shared across ambient and managed
    /// Codex quota collection. Requires an unambiguous supported authentication
    /// kind (`OAuth` with a non-empty `access_token` or `refresh_token`, or
    /// `ApiKey` with a non-empty `OPENAI_API_KEY`) without echoing secret bytes
    /// or serde parse details (NFR-1).
    fn validate_codex_auth_document(&self, bytes: &[u8], context: &str) -> Result<AuthKind> {
        let value: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|_| self.config_read(format!("{context} is not valid JSON")))?;
        let Some(object) = value.as_object() else {
            return Err(self.config_read(format!("{context} is not a JSON object")));
        };

        let has_api_key = match object.get("OPENAI_API_KEY") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::String(raw)) if !raw.trim().is_empty() => true,
            Some(serde_json::Value::String(_)) => {
                return Err(self.config_read(format!("{context} contains a blank OPENAI_API_KEY")));
            }
            Some(_) => {
                return Err(self.config_read(format!("{context} OPENAI_API_KEY is not a string")));
            }
        };

        let has_tokens = match object.get("tokens") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Object(tokens)) => {
                let mut usable = false;
                for field in ["access_token", "refresh_token"] {
                    match tokens.get(field) {
                        None | Some(serde_json::Value::Null) => {}
                        Some(serde_json::Value::String(raw)) if !raw.trim().is_empty() => {
                            usable = true;
                        }
                        Some(serde_json::Value::String(_)) => {
                            return Err(
                                self.config_read(format!("{context} tokens.{field} is blank"))
                            );
                        }
                        Some(_) => {
                            return Err(self
                                .config_read(format!("{context} tokens.{field} is not a string")));
                        }
                    }
                }
                if !usable {
                    return Err(self.config_read(format!(
                        "{context} tokens object contains no usable OAuth token"
                    )));
                }
                true
            }
            Some(_) => {
                return Err(self.config_read(format!("{context} tokens is not a JSON object")));
            }
        };

        if has_api_key && has_tokens {
            return Err(self.config_read(format!(
                "{context} ambiguously contains both API key and OAuth tokens"
            )));
        }
        if has_api_key {
            Ok(AuthKind::ApiKey)
        } else if has_tokens {
            Ok(AuthKind::OAuth)
        } else {
            Err(self.config_read(format!(
                "{context} does not contain usable authentication material"
            )))
        }
    }

    /// Resolve the verified active account `(id, account_incarnation, auth_kind)`
    /// currently represented by the live `~/.codex` home. Fails closed when
    /// listing fails or the live auth file is damaged; returns `Ok(None)` when
    /// no active live identity is established.
    fn active_ambient_account(&self) -> Result<Option<(String, Option<String>, AuthKind)>> {
        let (accounts, live_error) = self.list_accounts_detailed()?;
        if let Some(error) = live_error {
            return Err(error);
        }
        Ok(accounts
            .into_iter()
            .find(|account| account.is_active)
            .map(|account| (account.id, account.account_incarnation, account.auth_kind)))
    }

    /// Non-secret SHA-256 fingerprint and verified [`AuthKind`] of the live
    /// Codex `auth.json` bytes used to validate structural usability and detect
    /// mid-probe ambient identity changes without retaining or logging tokens.
    /// Fails closed on symlinks, unusable auth material, or I/O errors; returns
    /// `Ok(None)` only when `auth.json` does not exist.
    fn ambient_auth_identity_fingerprint(
        &self,
        codex_home: &Path,
    ) -> Result<Option<([u8; 32], AuthKind)>> {
        use sha2::{Digest, Sha256};

        let auth_path = codex_home.join("auth.json");
        let meta = match fs::symlink_metadata(&auth_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!(
                    "codex live auth.json could not be inspected ({})",
                    error.kind()
                )));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(self.config_read("codex live auth.json is not a regular file"));
        }
        let bytes = fs::read(&auth_path).map_err(|error| {
            self.config_read(format!(
                "codex live auth.json could not be read ({})",
                error.kind()
            ))
        })?;
        let auth_kind = self.validate_codex_auth_document(&bytes, "codex live auth.json")?;
        Ok(Some((Sha256::digest(&bytes).into(), auth_kind)))
    }

    /// Validate that a managed Codex account's backing vendor home and `auth.json`
    /// exist, are non-symlink regular entries, contain usable auth material, and
    /// match the leased account's `auth_kind`, returning a non-secret SHA-256
    /// fingerprint of `auth.json` so post-probe stability can be verified.
    fn validate_managed_quota_home(
        &self,
        account: &StoredAccountMetadata,
        home: &Path,
    ) -> Result<Option<[u8; 32]>> {
        use sha2::{Digest, Sha256};

        if account.material != StoredAccountMaterial::VendorHome {
            return Ok(None);
        }
        let dir_meta = match fs::symlink_metadata(home) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!(
                    "managed codex home could not be inspected ({})",
                    error.kind()
                )));
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(self.config_read("managed codex home is not a regular directory"));
        }
        let auth_path = home.join("auth.json");
        let auth_meta = match fs::symlink_metadata(&auth_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(self.config_read(format!(
                    "managed codex auth.json could not be inspected ({})",
                    error.kind()
                )));
            }
        };
        if auth_meta.file_type().is_symlink() || !auth_meta.is_file() {
            return Err(self.config_read("managed codex auth.json is not a regular file"));
        }
        let bytes = fs::read(&auth_path).map_err(|error| {
            self.config_read(format!(
                "managed codex auth.json could not be read ({})",
                error.kind()
            ))
        })?;
        let auth_kind = self.validate_codex_auth_document(&bytes, "managed codex auth.json")?;
        if auth_kind != account.auth_kind {
            return Err(self.config_read(
                "managed codex auth.json does not match the registered account auth kind",
            ));
        }
        Ok(Some(Sha256::digest(&bytes).into()))
    }

    /// Return the current verified SHA-256 fingerprint of a complete managed
    /// Codex account's backing `auth.json`, or `Ok(None)` when absent or ineligible.
    pub fn managed_auth_fingerprint(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<Option<[u8; 32]>> {
        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Ok(None);
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(None);
        };
        let home = managed_account_dir(&data_dir, self.id(), &account.id);
        self.validate_managed_quota_home(account, &home)
    }

    /// Collect rate-limit snapshots, plan label, and verified owner in one
    /// bounded probe for the live/on-disk Codex home, avoiding duplicate
    /// subprocess spawns and post-hoc owner lookups.
    ///
    /// Requires structurally usable live auth and verified active identity
    /// before and after the probe; discards snapshots and plan if the ambient
    /// identity changes or cannot be established.
    pub fn quota_and_plan_with_owner(&self) -> Result<AmbientQuotaObservation> {
        let Some(codex_home) = self.codex_home() else {
            return Ok(AmbientQuotaObservation::default());
        };
        let Some((before_fingerprint, before_kind)) =
            self.ambient_auth_identity_fingerprint(&codex_home)?
        else {
            return Ok(AmbientQuotaObservation::default());
        };
        let Some((before_account_id, before_incarnation, before_listed_kind)) =
            self.active_ambient_account()?
        else {
            return Ok(AmbientQuotaObservation::default());
        };
        if before_incarnation.is_none() || before_listed_kind != before_kind {
            return Ok(AmbientQuotaObservation::default());
        }
        let (mut snapshots, plan_label) =
            self.probe_rate_limits_at(&before_account_id, &codex_home, None)?;
        let Some((after_fingerprint, after_kind)) =
            self.ambient_auth_identity_fingerprint(&codex_home)?
        else {
            return Ok(AmbientQuotaObservation::default());
        };
        let Some((after_account_id, after_incarnation, after_listed_kind)) =
            self.active_ambient_account()?
        else {
            return Ok(AmbientQuotaObservation::default());
        };
        if before_fingerprint != after_fingerprint
            || before_kind != after_kind
            || before_account_id != after_account_id
            || before_incarnation != after_incarnation
            || after_listed_kind != after_kind
        {
            return Ok(AmbientQuotaObservation::default());
        }
        for snapshot in &mut snapshots {
            snapshot.account_incarnation = before_incarnation.clone();
        }
        let owner = if !snapshots.is_empty() || plan_label.is_some() {
            Some((before_account_id, before_incarnation))
        } else {
            None
        };
        Ok(AmbientQuotaObservation {
            snapshots,
            plan_label,
            owner,
        })
    }

    /// Collect rate-limit snapshots and plan label in one bounded probe for the
    /// live/on-disk Codex home, avoiding duplicate subprocess spawns.
    pub fn quota_and_plan(&self) -> Result<(Vec<crate::model::QuotaSnapshot>, Option<String>)> {
        let observation = self.quota_and_plan_with_owner()?;
        Ok((observation.snapshots, observation.plan_label))
    }

    /// Collect rate-limit snapshots and plan label in one bounded probe for a
    /// complete managed Codex account, keyed under `account.id`.
    pub fn quota_and_plan_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<(Vec<crate::model::QuotaSnapshot>, Option<String>)> {
        self.quota_and_plan_for_account_bounded(account, None)
    }

    /// Collect rate-limit snapshots and plan label in one bounded probe for a
    /// complete managed Codex account, returning [`ManagedQuotaObservation::Unverified`]
    /// whenever the backing `auth.json` is absent or changes during the probe so
    /// callers can invalidate any cached predecessor quota.
    pub fn quota_and_plan_for_account_verified(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<std::time::Instant>,
    ) -> Result<ManagedQuotaObservation> {
        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Ok(ManagedQuotaObservation::Unverified);
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(ManagedQuotaObservation::Unverified);
        };
        let home = managed_account_dir(&data_dir, self.id(), &account.id);
        let Some(before_fp) = self.validate_managed_quota_home(account, &home)? else {
            return Ok(ManagedQuotaObservation::Unverified);
        };
        let (mut snapshots, plan_label) =
            self.probe_rate_limits_at(&account.id, &home, deadline)?;
        let Some(after_fp) = self.validate_managed_quota_home(account, &home)? else {
            return Ok(ManagedQuotaObservation::Unverified);
        };
        if before_fp != after_fp {
            return Ok(ManagedQuotaObservation::Unverified);
        }
        for snapshot in &mut snapshots {
            snapshot.account_incarnation = Some(account.account_incarnation.clone());
        }
        Ok(ManagedQuotaObservation::Verified {
            snapshots,
            plan_label,
            auth_fingerprint: before_fp,
        })
    }

    /// Collect rate-limit snapshots and plan label in one bounded probe for a
    /// complete managed Codex account, enforcing an optional absolute `deadline`.
    pub fn quota_and_plan_for_account_bounded(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<std::time::Instant>,
    ) -> Result<(Vec<crate::model::QuotaSnapshot>, Option<String>)> {
        match self.quota_and_plan_for_account_verified(account, deadline)? {
            ManagedQuotaObservation::Verified {
                snapshots,
                plan_label,
                ..
            } => Ok((snapshots, plan_label)),
            ManagedQuotaObservation::Unverified => Ok((Vec::new(), None)),
        }
    }

    fn probe_rate_limits_at(
        &self,
        account_id: &str,
        codex_home: &Path,
        deadline: Option<std::time::Instant>,
    ) -> Result<(Vec<crate::model::QuotaSnapshot>, Option<String>)> {
        let now_instant = std::time::Instant::now();
        let max_deadline = now_instant + CODEX_QUOTA_PROBE_TIMEOUT;
        let probe_deadline = deadline.map_or(max_deadline, |limit| limit.min(max_deadline));
        if now_instant >= probe_deadline {
            return Err(self.config_read("codex rate-limit probe failed (timed out)"));
        }
        let output = if let Some(runner) = self.quota_runner {
            runner(codex_home).map_err(|error| {
                self.config_read(format!("codex rate-limit probe failed ({})", error.kind()))
            })?
        } else if let Some(program) = self.quota_program.as_deref() {
            match run_codex_rate_limits_probe(program, codex_home, probe_deadline) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Ok((Vec::new(), None));
                }
                Err(error) => {
                    return Err(self
                        .config_read(format!("codex rate-limit probe failed ({})", error.kind())));
                }
            }
        } else if self.home.is_some()
            || (self.data_dir.is_some() && !self.allow_live_probe_for_data_dir)
        {
            // Injected fixture home or test data_dir stays strictly offline unless a quota runner is supplied.
            return Ok((Vec::new(), None));
        } else {
            if !codex_home.join("auth.json").is_file() {
                return Ok((Vec::new(), None));
            }
            let Some(program) = resolve_binary_on_path("codex") else {
                return Ok((Vec::new(), None));
            };
            match run_codex_rate_limits_probe(&program, codex_home, probe_deadline) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Ok((Vec::new(), None));
                }
                Err(error) => {
                    return Err(self
                        .config_read(format!("codex rate-limit probe failed ({})", error.kind())));
                }
            }
        };
        if output.is_empty() {
            return Ok((Vec::new(), None));
        }
        let now = time::OffsetDateTime::now_utc();
        parse_codex_rate_limits_lines(account_id, &output, now)
            .map_err(|reason| self.config_read(reason))
    }

    /// Clone adapter configuration for a background login task.
    pub(crate) fn clone_for_login_task(&self) -> Self {
        Self {
            home: self.home.clone(),
            data_dir: self.data_dir.clone(),
            injected_tool_running: self.injected_tool_running,
            login_runner: self.login_runner,
            quota_runner: self.quota_runner,
            quota_program: self.quota_program.clone(),
            allow_live_probe_for_data_dir: self.allow_live_probe_for_data_dir,
            test_oauth_watch_cancel_driver: self.test_oauth_watch_cancel_driver,
            #[cfg(test)]
            fault: self.fault,
            #[cfg(test)]
            legacy_slot_read_hook: self.legacy_slot_read_hook.clone(),
        }
    }

    fn validate_pending_oauth_account(&self, account: &StoredAccountMetadata) -> Result<()> {
        if account.provider_id != self.id() {
            return Err(Error::UnknownProvider(account.provider_id.clone()));
        }
        if !account_id_is_safe(&account.id) {
            return Err(
                self.config_read("stored account metadata does not match the Codex lifecycle")
            );
        }
        if account.id == ON_DISK_ACCOUNT_ID {
            return Err(
                self.config_read("account id is reserved for the live on-disk Codex identity")
            );
        }
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(
                self.config_read("only an unselected pending Codex account can begin OAuth login")
            );
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(self.config_read("Codex OAuth login requires an OAuth pending account"));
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

    /// Prepare an isolated managed `CODEX_HOME` for a pending OAuth account.
    pub(crate) fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_pending_oauth_account(account)?;
        let home = self.managed_oauth_home(account)?;
        let plan = match fs::symlink_metadata(home.join("auth.json")) {
            Ok(_) => {
                self.require_auth_json(&home)?;
                PendingOAuthHomePlan::RecoveredExistingMarker
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                self.prepare_managed_dir(&home)?;
                PendingOAuthHomePlan::NeedsInteractiveOAuth
            }
            Err(error) => {
                return Err(self.config_write(format!(
                    "managed auth.json cannot be inspected ({})",
                    error.kind()
                )));
            }
        };
        Ok(PreparedPendingOAuthHome { path: home, plan })
    }

    /// Prepare an existing (or absent) managed `CODEX_HOME` for in-place
    /// re-authentication, always running fresh interactive OAuth.
    pub(crate) fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        if account.provider_id != self.id() {
            return Err(Error::UnknownProvider(account.provider_id.clone()));
        }
        if !account_id_is_safe(&account.id) {
            return Err(
                self.config_read("stored account metadata does not match the Codex CLI lifecycle")
            );
        }
        if account.id == ON_DISK_ACCOUNT_ID {
            return Err(
                self.config_read("account id is reserved for the live on-disk Codex CLI identity")
            );
        }
        if account.state == StoredAccountState::Deleting {
            return Err(self
                .config_read("cannot re-authenticate a Codex CLI account that is being deleted"));
        }
        if account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(self.config_read("Codex OAuth login requires an OAuth account"));
        }
        let home = self.managed_oauth_home(account)?;
        self.prepare_managed_dir_for_reauth(&home)?;
        Ok(PreparedPendingOAuthHome {
            path: home,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }

    /// Run `codex login` for a prepared managed `CODEX_HOME`.
    pub(crate) async fn run_pending_oauth_login(
        &self,
        home: &Path,
        plan: PendingOAuthHomePlan,
        cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<crate::login::LoginUrlHandoff>,
    ) -> std::result::Result<(), super::OAuthLoginRunError> {
        self.run_pending_oauth_login_with_device_auth(home, plan, cancel, handoff, false)
            .await
    }

    /// Run `codex login` (or `codex login --device-auth`) for a prepared managed `CODEX_HOME`.
    pub(crate) async fn run_pending_oauth_login_with_device_auth(
        &self,
        home: &Path,
        plan: PendingOAuthHomePlan,
        mut cancel: tokio::sync::watch::Receiver<bool>,
        handoff: Option<crate::login::LoginUrlHandoff>,
        device_auth: bool,
    ) -> std::result::Result<(), super::OAuthLoginRunError> {
        if *cancel.borrow() {
            return Err(super::OAuthLoginRunError::Cancelled);
        }
        if plan == PendingOAuthHomePlan::RecoveredExistingMarker {
            return Ok(());
        }
        if self.test_oauth_watch_cancel_driver {
            return super::gemini_oauth::run_test_oauth_cancelled_by_watch(&mut cancel).await;
        }
        if device_auth {
            let Some(handoff) = handoff else {
                return Err(super::OAuthLoginRunError::Failed(self.config_write(
                    "Codex device-code login requires caller-managed authorization handoff",
                )));
            };
            if self.home.is_some() {
                return Err(super::OAuthLoginRunError::Failed(self.config_write(
                    "refusing a native authorization handoff against an injected home",
                )));
            }
            let mut command = Command::new("codex");
            command
                .args(["login", "--device-auth"])
                .env("CODEX_HOME", home)
                .current_dir(home);
            return crate::login::run_vendor_oauth_device_handoff(
                command,
                "codex-cli",
                cancel,
                handoff,
            )
            .await;
        }
        if let Some(handoff) = handoff {
            if self.home.is_some() {
                return Err(super::OAuthLoginRunError::Failed(self.config_write(
                    "refusing a native authorization handoff against an injected home",
                )));
            }
            let mut command = Command::new("codex");
            command
                .arg("login")
                .env("CODEX_HOME", home)
                .current_dir(home);
            return crate::login::run_vendor_oauth_handoff(command, "codex-cli", cancel, handoff)
                .await;
        }
        let adapter = self.clone_for_login_task();
        let home = home.to_path_buf();
        let result = tokio::task::spawn_blocking(move || adapter.run_vendor_login(&home)).await;
        match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(super::OAuthLoginRunError::Failed(error)),
            Err(_) => Err(super::OAuthLoginRunError::Failed(
                self.config_write("Codex login task failed"),
            )),
        }
    }

    /// Validate vendor-issued `auth.json` after login succeeds.
    pub(crate) fn finish_pending_oauth_login(&self, home: &Path) -> Result<()> {
        self.require_auth_json(home)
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

    /// Honours `CODEX_HOME` before falling back to `~/.codex`.
    ///
    /// An injected root wins over `CODEX_HOME` so a test is never affected by
    /// the developer's own `CODEX_HOME` (`apps/desktop/docs/TESTING.md` §4). Production
    /// leaves `home` unset, so the documented `[verified-docs]` override still
    /// precedes `~/.codex`. Order: injected root, then `CODEX_HOME`, then
    /// `~/.codex`.
    fn codex_home(&self) -> Option<PathBuf> {
        if self.home.is_some() {
            return self.resolved_home().map(|home| home.join(".codex"));
        }
        if let Some(explicit) = std::env::var_os("CODEX_HOME") {
            return Some(PathBuf::from(explicit));
        }
        self.resolved_home().map(|home| home.join(".codex"))
    }

    fn config_read(&self, reason: impl Into<String>) -> Error {
        Error::ConfigRead {
            provider: self.id().to_string(),
            reason: reason.into(),
        }
    }

    fn config_write(&self, reason: impl Into<String>) -> Error {
        Error::ConfigWrite {
            provider: self.id().to_string(),
            reason: reason.into(),
        }
    }

    /// Application data directory: injected, else isolated under an
    /// injected home, else `paths::project_dirs`.
    ///
    /// The identity triple is spelled only in `paths::project_dirs`. An
    /// injected home without an injected data dir falls back to
    /// `{home}/.coding-agent-manager` so `with_home` (used by the contract
    /// suite) cannot write into the developer's real data directory.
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

    fn account_auth_path(&self, account_id: &str) -> Result<PathBuf> {
        if !account_id_is_safe(account_id) {
            return Err(Error::UnknownAccount(account_id.to_string()));
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_write(
                "application data directory is unavailable; cannot locate the account",
            ));
        };
        Ok(managed_account_dir(&data_dir, self.id(), account_id).join("auth.json"))
    }

    /// Whether Codex appears to be running.
    ///
    /// Detecting by process name is inherently approximate: a renamed
    /// binary is missed; an unrelated program named `codex` is a false
    /// hit; a pid we cannot inspect is skipped. The check is conservative
    /// about *writes*: when the process table cannot be read, this
    /// returns `Err` and the caller refuses rather than replace
    /// `auth.json` under a possibly-live process (`NFR-4`,
    /// `apps/desktop/docs/ARCHITECTURE.md` §8). On this host a VS Code extension
    /// keeps `codex app-server` alive continuously, so "the tool is
    /// running" is the normal state.
    ///
    /// An injected home is a fixture, not the host's Codex: the host
    /// process table is ignored unless `with_tool_running` set an
    /// override. Integration tests compile this crate without
    /// `cfg(test)`, so that skip cannot live only behind `cfg(test)`.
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
        process_named_is_running("codex")
    }

    /// Load the vendor-issued document for `account_id` without inspecting
    /// secret fields. Structure only: the file exists, is a regular file,
    /// and is a JSON object. Bytes are returned so the switch can write
    /// them through `fsx::write_atomic` without parsing tokens.
    fn load_account_auth(&self, account_id: &str) -> Result<(PathBuf, Vec<u8>)> {
        let path = self.account_auth_path(account_id)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(Error::UnknownAccount(account_id.to_string()));
            }
            Err(error) => {
                return Err(self.config_read(format!("{} ({})", path.display(), error.kind())));
            }
        };
        if !metadata.is_file() {
            return Err(self.config_read(format!("{} is not a regular file", path.display())));
        }
        let bytes = fs::read(&path)
            .map_err(|error| self.config_read(format!("{} ({})", path.display(), error.kind())))?;
        // serde's error text can echo a token; never include it (NFR-1).
        let value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| self.config_read(format!("{} is not valid JSON", path.display())))?;
        if !value.is_object() {
            return Err(self.config_read(format!("{} is not a JSON object", path.display())));
        }
        Ok((path, bytes))
    }

    /// Confirm the live `auth.json` is the document we just wrote.
    ///
    /// What this proves: the live home now holds the same bytes as the
    /// per-account file, they form a JSON object, and a reader of that
    /// path sees the whole new document (`fsx::write_atomic`).
    ///
    /// What this does not prove: that `codex login status` would report
    /// the expected identity; that the copied credential still works
    /// against the vendor; that a long-running Codex process will pick
    /// the file up; that the server-side session remains valid. The
    /// 2026-08-19 probe established only that `auth.json` determines
    /// local `login status` for a given `CODEX_HOME` [verified-local],
    /// and explicitly not vendor acceptance (`docs/research/codex-cli.md`
    /// §5). Invoking `codex login status` would add a subprocess and
    /// still only report what the CLI believes. No stronger check is
    /// possible without a network call, which a local switch must not
    /// require (`NFR-3`). Step 4 is therefore this file-level check,
    /// not a CLI invocation.
    fn verify_live_auth(&self, dest: &Path, expected: &[u8]) -> Result<()> {
        let got = fs::read(dest).map_err(|error| {
            self.config_write(format!(
                "could not re-read {} after write ({})",
                dest.display(),
                error.kind()
            ))
        })?;
        if got.as_slice() != expected {
            return Err(self.config_write(format!(
                "{} did not match the account document after write",
                dest.display()
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(&got).map_err(|_| {
            self.config_write(format!("{} is not valid JSON after write", dest.display()))
        })?;
        if !value.is_object() {
            return Err(self.config_write(format!(
                "{} is not a JSON object after write",
                dest.display()
            )));
        }
        Ok(())
    }

    /// Restore `backup` and return a write error that says the previous
    /// account is still active. Never includes file contents (NFR-1).
    fn abort_switch(
        &self,
        store: &BackupStore,
        backup: &BackupId,
        reason: impl Into<String>,
    ) -> Error {
        let reason = reason.into();
        match store.restore(backup) {
            Ok(()) => self.config_write(format!("{reason}; the previous account is still active")),
            Err(restore_error) => self.config_write(format!(
                "{reason}; restore of the previous account also failed: {restore_error}"
            )),
        }
    }

    /// Run `codex login` with `CODEX_HOME` at `managed_dir`.
    ///
    /// Stdio is inherited so the user sees the CLI's own prompts and URL.
    /// The child's output is never captured, logged, or copied into an
    /// error (NFR-1). Spawn failures report `ErrorKind` and the path only.
    fn run_vendor_login(&self, managed_dir: &Path) -> Result<()> {
        let code = match self.login_runner {
            Some(runner) => runner(managed_dir).map_err(|error| {
                self.config_write(format!(
                    "could not start `codex login` with CODEX_HOME at {} ({})",
                    managed_dir.display(),
                    error.kind()
                ))
            })?,
            None if self.home.is_some() => {
                return Err(
                    self.config_write("refusing to spawn `codex login` against an injected home")
                );
            }
            None => self.spawn_codex_login(managed_dir)?,
        };
        if code != 0 {
            return Err(self.config_write(format!(
                "`codex login` exited with status {code}; CODEX_HOME is {}",
                managed_dir.display()
            )));
        }
        Ok(())
    }

    fn spawn_codex_login(&self, managed_dir: &Path) -> Result<i32> {
        let status = Command::new("codex")
            .arg("login")
            .env("CODEX_HOME", managed_dir)
            .current_dir(managed_dir)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|error| {
                self.config_write(format!(
                    "could not start `codex login` with CODEX_HOME at {} ({})",
                    managed_dir.display(),
                    error.kind()
                ))
            })?;
        match status.code() {
            Some(code) => Ok(code),
            None => Err(self.config_write(format!(
                "`codex login` was terminated by a signal; CODEX_HOME is {}",
                managed_dir.display()
            ))),
        }
    }

    /// Validate that `dir` is a regular directory and `auth.json` exists, is a
    /// regular non-symlink file, and holds structurally usable Codex OAuth
    /// credential material without echoing secret bytes or serde errors (NFR-1).
    fn require_auth_json(&self, dir: &Path) -> Result<()> {
        let dir_meta = fs::symlink_metadata(dir)
            .map_err(|error| self.config_write(format!("{} ({})", dir.display(), error.kind())))?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(self.config_write(format!("{} is not a regular directory", dir.display())));
        }
        let path = dir.join("auth.json");
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Err(self.config_write(format!(
                    "`codex login` finished but {} was not created",
                    path.display()
                )));
            }
            Err(error) => {
                return Err(self.config_write(format!("{} ({})", path.display(), error.kind())));
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(self.config_write(format!("{} is not a regular file", path.display())));
        }
        let bytes = fs::read(&path)
            .map_err(|error| self.config_write(format!("{} ({})", path.display(), error.kind())))?;
        let auth_kind = self
            .validate_codex_auth_document(&bytes, &path.display().to_string())
            .map_err(|error| match error {
                Error::ConfigRead { reason, .. } => self.config_write(reason),
                other => other,
            })?;
        if auth_kind != AuthKind::OAuth {
            return Err(self.config_write(format!(
                "{} does not contain usable OAuth credential material",
                path.display()
            )));
        }
        Ok(())
    }

    /// Live `auth.json` bytes plus the Account that file represents, or
    /// the reason the live document cannot be used.
    ///
    /// A missing file is [`LiveSlot::Absent`] — stored copies still list
    /// and nothing is active. A file that exists but is unreadable or
    /// is not a JSON object is [`LiveSlot::Damaged`]: stored copies still
    /// list (the user needs them to repair the live file) and nothing is
    /// active, because there is nothing safe to compare against.
    fn live_slot(&self) -> LiveSlot {
        let Some(path) = self.codex_home().map(|root| root.join("auth.json")) else {
            return LiveSlot::Absent;
        };
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return LiveSlot::Absent,
            Err(error) => {
                return LiveSlot::Damaged(self.config_read(format!(
                    "{} ({})",
                    path.display(),
                    error.kind()
                )));
            }
        };
        let value: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(_) => {
                return LiveSlot::Damaged(
                    self.config_read(format!("{} is not valid JSON", path.display())),
                );
            }
        };
        let Some(object) = value.as_object() else {
            return LiveSlot::Damaged(
                self.config_read(format!("{} is not a JSON object", path.display())),
            );
        };
        let mut account = account_from_auth(
            self.id(),
            ON_DISK_ACCOUNT_ID,
            "Codex CLI",
            object,
            true,
            false,
        );
        account.account_incarnation = Some(ambient_identity_token(self.id(), &[&bytes]));
        LiveSlot::Present { bytes, account }
    }

    fn observe_consistent_managed_slot(
        &self,
        dir: &Path,
        registry: &crate::account_authority::StoredAccountRegistry,
        account_id: &str,
    ) -> Result<Option<(super::ObservedLegacySlot, Option<RegisteredSlotBinding>)>> {
        let files = &["auth.json"];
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

    /// Enumerate live and stored accounts. A damaged live document is
    /// reported alongside the stored copies rather than hiding them.
    ///
    /// The second value is `Some` only when the live file exists and
    /// cannot be used as a JSON object. A missing live file is `None`
    /// — that already degrades gracefully. The error never includes
    /// file contents or serde's text (NFR-1).
    pub fn list_accounts_detailed(&self) -> Result<(Vec<Account>, Option<Error>)> {
        let (live_bytes, live_account, live_error) = match self.live_slot() {
            LiveSlot::Absent => (None, None, None),
            LiveSlot::Present { bytes, account } => (Some(bytes), Some(account), None),
            LiveSlot::Damaged(error) => (None, None, Some(error)),
        };
        let mut managed = self.managed_slots(live_bytes.as_deref())?;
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

    /// Stored per-account directories.
    ///
    /// A real directory with a JSON-object `auth.json` is a usable stored
    /// copy. A real directory with no `auth.json` is an abandoned add:
    /// listed as incomplete so the user can delete it. A directory whose
    /// `auth.json` exists but is unreadable or not a JSON object is
    /// skipped rather than failing the whole list: one corrupt stored
    /// copy must not hide the others. Directory-listing I/O on the
    /// managed root still errors.
    fn managed_slots(&self, live_bytes: Option<&[u8]>) -> Result<Vec<Account>> {
        let Some(data_dir) = self.resolved_data_dir() else {
            return Ok(Vec::new());
        };
        let registry = crate::account_authority::StoredAccountRegistry::new(
            paths::stored_accounts_path(&data_dir),
        );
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
                        // `DirEntry::file_type` does not follow symlinks. A file or
                        // a planted symlink in this tree is not a stored account;
                        // following the link would let it impersonate another slot
                        // or the live home.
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
                        let Some(bytes) = observed.files.into_iter().next().flatten() else {
                            slots.push(ManagedSlot::Incomplete {
                                account_id: account_id.to_string(),
                                legacy_token: observed.token,
                                registered,
                            });
                            continue;
                        };
                        let parsed_object = serde_json::from_slice::<serde_json::Value>(&bytes)
                            .ok()
                            .and_then(|value| value.as_object().cloned());
                        let Some(object) = parsed_object else {
                            if registered.is_some() {
                                slots.push(ManagedSlot::Incomplete {
                                    account_id: account_id.to_string(),
                                    legacy_token: observed.token,
                                    registered,
                                });
                            }
                            continue;
                        };
                        if let Some(binding) = registered.as_ref() {
                            if binding.state == StoredAccountState::Complete {
                                let matches_binding = self
                                    .validate_codex_auth_document(&bytes, "managed codex auth.json")
                                    .is_ok_and(|kind| kind == binding.auth_kind);
                                if !matches_binding {
                                    slots.push(ManagedSlot::Incomplete {
                                        account_id: account_id.to_string(),
                                        legacy_token: observed.token,
                                        registered,
                                    });
                                    continue;
                                }
                            }
                        } else {
                            // Unregistered disk-only Codex slots can only be enrolled for
                            // launch selection when they hold structurally usable OAuth
                            // credentials (`managed_account_plan_for(ApiKey)` is None).
                            // Surface API-key or structurally unusable legacy slots as
                            // incomplete so the UI never advertises a dead Select action
                            // while still preserving deletion recovery (NFR-8).
                            let selectable_legacy_oauth = self
                                .validate_codex_auth_document(&bytes, "managed codex auth.json")
                                .is_ok_and(|kind| kind == AuthKind::OAuth);
                            if !selectable_legacy_oauth {
                                slots.push(ManagedSlot::Incomplete {
                                    account_id: account_id.to_string(),
                                    legacy_token: observed.token,
                                    registered: None,
                                });
                                continue;
                            }
                        }
                        slots.push(ManagedSlot::Complete {
                            account_id: account_id.to_string(),
                            bytes,
                            object,
                            legacy_token: observed.token,
                            registered,
                        });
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
                    // Still mutating on retry: discard inconsistent row rather than
                    // returning mixed selection or incarnation state.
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
                    ManagedSlot::Complete {
                        account_id,
                        bytes,
                        object,
                        legacy_token,
                        registered,
                    } => {
                        let is_active = live_bytes == Some(bytes.as_slice()) && !claimed_active;
                        if is_active {
                            claimed_active = true;
                        }
                        let mut account = account_from_auth(
                            self.id(),
                            &account_id,
                            &account_id,
                            &object,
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

    /// Prepare the per-account directory at `dir`.
    ///
    /// A missing leaf is created owner-only. A real directory that holds
    /// no `auth.json` is an abandoned add and is reused. A directory that
    /// already holds an `auth.json`, a symlink (including a dangling one),
    /// or a non-directory is refused. `Path::exists` follows links, so a
    /// dangling symlink would look absent, and `create_dir_all` is
    /// idempotent, so a complete directory would be reused. Either would
    /// let a later failure `remove_dir_all` a path this call did not
    /// create, or walk through a planted link. Parents are created as
    /// needed; only the leaf is exclusive, so cleanup cannot remove the
    /// provider's accounts tree.
    fn prepare_managed_dir(&self, dir: &Path) -> Result<()> {
        match fs::symlink_metadata(dir) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(self.config_write(format!(
                        "{} already exists; refusing to overwrite a managed account directory",
                        dir.display()
                    )));
                }
                if self.slot_holds_auth_json(dir) {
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

    /// Whether `dir` already holds an `auth.json` directory entry.
    ///
    /// Presence, not parsability: a file, symlink, or unreadable entry
    /// named `auth.json` is someone's (or something's) credential
    /// material, not an abandoned add. An I/O error other than NotFound
    /// is treated as occupied so we do not overwrite what we cannot see.
    fn slot_holds_auth_json(&self, dir: &Path) -> bool {
        match fs::symlink_metadata(dir.join("auth.json")) {
            Ok(_) => true,
            Err(error) if error.kind() == ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }

    /// Remove a half-created managed directory after a failed add.
    ///
    /// When `remove_dir_all` fails or the path is still present, the
    /// original login error is kept and the leftover path is named so
    /// the user can remove credential material by hand. Never includes
    /// file contents (NFR-1).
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
}

#[derive(Clone, PartialEq, Eq)]
struct RegisteredSlotBinding {
    incarnation: String,
    state: StoredAccountState,
    is_selected: bool,
    auth_kind: AuthKind,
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
            label: row.label.clone(),
        })
}

/// A stored per-account directory, complete or abandoned.
enum ManagedSlot {
    Complete {
        account_id: String,
        bytes: Vec<u8>,
        object: serde_json::Map<String, serde_json::Value>,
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
            Self::Complete { account_id, .. } | Self::Incomplete { account_id, .. } => account_id,
        }
    }

    fn registered(&self) -> Option<&RegisteredSlotBinding> {
        match self {
            Self::Complete { registered, .. } | Self::Incomplete { registered, .. } => {
                registered.as_ref()
            }
        }
    }
}

/// The live Codex identity, or why it cannot be used as a comparison.
enum LiveSlot {
    /// No live `auth.json`. Stored copies list; nothing is active.
    Absent,
    /// A JSON-object live document. `account` is the on-disk row.
    Present { bytes: Vec<u8>, account: Account },
    /// The live file exists but is unreadable or is not a JSON object.
    /// Stored copies still list; nothing is active. Never carries file
    /// contents or serde's text (NFR-1).
    Damaged(Error),
}

/// Mask a vendor identifier for display.
///
/// Keeps the last four characters and replaces the rest with a fixed `****`
/// prefix (e.g. `****ab12`). Returns `None` when the value is absent-as-empty
/// or too short to mask without leaving the original essentially intact.
///
/// The only identity-shaped field in `auth.json` is `tokens.account_id`
/// [verified-local]. Callers must pass that field and never a token or key.
fn mask_identity(raw: &str) -> Option<String> {
    const VISIBLE: usize = 4;
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() <= VISIBLE {
        return None;
    }
    let tail: String = chars[chars.len() - VISIBLE..].iter().collect();
    Some(format!("****{tail}"))
}

/// Build an `Account` from a parsed `auth.json` object.
///
/// Classification inspects structure only (NFR-1 / threat T2):
/// - `ApiKey` when `OPENAI_API_KEY` is a non-null string [verified-local]
/// - otherwise `OAuth` when a `tokens` object is present [verified-local]
/// - otherwise `AuthKind::Unknown`
///
/// Token, key, and raw `account_id` values are never copied onto the `Account`.
/// `id_token` is a JWT and is not decoded. `is_active` and `is_stored` are
/// supplied by the caller; this helper does not guess them.
fn account_from_auth(
    provider_id: &str,
    account_id: &str,
    label: &str,
    object: &serde_json::Map<String, serde_json::Value>,
    is_active: bool,
    is_stored: bool,
) -> Account {
    let has_api_key = matches!(
        object.get("OPENAI_API_KEY"),
        Some(serde_json::Value::String(_))
    );
    let tokens = object.get("tokens").and_then(serde_json::Value::as_object);
    let auth_kind = if has_api_key {
        AuthKind::ApiKey
    } else if tokens.is_some() {
        AuthKind::OAuth
    } else {
        AuthKind::Unknown
    };
    let masked_identity = tokens
        .and_then(|tokens| tokens.get("account_id"))
        .and_then(serde_json::Value::as_str)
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
        // `last_refresh` is a refresh timestamp, not an expiry [verified-local].
        // Inventing `expires_at` from it would fabricate a capability the file
        // does not provide (NFR-8).
        expires_at: None,
        account_incarnation: None,
    }
}

/// A managed directory this application created that holds no usable
/// `auth.json`. Listed so it can be deleted; never active; never a
/// guess at identity from an empty folder.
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

impl ProviderAdapter for CodexCliAdapter {
    fn id(&self) -> &'static str {
        "codex-cli"
    }

    fn activation_mechanism(&self) -> ActivationMechanism {
        ActivationMechanism::LaunchEnvironment
    }

    fn launch_spec(&self, account: &StoredAccountMetadata) -> Result<LaunchSpec> {
        if account.provider_id != self.id()
            || !account_id_is_safe(&account.id)
            || account.state != StoredAccountState::Complete
            || account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(
                self.config_read("selected Codex account is not a complete managed OAuth home")
            );
        }
        let data_dir = self
            .resolved_data_dir()
            .ok_or_else(|| self.config_read("managed Codex data directory is unavailable"))?;
        if !data_dir.is_absolute() {
            return Err(self.config_read("managed Codex data directory must be absolute"));
        }
        // Revalidate the managed home and backing auth.json before launch
        // (non-symlink dir/file + structurally usable OAuth document matching
        // `account.auth_kind`, SECURITY_MODEL T13). Never consult the ambient home.
        let home = managed_account_dir(&data_dir, self.id(), &account.id);
        if self.validate_managed_quota_home(account, &home)?.is_none() {
            return Err(
                self.config_read("selected Codex account is missing managed OAuth credentials")
            );
        }
        let cwd = std::env::current_dir()
            .map_err(|_| self.config_read("launch working directory is unavailable"))?;
        Ok(LaunchSpec::new("codex")
            .current_dir(cwd)
            .set_plain_env("CODEX_HOME", home.as_os_str()))
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "Codex CLI".to_string(),
            vendor: "OpenAI".to_string(),
            auth_kinds: vec![AuthKind::OAuth, AuthKind::ApiKey],
            // Switching writes a vendor-issued `auth.json` into the live
            // home. That does not prove the copied credential works against
            // the vendor (`docs/research/codex-cli.md` §5), so `Supported`
            // would overstate what this adapter can do (NFR-8).
            maturity: Maturity::Experimental,
            install_state: self.detect(),
            // Capabilities, not maturity, tell the Accounts page which
            // buttons this adapter will honour (NFR-8).
            capabilities: vec![
                ProviderCapability::AddAccount,
                ProviderCapability::SwitchAccount,
                ProviderCapability::DeleteAccount,
                ProviderCapability::LaunchTool,
            ],
        }
    }

    fn config_paths(&self) -> Vec<PathBuf> {
        let Some(root) = self.codex_home() else {
            return Vec::new();
        };
        vec![root.join("auth.json"), root.join("config.toml")]
    }

    fn detect(&self) -> InstallState {
        let has_config = self.codex_home().map(|dir| dir.is_dir()).unwrap_or(false);
        if binary_on_path("codex") || has_config {
            InstallState::Installed
        } else {
            InstallState::NotInstalled
        }
    }

    fn list_accounts(&self) -> Result<Vec<Account>> {
        // is_active (NFR-8): the live Codex home holds exactly one identity,
        // and that is what the tool will use [verified-local]. A managed
        // directory is a stored copy. We mark a managed account active only
        // when its `auth.json` is byte-identical to the live file — a
        // structure-level comparison, not a token parse, and the one thing
        // we can tell without decoding identity. If a managed document
        // matches, the on-disk live slot is omitted: listing it as a
        // second active account would be a lie, and listing it as inactive
        // would deny that its file is the one in use. If no managed
        // document matches, the live slot is reported active. If there is
        // no live `auth.json`, or the live file is damaged, no account is
        // active — we do not guess that a stored copy is in use, and we
        // cannot compare against bytes we could not read. Two stored
        // copies of the same bytes would both match; only the first in
        // sorted id order is marked active so we never claim two accounts
        // are both active.
        //
        // A damaged live document is not a failed look. Stored copies
        // still list (`list_accounts_detailed`); the live error travels
        // with them so the caller can say the file is damaged instead of
        // hiding either fact.
        self.list_accounts_detailed()
            .map(|(accounts, _live_error)| accounts)
    }

    fn activate_account(&self, account_id: &str) -> Result<()> {
        // `apps/desktop/docs/ARCHITECTURE.md` §5, in order. The document being written
        // is one the tool itself issued into a per-account directory; this
        // application does not invent credential JSON. Replacing auth.json
        // in the resolved Codex home is the local identity switch
        // `login status` follows: a 2026-08-19 probe on a full copy of a
        // populated live home showed that file alone decides the reported
        // identity [verified-local] (`docs/research/codex-cli.md` §5).
        // Vendor acceptance of a moved credential is untested; `login
        // status` is not a model request.

        // 1. Refuse if the tool is running. Error has no ToolRunning
        // variant; ConfigWrite is the closest existing one (we are
        // refusing a write). A dedicated variant would be better so the
        // UI can render a distinct "close the tool" recovery path.
        match self.tool_is_running() {
            Ok(true) => {
                return Err(self.config_write(
                    "Codex CLI appears to be running (process name `codex`). \
                     Close the Codex CLI and any VS Code Codex extension \
                     (`codex app-server`) before switching. Replacing \
                     auth.json while the tool is running can corrupt the \
                     credential file",
                ));
            }
            Ok(false) => {}
            Err(_) => {
                return Err(self.config_write(
                    "could not determine whether Codex CLI is running; \
                     refusing to replace auth.json. Close the Codex CLI \
                     and any VS Code Codex extension (`codex app-server`), \
                     then retry",
                ));
            }
        }

        // Structure-only read of the per-account file (exists, regular
        // file, JSON object). Unknown accounts must not snapshot or
        // write. This is not a CredentialStore lookup: we move a file.
        let (_source, bytes) = self.load_account_auth(account_id)?;

        let Some(live_auth) = self.codex_home().map(|root| root.join("auth.json")) else {
            return Err(self.config_write("Codex home directory is unavailable"));
        };

        // 2. Snapshot every path in config_paths() before anything is
        // written anywhere.
        let store = self.backup_store()?;
        let backup = store.snapshot(self.id(), &self.config_paths())?;

        let fail = |reason: String| Err(self.abort_switch(&store, &backup, reason));

        #[cfg(test)]
        if self.fault == SwitchFault::AfterSnapshot {
            return fail("injected failure after snapshot".to_string());
        }

        // 3. Write the target document into the live home atomically.
        // config.toml and every other live-home file are left untouched.
        if let Some(parent) = live_auth.parent() {
            if let Err(error) = fsx::create_dir_all_private(parent) {
                return fail(format!("could not create {}: {error}", parent.display()));
            }
        }
        if let Err(error) = fsx::write_atomic(&live_auth, &bytes) {
            return fail(format!("could not write {}: {error}", live_auth.display()));
        }

        #[cfg(test)]
        if self.fault == SwitchFault::AfterWrite {
            return fail("injected failure after write".to_string());
        }

        // 4. Verify the live file is the document we intended. See
        // `verify_live_auth` for what this does and does not prove.
        if let Err(error) = self.verify_live_auth(&live_auth, &bytes) {
            let reason = match error {
                Error::ConfigWrite { reason, .. } => reason,
                other => other.to_string(),
            };
            return fail(reason);
        }

        Ok(())
    }

    fn add_account(&self, account_id: &str) -> Result<()> {
        // SPEC.md §7 describes an in-app authorization-code + PKCE flow.
        // This adapter instead runs the vendor CLI's own `codex login` with
        // `CODEX_HOME` pointed at a per-account directory. The CLI performs
        // the browser sign-in and writes `auth.json` in whatever shape it
        // currently uses. This application never learns the format, never
        // invents a field, and stays correct if the vendor changes the
        // file. That is the same outcome as §7 without handling the
        // vendor's tokens, which is strictly better for NFR-1. This
        // creates a stored account; it does not switch the live home to
        // it, and it never touches `~/.codex`.
        //
        // Managed directories live under the application data directory,
        // not `/tmp`. With `CODEX_HOME` under the system temporary tree,
        // Codex 0.144.4 refuses to create PATH helper binaries
        // (`docs/research/codex-cli.md` §8). Tests inject the subprocess
        // and never spawn `codex`, so that constraint is not exercised
        // here.

        if !account_id_is_safe(account_id) {
            return Err(self.config_write(
                "account id is not a safe path component; refusing to create a managed directory",
            ));
        }
        if account_id == ON_DISK_ACCOUNT_ID {
            return Err(self.config_write(format!(
                "`{account_id}` is reserved for the live on-disk Codex identity; \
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

        // `dir` was created by this call, or was an abandoned slot this
        // call reused. Failure after this point removes only that
        // directory, never a parent that may already hold other accounts
        // and never the provider's accounts tree.
        let outcome = self
            .run_vendor_login(&dir)
            .and_then(|()| self.require_auth_json(&dir));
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
            AuthKind::ApiKey | AuthKind::Unknown => None,
        }
    }

    fn delete_account(&self, account_id: &str) -> Result<()> {
        // Only the per-account directory this application created is
        // removed. The live Codex home is never consulted, so deleting
        // the account that is currently active does not sign the user
        // out of the tool.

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
        // `account_id_is_safe` already rejects the empty and `.` forms
        // that would collapse this path onto the provider tree. Keep the
        // equality check so a future helper change cannot turn one
        // delete into wiping every stored account.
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
        // `symlink_metadata` does not follow links. A planted symlink is
        // not a directory we created; following it would delete whatever
        // it points at — the live home, another slot, or a path outside
        // this tree.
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
            || account.auth_kind != AuthKind::OAuth
            || account.material != StoredAccountMaterial::VendorHome
        {
            return Err(self
                .config_read("model metadata requires the exact complete managed Codex account"));
        }
        #[cfg(not(unix))]
        {
            Ok(CategoryObservation::unavailable())
        }
        #[cfg(unix)]
        {
            let home = self.managed_oauth_home(account)?;
            let path = home.join("models_cache.json");
            let try_populate = || {
                if self.home.is_some() {
                    return false;
                }
                let auth_exists = fs::symlink_metadata(home.join("auth.json"))
                    .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file());
                if !auth_exists {
                    return false;
                }
                let Some(program) = resolve_binary_on_path("codex") else {
                    return false;
                };
                populate_codex_models_cache(&program, &home, CODEX_MODELS_CACHE_TIMEOUT);
                true
            };
            let parse_read_result =
                |read_result: std::io::Result<Option<Vec<u8>>>| match read_result {
                    Ok(None) => Ok(CategoryObservation::unknown()),
                    Ok(Some(bytes)) => match parse_managed_model_cache(&bytes) {
                        Ok(models) => Ok(CategoryObservation::observed(models)),
                        Err(()) => Ok(CategoryObservation::failed(ObservationError {
                            kind: ObservationErrorKind::Other,
                            message: "managed Codex model cache has invalid model/effort metadata"
                                .to_string(),
                        })),
                    },
                    Err(_) => Ok(CategoryObservation::failed(ObservationError {
                        kind: ObservationErrorKind::Other,
                        message: "managed Codex model cache failed bounded no-follow read"
                            .to_string(),
                    })),
                };
            match read_managed_model_cache(&path) {
                Ok(None) => {
                    if try_populate() {
                        parse_read_result(read_managed_model_cache(&path))
                    } else {
                        Ok(CategoryObservation::unknown())
                    }
                }
                Ok(Some(bytes)) => match parse_managed_model_cache(&bytes) {
                    Ok(models) => {
                        let is_stale = models
                            .provenance
                            .as_ref()
                            .is_some_and(|provenance| provenance.stale);
                        if is_stale && try_populate() {
                            parse_read_result(read_managed_model_cache(&path))
                        } else {
                            Ok(CategoryObservation::observed(models))
                        }
                    }
                    Err(()) => Ok(CategoryObservation::failed(ObservationError {
                        kind: ObservationErrorKind::Other,
                        message: "managed Codex model cache has invalid model/effort metadata"
                            .to_string(),
                    })),
                },
                Err(_) => Ok(CategoryObservation::failed(ObservationError {
                    kind: ObservationErrorKind::Other,
                    message: "managed Codex model cache failed bounded no-follow read".to_string(),
                })),
            }
        }
    }

    fn quota(&self) -> Result<Vec<crate::model::QuotaSnapshot>> {
        let (snapshots, _) = self.quota_and_plan()?;
        Ok(snapshots)
    }

    fn plan_label(&self) -> Result<Option<String>> {
        let (_, plan) = self.quota_and_plan()?;
        Ok(plan)
    }

    fn quota_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<Vec<crate::model::QuotaSnapshot>> {
        let (snapshots, _) = self.quota_and_plan_for_account_bounded(account, None)?;
        Ok(snapshots)
    }

    fn observe_account_for_binding_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        _binding: &crate::account_authority::SelectedAccountBinding,
        categories: &std::collections::BTreeSet<crate::account_authority::ObserveCategory>,
        credential_store: Option<&dyn crate::storage::CredentialStore>,
        deadline: Option<std::time::Instant>,
    ) -> Result<super::observe::AdapterObservePayload> {
        self.observe_account_with_deadline(account, categories, credential_store, deadline)
    }

    fn quota_and_plan_for_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<std::time::Instant>,
    ) -> Result<(Vec<crate::model::QuotaSnapshot>, Option<String>)> {
        self.quota_and_plan_for_account_bounded(account, deadline)
    }

    fn validate_legacy_oauth_enrollment(&self, account_id: &str) -> Result<()> {
        if !account_id_is_safe(account_id) {
            return Err(self.config_read("legacy Codex account id is not a safe path component"));
        }
        let Some(data_dir) = self.resolved_data_dir() else {
            return Err(self.config_read("managed Codex data directory is unavailable"));
        };
        let home = managed_account_dir(&data_dir, self.id(), account_id);
        let dir_meta = fs::symlink_metadata(&home).map_err(|error| {
            self.config_read(format!(
                "managed codex home could not be inspected ({})",
                error.kind()
            ))
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(self.config_read("managed codex home is not a regular directory"));
        }
        let auth_path = home.join("auth.json");
        let auth_meta = fs::symlink_metadata(&auth_path).map_err(|error| {
            self.config_read(format!(
                "managed codex auth.json could not be inspected ({})",
                error.kind()
            ))
        })?;
        if auth_meta.file_type().is_symlink() || !auth_meta.is_file() {
            return Err(self.config_read("managed codex auth.json is not a regular file"));
        }
        let bytes = fs::read(&auth_path).map_err(|error| {
            self.config_read(format!(
                "managed codex auth.json could not be read ({})",
                error.kind()
            ))
        })?;
        let auth_kind = self.validate_codex_auth_document(&bytes, "managed codex auth.json")?;
        if auth_kind != AuthKind::OAuth {
            return Err(self.config_read(
                "legacy Codex slot does not contain usable OAuth credential material",
            ));
        }
        Ok(())
    }

    fn validate_stored_account_delete(&self, account: &StoredAccountMetadata) -> Result<()> {
        if account.provider_id != self.id() || !account_id_is_safe(&account.id) {
            return Err(self.config_write("account metadata is invalid for deletion"));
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

    fn plan_label_for_account(&self, account: &StoredAccountMetadata) -> Result<Option<String>> {
        let (_, plan) = self.quota_and_plan_for_account_bounded(account, None)?;
        Ok(plan)
    }
}

const CODEX_QUOTA_PROBE_MAX_BYTES: usize = 512 * 1024;
const CODEX_QUOTA_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

#[cfg(windows)]
mod windows_probe_job {
    use std::ffi::c_void;
    use std::io;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::ptr;

    type Handle = *mut c_void;

    pub(super) const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    pub(super) const CREATE_SUSPENDED: u32 = 0x0000_0004;
    pub(super) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const THREAD_SUSPEND_RESUME: u32 = 0x0002;
    const ERROR_NO_MORE_FILES: i32 = 18;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ThreadEntry32 {
        dw_size: u32,
        cnt_usage: u32,
        th32_thread_id: u32,
        th32_owner_process_id: u32,
        tp_base_pri: i32,
        tp_delta_pri: i32,
        dw_flags: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: Handle, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            class: i32,
            information: *const c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn OpenThread(desired_access: u32, inherit_handle: i32, thread_id: u32) -> Handle;
        fn ResumeThread(thread: Handle) -> u32;
    }

    struct OwnedHandle(Handle);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is a valid owned Win32 kernel handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Private kill-on-close Windows Job Object without breakaway privileges.
    pub(super) struct ProbeJob(OwnedHandle);

    impl ProbeJob {
        pub(super) fn create() -> io::Result<Self> {
            // SAFETY: null security attributes and name request a private unnamed job.
            let raw = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
            if raw.is_null() {
                return Err(io::Error::other(format!(
                    "CreateJobObjectW failed: {}",
                    io::Error::last_os_error()
                )));
            }
            let job = Self(OwnedHandle(raw));
            let mut limits = JobObjectExtendedLimitInformation::default();
            // Omitting breakaway flags forbids descendants from escaping containment.
            limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `limits` matches `JobObjectExtendedLimitInformation` layout and size.
            let configured = unsafe {
                SetInformationJobObject(
                    job.0 .0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    ptr::from_ref(&limits).cast(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if configured == 0 {
                return Err(io::Error::other(format!(
                    "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {}",
                    io::Error::last_os_error()
                )));
            }
            Ok(job)
        }

        pub(super) fn assign_process(&self, child: &Child) -> io::Result<()> {
            // SAFETY: both `self.0 .0` and `child.as_raw_handle()` are valid live handles.
            let assigned = unsafe { AssignProcessToJobObject(self.0 .0, child.as_raw_handle()) };
            if assigned == 0 {
                return Err(io::Error::other(format!(
                    "AssignProcessToJobObject failed: {}",
                    io::Error::last_os_error()
                )));
            }
            Ok(())
        }

        pub(super) fn terminate(&self) {
            // SAFETY: `self.0 .0` is owned exclusively by this probe invocation.
            unsafe {
                TerminateJobObject(self.0 .0, 1);
            }
        }
    }

    impl Drop for ProbeJob {
        fn drop(&mut self) {
            self.terminate();
        }
    }

    pub(super) fn resume_suspended_child(child: &Child) -> io::Result<()> {
        // SAFETY: no borrowed pointer inputs; returns an owned snapshot handle.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return Err(io::Error::other(format!(
                "CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD) failed: {}",
                io::Error::last_os_error()
            )));
        }
        let snapshot = OwnedHandle(snapshot);
        let mut entry = ThreadEntry32 {
            dw_size: size_of::<ThreadEntry32>() as u32,
            ..ThreadEntry32::default()
        };
        // SAFETY: `entry` is initialized with `dw_size` and valid writable storage.
        if unsafe { Thread32First(snapshot.0, &mut entry) } == 0 {
            return Err(io::Error::other(format!(
                "Thread32First failed: {}",
                io::Error::last_os_error()
            )));
        }
        let mut thread_ids = Vec::new();
        loop {
            if entry.th32_owner_process_id == child.id() {
                thread_ids.push(entry.th32_thread_id);
            }
            entry.dw_size = size_of::<ThreadEntry32>() as u32;
            // SAFETY: same valid snapshot and writable entry storage.
            if unsafe { Thread32Next(snapshot.0, &mut entry) } != 0 {
                continue;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_NO_MORE_FILES) {
                return Err(io::Error::other(format!("Thread32Next failed: {error}")));
            }
            break;
        }
        if thread_ids.len() != 1 {
            return Err(io::Error::other(format!(
                "expected 1 suspended primary thread for child {}, found {}",
                child.id(),
                thread_ids.len()
            )));
        }
        // SAFETY: enumerated thread belongs to the suspended child process.
        let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, thread_ids[0]) };
        if thread.is_null() {
            return Err(io::Error::other(format!(
                "OpenThread failed: {}",
                io::Error::last_os_error()
            )));
        }
        let thread = OwnedHandle(thread);
        // SAFETY: `thread.0` is an owned handle with `THREAD_SUSPEND_RESUME`.
        let previous_suspend_count = unsafe { ResumeThread(thread.0) };
        if previous_suspend_count == u32::MAX {
            return Err(io::Error::other(format!(
                "ResumeThread failed: {}",
                io::Error::last_os_error()
            )));
        }
        if previous_suspend_count != 1 {
            return Err(io::Error::other(format!(
                "ResumeThread returned unexpected suspend count {previous_suspend_count}"
            )));
        }
        Ok(())
    }
}

fn run_codex_rate_limits_probe(
    program: &Path,
    codex_home: &Path,
    probe_deadline: std::time::Instant,
) -> std::io::Result<Vec<u8>> {
    const CLEANUP_BUDGET: std::time::Duration = std::time::Duration::from_millis(100);
    if std::time::Instant::now() >= probe_deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "codex app-server rate-limit probe timed out",
        ));
    }
    #[cfg(windows)]
    let probe_job = windows_probe_job::ProbeJob::create()?;

    let mut command = Command::new(program);
    command
        .arg("app-server")
        .env("CODEX_HOME", codex_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(
            windows_probe_job::CREATE_NO_WINDOW
                | windows_probe_job::CREATE_NEW_PROCESS_GROUP
                | windows_probe_job::CREATE_SUSPENDED,
        );
    }
    let mut child = command.spawn()?;

    #[cfg(windows)]
    {
        if let Err(error) = probe_job
            .assign_process(&child)
            .and_then(|()| windows_probe_job::resume_suspended_child(&child))
        {
            probe_job.terminate();
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    }

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("codex app-server stdin unavailable"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("codex app-server stdout unavailable"))?;

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = run_codex_rate_limits_handshake(stdin, stdout);
        let _ = done_tx.send(result);
    });

    let terminate_probe_tree_bounded =
        |mut child: std::process::Child, cleanup_deadline: std::time::Instant| {
            #[cfg(windows)]
            {
                probe_job.terminate();
            }
            #[cfg(unix)]
            {
                if let Ok(pgid) = i32::try_from(child.id()) {
                    // SAFETY: `child` was spawned into its own process group (`process_group(0)`),
                    // and `child.try_wait()` has not yet reaped it, so `-pgid` exclusively targets
                    // this probe process group.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
            }
            let _ = child.kill();
            loop {
                match child.try_wait() {
                    Ok(Some(_)) | Err(_) => return,
                    Ok(None) if std::time::Instant::now() >= cleanup_deadline => {
                        // Detach reaping onto a short-lived thread so the caller deadline
                        // is strictly respected even if a child process is slow to exit.
                        let _ = std::thread::Builder::new()
                            .name("codex-probe-reaper".to_string())
                            .spawn(move || {
                                let _ = child.wait();
                            });
                        return;
                    }
                    Ok(None) => {
                        let step = cleanup_deadline
                            .saturating_duration_since(std::time::Instant::now())
                            .min(std::time::Duration::from_millis(10));
                        if step.is_zero() {
                            continue;
                        }
                        std::thread::sleep(step);
                    }
                }
            }
        };

    let handshake_deadline = probe_deadline
        .checked_sub(CLEANUP_BUDGET)
        .unwrap_or(probe_deadline);
    let wait_budget = handshake_deadline.saturating_duration_since(std::time::Instant::now());
    let output = match done_rx.recv_timeout(wait_budget) {
        Ok(Ok(bytes)) => {
            terminate_probe_tree_bounded(child, probe_deadline);
            let _ = worker.join();
            bytes
        }
        Ok(Err(error)) => {
            terminate_probe_tree_bounded(child, probe_deadline);
            let _ = worker.join();
            return Err(error);
        }
        Err(_) => {
            terminate_probe_tree_bounded(child, probe_deadline);
            // Bounded grace wait strictly inside `probe_deadline`: never consume
            // the socket response-write reserve if a grandchild held stdout open.
            let remaining = probe_deadline.saturating_duration_since(std::time::Instant::now());
            if !remaining.is_zero() && done_rx.recv_timeout(remaining).is_ok() {
                let _ = worker.join();
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "codex app-server rate-limit probe timed out",
            ));
        }
    };

    Ok(output)
}

/// Read one newline-terminated line while enforcing a strict cumulative byte
/// budget at the transport layer before allocating.
fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    remaining: &mut usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(line))
            };
        }
        let newline_pos = available.iter().position(|&byte| byte == b'\n');
        let take = newline_pos.map_or(available.len(), |idx| idx + 1);
        if take > *remaining {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "codex app-server response exceeded byte limit",
            ));
        }
        line.extend_from_slice(&available[..take]);
        *remaining -= take;
        reader.consume(take);
        if newline_pos.is_some() {
            return Ok(Some(line));
        }
    }
}

/// Execute the JSON-RPC 2.0 `initialize` -> `initialized` -> `account/rateLimits/read`
/// handshake against a `codex app-server` transport without closing stdin early.
pub fn run_codex_rate_limits_handshake<W: std::io::Write, R: std::io::Read>(
    mut stdin: W,
    stdout: R,
) -> std::io::Result<Vec<u8>> {
    let init_req = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":",
        "{\"clientInfo\":{\"name\":\"coding-agent-manager\",\"version\":\"0.1.0\"}}}\n"
    );
    stdin.write_all(init_req.as_bytes())?;
    stdin.flush()?;

    let mut reader = std::io::BufReader::new(stdout);
    let mut collected = Vec::new();
    let mut remaining = CODEX_QUOTA_PROBE_MAX_BYTES;
    let mut initialized_ack = false;

    while let Some(raw_line) = read_bounded_line(&mut reader, &mut remaining)? {
        collected.extend_from_slice(&raw_line);
        let Ok(text) = std::str::from_utf8(&raw_line) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "codex app-server returned non-UTF-8 output",
            ));
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
            continue;
        };
        if value.get("id").and_then(serde_json::Value::as_u64) == Some(1) {
            // The official `codex app-server` wire protocol omits the `"jsonrpc"`
            // field; accept omitted or `"2.0"` and reject any other version.
            if value
                .get("jsonrpc")
                .is_some_and(|version| version.as_str() != Some("2.0"))
                || value.get("error").is_some()
                || !value
                    .get("result")
                    .is_some_and(serde_json::Value::is_object)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "codex app-server initialize rejected",
                ));
            }
            initialized_ack = true;
            break;
        }
    }

    if !initialized_ack {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "codex app-server closed before initialize response",
        ));
    }

    let rate_limits_req = concat!(
        "{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"account/rateLimits/read\",\"params\":{}}\n"
    );
    stdin.write_all(rate_limits_req.as_bytes())?;
    stdin.flush()?;

    let mut rate_limits_ack = false;
    while let Some(raw_line) = read_bounded_line(&mut reader, &mut remaining)? {
        collected.extend_from_slice(&raw_line);
        let Ok(text) = std::str::from_utf8(&raw_line) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "codex app-server returned non-UTF-8 output",
            ));
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
            continue;
        };
        if value.get("id").and_then(serde_json::Value::as_u64) == Some(2) {
            if value
                .get("jsonrpc")
                .is_some_and(|version| version.as_str() != Some("2.0"))
                || value.get("error").is_some()
                || !value
                    .get("result")
                    .is_some_and(serde_json::Value::is_object)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "codex app-server rate-limits request rejected",
                ));
            }
            rate_limits_ack = true;
            break;
        }
    }

    drop(stdin);
    if !rate_limits_ack {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "codex app-server closed before rate-limits response",
        ));
    }
    Ok(collected)
}

/// Parse JSON-RPC lines emitted by `codex app-server` for `account/rateLimits/read`.
///
/// Correlated `id: 2` responses always take precedence over any earlier
/// `account/rateLimits/updated` notification; malformed or error replies fail closed.
pub fn parse_codex_rate_limits_lines(
    account_id: &str,
    bytes: &[u8],
    captured_at: time::OffsetDateTime,
) -> std::result::Result<(Vec<crate::model::QuotaSnapshot>, Option<String>), String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "codex rate-limit probe returned non-UTF-8 output".to_string())?;
    let mut correlated_reply: Option<serde_json::Value> = None;
    let mut latest_notice: Option<serde_json::Value> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if let Some(version) = value.get("jsonrpc") {
            if version.as_str() != Some("2.0") {
                return Err("codex app-server returned unsupported jsonrpc version".to_string());
            }
        }
        if value.get("id").and_then(serde_json::Value::as_u64) == Some(2) {
            if value.get("error").is_some() {
                return Err("codex app-server returned rate-limits error".to_string());
            }
            let Some(result) = value.get("result").filter(|v| v.is_object()) else {
                return Err("codex app-server rate-limits result must be a JSON object".to_string());
            };
            correlated_reply = Some(result.clone());
        } else if value.get("method").and_then(serde_json::Value::as_str)
            == Some("account/rateLimits/updated")
        {
            if let Some(params) = value.get("params").filter(|v| v.is_object()) {
                latest_notice = Some(params.clone());
            }
        }
    }
    if let Some(reply) = correlated_reply {
        return parse_codex_rate_limits_response(account_id, &reply, captured_at);
    }
    if let Some(notice) = latest_notice {
        return parse_codex_rate_limits_response(account_id, &notice, captured_at);
    }
    Err("codex rate-limit probe returned no rate-limits response".to_string())
}

/// Parse a validated `account/rateLimits/read` or `account/rateLimits/updated` payload.
pub fn parse_codex_rate_limits_response(
    account_id: &str,
    payload: &serde_json::Value,
    captured_at: time::OffsetDateTime,
) -> std::result::Result<(Vec<crate::model::QuotaSnapshot>, Option<String>), String> {
    use crate::model::{QuotaSnapshot, QuotaSource};
    use time::format_description::well_known::Rfc3339;

    let captured_at_str = captured_at
        .format(&Rfc3339)
        .map_err(|_| "failed to format capture timestamp".to_string())?;

    if !payload.is_object() {
        return Err("codex rate-limit payload must be a JSON object".to_string());
    }
    let mut buckets: Vec<(Option<String>, &serde_json::Value)> = Vec::new();
    let mut seen_limit_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(by_id) = payload
        .get("rateLimitsByLimitId")
        .and_then(serde_json::Value::as_object)
    {
        for (limit_key, value) in by_id {
            if value.is_object() {
                let effective_id = value
                    .get("limitId")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(limit_key.as_str())
                    .to_owned();
                seen_limit_ids.insert(effective_id.clone());
                buckets.push((Some(effective_id), value));
            }
        }
    }
    if let Some(single) = payload.get("rateLimits").filter(|v| v.is_object()) {
        let single_id = single
            .get("limitId")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let duplicate = single_id
            .as_ref()
            .is_some_and(|id| seen_limit_ids.contains(id));
        if !duplicate {
            buckets.push((single_id, single));
        }
    }
    if buckets.is_empty()
        && (payload.get("primary").is_some() || payload.get("secondary").is_some())
    {
        let root_id = payload
            .get("limitId")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        buckets.push((root_id, payload));
    }

    if buckets.is_empty() {
        return Err("codex rate-limit payload contained no rate-limit buckets".to_string());
    }

    let mut snapshots = Vec::new();
    let mut plan_label = None;

    for (limit_id, bucket) in buckets {
        if plan_label.is_none() {
            if let Some(plan) = bucket
                .get("planType")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                plan_label = Some(plan.to_owned());
            }
        }
        let model = bucket
            .get("normalModelSlug")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        for (slot_key, fallback_label) in [("primary", "primary"), ("secondary", "secondary")] {
            let Some(window) = bucket.get(slot_key).and_then(serde_json::Value::as_object) else {
                continue;
            };
            let used_percent = window
                .get("usedPercent")
                .and_then(serde_json::Value::as_f64)
                .ok_or_else(|| {
                    format!("codex rateLimits.{slot_key}.usedPercent must be numeric")
                })?;
            if !used_percent.is_finite() || !(0.0..=100.0).contains(&used_percent) {
                return Err(format!(
                    "codex rateLimits.{slot_key}.usedPercent is out of 0..=100 range"
                ));
            }
            let utilization = (used_percent / 100.0) as f32;
            let base_label = match window
                .get("windowDurationMins")
                .and_then(serde_json::Value::as_i64)
            {
                Some(300) => "5h".to_owned(),
                Some(10_080) => "7d".to_owned(),
                Some(60) => "1h".to_owned(),
                Some(mins) if mins > 0 && mins % 1440 == 0 => format!("{}d", mins / 1440),
                Some(mins) if mins > 0 && mins % 60 == 0 => format!("{}h", mins / 60),
                Some(mins) if mins > 0 => format!("{mins}m"),
                _ => fallback_label.to_owned(),
            };
            let window_label = match limit_id.as_deref() {
                Some(id) if !id.is_empty() => format!("{id}:{base_label}"),
                _ => base_label,
            };
            let resets_at = match window.get("resetsAt").filter(|v| !v.is_null()) {
                Some(raw) => {
                    let epoch = raw.as_i64().ok_or_else(|| {
                        format!("codex rateLimits.{slot_key}.resetsAt must be Unix seconds")
                    })?;
                    let dt = time::OffsetDateTime::from_unix_timestamp(epoch).map_err(|_| {
                        format!("codex rateLimits.{slot_key}.resetsAt is not a valid timestamp")
                    })?;
                    Some(
                        dt.format(&Rfc3339)
                            .map_err(|_| "failed to format resetsAt".to_string())?,
                    )
                }
                None => None,
            };
            snapshots.push(QuotaSnapshot {
                account_id: account_id.to_owned(),
                model: model.clone(),
                utilization,
                window_label: Some(window_label),
                resets_at,
                captured_at: captured_at_str.clone(),
                source: QuotaSource::Api,
                account_incarnation: None,
            });
        }
    }

    if snapshots.is_empty() {
        return Err("codex rate-limit payload contained no rate-limit windows".to_string());
    }

    Ok((snapshots, plan_label))
}

#[cfg(any(unix, test))]
const MAX_MANAGED_MODEL_CACHE_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(any(unix, test))]
const MAX_MANAGED_MODEL_CACHE_MODELS: usize = 512;
#[cfg(any(unix, test))]
const MANAGED_MODEL_CACHE_MAX_AGE: time::Duration = time::Duration::days(7);
#[cfg(any(unix, test))]
const MANAGED_MODEL_CACHE_MAX_FUTURE_SKEW: time::Duration = time::Duration::minutes(5);

/// Cache advertisement is metadata, not proof of entitlement or judgment quality.
#[cfg(any(unix, test))]
fn parse_managed_model_cache(
    bytes: &[u8],
) -> std::result::Result<crate::account_authority::ModelsObservation, ()> {
    parse_managed_model_cache_at(bytes, time::OffsetDateTime::now_utc())
}

/// Deterministic variant of [`parse_managed_model_cache`] that evaluates cache
/// freshness against an explicit reference timestamp.
#[cfg(any(unix, test))]
fn parse_managed_model_cache_at(
    bytes: &[u8],
    now: time::OffsetDateTime,
) -> std::result::Result<crate::account_authority::ModelsObservation, ()> {
    use crate::account_authority::{validate_observed_models, ModelsObservation, ObservedModel};
    use std::collections::BTreeSet;
    if bytes.is_empty() || bytes.len() as u64 > MAX_MANAGED_MODEL_CACHE_BYTES {
        return Err(());
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| ())?;
    let rows = value
        .get("models")
        .and_then(serde_json::Value::as_array)
        .ok_or(())?;
    if rows.is_empty() || rows.len() > MAX_MANAGED_MODEL_CACHE_MODELS {
        return Err(());
    }
    let mut models = Vec::with_capacity(rows.len());
    for row in rows {
        let slug = row
            .get("slug")
            .and_then(serde_json::Value::as_str)
            .ok_or(())?;
        if slug.is_empty()
            || slug.len() > 256
            || !slug
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte))
        {
            return Err(());
        }
        let supported_efforts = match row.get("supported_reasoning_levels") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => {
                let levels = value.as_array().ok_or(())?;
                let mut efforts = BTreeSet::new();
                for level in levels {
                    let effort = level
                        .as_str()
                        .or_else(|| level.get("effort").and_then(serde_json::Value::as_str))
                        .ok_or(())?;
                    if !efforts.insert(effort.to_string()) {
                        return Err(());
                    }
                }
                Some(efforts.into_iter().collect())
            }
        };
        let default_effort = match row.get("default_reasoning_level") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_str().ok_or(())?.to_string()),
        };
        models.push(ObservedModel {
            access: crate::account_authority::ModelAccessOutcome::UnknownAccess,
            model_id: slug.to_string(),
            supported_efforts,
            default_effort,
        });
    }
    let fetched_at = cache_metadata_string(&value, "fetched_at", |text| {
        time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).is_ok()
    })?;
    let stale = match fetched_at.as_deref() {
        Some(ts) => {
            let dt =
                time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
                    .map_err(|_| ())?;
            dt - now > MANAGED_MODEL_CACHE_MAX_FUTURE_SKEW || now - dt > MANAGED_MODEL_CACHE_MAX_AGE
        }
        None => true,
    };
    let observed = ModelsObservation {
        provenance: Some(crate::account_authority::ModelCatalogProvenance {
            source_kind: crate::account_authority::ModelCatalogSourceKind::ManagedHomeCache,
            fetched_at,
            client_version: cache_metadata_string(&value, "client_version", |text| {
                text.len() <= 128
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte))
                    && text.split(['-', '+']).next().is_some_and(|version| {
                        let parts: Vec<_> = version.split('.').collect();
                        parts.len() == 3 && parts.iter().all(|part| part.parse::<u64>().is_ok())
                    })
            })?,
            stale,
            principal_binding: None,
            access_basis: None,
        }),
        models,
    };
    validate_observed_models(&observed).map_err(|_| ())?;
    Ok(observed)
}

#[cfg(any(unix, test))]
fn cache_metadata_string(
    value: &serde_json::Value,
    key: &str,
    valid: impl FnOnce(&str) -> bool,
) -> std::result::Result<Option<String>, ()> {
    match value.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let text = value.as_str().ok_or(())?;
            if !valid(text) {
                return Err(());
            }
            Ok(Some(text.to_string()))
        }
    }
}

#[cfg(unix)]
const CODEX_MODELS_CACHE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(unix)]
fn codex_models_cache_command(program: &Path, codex_home: &Path) -> Command {
    use std::os::unix::process::CommandExt;

    let mut command = Command::new(program);
    command
        .args(["debug", "models"])
        .current_dir(codex_home)
        .env("CODEX_HOME", codex_home)
        .env_remove("OPENAI_API_KEY")
        .env_remove("CODEX_API_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    command
}

#[cfg(unix)]
fn populate_codex_models_cache(program: &Path, codex_home: &Path, timeout: std::time::Duration) {
    let home_ok = fs::symlink_metadata(codex_home)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
    if !home_ok {
        return;
    }
    let mut command = codex_models_cache_command(program, codex_home);
    let Ok(mut child) = command.spawn() else {
        return;
    };
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            _ => {
                if let Ok(pgid) = i32::try_from(child.id()) {
                    // SAFETY: `child` was spawned into its own process group (`process_group(0)`)
                    // and has not been reaped yet.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}

#[cfg(unix)]
fn read_managed_model_cache(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    use std::ffi::CString;
    use std::io::{self, Read};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    use std::path::Component;
    if !path.is_absolute() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut directory = fs::File::open("/")?;
    let components = path.components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(name) = component else {
            if matches!(component, Component::RootDir) {
                continue;
            }
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let name = CString::new(name.as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let last = index + 1 == components.len();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | if last {
                libc::O_NONBLOCK
            } else {
                libc::O_DIRECTORY
            };
        // Each component is opened relative to the still-held preceding directory.
        let descriptor = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if descriptor < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error);
        }
        // Ownership of this fresh descriptor transfers exactly once to File.
        let mut file = unsafe { fs::File::from_raw_fd(descriptor) };
        if !last {
            directory = file;
            continue;
        }
        let before = file.metadata()?;
        if !before.is_file()
            || before.nlink() != 1
            || before.uid() != unsafe { libc::geteuid() }
            || before.mode() & 0o022 != 0
            || before.len() > MAX_MANAGED_MODEL_CACHE_BYTES
        {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take(MAX_MANAGED_MODEL_CACHE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        let after = file.metadata()?;
        if bytes.len() as u64 != before.len()
            || before.len() != after.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        return Ok(Some(bytes));
    }
    Err(io::Error::from(io::ErrorKind::InvalidInput))
}

#[cfg(test)]
mod managed_model_metadata_tests {
    use super::*;
    #[test]
    fn cache_metadata_is_parsed_without_promoting_advertisement_to_access() {
        let bytes = br#"{"fetched_at":"2026-12-03T09:00:00+09:00","client_version":"0.200.0","models":[{"slug":"gpt-6.2-sol","supported_reasoning_levels":["xhigh"]},{"slug":"gpt-6.2-astra","supported_reasoning_levels":["xhigh"]}]}"#;
        let observed = parse_managed_model_cache(bytes).unwrap();
        let source = observed.provenance.unwrap();
        assert_eq!(
            source.fetched_at.as_deref(),
            Some("2026-12-03T09:00:00+09:00")
        );
        assert_eq!(source.client_version.as_deref(), Some("0.200.0"));
        assert!(source.stale);
        assert!(observed.models.iter().all(
            |model| model.access == crate::account_authority::ModelAccessOutcome::UnknownAccess
        ));
        let legacy = parse_managed_model_cache(br#"{"models":[{"slug":"m"}]}"#)
            .unwrap()
            .provenance
            .unwrap();
        assert!(legacy.fetched_at.is_none());
        assert!(legacy.client_version.is_none());
        assert!(legacy.stale);
    }

    #[test]
    fn parse_managed_model_cache_at_computes_freshness_and_admits_vm_cam_catalog() {
        use crate::account_authority::vm_bridge::VmCamCatalog;
        use crate::account_authority::{
            AccountObserveResult, CategoryObservation, ModelAccessOutcome, ModelCatalogSourceKind,
            SelectedAccountBinding,
        };
        use time::format_description::well_known::Rfc3339;

        let now = time::OffsetDateTime::parse("2027-01-01T12:00:00Z", &Rfc3339).unwrap();

        // Real Codex 0.177.4 shape with `persistent` effort alongside selectable efforts.
        let fresh_bytes = br#"{"fetched_at":"2027-01-01T11:30:00Z","client_version":"0.177.4","models":[{"slug":"gpt-6.3-astra","supported_reasoning_levels":[{"effort":"low","description":"Fast"},{"effort":"medium","description":"Balanced"},{"effort":"high","description":"Deep"},{"effort":"xhigh","description":"Extra high"},{"effort":"persistent","description":"Persistent"}],"default_reasoning_level":"medium"}]}"#;
        let observed = parse_managed_model_cache_at(fresh_bytes, now).unwrap();
        let provenance = observed.provenance.as_ref().unwrap();
        assert_eq!(
            provenance.source_kind,
            ModelCatalogSourceKind::ManagedHomeCache
        );
        assert_eq!(
            provenance.fetched_at.as_deref(),
            Some("2027-01-01T11:30:00Z")
        );
        assert_eq!(provenance.client_version.as_deref(), Some("0.177.4"));
        assert!(!provenance.stale);
        assert!(provenance.principal_binding.is_none());
        assert!(provenance.access_basis.is_none());
        assert_eq!(observed.models[0].access, ModelAccessOutcome::UnknownAccess);
        assert_eq!(observed.models[0].default_effort.as_deref(), Some("medium"));
        assert_eq!(
            observed.models[0].supported_efforts.as_ref().unwrap(),
            &vec![
                "high".to_string(),
                "low".to_string(),
                "medium".to_string(),
                "persistent".to_string(),
                "xhigh".to_string(),
            ]
        );

        let binding = SelectedAccountBinding {
            provider_id: "codex-cli".to_string(),
            account_id: "work".to_string(),
            account_incarnation: "inc-1".to_string(),
            selection_revision: 1,
        };
        let catalog = VmCamCatalog::from_observation(
            "test-authority",
            &binding,
            &AccountObserveResult {
                binding: binding.clone(),
                observed_at: "2027-01-01T12:00:00Z".to_string(),
                auth: None,
                models: Some(CategoryObservation::observed(observed)),
                quota: None,
            },
        )
        .expect("fresh managed Codex cache must produce a valid VmCamCatalog");
        assert_eq!(
            catalog.selectable_model_ids().collect::<Vec<_>>(),
            vec!["gpt-6.3-astra"]
        );

        // Exactly at max age (7 days) and max future skew (5 minutes) remain fresh.
        for (label, ts, expected_stale) in [
            ("at max age", "2026-12-25T12:00:00Z", false),
            ("expired (> 7 days)", "2026-12-25T11:59:59Z", true),
            ("at max future skew", "2027-01-01T12:05:00Z", false),
            ("future-skewed (> 5 min)", "2027-01-01T12:05:01Z", true),
        ] {
            let doc = serde_json::json!({
                "fetched_at": ts,
                "client_version": "0.177.4",
                "models": [{
                    "slug": "gpt-6.3-astra",
                    "supported_reasoning_levels": ["high"],
                    "default_reasoning_level": "high"
                }]
            });
            let parsed =
                parse_managed_model_cache_at(&serde_json::to_vec(&doc).unwrap(), now).unwrap();
            let prov = parsed.provenance.unwrap();
            assert_eq!(prov.stale, expected_stale, "{label}");
            assert_eq!(parsed.models[0].access, ModelAccessOutcome::UnknownAccess);
        }

        // Missing fetched_at stays stale.
        let missing = parse_managed_model_cache_at(
            br#"{"client_version":"0.177.4","models":[{"slug":"gpt-6.3-astra","supported_reasoning_levels":["high"]}]}"#,
            now,
        )
        .unwrap();
        assert!(missing.provenance.unwrap().stale);
        assert_eq!(missing.models[0].access, ModelAccessOutcome::UnknownAccess);
    }

    #[test]
    fn malformed_cache_timestamps_and_client_versions_fail_closed() {
        for (key, value) in [
            ("fetched_at", serde_json::json!("yesterday")),
            ("fetched_at", serde_json::json!(123)),
            ("fetched_at", serde_json::json!("2026-02-30T00:00:00Z")),
            ("client_version", serde_json::json!("0.200.0\nforged")),
            ("client_version", serde_json::json!("0.200")),
            ("client_version", serde_json::json!({"version": "0.200.0"})),
        ] {
            let mut cache = serde_json::json!({"models": [{"slug": "m"}]});
            cache[key] = value;
            assert!(parse_managed_model_cache(&serde_json::to_vec(&cache).unwrap()).is_err());
        }
    }
    #[test]
    fn exact_efforts_are_retained_and_unknown_is_not_filled() {
        let observed = parse_managed_model_cache(br#"{"models":[{"slug":"account-model","supported_reasoning_levels":[{"effort":"minimal"},{"effort":"high"}],"default_reasoning_level":"high"},{"slug":"unknown-effort-model"}]}"#).unwrap();
        assert_eq!(
            observed.models[0].supported_efforts.as_ref().unwrap(),
            &vec!["high".to_string(), "minimal".to_string()]
        );
        assert!(observed.models[1].supported_efforts.is_none());
        for invalid in [br#"{"models":[]}"#.as_slice(), br#"{"models":[{"slug":"m","supported_reasoning_levels":["high"],"default_reasoning_level":"xhigh"}]}"#.as_slice(), br#"{"models":[{"slug":"m","supported_reasoning_levels":["invented"]}]}"#.as_slice()] {
            assert!(parse_managed_model_cache(invalid).is_err());
        }
    }
    #[cfg(unix)]
    #[test]
    fn bounded_reader_refuses_symlink_and_preserves_missing_unknown() {
        let root = tempfile::tempdir().unwrap();
        let root_path = root.path().canonicalize().unwrap();
        let cache = root_path.join("models_cache.json");
        assert!(read_managed_model_cache(&cache).unwrap().is_none());
        let real = root_path.join("real.json");
        fs::write(&real, br#"{"models":[{"slug":"m"}]}"#).unwrap();
        std::os::unix::fs::symlink(&real, &cache).unwrap();
        assert!(read_managed_model_cache(&cache).is_err());
        assert!(
            parse_managed_model_cache(&read_managed_model_cache(&real).unwrap().unwrap()).is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn populate_codex_models_cache_runs_bounded_debug_models_and_kills_on_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path().canonicalize().unwrap();
        let home = dir_path.join("managed-home");
        fs::create_dir_all(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

        let script = dir_path.join("fake-codex");
        fs::write(
            &script,
            "#!/bin/sh\n[ \"$1\" = \"debug\" ] && [ \"$2\" = \"models\" ] || exit 9\n[ -z \"${OPENAI_API_KEY+x}\" ] && [ -z \"${CODEX_API_KEY+x}\" ] || exit 10\numask 077\nprintf '%s' '{\"models\":[{\"slug\":\"gpt-5.4\",\"supported_reasoning_levels\":[\"high\"],\"default_reasoning_level\":\"high\"}]}' > \"$CODEX_HOME/models_cache.json\"\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

        let cmd = codex_models_cache_command(&script, &home);
        let envs: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            envs.get(std::ffi::OsStr::new("CODEX_HOME")),
            Some(&Some(home.as_os_str()))
        );
        assert_eq!(
            envs.get(std::ffi::OsStr::new("OPENAI_API_KEY")),
            Some(&None)
        );
        assert_eq!(envs.get(std::ffi::OsStr::new("CODEX_API_KEY")), Some(&None));

        populate_codex_models_cache(&script, &home, std::time::Duration::from_secs(5));
        let bytes = read_managed_model_cache(&home.join("models_cache.json"))
            .unwrap()
            .expect("models_cache.json populated");
        let observed = parse_managed_model_cache(&bytes).unwrap();
        assert_eq!(observed.models[0].model_id, "gpt-5.4");

        // Hanging stub is killed and reaped within the bounded timeout.
        let hang_script = dir_path.join("hang-codex");
        fs::write(&hang_script, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&hang_script, fs::Permissions::from_mode(0o700)).unwrap();
        let started = std::time::Instant::now();
        populate_codex_models_cache(&hang_script, &home, std::time::Duration::from_millis(150));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "hanging codex debug models must be killed promptly"
        );
    }

    #[cfg(unix)]
    #[test]
    fn observe_models_for_account_stays_offline_when_home_is_injected() {
        use crate::account_authority::{ObservationOutcome, StoredAccountRegistry};
        use crate::providers::ProviderAdapter;

        let ambient = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let data_path = data.path().canonicalize().unwrap();
        let registry = StoredAccountRegistry::new(paths::stored_accounts_path(&data_path));
        registry
            .begin_add(
                "codex-cli",
                "offline-acct",
                "Offline",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .unwrap();
        registry.complete_add("codex-cli", "offline-acct").unwrap();
        let account = registry.complete("codex-cli", "offline-acct").unwrap();
        let managed = managed_account_dir(&data_path, "codex-cli", "offline-acct");
        fs::create_dir_all(&managed).unwrap();
        fs::write(
            managed.join("auth.json"),
            br#"{"tokens":{"access_token":"FAKE-offline-token"}}"#,
        )
        .unwrap();

        let adapter = CodexCliAdapter::with_home(ambient.path()).with_data_dir(&data_path);
        let obs = adapter.observe_models_for_account(&account).unwrap();
        assert_eq!(obs.outcome, ObservationOutcome::Unknown);
        assert!(!managed.join("models_cache.json").exists());

        // Even when a stale cache exists, injected-home mode stays strictly offline.
        use std::os::unix::fs::PermissionsExt;
        let stale_cache = br#"{"fetched_at":"2020-01-01T00:00:00Z","client_version":"0.177.4","models":[{"slug":"gpt-6.3-astra","supported_reasoning_levels":["high"]}]}"#;
        let cache_path = managed.join("models_cache.json");
        fs::write(&cache_path, stale_cache).unwrap();
        fs::set_permissions(&cache_path, fs::Permissions::from_mode(0o600)).unwrap();
        let obs = adapter.observe_models_for_account(&account).unwrap();
        assert_eq!(obs.outcome, ObservationOutcome::Observed);
        assert!(obs.content.unwrap().provenance.unwrap().stale);
        assert_eq!(fs::read(&cache_path).unwrap(), stale_cache);
    }
}

/// After a failed `remove_dir_all`, name a path that is still there so
/// the user can remove leftover credential material by hand. Prefer a
/// nested leftover over the directory itself. Never follows a leftover
/// symlink (that would report a path outside the managed tree) and never
/// reads file bytes (NFR-1).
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

#[cfg(test)]
mod tests {
    use super::ProviderAdapter;
    use super::*;
    use std::fs;
    use std::path::Path;

    const FIXTURE_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/codex-cli");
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

    #[test]
    fn managed_launch_spec_uses_selected_home_and_preserves_ambient_configuration() {
        use crate::account_authority::StoredAccountRegistry;
        use crate::paths::stored_accounts_path;
        use crate::providers::launch_spec_for;

        let ambient = staged_home("home");
        let data = tempfile::tempdir().expect("managed data");
        let registry = StoredAccountRegistry::new(stored_accounts_path(data.path()));
        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin account");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete account");
        let account = registry.complete("codex-cli", "work").expect("account");
        let before = digest_codex(ambient.path());
        let adapter = CodexCliAdapter::with_home(ambient.path()).with_data_dir(data.path());

        // Missing managed home must fail closed without creating any directory.
        let managed_dir = managed_account_dir(data.path(), "codex-cli", "work");
        assert!(adapter.launch_spec(&account).is_err());
        assert!(!managed_dir.exists());

        // Seed a structurally valid OAuth auth.json in the managed home.
        fs::create_dir_all(&managed_dir).expect("managed dir");
        fs::write(
            managed_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"FAKE-oauth-token","account_id":"acct-work"}}"#,
        )
        .expect("managed auth");

        let cwd = std::env::current_dir().expect("current launch working directory");
        assert!(cwd.is_absolute());
        let spec = launch_spec_for(&adapter, &account).expect("selected launch declaration");
        assert_eq!(spec.working_directory.as_deref(), Some(cwd.as_path()));
        assert_eq!(
            adapter.activation_mechanism(),
            ActivationMechanism::LaunchEnvironment
        );
        assert_eq!(
            spec.plain_environment(),
            vec![(
                "CODEX_HOME".to_string(),
                managed_dir.clone().into_os_string()
            )]
        );
        assert!(!spec.requires_credential());
        assert!(spec.environment_removals().is_empty());
        assert_eq!(digest_codex(ambient.path()), before);

        for field in ["provider", "state", "material", "auth", "id"] {
            let mut invalid = account.clone();
            match field {
                "provider" => invalid.provider_id = "grok-cli".to_string(),
                "state" => invalid.state = StoredAccountState::Pending,
                "material" => invalid.material = StoredAccountMaterial::CredentialStore,
                "auth" => invalid.auth_kind = AuthKind::ApiKey,
                _ => invalid.id = "../other".to_string(),
            }
            assert!(adapter.launch_spec(&invalid).is_err(), "{field}");
        }

        // Replacing registered OAuth auth.json with an API-key document or empty
        // tokens object must fail closed in both launch_spec() and list_accounts().
        registry
            .select_complete("codex-cli", "work")
            .expect("select work");
        for bad_doc in [
            br#"{"OPENAI_API_KEY":"FAKE-api-key-not-oauth"}"#.as_slice(),
            br#"{"tokens":{}}"#.as_slice(),
        ] {
            fs::write(managed_dir.join("auth.json"), bad_doc).expect("write incompatible auth");
            assert!(
                adapter.launch_spec(&account).is_err(),
                "incompatible backing auth.json must fail launch_spec"
            );
            let listed = adapter.list_accounts().expect("list incompatible");
            let work = listed
                .iter()
                .find(|row| row.id == "work")
                .expect("work row present");
            assert!(
                work.is_incomplete,
                "incompatible backing auth.json must be listed as incomplete"
            );
            assert!(
                !work.is_selected_for_launch,
                "incompatible backing auth.json must not be marked selected for launch"
            );
        }
        assert_eq!(digest_codex(ambient.path()), before);
    }

    #[test]
    fn with_home_resolves_config_paths_under_the_injected_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = CodexCliAdapter::with_home(dir.path());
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
    fn list_accounts_matches_the_oauth_fixture_expectation() {
        let home = staged_home("home");
        let adapter = CodexCliAdapter::with_home(home.path());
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
            .expect("live on-disk Codex account carries opaque ambient token");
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
        assert_eq!(accounts[0].expires_at, None);
        assert_eq!(accounts[0].id, ON_DISK_ACCOUNT_ID);

        let again = adapter.list_accounts().expect("second list");
        assert_eq!(again[0].id, accounts[0].id);
        assert_eq!(
            again[0].account_incarnation,
            accounts[0].account_incarnation
        );
    }

    #[test]
    fn list_accounts_classifies_a_non_null_api_key_as_api_key() {
        let home = staged_home("home-api-key");
        let adapter = CodexCliAdapter::with_home(home.path());
        let accounts = adapter.list_accounts().expect("list");

        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].auth_kind, AuthKind::ApiKey);
        assert!(accounts[0].is_active);
        assert_eq!(accounts[0].expires_at, None);
        assert_eq!(accounts[0].masked_identity, None);
        assert_no_fake(
            "api-key list_accounts json",
            &serde_json::to_string(&accounts).expect("json"),
        );
    }

    #[test]
    fn list_accounts_returns_empty_when_auth_json_is_missing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = CodexCliAdapter::with_home(dir.path());
        let accounts = adapter
            .list_accounts()
            .expect("a missing auth.json is not an error");
        assert!(accounts.is_empty());
    }

    #[test]
    fn list_accounts_treats_malformed_live_auth_json_as_uncomparable() {
        // Written here rather than stored as a `.json` fixture: Prettier parses
        // tracked `*.json` and refuses this intentionally invalid document.
        let home = tempfile::tempdir().expect("tempdir");
        let auth_dir = home.path().join(".codex");
        fs::create_dir_all(&auth_dir).expect("mkdir .codex");
        fs::write(
            auth_dir.join("auth.json"),
            r#"{this is not json, "OPENAI_API_KEY": "FAKE-malformed-key-0001""#,
        )
        .expect("write malformed auth.json");
        let adapter = CodexCliAdapter::with_home(home.path());
        let accounts = adapter
            .list_accounts()
            .expect("a damaged live file must not fail the look");
        assert!(
            accounts.is_empty(),
            "no stored copies and nothing comparable: {accounts:?}"
        );

        let (detailed, live_error) = adapter
            .list_accounts_detailed()
            .expect("damage is reported, not a failed look");
        assert!(detailed.is_empty());
        let error = live_error.expect("the caller must be told the live file is damaged");
        assert!(
            matches!(error, Error::ConfigRead { .. }),
            "expected ConfigRead, got {error:?}"
        );
        assert!(
            error.to_string().contains("auth.json"),
            "user must be told which file is damaged: {error}"
        );
        assert_no_fake("ConfigRead Display", &error.to_string());
        assert_no_fake("ConfigRead Debug", &format!("{error:?}"));
    }

    #[test]
    fn list_accounts_never_returns_fixture_secret_material() {
        let home = staged_home("home");
        let adapter = CodexCliAdapter::with_home(home.path());
        let accounts = adapter.list_accounts().expect("list");

        let auth = fs::read_to_string(home.path().join(".codex/auth.json")).expect("auth.json");
        assert!(
            auth.contains(FAKE_PREFIX),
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
        }
    }

    #[test]
    fn descriptor_stays_experimental_after_switch_is_implemented() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = CodexCliAdapter::with_home(dir.path());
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
                adapter.activate_account("codex-cli-on-disk"),
                Err(Error::NotImplemented(_))
            ),
            "activate_account is implemented; NotImplemented would be a lie"
        );
    }

    const TARGET_ACCOUNT: &str = "acct-work";
    const TARGET_AUTH: &str = r#"{
  "auth_mode": "plan",
  "OPENAI_API_KEY": null,
  "tokens": {
    "id_token": "FAKE-id-token-0002",
    "access_token": "FAKE-access-token-0002",
    "refresh_token": "FAKE-refresh-token-0002",
    "account_id": "FAKE-account-0002"
  },
  "last_refresh": "2026-08-18T00:00:00.000Z"
}
"#;

    struct SwitchEnv {
        live: tempfile::TempDir,
        data: tempfile::TempDir,
    }

    impl SwitchEnv {
        fn new() -> Self {
            let live = staged_home("home");
            let data = tempfile::tempdir().expect("data dir");
            let account_dir = data.path().join("accounts/codex-cli").join(TARGET_ACCOUNT);
            fs::create_dir_all(&account_dir).expect("account dir");
            fs::write(account_dir.join("auth.json"), TARGET_AUTH).expect("target auth");
            Self { live, data }
        }

        fn adapter(&self) -> CodexCliAdapter {
            CodexCliAdapter::with_home(self.live.path())
                .with_data_dir(self.data.path())
                .with_tool_running(false)
        }

        fn backups(&self) -> BackupStore {
            BackupStore::new(self.data.path().join("backups"))
        }

        fn digest(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
            digest_codex(self.live.path())
        }
    }

    fn digest_codex(home: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
        let root = home.join(".codex");
        let mut out = std::collections::BTreeMap::new();
        collect_files(&root, &root, &mut out);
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
            let rel = path.strip_prefix(root).expect("path under .codex");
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
        skip: &str,
    ) -> std::collections::BTreeMap<&'a str, &'a [u8]> {
        tree.iter()
            .filter(|(path, _)| path.as_str() != skip)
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

    #[test]
    fn activate_account_replaces_auth_json_and_leaves_every_other_file_byte_identical() {
        let env = SwitchEnv::new();
        let before = env.digest();
        assert_ne!(
            before.get("auth.json").map(Vec::as_slice),
            Some(TARGET_AUTH.as_bytes()),
            "precondition: live auth.json must differ from the target"
        );
        assert!(
            before.contains_key("config.toml"),
            "precondition: live home must have config.toml"
        );
        assert!(
            before.contains_key("sessions/history.jsonl"),
            "precondition: live home must have a sibling the switch must not touch"
        );

        env.adapter()
            .activate_account(TARGET_ACCOUNT)
            .expect("switch");

        let after = env.digest();
        assert_eq!(
            after.get("auth.json").map(Vec::as_slice),
            Some(TARGET_AUTH.as_bytes()),
            "live auth.json must be the target document"
        );
        assert_eq!(
            files_except(&before, "auth.json"),
            files_except(&after, "auth.json"),
            "every other live-home file must be byte-identical; before={} after={}",
            digest_brief(&before),
            digest_brief(&after)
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

        let after = env.digest();
        assert_eq!(
            before,
            after,
            "a failure after snapshot must not mutate the live home; before={} after={}",
            digest_brief(&before),
            digest_brief(&after)
        );

        let listed = env.backups().list().expect("list backups");
        assert_eq!(
            listed.len(),
            1,
            "a restorable backup must exist before the first write"
        );
        assert_eq!(listed[0].provider_id, "codex-cli");
        assert!(
            env.data
                .path()
                .join("backups")
                .join(listed[0].id.as_str())
                .join("manifest.json")
                .is_file(),
            "backup manifest must already be on disk"
        );
    }

    #[test]
    fn activate_account_restores_the_live_home_after_a_forced_write_failure() {
        let env = SwitchEnv::new();
        let before = env.digest();

        let error = env
            .adapter()
            .with_fault(SwitchFault::AfterWrite)
            .activate_account(TARGET_ACCOUNT)
            .expect_err("injected failure after write");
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

        let after = env.digest();
        assert_eq!(
            before,
            after,
            "restore must return the live home to a byte-identical state; before={} after={}",
            digest_brief(&before),
            digest_brief(&after)
        );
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
        assert_switch_error_holds_no_secret(&error);

        let after = env.digest();
        assert_eq!(
            before,
            after,
            "unknown account must not mutate the live home; before={} after={}",
            digest_brief(&before),
            digest_brief(&after)
        );
        assert!(
            env.backups().list().expect("list").is_empty(),
            "unknown account must not write a backup"
        );
        assert!(
            !env.data.path().join("backups").exists(),
            "unknown account must not create the backup root"
        );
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
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        assert!(
            error.to_string().contains("appears to be running"),
            "user must be told what is running: {error}"
        );
        assert!(
            error.to_string().contains("codex app-server"),
            "user must be told what to close: {error}"
        );
        assert_switch_error_holds_no_secret(&error);

        let after = env.digest();
        assert_eq!(
            before,
            after,
            "running-tool refusal must write nothing; before={} after={}",
            digest_brief(&before),
            digest_brief(&after)
        );
        assert!(
            !env.data.path().join("backups").exists(),
            "running-tool refusal must not snapshot"
        );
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
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        assert!(
            error.to_string().contains("could not determine"),
            "user must be told the check failed: {error}"
        );
        assert_switch_error_holds_no_secret(&error);

        let after = env.digest();
        assert_eq!(
            before,
            after,
            "cannot-tell must write nothing; before={} after={}",
            digest_brief(&before),
            digest_brief(&after)
        );
        assert!(
            !env.data.path().join("backups").exists(),
            "cannot-tell must not snapshot"
        );
    }

    const ADDED_ACCOUNT: &str = "acct-new";
    const SIBLING_ACCOUNT: &str = "acct-keep";
    const LOGIN_SPAWN_OUTPUT: &str = "FAKE-subprocess-output-must-never-appear";

    fn managed_oauth_path() -> std::path::PathBuf {
        Path::new(FIXTURE_ROOT).join("managed-oauth/auth.json")
    }

    fn managed_oauth_bytes() -> Vec<u8> {
        fs::read(managed_oauth_path()).expect("managed-oauth fixture")
    }

    fn login_writes_managed_oauth(dir: &Path) -> std::io::Result<i32> {
        fs::copy(managed_oauth_path(), dir.join("auth.json")).expect("copy managed-oauth fixture");
        Ok(0)
    }

    fn login_exits_nonzero(dir: &Path) -> std::io::Result<i32> {
        fs::write(dir.join("partial"), b"incomplete")?;
        Ok(1)
    }

    fn login_ok_without_auth(dir: &Path) -> std::io::Result<i32> {
        fs::write(dir.join("unrelated.txt"), b"no auth.json")?;
        Ok(0)
    }

    fn login_fails_to_start(_dir: &Path) -> std::io::Result<i32> {
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            LOGIN_SPAWN_OUTPUT,
        ))
    }

    fn login_must_not_run(_dir: &Path) -> std::io::Result<i32> {
        panic!("codex login must not run");
    }

    struct AddEnv {
        live: tempfile::TempDir,
        data: tempfile::TempDir,
    }

    impl AddEnv {
        fn new() -> Self {
            Self {
                live: staged_home("home"),
                data: tempfile::tempdir().expect("data dir"),
            }
        }

        fn empty_live() -> Self {
            let live = tempfile::tempdir().expect("empty live");
            fs::create_dir_all(live.path().join(".codex")).expect("empty .codex");
            Self {
                live,
                data: tempfile::tempdir().expect("data dir"),
            }
        }

        fn adapter(&self, runner: fn(&Path) -> std::io::Result<i32>) -> CodexCliAdapter {
            CodexCliAdapter::with_home(self.live.path())
                .with_data_dir(self.data.path())
                .with_login_runner(runner)
        }

        fn managed_dir(&self, account_id: &str) -> std::path::PathBuf {
            self.data
                .path()
                .join("accounts")
                .join("codex-cli")
                .join(account_id)
        }

        fn digest(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
            digest_codex(self.live.path())
        }

        fn seed_managed(&self, account_id: &str, auth: &[u8]) {
            let dir = self.managed_dir(account_id);
            fs::create_dir_all(&dir).expect("managed dir");
            fs::write(dir.join("auth.json"), auth).expect("managed auth");
        }

        fn seed_incomplete(&self, account_id: &str) {
            fs::create_dir_all(self.managed_dir(account_id)).expect("incomplete managed dir");
        }
    }

    fn assert_add_error_is_clean(error: &Error) {
        assert_no_fake("add_account Display", &error.to_string());
        assert_no_fake("add_account Debug", &format!("{error:?}"));
        assert!(
            !error.to_string().contains(LOGIN_SPAWN_OUTPUT),
            "add_account Display leaked subprocess output: {error}"
        );
        assert!(
            !format!("{error:?}").contains(LOGIN_SPAWN_OUTPUT),
            "add_account Debug leaked subprocess output: {error:?}"
        );
    }

    fn assert_no_managed_leaf(env: &AddEnv, account_id: &str) {
        let dir = env.managed_dir(account_id);
        assert!(
            fs::symlink_metadata(&dir).is_err(),
            "managed path must not remain after a failed add: {}",
            dir.display()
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
        assert!(
            dir.is_dir(),
            "managed directory must exist after a successful add"
        );
        assert_eq!(
            fs::read(dir.join("auth.json")).expect("read added auth.json"),
            managed_oauth_bytes(),
            "managed auth.json must be the document the login stub wrote"
        );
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
            .expect("added account must appear in list_accounts");
        assert_eq!(added.provider_id, "codex-cli");
        assert_eq!(added.auth_kind, AuthKind::OAuth);
        assert_eq!(added.masked_identity.as_deref(), Some("****0003"));
        assert!(
            !added.is_active,
            "a new stored copy is not the live identity"
        );
        assert!(
            !added.is_incomplete,
            "a login that wrote auth.json is a complete stored copy"
        );
        assert!(
            accounts
                .iter()
                .any(|account| { account.id == ON_DISK_ACCOUNT_ID && account.is_active }),
            "live row must remain active when the new copy does not match it"
        );

        assert_eq!(
            before,
            env.digest(),
            "add_account must not touch the live Codex home; before={} after={}",
            digest_brief(&before),
            digest_brief(&env.digest())
        );
        assert_no_fake(
            "list_accounts after add",
            &serde_json::to_string(&accounts).expect("json"),
        );
    }

    #[test]
    fn add_account_removes_the_directory_when_login_exits_nonzero() {
        let env = AddEnv::new();
        env.seed_managed(SIBLING_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();
        let sibling =
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling");

        let error = env
            .adapter(login_exits_nonzero)
            .add_account(ADDED_ACCOUNT)
            .expect_err("nonzero login");
        assert!(
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        assert!(
            error.to_string().contains("exited with status 1"),
            "user must be told the exit status: {error}"
        );
        assert_add_error_is_clean(&error);
        assert_no_managed_leaf(&env, ADDED_ACCOUNT);
        assert_eq!(
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling after"),
            sibling,
            "a failed add must not remove a sibling managed account"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn add_account_removes_the_directory_when_login_writes_no_auth_json() {
        let env = AddEnv::new();
        let before = env.digest();

        let error = env
            .adapter(login_ok_without_auth)
            .add_account(ADDED_ACCOUNT)
            .expect_err("missing auth.json");
        assert!(
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        let display = error.to_string();
        assert!(
            display.contains("was not created"),
            "user must be told auth.json is missing: {error}"
        );
        assert!(
            display.contains("auth.json"),
            "user must be told which file is missing: {error}"
        );
        assert_add_error_is_clean(&error);
        assert_no_managed_leaf(&env, ADDED_ACCOUNT);
        assert_eq!(before, env.digest());
    }

    #[test]
    fn add_account_reports_a_spawn_failure_by_kind_and_path() {
        let env = AddEnv::new();
        let before = env.digest();
        let expected_dir = env.managed_dir(ADDED_ACCOUNT);
        let kind = std::io::ErrorKind::NotFound;

        let error = env
            .adapter(login_fails_to_start)
            .add_account(ADDED_ACCOUNT)
            .expect_err("spawn failure");
        assert!(
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        let display = error.to_string();
        assert!(
            display.contains("could not start"),
            "user must be told the CLI did not start: {error}"
        );
        assert!(
            display.contains(&expected_dir.display().to_string()),
            "user must be told the CODEX_HOME path: {error}"
        );
        assert!(
            display.contains(&format!("{kind}")),
            "user must be told the I/O kind ({kind}): {error}"
        );
        assert_add_error_is_clean(&error);
        assert_no_managed_leaf(&env, ADDED_ACCOUNT);
        assert_eq!(before, env.digest());
    }

    #[cfg(unix)]
    #[test]
    fn add_account_reports_leftover_path_when_cleanup_fails() {
        use std::os::unix::fs::PermissionsExt;

        struct RestorePerms(std::path::PathBuf);
        impl Drop for RestorePerms {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }

        let env = AddEnv::new();
        let expected_dir = env.managed_dir(ADDED_ACCOUNT);
        let nested = expected_dir.join("nested");

        fn login_leaves_undeletable_tree(dir: &Path) -> std::io::Result<i32> {
            let nested = dir.join("nested");
            fs::create_dir(&nested)?;
            fs::write(nested.join("stuck"), b"x")?;
            fs::set_permissions(&nested, fs::Permissions::from_mode(0o000))?;
            Ok(1)
        }

        let error = env
            .adapter(login_leaves_undeletable_tree)
            .add_account(ADDED_ACCOUNT)
            .expect_err("nonzero login plus failed cleanup");
        let _restore = RestorePerms(nested);
        assert!(
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        let display = error.to_string();
        assert!(
            display.contains("exited with status 1"),
            "user must still be told the login failed: {error}"
        );
        assert!(
            display.contains("credential material may remain"),
            "user must be told leftover material may remain: {error}"
        );
        assert!(
            display.contains(&expected_dir.display().to_string()),
            "user must be told the leftover path: {error}"
        );
        assert_add_error_is_clean(&error);
        assert!(
            fs::symlink_metadata(&expected_dir).is_ok(),
            "the abandoned directory is still there so the leftover path is real"
        );
    }

    #[test]
    fn add_account_refuses_an_existing_managed_directory_without_changing_it() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        let dir = env.managed_dir(ADDED_ACCOUNT);
        fs::write(dir.join("sentinel.txt"), b"leave me").expect("sentinel");
        let before_auth = fs::read(dir.join("auth.json")).expect("auth before");
        let before_live = env.digest();

        let error = env
            .adapter(login_must_not_run)
            .add_account(ADDED_ACCOUNT)
            .expect_err("existing directory");
        assert!(
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        assert!(
            error.to_string().contains("already exists"),
            "user must be told the directory already exists: {error}"
        );
        assert_add_error_is_clean(&error);
        assert_eq!(
            fs::read(dir.join("auth.json")).expect("auth after"),
            before_auth,
            "existing managed auth.json must be unchanged"
        );
        assert_eq!(
            fs::read(dir.join("sentinel.txt")).expect("sentinel after"),
            b"leave me",
            "existing managed directory contents must be unchanged"
        );
        assert_eq!(before_live, env.digest());
    }

    #[test]
    fn add_account_reuses_an_incomplete_slot_that_holds_no_auth_json() {
        let env = AddEnv::new();
        env.seed_incomplete(ADDED_ACCOUNT);
        fs::write(env.managed_dir(ADDED_ACCOUNT).join("partial"), b"leftover").expect("partial");
        let before = env.digest();

        env.adapter(login_writes_managed_oauth)
            .add_account(ADDED_ACCOUNT)
            .expect("reuse abandoned slot");

        let dir = env.managed_dir(ADDED_ACCOUNT);
        assert_eq!(
            fs::read(dir.join("auth.json")).expect("read added auth.json"),
            managed_oauth_bytes(),
            "login must write auth.json into the reused directory"
        );
        let added = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list after reuse")
            .into_iter()
            .find(|account| account.id == ADDED_ACCOUNT)
            .expect("reused slot must list as a complete account");
        assert!(!added.is_incomplete);
        assert!(added.is_stored);
        assert!(!added.is_active);
        assert_eq!(before, env.digest());
    }

    #[test]
    fn add_account_refuses_the_live_on_disk_id() {
        let env = AddEnv::new();
        let before = env.digest();

        let error = env
            .adapter(login_must_not_run)
            .add_account(ON_DISK_ACCOUNT_ID)
            .expect_err("reserved id");
        assert!(
            matches!(error, Error::ConfigWrite { .. }),
            "expected ConfigWrite, got {error:?}"
        );
        let display = error.to_string();
        assert!(
            display.contains(ON_DISK_ACCOUNT_ID),
            "user must be told which id is reserved: {error}"
        );
        assert!(
            display.contains("reserved"),
            "user must be told the id is reserved: {error}"
        );
        assert_add_error_is_clean(&error);
        assert_no_managed_leaf(&env, ON_DISK_ACCOUNT_ID);
        assert_eq!(before, env.digest());
    }

    #[test]
    fn add_account_refuses_an_unsafe_id_before_creating_anything() {
        let env = AddEnv::new();
        env.seed_managed(SIBLING_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();
        let sibling =
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling");

        for unsafe_id in ["../etc", "acct/work", ""] {
            let error = env
                .adapter(login_must_not_run)
                .add_account(unsafe_id)
                .expect_err("unsafe id");
            assert!(
                matches!(error, Error::ConfigWrite { .. }),
                "expected ConfigWrite for {unsafe_id:?}, got {error:?}"
            );
            assert!(
                error.to_string().contains("not a safe path component"),
                "user must be told the id is unsafe ({unsafe_id:?}): {error}"
            );
            assert_add_error_is_clean(&error);
        }

        assert_eq!(
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling after"),
            sibling,
            "an unsafe id must not touch a sibling managed account"
        );
        assert!(
            !env.data.path().join("accounts/etc").exists(),
            "../etc must not escape into a sibling of the provider tree"
        );
        assert_eq!(before, env.digest());
    }

    #[cfg(unix)]
    #[test]
    fn add_account_refuses_a_dangling_symlink_at_the_managed_path() {
        let env = AddEnv::new();
        let dir = env.managed_dir(ADDED_ACCOUNT);
        fs::create_dir_all(dir.parent().expect("parent")).expect("provider tree");
        std::os::unix::fs::symlink(dir.with_file_name("missing-target"), &dir)
            .expect("dangling symlink");
        let before = env.digest();

        let error = env
            .adapter(login_must_not_run)
            .add_account(ADDED_ACCOUNT)
            .expect_err("dangling symlink");
        assert!(
            error.to_string().contains("already exists"),
            "a dangling symlink is an existing directory entry: {error}"
        );
        assert_add_error_is_clean(&error);
        let metadata = fs::symlink_metadata(&dir).expect("symlink remains");
        assert!(
            metadata.file_type().is_symlink(),
            "refusing the slot must not replace a symlink we did not create"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn add_account_refuses_a_file_at_the_managed_path() {
        let env = AddEnv::new();
        let dir = env.managed_dir(ADDED_ACCOUNT);
        fs::create_dir_all(dir.parent().expect("parent")).expect("provider tree");
        fs::write(&dir, b"not a directory").expect("file at slot");
        let before = env.digest();

        let error = env
            .adapter(login_must_not_run)
            .add_account(ADDED_ACCOUNT)
            .expect_err("file at slot");
        assert!(
            error.to_string().contains("already exists"),
            "a file at the slot is an existing directory entry: {error}"
        );
        assert_add_error_is_clean(&error);
        assert_eq!(
            fs::read(&dir).expect("file after"),
            b"not a directory",
            "refusing the slot must not replace a file we did not create"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_marks_a_byte_identical_managed_copy_active_and_omits_the_live_row() {
        let env = AddEnv::new();
        let live_auth = fs::read(env.live.path().join(".codex/auth.json")).expect("live auth");
        env.seed_managed(TARGET_ACCOUNT, &live_auth);
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        assert_eq!(
            accounts.iter().filter(|account| account.is_active).count(),
            1,
            "exactly one account must be active"
        );
        let managed = accounts
            .iter()
            .find(|account| account.id == TARGET_ACCOUNT)
            .expect("managed account");
        assert!(managed.is_active);
        assert!(
            accounts
                .iter()
                .all(|account| account.id != ON_DISK_ACCOUNT_ID),
            "the anonymous live row must be omitted when a managed copy matches"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_reports_the_live_row_when_no_managed_copy_matches() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        let live = accounts
            .iter()
            .find(|account| account.id == ON_DISK_ACCOUNT_ID)
            .expect("live row");
        assert!(live.is_active);
        let managed = accounts
            .iter()
            .find(|account| account.id == ADDED_ACCOUNT)
            .expect("managed account");
        assert!(!managed.is_active);
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_marks_stored_copies_and_the_live_row() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        let live = accounts
            .iter()
            .find(|account| account.id == ON_DISK_ACCOUNT_ID)
            .expect("live row");
        assert!(
            !live.is_stored,
            "the on-disk identity is not a stored copy this application can act on"
        );
        let managed = accounts
            .iter()
            .find(|account| account.id == ADDED_ACCOUNT)
            .expect("managed account");
        assert!(
            managed.is_stored,
            "a per-account directory this application created is stored"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_claims_nothing_active_when_there_is_no_live_auth_json() {
        let env = AddEnv::empty_live();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        assert!(
            accounts.iter().all(|account| !account.is_active),
            "a stored copy is not in use when the live file is missing"
        );
        assert!(
            accounts.iter().any(|account| account.id == ADDED_ACCOUNT),
            "the stored account must still be listed"
        );
        assert!(
            accounts
                .iter()
                .all(|account| account.id != ON_DISK_ACCOUNT_ID),
            "no live row without a live auth.json"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_skips_a_malformed_managed_auth_json_without_hiding_others() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        env.seed_managed("acct-bad", b"{this is not json");
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        let ids: Vec<&str> = accounts.iter().map(|account| account.id.as_str()).collect();
        assert!(
            ids.contains(&ADDED_ACCOUNT),
            "a readable managed account must still be listed: {ids:?}"
        );
        assert!(
            ids.contains(&ON_DISK_ACCOUNT_ID),
            "the live row must still be listed: {ids:?}"
        );
        assert!(
            !ids.contains(&"acct-bad"),
            "a malformed managed auth.json must be skipped: {ids:?}"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_lists_an_incomplete_slot_so_it_can_be_deleted() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        fs::create_dir_all(env.managed_dir("acct-empty")).expect("empty managed dir");
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        let incomplete = accounts
            .iter()
            .find(|account| account.id == "acct-empty")
            .expect("an abandoned add must be listed so it can be deleted");
        assert!(
            incomplete.is_incomplete,
            "an empty managed directory is not a usable account"
        );
        assert!(
            incomplete.is_stored,
            "delete_account can remove the abandoned directory"
        );
        assert!(
            !incomplete.is_active,
            "an incomplete slot cannot be the live identity"
        );
        assert_eq!(incomplete.auth_kind, AuthKind::Unknown);
        assert_eq!(incomplete.masked_identity, None);
        assert!(
            !accounts
                .iter()
                .find(|account| account.id == ADDED_ACCOUNT)
                .expect("complete sibling")
                .is_incomplete,
            "a usable stored copy is not incomplete"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_skips_a_file_or_symlink_in_the_managed_root() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        let root = env.data.path().join("accounts/codex-cli");
        fs::write(root.join("acct-file"), b"not a directory").expect("file in root");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(env.managed_dir(ADDED_ACCOUNT), root.join("acct-link"))
                .expect("symlink in root");
        }
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        let ids: Vec<&str> = accounts.iter().map(|account| account.id.as_str()).collect();
        assert!(
            ids.contains(&ADDED_ACCOUNT),
            "real managed account missing: {ids:?}"
        );
        assert!(
            !ids.contains(&"acct-file"),
            "a file must not be listed: {ids:?}"
        );
        assert!(
            !ids.contains(&"acct-link"),
            "a symlink must not be listed as a stored account: {ids:?}"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn list_accounts_lists_stored_copies_when_live_auth_json_is_malformed() {
        // Previously this failed the whole look, which hid the stored
        // copies the user needs to repair the live file. A damaged live
        // document is now a warning on the listing, not an empty Failed.
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        fs::write(
            env.live.path().join(".codex/auth.json"),
            r#"{this is not json, "OPENAI_API_KEY": "FAKE-malformed-key-0001""#,
        )
        .expect("malformed live auth.json");

        let adapter = env.adapter(login_must_not_run);
        let accounts = adapter
            .list_accounts()
            .expect("a damaged live file must not hide stored copies");
        let ids: Vec<&str> = accounts.iter().map(|account| account.id.as_str()).collect();
        assert!(
            ids.contains(&ADDED_ACCOUNT),
            "stored copy missing while live is damaged: {ids:?}"
        );
        assert!(
            accounts.iter().all(|account| !account.is_active),
            "nothing can be compared against a damaged live file"
        );
        assert!(
            accounts
                .iter()
                .all(|account| account.id != ON_DISK_ACCOUNT_ID),
            "a damaged live file is not a live row: {ids:?}"
        );

        let (_accounts, live_error) = adapter
            .list_accounts_detailed()
            .expect("damage is reported, not a failed look");
        let error = live_error.expect("the caller must be told the live file is damaged");
        assert!(
            matches!(error, Error::ConfigRead { .. }),
            "expected ConfigRead, got {error:?}"
        );
        assert!(
            error.to_string().contains("auth.json"),
            "user must be told which file is damaged: {error}"
        );
        assert_no_fake("ConfigRead Display", &error.to_string());
        assert_no_fake("ConfigRead Debug", &format!("{error:?}"));
    }

    #[test]
    fn list_accounts_marks_only_the_first_matching_managed_copy_active() {
        let env = AddEnv::new();
        let live_auth = fs::read(env.live.path().join(".codex/auth.json")).expect("live auth");
        env.seed_managed("acct-a", &live_auth);
        env.seed_managed("acct-b", &live_auth);
        let before = env.digest();

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list");
        let a = accounts
            .iter()
            .find(|account| account.id == "acct-a")
            .expect("acct-a");
        let b = accounts
            .iter()
            .find(|account| account.id == "acct-b")
            .expect("acct-b");
        assert!(a.is_active, "first in sorted id order claims the live slot");
        assert!(
            !b.is_active,
            "a second copy of the same bytes is not also active"
        );
        assert!(
            accounts
                .iter()
                .all(|account| account.id != ON_DISK_ACCOUNT_ID),
            "the live row is omitted once a managed copy matches"
        );
        assert_eq!(before, env.digest());
    }

    fn assert_delete_error_is_clean(error: &Error) {
        assert_no_fake("delete_account Display", &error.to_string());
        assert_no_fake("delete_account Debug", &format!("{error:?}"));
    }

    #[test]
    fn delete_account_removes_an_incomplete_slot() {
        let env = AddEnv::new();
        env.seed_incomplete(ADDED_ACCOUNT);
        env.seed_managed(SIBLING_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();

        env.adapter(login_must_not_run)
            .delete_account(ADDED_ACCOUNT)
            .expect("delete incomplete");

        assert!(
            fs::symlink_metadata(env.managed_dir(ADDED_ACCOUNT)).is_err(),
            "abandoned directory must be gone after delete"
        );
        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list after delete");
        assert!(
            accounts.iter().all(|account| account.id != ADDED_ACCOUNT),
            "deleted incomplete slot must stop being listed"
        );
        assert!(
            accounts.iter().any(|account| account.id == SIBLING_ACCOUNT),
            "sibling account must still be listed"
        );
        assert_eq!(before, env.digest());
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
            .expect_err("incomplete slot cannot be activated");
        assert!(
            matches!(error, Error::UnknownAccount(ref id) if id == ADDED_ACCOUNT),
            "expected UnknownAccount, got {error:?}"
        );
        assert_eq!(before, env.digest());
        assert!(
            !env.data.path().join("backups").exists(),
            "incomplete slot must not write a backup"
        );
    }

    #[test]
    fn delete_account_removes_the_directory_and_stops_listing_it() {
        let env = AddEnv::new();
        env.seed_managed(ADDED_ACCOUNT, &managed_oauth_bytes());
        env.seed_managed(SIBLING_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();
        let sibling =
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling");

        env.adapter(login_must_not_run)
            .delete_account(ADDED_ACCOUNT)
            .expect("delete");

        assert!(
            fs::symlink_metadata(env.managed_dir(ADDED_ACCOUNT)).is_err(),
            "managed directory must be gone after delete"
        );
        assert_eq!(
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling after"),
            sibling,
            "deleting one account must not touch a sibling"
        );

        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list after delete");
        assert!(
            accounts.iter().all(|account| account.id != ADDED_ACCOUNT),
            "deleted account must stop being listed"
        );
        assert!(
            accounts.iter().any(|account| account.id == SIBLING_ACCOUNT),
            "sibling account must still be listed"
        );
        assert_eq!(
            before,
            env.digest(),
            "delete_account must not touch the live Codex home; before={} after={}",
            digest_brief(&before),
            digest_brief(&env.digest())
        );
    }

    #[test]
    fn delete_account_rejects_an_unknown_id_without_changing_anything() {
        let env = AddEnv::new();
        env.seed_managed(SIBLING_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();
        let sibling =
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling");

        let error = env
            .adapter(login_must_not_run)
            .delete_account("no-such-account")
            .expect_err("unknown account");
        assert!(
            matches!(error, Error::UnknownAccount(ref id) if id == "no-such-account"),
            "expected UnknownAccount, got {error:?}"
        );
        assert_delete_error_is_clean(&error);
        assert_eq!(
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling after"),
            sibling,
            "an unknown id must not touch a sibling managed account"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn delete_account_rejects_an_unsafe_id_without_touching_anything() {
        let env = AddEnv::new();
        env.seed_managed(SIBLING_ACCOUNT, &managed_oauth_bytes());
        let before = env.digest();
        let sibling =
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling");

        for unsafe_id in ["../etc", "acct/work", ""] {
            let error = env
                .adapter(login_must_not_run)
                .delete_account(unsafe_id)
                .expect_err("unsafe id");
            assert!(
                matches!(error, Error::ConfigWrite { .. }),
                "expected ConfigWrite for {unsafe_id:?}, got {error:?}"
            );
            assert!(
                error.to_string().contains("not a safe path component"),
                "user must be told the id is unsafe ({unsafe_id:?}): {error}"
            );
            assert_delete_error_is_clean(&error);
        }

        assert_eq!(
            fs::read(env.managed_dir(SIBLING_ACCOUNT).join("auth.json")).expect("sibling after"),
            sibling,
            "an unsafe id must not touch a sibling managed account"
        );
        assert!(
            !env.data.path().join("accounts/etc").exists(),
            "../etc must not escape into a sibling of the provider tree"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn delete_account_does_not_sign_out_when_the_deleted_account_is_active() {
        let env = AddEnv::new();
        let live_auth = fs::read(env.live.path().join(".codex/auth.json")).expect("live auth");
        env.seed_managed(TARGET_ACCOUNT, &live_auth);
        let before = env.digest();

        env.adapter(login_must_not_run)
            .delete_account(TARGET_ACCOUNT)
            .expect("delete active stored copy");

        assert_eq!(
            before,
            env.digest(),
            "deleting the active stored copy must not sign the tool out; before={} after={}",
            digest_brief(&before),
            digest_brief(&env.digest())
        );
        let accounts = env
            .adapter(login_must_not_run)
            .list_accounts()
            .expect("list after delete");
        assert!(
            accounts.iter().all(|account| account.id != TARGET_ACCOUNT),
            "deleted stored copy must stop being listed"
        );
        let live = accounts
            .iter()
            .find(|account| account.id == ON_DISK_ACCOUNT_ID)
            .expect("live row must remain after its stored copy is forgotten");
        assert!(
            live.is_active,
            "the live home still holds the identity; deleting the copy is not a sign-out"
        );
    }

    #[cfg(unix)]
    #[test]
    fn delete_account_refuses_a_symlink_at_the_managed_path() {
        let env = AddEnv::new();
        let dir = env.managed_dir(ADDED_ACCOUNT);
        fs::create_dir_all(dir.parent().expect("parent")).expect("provider tree");
        // Point at the live home so following the link would destroy it.
        std::os::unix::fs::symlink(env.live.path().join(".codex"), &dir).expect("symlink");
        let before = env.digest();

        let error = env
            .adapter(login_must_not_run)
            .delete_account(ADDED_ACCOUNT)
            .expect_err("symlink");
        assert!(
            error
                .to_string()
                .contains("not a managed account directory"),
            "a symlink is not a directory we created: {error}"
        );
        assert_delete_error_is_clean(&error);
        let metadata = fs::symlink_metadata(&dir).expect("symlink remains");
        assert!(
            metadata.file_type().is_symlink(),
            "refusing the slot must not remove a symlink we did not create"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn delete_account_refuses_a_file_at_the_managed_path() {
        let env = AddEnv::new();
        let dir = env.managed_dir(ADDED_ACCOUNT);
        fs::create_dir_all(dir.parent().expect("parent")).expect("provider tree");
        fs::write(&dir, b"not a directory").expect("file at slot");
        let before = env.digest();

        let error = env
            .adapter(login_must_not_run)
            .delete_account(ADDED_ACCOUNT)
            .expect_err("file at slot");
        assert!(
            error
                .to_string()
                .contains("not a managed account directory"),
            "a file at the slot is not a directory we created: {error}"
        );
        assert_delete_error_is_clean(&error);
        assert_eq!(
            fs::read(&dir).expect("file after"),
            b"not a directory",
            "refusing the slot must not remove a file we did not create"
        );
        assert_eq!(before, env.digest());
    }

    #[test]
    fn legacy_listing_never_pairs_predecessor_identity_with_replacement_token() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let slot_dir = data.join("accounts/codex-cli/legacy-slot");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-old","account_id":"acct-old-0001"}}"#,
        )
        .expect("write old auth");

        let token_before = super::super::legacy_slot_identity_token(&slot_dir, &["auth.json"])
            .expect("token before");

        // Case 1: One-shot replacement mid-listing must retry and yield the
        // replacement's identity paired with the replacement's own token — never
        // the predecessor's masked_identity with the replacement's token.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_hook = Arc::clone(&calls);
        let mut adapter = CodexCliAdapter::with_home(&home).with_data_dir(&data);
        adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |slot| {
            if calls_for_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                fs::remove_dir_all(slot).expect("remove predecessor slot");
                fs::create_dir_all(slot).expect("recreate replacement slot");
                fs::write(
                    slot.join("auth.json"),
                    br#"{"tokens":{"access_token":"tok-new","account_id":"acct-new-9999"}}"#,
                )
                .expect("write new auth");
            }
        })));

        let accounts = adapter.list_accounts().expect("list during one-shot swap");
        let listed = accounts
            .iter()
            .find(|account| account.id == "legacy-slot")
            .expect("consistent replacement row listed after retry");
        let token_after = super::super::legacy_slot_identity_token(&slot_dir, &["auth.json"])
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
        let mut unstable_adapter = CodexCliAdapter::with_home(&home).with_data_dir(&data);
        unstable_adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |slot| {
            let n = seq_for_hook.fetch_add(1, Ordering::SeqCst);
            fs::write(
                slot.join("auth.json"),
                format!(
                    r#"{{"tokens":{{"access_token":"tok-mut-{n}","account_id":"acct-mut-{n:04}"}}}}"#
                ),
            )
            .expect("mutate auth");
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
    fn registered_listing_revalidates_registry_binding_and_surfaces_tombstones_and_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let registry_path = paths::stored_accounts_path(&data);
        let registry = crate::account_authority::StoredAccountRegistry::new(registry_path.clone());

        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work A",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin A");
        let slot_dir = data.join("accounts/codex-cli/work");
        fs::create_dir_all(&slot_dir).expect("mkdir slot");
        fs::write(
            slot_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-a","account_id":"acct-reg-0001"}}"#,
        )
        .expect("write auth A");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete A");
        registry
            .select_complete("codex-cli", "work")
            .expect("select A");
        let inc_a = registry
            .account("codex-cli", "work")
            .expect("account A")
            .account_incarnation;

        // Replace registered account A (selected) with registered account B (unselected)
        // during listing: must retry and pair B's identity ONLY with B's incarnation & selection.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_hook = Arc::clone(&calls);
        let reg_path_for_hook = registry_path.clone();
        let mut adapter = CodexCliAdapter::with_home(&home).with_data_dir(&data);
        adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |slot| {
            if calls_for_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                let reg =
                    crate::account_authority::StoredAccountRegistry::new(reg_path_for_hook.clone());
                let _ = reg
                    .delete_hybrid_under_lock(
                        "codex-cli",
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
                    "codex-cli",
                    "work",
                    "Work B",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin B");
                fs::create_dir_all(slot).expect("mkdir B");
                fs::write(
                    slot.join("auth.json"),
                    br#"{"tokens":{"access_token":"tok-b","account_id":"acct-reg-9999"}}"#,
                )
                .expect("write auth B");
                reg.complete_add("codex-cli", "work").expect("complete B");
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
            .account("codex-cli", "work")
            .expect("account B")
            .account_incarnation;
        assert_ne!(inc_a, inc_b);
        assert_eq!(work.masked_identity.as_deref(), Some("****9999"));
        assert_eq!(work.account_incarnation.as_deref(), Some(inc_b.as_str()));
        assert!(
            !work.is_selected_for_launch,
            "replacement B must not inherit predecessor A's selection state"
        );

        // Interrupted deletion tombstone (metadata present as Deleting, backing directory removed)
        // must still surface as an incomplete row carrying its exact registered incarnation.
        registry
            .begin_delete("codex-cli", "work")
            .expect("mark deleting");
        fs::remove_dir_all(&slot_dir).expect("remove dir simulating crash before final commit");
        let plain_adapter = CodexCliAdapter::with_home(&home).with_data_dir(&data);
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
        let registry = crate::account_authority::StoredAccountRegistry::new(registry_path.clone());

        for (id, suffix) in [("acct-a", "0001"), ("acct-b", "0002")] {
            registry
                .begin_add(
                    "codex-cli",
                    id,
                    id,
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin");
            let slot_dir = data.join("accounts/codex-cli").join(id);
            fs::create_dir_all(&slot_dir).expect("mkdir");
            fs::write(
                slot_dir.join("auth.json"),
                format!(
                    r#"{{"tokens":{{"access_token":"tok-{id}","account_id":"acct-{suffix}"}}}}"#
                ),
            )
            .expect("write auth");
            registry.complete_add("codex-cli", id).expect("complete");
        }
        registry
            .select_complete("codex-cli", "acct-a")
            .expect("select a");

        // Switch selection from acct-a -> acct-b right after observing the first slot
        // so without final-snapshot reconciliation both rows could appear selected.
        let switched = Arc::new(AtomicBool::new(false));
        let switched_for_hook = Arc::clone(&switched);
        let reg_path_for_hook = registry_path.clone();
        let mut adapter = CodexCliAdapter::with_home(&home).with_data_dir(&data);
        adapter.legacy_slot_read_hook = Some(TestPathHook(Arc::new(move |_slot| {
            if !switched_for_hook.swap(true, Ordering::SeqCst) {
                let reg =
                    crate::account_authority::StoredAccountRegistry::new(reg_path_for_hook.clone());
                reg.select_complete("codex-cli", "acct-b")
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

    #[cfg(windows)]
    #[test]
    fn windows_probe_job_object_terminates_wrapper_descendants_on_timeout() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        const ERROR_SHARING_VIOLATION: i32 = 32;

        let dir = tempfile::tempdir().expect("tempdir");
        let codex_home = dir.path().join("codex-home");
        fs::create_dir_all(&codex_home).expect("mkdir codex home");
        let lock_file = codex_home.join("descendant.lock");
        let wrapper = dir.path().join("stalled-codex.cmd");
        // Spawn a descendant process that immediately writes a startup marker and holds
        // an open handle on `descendant.lock` plus inherited stdout across a 30s stall.
        fs::write(
            &wrapper,
            "@echo off\r\ncmd /c \"(echo started & ping -n 30 127.0.0.1 >nul) > \"%CODEX_HOME%\\descendant.lock\"\"\r\n",
        )
        .expect("write wrapper cmd");

        let probe_done = Arc::new(AtomicBool::new(false));
        let descendant_observed = Arc::new(AtomicBool::new(false));
        let done_for_monitor = Arc::clone(&probe_done);
        let observed_for_monitor = Arc::clone(&descendant_observed);
        let lock_for_monitor = lock_file.clone();
        let monitor = std::thread::spawn(move || {
            while !done_for_monitor.load(Ordering::SeqCst) {
                if let Ok(meta) = fs::metadata(&lock_for_monitor) {
                    if meta.len() > 0 {
                        // Opening with share_mode(0) fails with ERROR_SHARING_VIOLATION
                        // only while the descendant still holds its open file handle.
                        let open = fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .share_mode(0)
                            .open(&lock_for_monitor);
                        if let Err(err) = open {
                            if err.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                                observed_for_monitor.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        });

        let started = std::time::Instant::now();
        let deadline = started + std::time::Duration::from_millis(2_500);
        let error = run_codex_rate_limits_probe(&wrapper, &codex_home, deadline)
            .expect_err("stalled wrapper must time out");
        probe_done.store(true, Ordering::SeqCst);
        monitor.join().expect("monitor thread");

        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(4_000),
            "timeout cleanup took {:?}",
            started.elapsed()
        );
        assert!(
            descendant_observed.load(Ordering::SeqCst),
            "wrapper descendant must have started and held an active lock handle before timeout"
        );
        assert!(
            lock_file.exists(),
            "descendant startup marker file must exist"
        );
        // Exclusive open and removal succeed only after the Job Object terminates the descendant.
        let _exclusive = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&lock_file)
            .expect("Job Object must terminate wrapper descendant holding exclusive lock");
        drop(_exclusive);
        fs::remove_file(&lock_file)
            .expect("Job Object must terminate wrapper descendant so lock_file can be deleted");
    }

    #[test]
    fn oauth_login_recovery_and_completion_reject_structurally_unusable_auth_documents() {
        fn login_writes_empty_tokens(dir: &Path) -> std::io::Result<i32> {
            fs::write(dir.join("auth.json"), br#"{"tokens":{}}"#)?;
            Ok(0)
        }

        let env = AddEnv::new();
        let pending = StoredAccountMetadata {
            id: ADDED_ACCOUNT.to_owned(),
            provider_id: "codex-cli".to_owned(),
            label: "Pending".to_owned(),
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
            state: StoredAccountState::Pending,
            is_selected: false,
            account_incarnation: "inc-pending".to_owned(),
        };

        for bad_doc in [
            br#"{"tokens":{}}"#.as_slice(),
            br#"{}"#.as_slice(),
            br#"{"tokens":{"access_token":"   "}}"#.as_slice(),
            br#"{"OPENAI_API_KEY":"FAKE-api-key-only"}"#.as_slice(),
        ] {
            env.seed_managed(ADDED_ACCOUNT, bad_doc);
            let adapter = env.adapter(login_must_not_run);
            let recover_err = match adapter.prepare_pending_oauth_home(&pending) {
                Err(error) => error,
                Ok(_) => panic!("unusable auth.json must not recover as existing OAuth marker"),
            };
            assert!(
                matches!(recover_err, Error::ConfigWrite { .. }),
                "expected ConfigWrite on recovery, got {recover_err:?}"
            );
            let finish_err = adapter
                .finish_pending_oauth_login(&env.managed_dir(ADDED_ACCOUNT))
                .expect_err("unusable auth.json must fail finish_pending_oauth_login");
            assert!(
                matches!(finish_err, Error::ConfigWrite { .. }),
                "expected ConfigWrite on finish, got {finish_err:?}"
            );
            assert_add_error_is_clean(&recover_err);
            assert_add_error_is_clean(&finish_err);
            fs::remove_dir_all(env.managed_dir(ADDED_ACCOUNT)).expect("reset slot");
        }

        // Legacy add_account flow must also reject a login runner that writes `{"tokens":{}}`.
        let add_err = env
            .adapter(login_writes_empty_tokens)
            .add_account(ADDED_ACCOUNT)
            .expect_err("add_account must reject empty tokens object");
        assert!(matches!(add_err, Error::ConfigWrite { .. }));
        assert_no_managed_leaf(&env, ADDED_ACCOUNT);
    }

    #[test]
    fn malformed_registered_and_legacy_api_key_codex_slots_surface_as_incomplete() {
        use crate::account_authority::StoredAccountRegistry;
        use crate::paths::stored_accounts_path;

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let data = dir.path().join("data");
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data));

        // 1. Registered selected OAuth account whose auth.json becomes invalid JSON or
        // non-object must stay visible as incomplete (never disappear and hide deletion).
        let work = registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete");
        registry
            .select_complete("codex-cli", "work")
            .expect("select");
        let work_dir = data.join("accounts/codex-cli/work");
        fs::create_dir_all(&work_dir).expect("mkdir work");
        let adapter = CodexCliAdapter::with_home(&home).with_data_dir(&data);

        for malformed in [b"{not-valid-json".as_slice(), b"[]".as_slice()] {
            fs::write(work_dir.join("auth.json"), malformed).expect("write malformed");
            let listed = adapter.list_accounts().expect("list malformed registered");
            let row = listed
                .iter()
                .find(|account| account.id == "work")
                .expect("malformed registered slot must stay visible for deletion recovery");
            assert!(row.is_stored);
            assert!(row.is_incomplete);
            assert!(!row.is_selected_for_launch);
            assert_eq!(
                row.account_incarnation.as_deref(),
                Some(work.account_incarnation.as_str())
            );
        }

        // 2. Unregistered legacy disk-only API-key slot must be marked incomplete so the UI
        // does not advertise a dead Select-for-launch action while still allowing deletion.
        let legacy_api_dir = data.join("accounts/codex-cli/legacy-api");
        fs::create_dir_all(&legacy_api_dir).expect("mkdir legacy api");
        fs::write(
            legacy_api_dir.join("auth.json"),
            br#"{"OPENAI_API_KEY":"FAKE-legacy-api-key"}"#,
        )
        .expect("write legacy api");
        let listed = adapter.list_accounts().expect("list legacy api");
        let legacy_row = listed
            .iter()
            .find(|account| account.id == "legacy-api")
            .expect("legacy api row present");
        assert!(legacy_row.is_stored);
        assert!(legacy_row.is_incomplete);
        assert!(!legacy_row.is_selected_for_launch);
        assert!(legacy_row
            .account_incarnation
            .as_deref()
            .is_some_and(|inc| inc.starts_with("legacy:")));
    }

    #[test]
    fn delete_managed_account_removes_managed_codex_dir_without_touching_ambient() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ambient = dir.path().join("ambient-codex");
        let data = dir.path().join("cam-data");
        fs::create_dir_all(&ambient).expect("mkdir ambient");
        let ambient_auth = ambient.join("auth.json");
        fs::write(&ambient_auth, br#"{"OPENAI_API_KEY":"FAKE-ambient"}"#).expect("write ambient");

        let registry = super::super::StoredAccountRegistry::new(paths::stored_accounts_path(&data));
        registry
            .begin_add(
                "codex-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin add");
        registry
            .complete_add("codex-cli", "work")
            .expect("complete");

        let managed = managed_account_dir(&data, "codex-cli", "work");
        fs::create_dir_all(&managed).expect("mkdir managed");
        fs::write(
            managed.join("auth.json"),
            br#"{"tokens":{"access_token":"FAKE-managed"}}"#,
        )
        .expect("write managed");

        let adapter = CodexCliAdapter::with_home(&ambient).with_data_dir(&data);
        super::super::delete_managed_account(&registry, &adapter, "work", None)
            .expect("delete managed codex account");

        assert!(registry.account("codex-cli", "work").is_err());
        assert!(
            !managed.exists(),
            "managed Codex account directory must be removed"
        );
        assert_eq!(
            fs::read(&ambient_auth).expect("ambient auth intact"),
            br#"{"OPENAI_API_KEY":"FAKE-ambient"}"#
        );
    }
}
