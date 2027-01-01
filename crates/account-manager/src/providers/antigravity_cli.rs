//! Antigravity CLI (`agy`, Google) adapter.
//!
//! Observed layout [verified-source, `src/external_agent/antigravity.rs` in the
//! orchestrator crate]: the CLI keeps its OAuth session below
//! `$HOME/.gemini/antigravity-cli/`:
//!
//! - `antigravity-oauth-token-unified` — the token store (owner-only file);
//! - `antigravity-oauth-token-unified-session` — optional session companion.
//!
//! `agy` has no vendor-level home override, so the isolation mechanism is a
//! private `HOME`. A manager-owned account is one directory below the
//! application data directory that `agy login` populates (with `HOME` pointing
//! at it) and that a managed launch later uses as `HOME`. This adapter never
//! reads token contents, never copies, rewrites or deletes a token file, and
//! never touches the operator's real `~/.gemini`. Forgetting an account forgets
//! metadata only; the vendor home is retained.
//!
//! Live quota comes from `agy usage --json`, run with the account's isolated
//! `HOME`, `NO_COLOR=1`, `TERM=dumb`, a bounded wall-clock timeout and a bounded
//! output size. Any failure (missing binary, non-zero exit, timeout, oversize
//! or unparseable output) yields an empty vector: a number is never invented.
//! The pure parser is a port of the orchestrator crate's usage parser and has
//! no dependency on it.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::{
    account_id_is_safe, binary_on_path, home_dir, managed_account_dir, ActivationMechanism,
    LaunchSpec, ManagedAccountPlan, PendingOAuthHomePlan, PreparedPendingOAuthHome,
    ProviderAdapter, StoredAccountRegistry,
};
use crate::account_authority::{
    validate_observed_models, AuthObservation, CategoryObservation, ModelAccessOutcome,
    ModelCatalogProvenance, ModelCatalogSourceKind, ModelsObservation, ObservedModel,
};
use crate::error::{Error, Result};
use crate::model::{
    Account, AuthKind, InstallState, Maturity, ProviderCapability, ProviderDescriptor,
    QuotaSnapshot, QuotaSource, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use crate::storage::{CredentialStore, Secret};
use crate::{fsx, paths};

const PROVIDER_ID: &str = "antigravity-cli";
/// Stable id of the read-only row for the operator's own on-disk session.
const AMBIENT_ACCOUNT_ID: &str = "antigravity-cli-on-disk";
const TOKEN_FILE: &str = "antigravity-oauth-token-unified";
const SESSION_FILE: &str = "antigravity-oauth-token-unified-session";
const FORCE_FILE_TOKEN_STORAGE_ENV: &str = "AGY_CLI_FORCE_FILE_TOKEN_STORAGE";
const MAX_USAGE_BYTES: usize = 256 * 1024;
const MAX_MODELS_BYTES: usize = 512 * 1024;
const MAX_MODELS_COUNT: usize = 512;
const USAGE_TIMEOUT: Duration = Duration::from_secs(5);
const MODELS_TIMEOUT: Duration = Duration::from_secs(5);

type LoginRunner = fn(&Path) -> io::Result<i32>;

#[derive(Default)]
pub struct AntigravityCliAdapter {
    /// Injected user home. `Some` is a hermetic context: no process
    /// environment, `PATH` lookup, or real application directory is consulted.
    home: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    working_directory: Option<PathBuf>,
    program: Option<PathBuf>,
    login_runner: Option<LoginRunner>,
    usage_timeout: Option<Duration>,
}

impl std::fmt::Debug for AntigravityCliAdapter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AntigravityCliAdapter")
            .field("home", &self.home)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl AntigravityCliAdapter {
    /// Root all state below `home` and ignore the process environment. Manager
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

    /// Replace `agy` with an executable fixture (fixed arguments preserved).
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = Some(program.into());
        self
    }

    /// Complete an isolated login without a browser in tests.
    pub fn with_login_runner(mut self, runner: LoginRunner) -> Self {
        self.login_runner = Some(runner);
        self
    }

    /// Bound `agy usage` more tightly than the production default.
    #[doc(hidden)]
    pub fn with_usage_timeout(mut self, timeout: Duration) -> Self {
        self.usage_timeout = Some(timeout);
        self
    }

    pub(crate) fn clone_for_login_task(&self) -> Self {
        Self {
            home: self.home.clone(),
            data_dir: self.data_dir.clone(),
            working_directory: self.working_directory.clone(),
            program: self.program.clone(),
            login_runner: self.login_runner,
            usage_timeout: self.usage_timeout,
        }
    }

    fn validate_pending_oauth_account(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_managed_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_write(
                "only an unselected pending Antigravity account can begin OAuth login",
            ));
        }
        Ok(())
    }

    fn validate_reauth_oauth_account(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_managed_metadata(account)?;
        if account.state == StoredAccountState::Deleting {
            return Err(config_write(
                "cannot re-authenticate an Antigravity account that is being deleted",
            ));
        }
        Ok(())
    }

    fn prepare_oauth_home_inner(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        let home = self.managed_home(account)?;
        let _operation = HomeOperationGuard::acquire(&home)?;
        ensure_private_managed_home(&self.resolved_data_dir()?, &home)?;
        validate_token_intermediate_dirs(&home)?;
        for (path, label) in [
            (token_path(&home), "managed Antigravity token store"),
            (session_path(&home), "managed Antigravity session marker"),
        ] {
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        return Err(config_write(format!(
                            "{label} is not a regular non-symlink file"
                        )));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(config_write(format!(
                        "{label} cannot be inspected ({})",
                        error.kind()
                    )))
                }
            }
        }
        Ok(PreparedPendingOAuthHome {
            path: home,
            plan: PendingOAuthHomePlan::NeedsInteractiveOAuth,
        })
    }

    pub(crate) fn prepare_pending_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_pending_oauth_account(account)?;
        self.prepare_oauth_home_inner(account)
    }

    pub(crate) fn prepare_reauth_oauth_home(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<PreparedPendingOAuthHome> {
        self.validate_reauth_oauth_account(account)?;
        self.prepare_oauth_home_inner(account)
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
                let mut command = Command::new(self.program());
                command
                    .arg("login")
                    .env("HOME", home)
                    .env(FORCE_FILE_TOKEN_STORAGE_ENV, "1")
                    .env_remove("XDG_CONFIG_HOME")
                    .env_remove("XDG_DATA_HOME")
                    .env_remove("XDG_STATE_HOME")
                    .current_dir(home);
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
                "Antigravity login task failed",
            ))),
        }
    }

    pub(crate) fn finish_pending_oauth_login(&self, home: &Path) -> Result<()> {
        let _operation = HomeOperationGuard::acquire(home)?;
        gate_managed_home(home, true)?;
        ensure_private_session_marker(home)
    }

    fn user_home(&self) -> Option<PathBuf> {
        self.home.clone().or_else(home_dir)
    }

    fn ambient_dir(&self) -> Option<PathBuf> {
        self.user_home().map(|home| ambient_session_dir(&home))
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
        validate_managed_metadata(account)?;
        Ok(managed_account_dir(
            &self.resolved_data_dir()?,
            PROVIDER_ID,
            &account.id,
        ))
    }

    fn program(&self) -> PathBuf {
        self.program.clone().unwrap_or_else(|| PathBuf::from("agy"))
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

    fn run_login(&self, managed_home: &Path) -> Result<()> {
        let status = if let Some(runner) = self.login_runner {
            runner(managed_home).map_err(|error| {
                config_write(format!("agy login could not start ({})", error.kind()))
            })?
        } else {
            Command::new(self.program())
                .arg("login")
                .current_dir(self.resolved_working_directory()?)
                .env("HOME", managed_home)
                .env(FORCE_FILE_TOKEN_STORAGE_ENV, "1")
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("XDG_DATA_HOME")
                .env_remove("XDG_STATE_HOME")
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .map_err(|error| {
                    config_write(format!("agy login could not start ({})", error.kind()))
                })?
                .code()
                .unwrap_or(-1)
        };
        if status != 0 {
            return Err(config_write(format!(
                "agy login exited unsuccessfully (status {status})"
            )));
        }
        Ok(())
    }

    /// Bounded `agy usage --json` for one complete stored account. Every
    /// probe failure is an empty vector; only a metadata/binding mismatch is
    /// an error.
    fn usage_snapshots(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<Vec<QuotaSnapshot>> {
        let home = self.managed_home(account)?;
        if account.state != StoredAccountState::Complete {
            return Ok(Vec::new());
        }
        let mut timeout = self.usage_timeout.unwrap_or(USAGE_TIMEOUT);
        if let Some(deadline) = deadline {
            match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) if !remaining.is_zero() => timeout = timeout.min(remaining),
                _ => return Ok(Vec::new()),
            }
        }
        // A concurrent manager operation on this home means we cannot claim a
        // consistent view: report no signal rather than an error.
        let Ok(_operation) = HomeOperationGuard::acquire(&home) else {
            return Ok(Vec::new());
        };
        if gate_managed_home(&home, true).is_err() {
            return Ok(Vec::new());
        }
        let Some(bytes) = run_usage_command(&self.program(), &home, timeout) else {
            return Ok(Vec::new());
        };
        let Ok(captured_at) = OffsetDateTime::now_utc().format(&Rfc3339) else {
            return Ok(Vec::new());
        };
        Ok(parse_antigravity_usage_snapshots(
            &account.id,
            Some(&account.account_incarnation),
            &bytes,
            &captured_at,
        )
        .unwrap_or_default())
    }
}

fn config_write(reason: impl Into<String>) -> Error {
    Error::ConfigWrite {
        provider: PROVIDER_ID.to_string(),
        reason: reason.into(),
    }
}

fn ambient_session_dir(user_home: &Path) -> PathBuf {
    user_home.join(".gemini").join("antigravity-cli")
}

fn token_path(root: &Path) -> PathBuf {
    root.join(".gemini")
        .join("antigravity-cli")
        .join(TOKEN_FILE)
}

fn session_path(root: &Path) -> PathBuf {
    root.join(".gemini")
        .join("antigravity-cli")
        .join(SESSION_FILE)
}

fn ensure_private_session_marker(home: &Path) -> Result<()> {
    validate_token_intermediate_dirs(home)?;
    let path = session_path(home);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(config_write(
                    "managed Antigravity session marker is not a regular non-symlink file",
                ));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            }
            match options.open(&path) {
                Ok(_file) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata = fs::symlink_metadata(&path).map_err(|err| {
                        config_write(format!(
                            "managed Antigravity session marker cannot be inspected ({})",
                            err.kind()
                        ))
                    })?;
                    if metadata.file_type().is_symlink() || !metadata.is_file() {
                        return Err(config_write(
                            "managed Antigravity session marker is not a regular non-symlink file",
                        ));
                    }
                    Ok(())
                }
                Err(error) => Err(config_write(format!(
                    "managed Antigravity session marker could not be created ({})",
                    error.kind()
                ))),
            }
        }
        Err(error) => Err(config_write(format!(
            "managed Antigravity session marker cannot be inspected ({})",
            error.kind()
        ))),
    }
}

fn validate_managed_metadata(account: &StoredAccountMetadata) -> Result<()> {
    if account.provider_id != PROVIDER_ID {
        return Err(Error::UnknownProvider(account.provider_id.clone()));
    }
    if !account_id_is_safe(&account.id) || account.id == AMBIENT_ACCOUNT_ID {
        return Err(config_write(
            "account id is not a safe managed path component",
        ));
    }
    if account.material != StoredAccountMaterial::VendorHome || account.auth_kind != AuthKind::OAuth
    {
        return Err(config_write(
            "stored account metadata does not match Antigravity OAuth vendor-home storage",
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
        (provider.as_path(), "Antigravity provider directory"),
        (home, "managed Antigravity home"),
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

fn validate_token_intermediate_dirs(home: &Path) -> Result<()> {
    let gemini_dir = home.join(".gemini");
    let session_dir = gemini_dir.join("antigravity-cli");
    for (directory, label) in [
        (
            gemini_dir.as_path(),
            "managed Antigravity .gemini directory",
        ),
        (
            session_dir.as_path(),
            "managed Antigravity session directory",
        ),
    ] {
        match fs::symlink_metadata(directory) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(config_write(format!(
                        "{label} is not a non-symlink directory"
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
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

/// Structure and permissions only: token bytes are never read.
fn validate_token_file(home: &Path) -> Result<()> {
    validate_token_intermediate_dirs(home)?;
    let path = token_path(home);
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        config_write(format!(
            "managed Antigravity token store cannot be inspected ({})",
            error.kind()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(config_write(
            "managed Antigravity token store is not a regular non-symlink file",
        ));
    }
    if metadata.len() == 0 {
        return Err(config_write("managed Antigravity token store is empty"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(config_write(
                "managed Antigravity token store is not owner-only",
            ));
        }
    }
    Ok(())
}

fn gate_managed_home(home: &Path, require_token: bool) -> Result<()> {
    validate_directory(home, "managed Antigravity home")?;
    if require_token {
        validate_token_file(home)?;
    }
    Ok(())
}

fn ambient_token_present(root: &Path) -> bool {
    match fs::symlink_metadata(root.join(TOKEN_FILE)) {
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
                "another manager operation is already using this Antigravity home",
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
        .map_err(|_| config_write("Antigravity home operation lock is poisoned"))
}

// ---------------------------------------------------------------------------
// `agy usage --json`
// ---------------------------------------------------------------------------

fn spawn_with_retry(command: &mut Command) -> io::Result<Child> {
    // A freshly written executable may briefly report "text file busy" while a
    // sibling thread's fork still holds its write descriptor.
    let mut attempts = 0;
    loop {
        match command.spawn() {
            Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 5 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

fn reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Run a bounded read-only `agy` command for an isolated `home`. `None` on any failure.
fn run_agy_command(
    program: &Path,
    home: &Path,
    args: &[&str],
    max_bytes: usize,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        // Ambient XDG overrides must not redirect the isolated-HOME probe.
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        // Force `agy` onto the isolated file-backed OAuth token store instead
        // of probing a desktop keyring (e.g., macOS Keychain). Keep
        // `SSH_CONNECTION=1` for headless probe compatibility.
        .env(FORCE_FILE_TOKEN_STORAGE_ENV, "1")
        .env("SSH_CONNECTION", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = spawn_with_retry(&mut command).ok()?;
    let Some(mut stdout) = child.stdout.take() else {
        reap(&mut child);
        return None;
    };
    let (sender, receiver) = mpsc::channel();
    let reader = std::thread::Builder::new()
        .name("agy-probe-reader".into())
        .spawn(move || {
            let mut buffer = Vec::new();
            let read = stdout
                .by_ref()
                .take(max_bytes as u64 + 1)
                .read_to_end(&mut buffer);
            let _ = sender.send(read.ok().map(|_| buffer));
        });
    if reader.is_err() {
        reap(&mut child);
        return None;
    }
    let output = match receiver.recv_timeout(timeout) {
        Ok(Some(output)) if output.len() <= max_bytes => output,
        _ => {
            reap(&mut child);
            return None;
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success().then_some(output),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                reap(&mut child);
                return None;
            }
        }
    }
}

/// Run `agy usage --json` for an isolated `home`. `None` on any failure.
fn run_usage_command(program: &Path, home: &Path, timeout: Duration) -> Option<Vec<u8>> {
    run_agy_command(
        program,
        home,
        &["usage", "--json"],
        MAX_USAGE_BYTES,
        timeout,
    )
}

/// Run `agy models` for an isolated `home`. `None` on any failure.
fn run_models_command(program: &Path, home: &Path, timeout: Duration) -> Option<Vec<u8>> {
    run_agy_command(program, home, &["models"], MAX_MODELS_BYTES, timeout)
}

fn is_known_effort(value: &str) -> bool {
    matches!(
        value,
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
    )
}

fn validate_model_slug(raw: &str) -> Option<&str> {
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

fn inferred_effort_from_model_slug(model_id: &str) -> Option<&'static str> {
    let lower = model_id.to_ascii_lowercase();
    for effort in [
        "xhigh", "minimal", "medium", "ultra", "high", "none", "low", "max",
    ] {
        if lower.ends_with(&format!("-{effort}")) {
            return Some(effort);
        }
    }
    None
}

/// Parse bounded `agy models` output (JSON or plain text/tabular list) into a
/// validated [`ModelsObservation`]. Returns `None` on empty, oversized,
/// duplicate, or unparseable output so models are never fabricated.
pub fn parse_antigravity_models_observation(
    bytes: &[u8],
    fetched_at: &str,
) -> Option<ModelsObservation> {
    if bytes.is_empty() || bytes.len() > MAX_MODELS_BYTES {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let cleaned = collapse_cr_overwrites(&strip_ansi_sequences(text));
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut seen_ids = HashSet::new();
    let mut models = Vec::new();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        let value: Value = serde_json::from_str(trimmed).ok()?;
        let array = value
            .as_array()
            .or_else(|| value.get("models").and_then(Value::as_array))?;
        for item in array {
            let (raw_id, explicit_efforts) = match item {
                Value::String(slug) => (slug.as_str(), Vec::new()),
                Value::Object(obj) => {
                    let slug = obj
                        .get("id")
                        .or_else(|| obj.get("slug"))
                        .or_else(|| obj.get("model"))
                        .or_else(|| obj.get("name"))
                        .and_then(Value::as_str)?;
                    let mut efforts = Vec::new();
                    if let Some(raw_efforts) = obj
                        .get("supported_efforts")
                        .or_else(|| obj.get("thinking_levels"))
                        .or_else(|| obj.get("efforts"))
                        .and_then(Value::as_array)
                    {
                        for raw in raw_efforts {
                            if let Some(level) = raw.as_str() {
                                let normalized = level.trim().to_ascii_lowercase();
                                if is_known_effort(&normalized) && !efforts.contains(&normalized) {
                                    efforts.push(normalized);
                                }
                            }
                        }
                    }
                    (slug, efforts)
                }
                _ => return None,
            };
            let id = validate_model_slug(raw_id)?.to_string();
            if !seen_ids.insert(id.clone()) {
                return None;
            }
            let (supported_efforts, default_effort) = if !explicit_efforts.is_empty() {
                (Some(explicit_efforts), None)
            } else if let Some(effort) = inferred_effort_from_model_slug(&id) {
                (Some(vec![effort.to_string()]), Some(effort.to_string()))
            } else {
                (None, None)
            };
            models.push(ObservedModel {
                model_id: id,
                supported_efforts,
                default_effort,
                access: ModelAccessOutcome::UnknownAccess,
            });
        }
    } else {
        for raw_line in cleaned.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with("Available")
                || line.starts_with("MODEL")
                || line.starts_with("Model")
                || line.starts_with("---")
                || line.starts_with("===")
            {
                continue;
            }
            let stripped = line
                .strip_prefix('*')
                .or_else(|| line.strip_prefix('-'))
                .unwrap_or(line)
                .trim_start();
            let token = stripped
                .split(|ch: char| ch.is_whitespace() || ch == '\t' || ch == '|')
                .next()
                .unwrap_or_default()
                .trim();
            if !token.contains('-') {
                continue;
            }
            let Some(id) = validate_model_slug(token) else {
                continue;
            };
            let id = id.to_string();
            if !seen_ids.insert(id.clone()) {
                return None;
            }
            let (supported_efforts, default_effort) =
                if let Some(effort) = inferred_effort_from_model_slug(&id) {
                    (Some(vec![effort.to_string()]), Some(effort.to_string()))
                } else {
                    (None, None)
                };
            models.push(ObservedModel {
                model_id: id,
                supported_efforts,
                default_effort,
                access: ModelAccessOutcome::UnknownAccess,
            });
        }
    }
    if models.is_empty() || models.len() > MAX_MODELS_COUNT {
        return None;
    }
    models.sort_by(|left, right| left.model_id.cmp(&right.model_id));
    let observed = ModelsObservation {
        models,
        provenance: Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::AuthenticatedCatalog,
            fetched_at: rfc3339_if_valid(Some(fetched_at.to_string())),
            client_version: None,
            stale: false,
            principal_binding: None,
            access_basis: None,
        }),
    };
    validate_observed_models(&observed).ok()?;
    Some(observed)
}

struct UsageBucket {
    window: String,
    remaining_basis_points: u16,
    reset_time: Option<String>,
    disabled: bool,
}

struct UsageGroup {
    name: String,
    buckets: Vec<UsageBucket>,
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

fn collapse_cr_overwrites(cleaned: &str) -> String {
    cleaned
        .lines()
        .map(|raw_line| {
            raw_line
                .trim_end_matches('\r')
                .rsplit('\r')
                .next()
                .unwrap_or("")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn window_seconds(window: &str) -> Option<i64> {
    let normalized = window.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "weekly" | "7d" | "1w" => return Some(604_800),
        "5h" => return Some(18_000),
        "daily" | "1d" | "24h" => return Some(86_400),
        _ => {}
    }
    let (digits, multiplier) = if let Some(value) = normalized.strip_suffix('m') {
        (value, 60_i64)
    } else if let Some(value) = normalized.strip_suffix('h') {
        (value, 3_600_i64)
    } else if let Some(value) = normalized.strip_suffix('d') {
        (value, 86_400_i64)
    } else {
        let value = normalized.strip_suffix('w')?;
        (value, 604_800_i64)
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let count = digits.parse::<i64>().ok()?;
    (count > 0).then(|| count.checked_mul(multiplier)).flatten()
}

fn infer_window_from_label(label: &str) -> String {
    let lower = label.trim().to_ascii_lowercase();
    if lower.contains("weekly") || lower.contains("7d") || lower.contains("1w") {
        return "weekly".to_string();
    }
    if lower.contains("five hour") || lower.contains("5 hour") || lower.contains("5h") {
        return "5h".to_string();
    }
    if lower.contains("daily") || lower.contains("24h") || lower.contains("1d") {
        return "daily".to_string();
    }
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if window_seconds(token).is_some() {
            return token.to_string();
        }
    }
    lower
}

fn split_multi_space_columns(line: &str) -> Vec<&str> {
    let mut columns = Vec::new();
    let mut start = None;
    let mut space_run = 0usize;
    let bytes = line.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b' ' {
            if start.is_some() {
                space_run += 1;
                if space_run == 2 {
                    if let Some(column_start) = start.take() {
                        let column = line[column_start..index - 1].trim();
                        if !column.is_empty() {
                            columns.push(column);
                        }
                    }
                }
            }
        } else {
            if start.is_none() {
                start = Some(index);
            }
            space_run = 0;
        }
    }
    if let Some(column_start) = start {
        let column = line[column_start..].trim();
        if !column.is_empty() {
            columns.push(column);
        }
    }
    columns
}

fn optional_string(object: &serde_json::Map<String, Value>, key: &str) -> Option<Option<String>> {
    match object.get(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            Some((!trimmed.is_empty()).then(|| trimmed.to_string()))
        }
        Some(_) => None,
    }
}

fn parse_usage_json(trimmed: &str) -> Option<Vec<UsageGroup>> {
    let value: Value = serde_json::from_str(trimmed).ok()?;
    if let Some(status) = value.get("status").and_then(Value::as_str) {
        if !status.eq_ignore_ascii_case("SUCCESS") {
            return None;
        }
    }
    let raw_groups = value
        .get("command")
        .and_then(|command| command.get("data"))
        .and_then(|data| data.get("groups"))
        .and_then(Value::as_array)
        .or_else(|| {
            value
                .get("data")
                .and_then(|data| data.get("groups"))
                .and_then(Value::as_array)
        })
        .or_else(|| value.get("groups").and_then(Value::as_array))?;

    let mut groups = Vec::with_capacity(raw_groups.len());
    for raw_group in raw_groups {
        let group = raw_group.as_object()?;
        let name = group
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())?
            .to_string();
        let raw_buckets = group.get("buckets").and_then(Value::as_array)?;
        let mut buckets = Vec::with_capacity(raw_buckets.len());
        for raw_bucket in raw_buckets {
            let bucket = raw_bucket.as_object()?;
            let id = bucket
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())?
                .to_string();
            let bucket_name = optional_string(bucket, "name")?.unwrap_or_else(|| id.clone());
            let window = optional_string(bucket, "window")?
                .unwrap_or_else(|| infer_window_from_label(&bucket_name));
            let disabled = match bucket.get("disabled") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(flag)) => *flag,
                Some(_) => return None,
            };
            let remaining_basis_points = match bucket.get("remaining_fraction") {
                Some(raw) => {
                    let fraction = raw.as_f64()?;
                    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
                        return None;
                    }
                    (fraction * 10_000.0).round().clamp(0.0, 10_000.0) as u16
                }
                None if disabled => 10_000,
                None => return None,
            };
            let reset_time = optional_string(bucket, "reset_time")?;
            buckets.push(UsageBucket {
                window,
                remaining_basis_points,
                reset_time,
                disabled,
            });
        }
        groups.push(UsageGroup { name, buckets });
    }
    Some(groups)
}

fn parse_usage_text(cleaned: &str) -> Vec<UsageGroup> {
    let mut groups: Vec<UsageGroup> = Vec::new();
    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("---") || line.starts_with("===") {
            continue;
        }
        let columns: Vec<&str> = if line.contains('\t') {
            line.split('\t').map(str::trim).collect()
        } else {
            split_multi_space_columns(line)
        };
        if columns.len() < 3 {
            continue;
        }
        let (group_name, bucket_name, status_cell) = (columns[0], columns[1], columns[2]);
        if group_name.is_empty() || bucket_name.is_empty() || status_cell.is_empty() {
            continue;
        }
        let (disabled, remaining_basis_points) = if status_cell.eq_ignore_ascii_case("disabled") {
            (true, 10_000_u16)
        } else if let Some(percent) = status_cell.strip_suffix('%') {
            let Ok(percent) = percent.trim().parse::<f64>() else {
                continue;
            };
            if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
                continue;
            }
            (false, (percent * 100.0).round().clamp(0.0, 10_000.0) as u16)
        } else {
            continue;
        };
        let reset_time = columns
            .get(3)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let bucket = UsageBucket {
            window: infer_window_from_label(bucket_name),
            remaining_basis_points,
            reset_time,
            disabled,
        };
        if let Some(existing) = groups.iter_mut().find(|group| group.name == group_name) {
            existing.buckets.push(bucket);
        } else {
            groups.push(UsageGroup {
                name: group_name.to_string(),
                buckets: vec![bucket],
            });
        }
    }
    groups
}

fn rfc3339_if_valid(value: Option<String>) -> Option<String> {
    value.filter(|candidate| OffsetDateTime::parse(candidate, &Rfc3339).is_ok())
}

/// Convert bounded `agy usage --json` (or tabular `agy usage`) output into one
/// snapshot per enabled quota bucket.
///
/// `None` means the output was oversize, empty, malformed, reported a
/// non-success status, or contained no bucket at all: the caller must treat it
/// as "no signal". Disabled buckets describe a limit that does not apply and
/// are skipped rather than reported as `0%` used.
pub fn parse_antigravity_usage_snapshots(
    account_id: &str,
    account_incarnation: Option<&str>,
    bytes: &[u8],
    captured_at: &str,
) -> Option<Vec<QuotaSnapshot>> {
    if bytes.is_empty() || bytes.len() > MAX_USAGE_BYTES {
        return None;
    }
    let cleaned = collapse_cr_overwrites(&strip_ansi_sequences(std::str::from_utf8(bytes).ok()?));
    let trimmed = cleaned.trim();
    let groups = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_usage_json(trimmed)?
    } else {
        parse_usage_text(&cleaned)
    };
    if groups.iter().all(|group| group.buckets.is_empty()) {
        return None;
    }
    let mut snapshots = Vec::new();
    for group in groups {
        for bucket in group.buckets {
            if bucket.disabled {
                continue;
            }
            let remaining = f32::from(bucket.remaining_basis_points) / 10_000.0;
            snapshots.push(QuotaSnapshot {
                account_id: account_id.to_string(),
                model: Some(group.name.clone()),
                utilization: (1.0 - remaining).clamp(0.0, 1.0),
                window_label: Some(bucket.window),
                resets_at: rfc3339_if_valid(bucket.reset_time),
                captured_at: captured_at.to_string(),
                source: QuotaSource::Api,
                account_incarnation: account_incarnation.map(str::to_string),
            });
        }
    }
    Some(snapshots)
}

impl ProviderAdapter for AntigravityCliAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn descriptor(&self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "Antigravity CLI".to_string(),
            vendor: "Google".to_string(),
            auth_kinds: vec![AuthKind::OAuth],
            // Isolated-HOME selection and `agy usage` parsing are implemented;
            // no live vendor run has qualified them.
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
        if let Some(dir) = self.ambient_dir() {
            config_paths.push(dir.join(TOKEN_FILE));
            config_paths.push(dir.join(SESSION_FILE));
        }
        if let Ok(data_dir) = self.resolved_data_dir() {
            if let Ok(accounts) = self.stored_accounts() {
                for account in accounts {
                    let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
                    config_paths.push(token_path(&home));
                    config_paths.push(ambient_session_dir(&home).join(SESSION_FILE));
                }
            }
        }
        config_paths
    }

    fn detect(&self) -> InstallState {
        let has_session_dir = self.ambient_dir().is_some_and(|dir| dir.is_dir());
        // A hermetic adapter must not consult the real `PATH`.
        let has_binary = self.home.is_none() && binary_on_path("agy");
        if has_binary || has_session_dir {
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
                let binding_matches = stored.auth_kind == AuthKind::OAuth
                    && stored.material == StoredAccountMaterial::VendorHome;
                let complete = stored.state == StoredAccountState::Complete && binding_matches;
                Account {
                    id: stored.id,
                    provider_id: PROVIDER_ID.to_string(),
                    label: stored.label,
                    // The token store carries no display identity we read.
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
        if let Some(dir) = self.ambient_dir() {
            if ambient_token_present(&dir)
                && !accounts
                    .iter()
                    .any(|account| account.id == AMBIENT_ACCOUNT_ID)
            {
                accounts.push(Account {
                    id: AMBIENT_ACCOUNT_ID.to_string(),
                    provider_id: PROVIDER_ID.to_string(),
                    label: "On-disk Antigravity session (not manager-stored)".to_string(),
                    masked_identity: None,
                    auth_kind: AuthKind::OAuth,
                    // Presence of the token file says nothing about which
                    // account an independently started `agy` is using.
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
        validate_managed_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return Err(Error::UnknownAccount(account.id.clone()));
        }
        let home = self.managed_home(account)?;
        let _operation = HomeOperationGuard::acquire(&home)?;
        gate_managed_home(&home, true)?;
        // `HOME` is the isolation mechanism, and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`
        // keeps `agy` on the isolated file store instead of probing a desktop
        // keyring (e.g., macOS Keychain). `PATH`, `TMPDIR` and the rest of the
        // inherited environment are deliberately left untouched.
        Ok(LaunchSpec::new(self.program())
            .current_dir(self.resolved_working_directory()?)
            .set_plain_env("HOME", home.as_os_str())
            .set_plain_env(FORCE_FILE_TOKEN_STORAGE_ENV, "1"))
    }

    fn managed_account_plan(&self) -> Option<ManagedAccountPlan> {
        Some(ManagedAccountPlan {
            auth_kind: AuthKind::OAuth,
            material: StoredAccountMaterial::VendorHome,
        })
    }

    fn provision_stored_account(&self, account: &StoredAccountMetadata) -> Result<Option<Secret>> {
        validate_managed_metadata(account)?;
        if account.state != StoredAccountState::Pending || account.is_selected {
            return Err(config_write(
                "only an unselected pending Antigravity account can be provisioned",
            ));
        }
        let home = self.managed_home(account)?;
        let _operation = HomeOperationGuard::acquire(&home)?;
        ensure_private_managed_home(&self.resolved_data_dir()?, &home)?;
        match fs::symlink_metadata(token_path(&home)) {
            Ok(_) => {
                // Recovery seam: a crash after vendor login but before core's
                // complete write revalidates without a second login.
                gate_managed_home(&home, true)?;
                return Ok(None);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(config_write(format!(
                    "managed Antigravity token store cannot be inspected ({})",
                    error.kind()
                )))
            }
        }
        self.run_login(&home)?;
        gate_managed_home(&home, true)?;
        Ok(None)
    }

    fn validate_stored_account_delete(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_managed_metadata(account)?;
        let home = self.managed_home(account)?;
        match fs::symlink_metadata(&home) {
            Ok(_) => {
                let _operation = HomeOperationGuard::acquire(&home)?;
                gate_managed_home(&home, false)
            }
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    && account.state == StoredAccountState::Pending =>
            {
                Ok(())
            }
            Err(error) => Err(config_write(format!(
                "managed Antigravity home cannot be inspected ({})",
                error.kind()
            ))),
        }
    }

    fn cleanup_managed_account_dir(&self, account: &StoredAccountMetadata) -> Result<()> {
        validate_managed_metadata(account)?;
        let data_dir = self.resolved_data_dir()?;
        let home = managed_account_dir(&data_dir, PROVIDER_ID, &account.id);
        let _operation = HomeOperationGuard::acquire(&home)?;
        super::remove_managed_account_dir_safe(&data_dir, PROVIDER_ID, &account.id)
    }

    fn activate_account(&self, _account_id: &str) -> Result<()> {
        // Core owns environment selection; there is no in-file activation.
        Err(Error::NotImplemented("antigravity-cli::activate_account"))
    }

    /// Provider-wide quota is empty: the only account-attributed signal is
    /// [`Self::quota_for_account`] against an isolated managed home.
    fn quota(&self) -> Result<Vec<QuotaSnapshot>> {
        Ok(Vec::new())
    }

    fn quota_for_account(&self, account: &StoredAccountMetadata) -> Result<Vec<QuotaSnapshot>> {
        self.usage_snapshots(account, None)
    }

    fn quota_and_plan_for_account_with_deadline(
        &self,
        account: &StoredAccountMetadata,
        deadline: Option<Instant>,
    ) -> Result<(Vec<QuotaSnapshot>, Option<String>)> {
        Ok((self.usage_snapshots(account, deadline)?, None))
    }

    fn observe_models_for_account(
        &self,
        account: &StoredAccountMetadata,
    ) -> Result<CategoryObservation<ModelsObservation>> {
        validate_managed_metadata(account)?;
        if account.state != StoredAccountState::Complete {
            return Err(config_write(
                "model metadata requires a complete managed Antigravity account",
            ));
        }
        let home = self.managed_home(account)?;
        let Ok(_operation) = HomeOperationGuard::acquire(&home) else {
            return Ok(CategoryObservation::unknown());
        };
        if gate_managed_home(&home, true).is_err() {
            return Ok(CategoryObservation::unknown());
        }
        let timeout = self.usage_timeout.unwrap_or(MODELS_TIMEOUT);
        let Some(bytes) = run_models_command(&self.program(), &home, timeout) else {
            return Ok(CategoryObservation::unknown());
        };
        let Ok(fetched_at) = OffsetDateTime::now_utc().format(&Rfc3339) else {
            return Ok(CategoryObservation::unknown());
        };
        Ok(
            match parse_antigravity_models_observation(&bytes, &fetched_at) {
                Some(models) => CategoryObservation::observed(models),
                None => CategoryObservation::unknown(),
            },
        )
    }

    fn observe_auth_for_account(
        &self,
        account: &StoredAccountMetadata,
        _credential_store: Option<&dyn CredentialStore>,
    ) -> Result<CategoryObservation<AuthObservation>> {
        let home = match self.managed_home(account) {
            Ok(home) => home,
            Err(error) => {
                return Ok(CategoryObservation::failed(
                    super::observe::observation_error_from_core(&error),
                ))
            }
        };
        if let Err(error) = fs::symlink_metadata(token_path(&home)) {
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(CategoryObservation::unknown());
            }
        }
        match validate_token_file(&home) {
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

    const CAPTURED: &str = "2026-12-27T13:22:00Z";

    fn snapshots(bytes: &[u8]) -> Option<Vec<QuotaSnapshot>> {
        parse_antigravity_usage_snapshots("work", Some("inc-1"), bytes, CAPTURED)
    }

    #[test]
    fn json_groups_map_to_windowed_utilization() {
        let parsed = snapshots(
            br#"{"status":"SUCCESS","command":{"data":{"groups":[
              {"name":"Gemini Models","buckets":[
                {"id":"g-w","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.363,"reset_time":"2026-12-27T14:54:52Z"},
                {"id":"g-5","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":0.9095}]},
              {"name":"Claude and GPT models","buckets":[
                {"id":"t-w","window":"weekly","remaining_fraction":0},
                {"id":"t-5","window":"5h","disabled":true,"remaining_fraction":1}]}]}}}"#,
        )
        .expect("parsed");
        assert_eq!(parsed.len(), 3, "disabled bucket is skipped");
        assert_eq!(parsed[0].model.as_deref(), Some("Gemini Models"));
        assert_eq!(parsed[0].window_label.as_deref(), Some("weekly"));
        assert!((parsed[0].utilization - 0.637).abs() < 1e-4);
        assert_eq!(parsed[0].resets_at.as_deref(), Some("2026-12-27T14:54:52Z"));
        assert_eq!(parsed[1].resets_at, None);
        assert_eq!(parsed[2].utilization, 1.0);
        assert!(parsed.iter().all(|snapshot| {
            snapshot.source == QuotaSource::Api
                && snapshot.captured_at == CAPTURED
                && snapshot.account_incarnation.as_deref() == Some("inc-1")
        }));
    }

    #[test]
    fn text_fallback_and_ansi_are_parsed() {
        let text = "\x1b[1mGemini Models\x1b[0m\tWeekly Limit Remaining\t36%\t2026-12-27T14:54:52Z\nGemini Models\tFive Hour Limit Remaining\tdisabled\t\n";
        let parsed = snapshots(text.as_bytes()).expect("text");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].window_label.as_deref(), Some("weekly"));
        assert!((parsed[0].utilization - 0.64).abs() < 1e-4);
    }

    #[test]
    fn malformed_empty_oversize_and_failed_status_fail_closed() {
        assert!(snapshots(b"").is_none());
        assert!(snapshots(b"{not json").is_none());
        assert!(snapshots(br#"{"status":"FAILED","groups":[]}"#).is_none());
        assert!(snapshots(
            br#"{"groups":[{"name":"G","buckets":[{"id":"a","remaining_fraction":1.5}]}]}"#
        )
        .is_none());
        assert!(snapshots(br#"{"groups":[{"name":"G","buckets":[{"id":"a"}]}]}"#).is_none());
        assert!(snapshots(&vec![b' '; MAX_USAGE_BYTES + 1]).is_none());
        assert!(snapshots(b"no table here").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn prepare_pending_oauth_home_rejects_symlinked_ancestors_and_intermediates_on_recovery() {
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

        fn write_private_token(path: &Path) {
            fs::write(path, b"FAKE-antigravity-token\n").expect("write token");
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
            set_private_dir(&outside.join(".gemini/antigravity-cli"));
            write_private_token(&token_path(&outside));
            symlink(&outside, provider_dir.join("work")).expect("symlink home");

            let adapter =
                AntigravityCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            assert!(adapter.prepare_pending_oauth_home(&account).is_err());
        }

        // 2. Symlinked home/.gemini intermediate directory on recovery must be rejected.
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let home = managed_account_dir(&data, PROVIDER_ID, "work");
            let outside_gemini = dir.path().join("outside-gemini");
            set_private_dir(&data);
            set_private_dir(&data.join("accounts"));
            set_private_dir(&data.join("accounts").join(PROVIDER_ID));
            set_private_dir(&home);
            set_private_dir(&outside_gemini.join("antigravity-cli"));
            write_private_token(&outside_gemini.join("antigravity-cli").join(TOKEN_FILE));
            symlink(&outside_gemini, home.join(".gemini")).expect("symlink .gemini");

            let adapter =
                AntigravityCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            assert!(adapter.prepare_pending_oauth_home(&account).is_err());
        }

        // 3. Symlinked home/.gemini/antigravity-cli intermediate directory on recovery must be rejected.
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let home = managed_account_dir(&data, PROVIDER_ID, "work");
            let outside_session = dir.path().join("outside-session");
            set_private_dir(&data);
            set_private_dir(&data.join("accounts"));
            set_private_dir(&data.join("accounts").join(PROVIDER_ID));
            set_private_dir(&home);
            set_private_dir(&home.join(".gemini"));
            set_private_dir(&outside_session);
            write_private_token(&outside_session.join(TOKEN_FILE));
            symlink(&outside_session, home.join(".gemini/antigravity-cli"))
                .expect("symlink antigravity-cli");

            let adapter =
                AntigravityCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            assert!(adapter.prepare_pending_oauth_home(&account).is_err());
        }

        // 4. Symlinked token file on recovery must be rejected.
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let home = managed_account_dir(&data, PROVIDER_ID, "work");
            let outside_token = dir.path().join("outside-token");
            set_private_dir(&data);
            set_private_dir(&data.join("accounts"));
            set_private_dir(&data.join("accounts").join(PROVIDER_ID));
            set_private_dir(&home);
            set_private_dir(&home.join(".gemini"));
            set_private_dir(&home.join(".gemini/antigravity-cli"));
            write_private_token(&outside_token);
            symlink(&outside_token, token_path(&home)).expect("symlink token");

            let adapter =
                AntigravityCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            assert!(adapter.prepare_pending_oauth_home(&account).is_err());
        }

        // 5. Real private directories and regular token file still require
        // interactive OAuth so re-adding a forgotten account never silently skips `agy login`.
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path().join("data");
            let home = managed_account_dir(&data, PROVIDER_ID, "work");
            set_private_dir(&data);
            set_private_dir(&data.join("accounts"));
            set_private_dir(&data.join("accounts").join(PROVIDER_ID));
            set_private_dir(&home);
            set_private_dir(&home.join(".gemini"));
            set_private_dir(&home.join(".gemini/antigravity-cli"));
            write_private_token(&token_path(&home));

            let adapter =
                AntigravityCliAdapter::with_home(dir.path().join("user")).with_data_dir(&data);
            let prepared = adapter
                .prepare_pending_oauth_home(&account)
                .expect("valid interactive OAuth plan");
            assert_eq!(prepared.plan, PendingOAuthHomePlan::NeedsInteractiveOAuth);

            // finish_pending_oauth_login ensures the private -session companion exists.
            assert!(!session_path(&home).exists());
            adapter
                .finish_pending_oauth_login(&home)
                .expect("finish login");
            let session_meta = fs::symlink_metadata(session_path(&home)).expect("session marker");
            assert!(session_meta.is_file());
            assert!(!session_meta.file_type().is_symlink());
            assert_eq!(session_meta.permissions().mode() & 0o777, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_login_and_run_agy_command_force_file_token_storage() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let user_home = dir.path().join("user");
        let data = dir.path().join("data");
        let workspace = dir.path().join("workspace");
        let managed_home = dir.path().join("managed");
        for path in [&user_home, &workspace, &managed_home] {
            fs::create_dir_all(path).expect("mkdir");
        }
        let log_path = dir.path().join("env.log");
        let script_path = dir.path().join("fake-agy");
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s|%s|%s|%s' \"$HOME\" \"$AGY_CLI_FORCE_FILE_TOKEN_STORAGE\" \"${{XDG_CONFIG_HOME:-unset}}\" \"${{XDG_DATA_HOME:-unset}}\" \"${{XDG_STATE_HOME:-unset}}\" \"$*\" > '{}'\nprintf '{{\"status\":\"SUCCESS\",\"groups\":[]}}\\n'\n",
                log_path.display()
            ),
        )
        .expect("write script");
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).expect("chmod");

        let adapter = AntigravityCliAdapter::with_home(&user_home)
            .with_data_dir(&data)
            .with_working_directory(&workspace)
            .with_program(&script_path);
        adapter.run_login(&managed_home).expect("run_login");
        assert_eq!(
            fs::read_to_string(&log_path).expect("login log"),
            format!("{}|1|unset|unset|unset|login", managed_home.display())
        );

        let output = run_agy_command(
            &script_path,
            &managed_home,
            &["usage", "--json"],
            MAX_USAGE_BYTES,
            Duration::from_secs(2),
        )
        .expect("run_agy_command");
        assert!(!output.is_empty());
        assert_eq!(
            fs::read_to_string(&log_path).expect("usage log"),
            format!(
                "{}|1|unset|unset|unset|usage --json",
                managed_home.display()
            )
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_pending_oauth_login_handoff_forces_file_token_storage() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        let managed_home = dir.path().join("managed");
        fs::create_dir_all(&managed_home).expect("mkdir");
        let log_path = dir.path().join("handoff-env.log");
        let script_path = dir.path().join("fake-agy-handoff");
        let auth_url = format!(
            "https://accounts.google.com/o/oauth2/auth?access_type=offline&client_id=fixture&code_challenge={}&code_challenge_method=S256&prompt=consent&redirect_uri=http%3A%2F%2Flocalhost%3A53827%2Fauth%2Fcallback&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fflexible-api&state=fixture-state",
            "D".repeat(43)
        );
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s|%s|%s|%s' \"$HOME\" \"$AGY_CLI_FORCE_FILE_TOKEN_STORAGE\" \"${{XDG_CONFIG_HOME:-unset}}\" \"${{XDG_DATA_HOME:-unset}}\" \"${{XDG_STATE_HOME:-unset}}\" \"$*\" > '{}'\nprintf '%s\\n' '{}'\n",
                log_path.display(),
                auth_url
            ),
        )
        .expect("write script");
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).expect("chmod");

        let adapter = AntigravityCliAdapter::default()
            .with_data_dir(&data)
            .with_program(&script_path);
        let (published_tx, mut published_rx) = tokio::sync::mpsc::unbounded_channel();
        let handoff = crate::login::LoginUrlHandoff::new(move |authorization| {
            published_tx
                .send(authorization.map(|value| value.public.authorization_url))
                .is_ok()
        });
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let result = adapter
            .run_pending_oauth_login(
                &managed_home,
                PendingOAuthHomePlan::NeedsInteractiveOAuth,
                cancel_rx,
                Some(handoff),
            )
            .await;
        assert!(result.is_ok(), "expected handoff login to succeed");

        assert_eq!(published_rx.recv().await, Some(Some(auth_url)));
        assert_eq!(
            fs::read_to_string(&log_path).expect("handoff env log"),
            format!("{}|1|unset|unset|unset|login", managed_home.display())
        );
    }
}
