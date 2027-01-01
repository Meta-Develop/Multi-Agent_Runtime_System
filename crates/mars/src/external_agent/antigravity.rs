//! Parent-held Antigravity CLI launch staging and OAuth session custody.
//!
//! Each attempt receives a private `HOME` and `TMPDIR` below the output staging
//! root. Only the bounded OAuth session files of the operator's
//! `~/.gemini/antigravity-cli/` are copied into that private home; no other
//! operator state is exposed to the child. Token bytes never enter argv,
//! reports, or error messages.
use super::*;

/// Required file-backed OAuth token store.
const TOKEN_FILE: &str = "antigravity-oauth-token-unified";
/// CLI state required alongside the token store when the operator has one.
const STATE_FILE: &str = "jetski_state.pbtxt";
/// Optional OAuth session companion of the token store.
const SESSION_FILE: &str = "antigravity-oauth-token-unified-session";
/// Optional installation identifier.
const INSTALLATION_ID_FILE: &str = "installation_id";
const SESSION_FILE_LIMIT_BYTES: usize = 64 * 1024;
const INSTALLATION_ID_LIMIT_BYTES: usize = 1024;
/// Shortest value treated as a secret worth redacting.
const MIN_TOKEN_BYTES: usize = 20;
/// Bounds that leave room in [`CredentialRedactor`] for the other runtime
/// patterns and for the escaped wire forms of each token.
const MAX_REDACTION_TOKENS: usize = 16;
const MAX_REDACTION_TOKEN_BYTES: usize = 32 * 1024;
const MAX_WHOLE_FILE_TOKEN_BYTES: usize = 8 * 1024;

/// Validated bounded OAuth session read from the operator's Antigravity home.
pub(super) struct AntigravityOAuthSession {
    files: Vec<(&'static str, Vec<u8>)>,
    redaction_tokens: Vec<String>,
}

impl std::fmt::Debug for AntigravityOAuthSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AntigravityOAuthSession")
            .field("files", &self.files.len())
            .finish_non_exhaustive()
    }
}

/// Host relay environment pins injected into the Antigravity child process.
#[cfg(any(target_os = "linux", all(test, unix)))]
struct HostRelayEnvironment {
    cloud_code_url: String,
    user_info_override_url: String,
}

/// Held private directories for one Antigravity attempt.
pub(super) struct AntigravityStaging {
    home: SecureOutputRoot,
    tmp: SecureOutputRoot,
    oauth_staged: bool,
    redaction_tokens: Vec<String>,
    #[cfg(any(target_os = "linux", all(test, unix)))]
    host_relay: Option<HostRelayEnvironment>,
}

impl AntigravityStaging {
    /// Token values to register with [`CredentialRedactor`] before launch.
    pub(super) fn redaction_tokens(&self) -> &[String] {
        &self.redaction_tokens
    }

    /// Removes the private home and tmp only after target quiescence.
    pub(super) fn cleanup(self) -> Result<()> {
        for directory in [self.tmp, self.home] {
            directory
                .verify_path_identity()
                .context("staged Antigravity directory identity changed before removal")?;
            #[cfg(unix)]
            restore_owner_access(directory.path())?;
            fs::remove_dir_all(directory.path()).with_context(|| {
                format!(
                    "failed to remove staged Antigravity directory {}",
                    directory.path().display()
                )
            })?;
        }
        Ok(())
    }
}

/// Restores `u+rwx` on owned real directories so read-only entries left by the
/// child cannot block removal. Symlinks are never followed.
#[cfg(unix)]
fn restore_owner_access(directory: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = fs::symlink_metadata(directory)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
        return Ok(());
    }
    let mode = metadata.permissions().mode();
    if mode & 0o700 != 0o700 {
        fs::set_permissions(directory, fs::Permissions::from_mode(mode | 0o700))?;
    }
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            restore_owner_access(&entry.path())?;
        }
    }
    Ok(())
}

/// No-follow bounded read of an owner-owned regular session file. Returns
/// `Ok(None)` only when the leaf does not exist. Errors never include bytes.
#[cfg(unix)]
fn read_session_file(
    path: &Path,
    forbidden_mode: u32,
    limit: usize,
    name: &str,
) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("Antigravity {name} is unavailable"));
        }
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("Antigravity {name} is not a regular file");
    }
    // SAFETY: geteuid has no preconditions and cannot fail.
    if metadata.uid() != unsafe { libc::geteuid() } {
        bail!("Antigravity {name} must be owned by the current user");
    }
    if metadata.permissions().mode() & forbidden_mode != 0 {
        bail!("Antigravity {name} permissions are too broad");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        bail!("Antigravity {name} exceeds the bounded read limit");
    }
    Ok(Some(bytes))
}

/// Reads and validates the OAuth session below `dir`. Returns `Ok(None)` when
/// the token store does not exist.
#[cfg(unix)]
pub(super) fn load_oauth_session_from_dir(dir: &Path) -> Result<Option<AntigravityOAuthSession>> {
    let Some(token) = read_session_file(
        &dir.join(TOKEN_FILE),
        0o077,
        SESSION_FILE_LIMIT_BYTES,
        TOKEN_FILE,
    )?
    else {
        return Ok(None);
    };
    if token.is_empty() {
        bail!("Antigravity {TOKEN_FILE} is empty");
    }
    let mut redaction_tokens = Vec::new();
    collect_redaction_tokens(&token, &mut redaction_tokens);
    if redaction_tokens.is_empty() {
        bail!("Antigravity {TOKEN_FILE} exposes no bounded redaction pattern");
    }
    let mut files = vec![(TOKEN_FILE, token)];
    for (name, forbidden_mode, limit) in [
        (STATE_FILE, 0o077, SESSION_FILE_LIMIT_BYTES),
        (SESSION_FILE, 0o022, SESSION_FILE_LIMIT_BYTES),
        (INSTALLATION_ID_FILE, 0o022, INSTALLATION_ID_LIMIT_BYTES),
    ] {
        if let Some(bytes) = read_session_file(&dir.join(name), forbidden_mode, limit, name)? {
            if name == SESSION_FILE {
                collect_redaction_tokens(&bytes, &mut redaction_tokens);
            }
            files.push((name, bytes));
        }
    }
    Ok(Some(AntigravityOAuthSession {
        files,
        redaction_tokens,
    }))
}

#[cfg(not(unix))]
pub(super) fn load_oauth_session_from_dir(_dir: &Path) -> Result<Option<AntigravityOAuthSession>> {
    bail!("Antigravity OAuth session staging requires a Unix host")
}

/// Appends bounded secret candidates in priority order: JSON values under
/// token/secret keys, the whole small text value, then other JSON strings and
/// token-shaped runs from longest to shortest.
fn collect_redaction_tokens(bytes: &[u8], tokens: &mut Vec<String>) {
    fn json_strings(
        value: &serde_json::Value,
        secret_key: bool,
        keyed: &mut Vec<String>,
        other: &mut Vec<String>,
    ) {
        match value {
            serde_json::Value::String(text) if secret_key => keyed.push(text.clone()),
            serde_json::Value::String(text) => other.push(text.clone()),
            serde_json::Value::Array(values) => {
                for value in values {
                    json_strings(value, secret_key, keyed, other);
                }
            }
            serde_json::Value::Object(object) => {
                for (key, value) in object {
                    let key = key.to_ascii_lowercase();
                    let secret = secret_key || key.contains("token") || key.contains("secret");
                    json_strings(value, secret, keyed, other);
                }
            }
            _ => {}
        }
    }

    let mut candidates = Vec::new();
    let mut other = Vec::new();
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) {
        json_strings(&value, false, &mut candidates, &mut other);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let text = text.trim();
        if text.len() <= MAX_WHOLE_FILE_TOKEN_BYTES {
            candidates.push(text.to_string());
        }
    }
    other.extend(
        bytes
            .split(|byte| !(byte.is_ascii_alphanumeric() || b"._~+/=-".contains(byte)))
            .map(|run| String::from_utf8_lossy(run).into_owned()),
    );
    other.sort_by_key(|value| std::cmp::Reverse(value.len()));
    candidates.append(&mut other);

    let mut total: usize = tokens.iter().map(String::len).sum();
    for candidate in candidates {
        if tokens.len() >= MAX_REDACTION_TOKENS {
            break;
        }
        if candidate.len() < MIN_TOKEN_BYTES
            || total + candidate.len() > MAX_REDACTION_TOKEN_BYTES
            || tokens.contains(&candidate)
        {
            continue;
        }
        total += candidate.len();
        tokens.push(candidate);
    }
}

#[cfg(unix)]
fn write_private(directory: &SecureOutputRoot, name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    directory.verify_path_identity()?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(directory.path().join(name))
        .with_context(|| format!("failed to stage private Antigravity {name}"))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("failed to persist private Antigravity {name}"))
}

#[cfg(not(unix))]
fn write_private(_directory: &SecureOutputRoot, _name: &str, _bytes: &[u8]) -> Result<()> {
    bail!("Antigravity OAuth session staging requires a Unix host")
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn build_host_relay_session(relay_token: &str) -> Result<AntigravityOAuthSession> {
    if relay_token.len() < MIN_TOKEN_BYTES
        || relay_token.len() > MAX_REDACTION_TOKEN_BYTES
        || relay_token.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("Lima host Antigravity relay token is outside safe bounds");
    }
    let token_bytes = serde_json::to_vec(&serde_json::json!({
        "unified": true,
        "auth_method": "consumer",
        "id_token_email": "relay@local.invalid",
        "token": {
            "access_token": relay_token,
            "token_type": "Bearer",
            "refresh_token": "mars-host-relay",
            "expiry": "2099-01-01T00:00:00Z",
        },
    }))
    .context("encode synthetic host-relayed Antigravity token file")?;
    Ok(AntigravityOAuthSession {
        files: vec![(TOKEN_FILE, token_bytes), (SESSION_FILE, Vec::new())],
        redaction_tokens: vec![relay_token.to_string()],
    })
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn stage_host_relay(
    staging_root: &mut SecureOutputRoot,
    relay_address: std::net::SocketAddr,
    relay_token: &str,
) -> Result<AntigravityStaging> {
    let session = build_host_relay_session(relay_token)?;
    let mut staging = stage_session(staging_root, Some(session))?;
    staging.host_relay = Some(HostRelayEnvironment {
        cloud_code_url: format!("http://{relay_address}"),
        user_info_override_url: format!("http://{relay_address}/userinfo"),
    });
    Ok(staging)
}

/// Checks whether a live host-relayed Antigravity capability is ready on Linux.
#[cfg(target_os = "linux")]
pub(crate) fn has_usable_credential() -> bool {
    if let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::ANTIGRAVITY_CLI_PROVIDER_ID)
    {
        return relay.verify_ready().is_ok();
    }
    false
}

/// Stages the private home and tmp, plus the operator's OAuth session when one
/// exists. On Linux with an active Lima host relay for `antigravity-cli`,
/// verifies relay readiness fail-closed and stages a synthetic non-secret token
/// store pointing at the host relay. A missing session is refused later by
/// [`apply_environment`].
pub(super) fn stage(staging_root: &mut SecureOutputRoot) -> Result<AntigravityStaging> {
    #[cfg(target_os = "linux")]
    if let Some(relay) =
        crate::macos_vm_cam::active_relay_for(crate::account_authority::ANTIGRAVITY_CLI_PROVIDER_ID)
    {
        relay.verify_ready()?;
        let token = std::str::from_utf8(relay.token.expose())
            .context("Lima host Antigravity relay token is not valid UTF-8")?;
        return stage_host_relay(staging_root, relay.address, token);
    }
    // A managed account assignment never falls back to the ambient operator
    // session. Unit tests never read the real operator home.
    let assigned = assigned_account_home();
    #[cfg(test)]
    let source = resolve_session_source_dir(assigned.as_deref(), None, None);
    #[cfg(not(test))]
    let source = {
        let mars_home = std::env::var_os("MARS_ANTIGRAVITY_HOME").map(PathBuf::from);
        let ambient_home = std::env::var_os("HOME").map(PathBuf::from);
        resolve_session_source_dir(
            assigned.as_deref(),
            mars_home.as_deref(),
            ambient_home.as_deref(),
        )
    };
    stage_from_dir(staging_root, source.as_deref())
}

fn session_dir_in_home(home: &Path) -> PathBuf {
    home.join(".gemini").join("antigravity-cli")
}

/// Resolves the directory containing Antigravity OAuth session files in strict
/// priority order: explicit/assigned managed `HOME`, then `MARS_ANTIGRAVITY_HOME`
/// (supporting either a managed `HOME` or a direct session directory), then the
/// ambient `$HOME`. An explicit relative override fails closed without falling
/// back to `$HOME`.
fn resolve_session_source_dir(
    explicit_home: Option<&Path>,
    mars_antigravity_home: Option<&Path>,
    ambient_home: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(home) = explicit_home {
        return home.is_absolute().then(|| session_dir_in_home(home));
    }
    if let Some(override_home) = mars_antigravity_home.filter(|path| !path.as_os_str().is_empty()) {
        if !override_home.is_absolute() {
            return None;
        }
        if fs::symlink_metadata(override_home.join(TOKEN_FILE)).is_ok() {
            return Some(override_home.to_path_buf());
        }
        return Some(session_dir_in_home(override_home));
    }
    ambient_home
        .filter(|home| home.is_absolute())
        .map(session_dir_in_home)
}

thread_local! {
    /// Managed account `HOME` assigned to the launches staged on this thread.
    static ASSIGNED_ACCOUNT_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Restores the previously assigned managed account home when dropped.
#[must_use = "the assignment ends when the guard is dropped"]
pub(crate) struct AssignedAntigravityAccountHome {
    previous: Option<PathBuf>,
}

impl Drop for AssignedAntigravityAccountHome {
    fn drop(&mut self) {
        let previous = self.previous.take();
        ASSIGNED_ACCOUNT_HOME.with(|slot| *slot.borrow_mut() = previous);
    }
}

/// Stage the OAuth session from a managed multi-account Antigravity `HOME`
/// instead of the ambient `$HOME` while the returned guard is alive.
///
/// The override is scoped to the calling thread, so concurrent assignments
/// bound to different accounts never observe each other's home.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    allow(dead_code)
)]
pub(crate) fn assign_managed_account_home(home: &Path) -> Result<AssignedAntigravityAccountHome> {
    if !home.is_absolute() {
        bail!("managed Antigravity account home must be an absolute path");
    }
    let previous = ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow_mut().replace(home.to_path_buf()));
    Ok(AssignedAntigravityAccountHome { previous })
}

fn assigned_account_home() -> Option<PathBuf> {
    ASSIGNED_ACCOUNT_HOME.with(|slot| slot.borrow().clone())
}

fn stage_from_dir(
    staging_root: &mut SecureOutputRoot,
    source: Option<&Path>,
) -> Result<AntigravityStaging> {
    let session = match source {
        Some(source) => load_oauth_session_from_dir(source)?,
        None => None,
    };
    stage_session(staging_root, session)
}

fn stage_session(
    staging_root: &mut SecureOutputRoot,
    session: Option<AntigravityOAuthSession>,
) -> Result<AntigravityStaging> {
    staging_root.verify_path_identity()?;
    let tmp = staging_root
        .create_child(OsStr::new("antigravity-tmp"))
        .context("failed to stage the private Antigravity tmp")?;
    let home = staging_root
        .create_child(OsStr::new("antigravity-home"))
        .context("failed to stage the private Antigravity home")?;
    let mut staging = AntigravityStaging {
        home,
        tmp,
        oauth_staged: false,
        redaction_tokens: Vec::new(),
        #[cfg(any(target_os = "linux", all(test, unix)))]
        host_relay: None,
    };
    let populated = (|| -> Result<()> {
        let cli = staging
            .home
            .create_child(OsStr::new(".gemini"))?
            .create_child(OsStr::new("antigravity-cli"))?;
        if let Some(session) = session {
            for (name, bytes) in &session.files {
                write_private(&cli, name, bytes)?;
            }
            staging.oauth_staged = true;
            staging.redaction_tokens = session.redaction_tokens;
        }
        Ok(())
    })();
    if let Err(error) = populated {
        if let Err(cleanup) = staging.cleanup() {
            return Err(error.context(format!(
                "Antigravity staging rollback also failed: {cleanup:#}"
            )));
        }
        return Err(error);
    }
    Ok(staging)
}

#[cfg(any(all(target_os = "linux", not(test)), all(test, unix)))]
static CATALOG_STAGING_SEQUENCE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

/// Ephemeral parent-owned private staging directory for screened Antigravity
/// catalog and usage probes (`agy models`, `agy usage --json`).
///
/// Created with mode `0700` below the owner-private runtime root
/// (`/run/user/<uid>`, outside `/tmp` and `/var/tmp` so `PrivateTmp=yes` does
/// not hide it). Systemd's `ProtectHome=tmpfs` covers `/home`, `/root`, and
/// `/run/user`, and staging under `/run/user/<uid>` remains visible because
/// `TrustedFixedNetworkProfile::read_write` explicitly bind-mounts the staging
/// root over `/run/user`'s tmpfs via `BindPaths=` + `ReadWritePaths=`
/// (matching `runtime_dir` and `ExternalOutputStaging`). Cleaned up
/// unconditionally on [`Drop`].
#[cfg(any(all(target_os = "linux", not(test)), all(test, unix)))]
pub(crate) struct AntigravityCatalogStaging {
    root_path: PathBuf,
    root: Option<SecureOutputRoot>,
    staging: Option<AntigravityStaging>,
}

#[cfg(any(all(target_os = "linux", not(test)), all(test, unix)))]
impl AntigravityCatalogStaging {
    /// Stages an ephemeral private Antigravity home and tmp below the Linux
    /// owner-private runtime root (`/run/user/<uid>`).
    #[cfg(all(target_os = "linux", not(test)))]
    pub(crate) fn stage_in_runtime_root(explicit_home: Option<&Path>) -> Result<Self> {
        let runtime_root = crate::process_runner::trusted_linux_runtime_root()
            .context("owner-private runtime root is unavailable for Antigravity catalog staging")?;
        if let Some(relay) = crate::macos_vm_cam::active_relay_for(
            crate::account_authority::ANTIGRAVITY_CLI_PROVIDER_ID,
        ) {
            relay.verify_ready()?;
            let token = std::str::from_utf8(relay.token.expose())
                .context("Lima host Antigravity relay token is not valid UTF-8")?;
            return Self::stage_under_host_relay(&runtime_root, relay.address, token);
        }
        let assigned = explicit_home
            .map(Path::to_path_buf)
            .or_else(assigned_account_home);
        let mars_home = std::env::var_os("MARS_ANTIGRAVITY_HOME").map(PathBuf::from);
        let ambient_home = std::env::var_os("HOME").map(PathBuf::from);
        Self::stage_under(
            &runtime_root,
            assigned.as_deref(),
            mars_home.as_deref(),
            ambient_home.as_deref(),
        )
    }

    #[cfg(any(all(target_os = "linux", not(test)), all(test, unix)))]
    fn stage_under_host_relay(
        runtime_root: &Path,
        relay_address: std::net::SocketAddr,
        relay_token: &str,
    ) -> Result<Self> {
        let session = build_host_relay_session(relay_token)?;
        let mut created = Self::stage_under_session(runtime_root, session)?;
        if let Some(staging) = created.staging.as_mut() {
            staging.host_relay = Some(HostRelayEnvironment {
                cloud_code_url: format!("http://{relay_address}"),
                user_info_override_url: format!("http://{relay_address}/userinfo"),
            });
        }
        Ok(created)
    }

    fn stage_under(
        runtime_root: &Path,
        explicit_home: Option<&Path>,
        mars_antigravity_home: Option<&Path>,
        ambient_home: Option<&Path>,
    ) -> Result<Self> {
        let source = resolve_session_source_dir(explicit_home, mars_antigravity_home, ambient_home);
        let Some(session) = source
            .as_deref()
            .map(load_oauth_session_from_dir)
            .transpose()?
            .flatten()
        else {
            bail!(
                "an authenticated Antigravity OAuth session (~/.gemini/antigravity-cli/{TOKEN_FILE}) is required for the Antigravity catalog probe"
            );
        };
        Self::stage_under_session(runtime_root, session)
    }

    fn stage_under_session(runtime_root: &Path, session: AntigravityOAuthSession) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;

        let mut root_path = None;
        for _ in 0..16 {
            let sequence =
                CATALOG_STAGING_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let candidate = runtime_root.join(format!(
                ".mars-antigravity-catalog-{}-{sequence}",
                std::process::id()
            ));
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => {
                    root_path = Some(candidate);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "failed to create private Antigravity catalog staging {}",
                            candidate.display()
                        )
                    });
                }
            }
        }
        let root_path = root_path
            .context("private Antigravity catalog staging name collision limit was exhausted")?;
        let mut root = match SecureOutputRoot::open_private(&root_path) {
            Ok(root) => root,
            Err(error) => {
                let _ = fs::remove_dir(&root_path);
                return Err(error);
            }
        };
        let staging = match stage_session(&mut root, Some(session)) {
            Ok(staging) => staging,
            Err(error) => {
                let _ = remove_catalog_root(&root);
                return Err(error);
            }
        };
        Ok(Self {
            root_path,
            root: Some(root),
            staging: Some(staging),
        })
    }

    /// Ephemeral root directory bound read-write for the probe process.
    pub(crate) fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Points `HOME`, `TMPDIR`, and `SSH_CONNECTION=1` at the staged private
    /// directories.
    pub(crate) fn apply_environment(
        &self,
        environment: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        let staging = self
            .staging
            .as_ref()
            .context("Antigravity catalog staging is already torn down")?;
        apply_environment(staging, environment)
    }
}

#[cfg(any(all(target_os = "linux", not(test)), all(test, unix)))]
fn remove_catalog_root(root: &SecureOutputRoot) -> Result<()> {
    root.verify_path_identity()
        .context("staged Antigravity catalog root identity changed before removal")?;
    restore_owner_access(root.path())?;
    fs::remove_dir_all(root.path()).with_context(|| {
        format!(
            "failed to remove staged Antigravity catalog root {}",
            root.path().display()
        )
    })
}

#[cfg(any(all(target_os = "linux", not(test)), all(test, unix)))]
impl Drop for AntigravityCatalogStaging {
    fn drop(&mut self) {
        if let Some(staging) = self.staging.take() {
            let _ = staging.cleanup();
        }
        if let Some(root) = self.root.take() {
            let _ = remove_catalog_root(&root);
        }
    }
}

/// Points the sanitized child at the private home. Fails closed without a
/// staged OAuth session.
pub(super) fn apply_environment(
    staging: &AntigravityStaging,
    environment: &mut BTreeMap<String, String>,
) -> Result<()> {
    if !staging.oauth_staged {
        bail!(
            "an authenticated Antigravity OAuth session (~/.gemini/antigravity-cli/{TOKEN_FILE}) is required for the Antigravity launch"
        );
    }
    let home = staging
        .home
        .path()
        .to_str()
        .context("private Antigravity home is not valid UTF-8")?;
    let tmp = staging
        .tmp
        .path()
        .to_str()
        .context("private Antigravity tmp is not valid UTF-8")?;
    environment.insert("HOME".to_string(), home.to_string());
    environment.insert("TMPDIR".to_string(), tmp.to_string());
    // Force `agy` onto the isolated file-backed OAuth store instead of probing
    // the desktop keyring (e.g., macOS Keychain under a private `HOME` that has
    // no `Library/Keychains/login.keychain-db`). Keep `SSH_CONNECTION=1` for
    // headless compatibility; no SSH connection or agent is involved.
    environment.insert(
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(),
        "1".to_string(),
    );
    environment.insert("SSH_CONNECTION".to_string(), "1".to_string());
    #[cfg(any(target_os = "linux", all(test, unix)))]
    if let Some(host_relay) = &staging.host_relay {
        #[cfg(target_os = "linux")]
        if let Some(relay) = crate::macos_vm_cam::active_relay_for(
            crate::account_authority::ANTIGRAVITY_CLI_PROVIDER_ID,
        ) {
            relay.verify_ready()?;
        }
        environment.insert(
            "CLOUD_CODE_URL".to_string(),
            host_relay.cloud_code_url.clone(),
        );
        environment.insert(
            "USER_INFO_OVERRIDE_URL".to_string(),
            host_relay.user_info_override_url.clone(),
        );
    }
    Ok(())
}

/// Seals the private runtime home so the shared runner does not overwrite the
/// projected HOME and TMPDIR.
pub(super) fn seal_private_runtime_home(
    spec: &mut crate::process_runner::ProcessSpec,
) -> Result<()> {
    let EnvironmentMode::ClearAndSet(environment) = &spec.environment else {
        bail!("private Antigravity directories require a sanitized environment");
    };
    for key in [
        "HOME",
        "TMPDIR",
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
        "SSH_CONNECTION",
    ] {
        if !environment.contains_key(key) {
            bail!("private Antigravity environment is missing {key}");
        }
    }
    spec.private_runtime_home = false;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const ACCESS: &str = "synthetic-access-token-0123456789";
    const REFRESH: &str = "synthetic-refresh-token-0123456789";

    fn private_dir() -> Result<tempfile::TempDir> {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        Ok(directory)
    }

    fn write_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
        fs::write(path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    fn token_document() -> String {
        format!(r#"{{"access_token":"{ACCESS}","refresh_token":"{REFRESH}"}}"#)
    }

    fn open_root(directory: &tempfile::TempDir) -> Result<SecureOutputRoot> {
        SecureOutputRoot::open_private(&fs::canonicalize(directory.path())?)
    }

    fn process_spec(environment: BTreeMap<String, String>) -> crate::process_runner::ProcessSpec {
        let mut spec = crate::process_runner::ProcessSpec::direct(
            "antigravity-test",
            "/bin/true",
            Vec::<OsString>::new(),
            "/",
            1024,
        );
        spec.environment = EnvironmentMode::ClearAndSet(environment);
        spec.private_runtime_home = true;
        spec
    }

    #[test]
    fn antigravity_stages_session_and_cleans_up() -> Result<()> {
        let source = private_dir()?;
        let document = token_document();
        write_mode(&source.path().join(TOKEN_FILE), document.as_bytes(), 0o600)?;
        write_mode(&source.path().join(STATE_FILE), b"state: 1\n", 0o600)?;
        write_mode(&source.path().join(SESSION_FILE), b"session", 0o644)?;
        write_mode(&source.path().join(INSTALLATION_ID_FILE), b"id", 0o644)?;
        write_mode(&source.path().join("history.jsonl"), b"private", 0o600)?;

        let staged = private_dir()?;
        let mut root = open_root(&staged)?;
        let staging = stage_from_dir(&mut root, Some(source.path()))?;

        let mut environment = BTreeMap::new();
        apply_environment(&staging, &mut environment)?;
        let home = root.path().join("antigravity-home");
        let tmp = root.path().join("antigravity-tmp");
        assert_eq!(environment.get("HOME").map(Path::new), Some(home.as_path()));
        assert_eq!(
            environment.get("TMPDIR").map(Path::new),
            Some(tmp.as_path())
        );
        assert_eq!(
            environment.get("SSH_CONNECTION").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            environment
                .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
                .map(String::as_str),
            Some("1")
        );

        let cli = home.join(".gemini/antigravity-cli");
        assert_eq!(fs::read_dir(&cli)?.count(), 4);
        assert_eq!(fs::read(cli.join(TOKEN_FILE))?, document.as_bytes());
        for name in [TOKEN_FILE, STATE_FILE, SESSION_FILE, INSTALLATION_ID_FILE] {
            let mode = fs::metadata(cli.join(name))?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }
        for token in [ACCESS, REFRESH, document.as_str()] {
            assert!(staging
                .redaction_tokens()
                .iter()
                .any(|value| value == token));
        }
        let redactor =
            CredentialRedactor::default().with_vibe_oidc_tokens(staging.redaction_tokens())?;
        let echoed = redactor.redact_string(&format!("leak {ACCESS} {REFRESH}"));
        assert!(!echoed.contains(ACCESS) && !echoed.contains(REFRESH));

        let mut spec = process_spec(environment);
        seal_private_runtime_home(&mut spec)?;
        assert!(!spec.private_runtime_home);

        let read_only = tmp.join("read-only");
        fs::create_dir(&read_only)?;
        fs::write(read_only.join("leaf"), b"x")?;
        fs::set_permissions(&read_only, fs::Permissions::from_mode(0o500))?;
        symlink(source.path(), tmp.join("link"))?;
        staging.cleanup()?;
        assert!(!home.exists() && !tmp.exists());
        assert!(source.path().join(TOKEN_FILE).exists());
        Ok(())
    }

    #[test]
    fn assigned_managed_account_home_sources_the_staged_session() -> Result<()> {
        // Managed multi-account home: `<HOME>/.gemini/antigravity-cli/<token>`.
        let account_home = private_dir()?;
        let cli = account_home.path().join(".gemini").join("antigravity-cli");
        fs::create_dir_all(&cli)?;
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o700))?;
        let document = token_document();
        write_mode(&cli.join(TOKEN_FILE), document.as_bytes(), 0o600)?;

        assert!(assign_managed_account_home(Path::new("relative/home")).is_err());
        assert!(assigned_account_home().is_none());

        let staged = private_dir()?;
        let mut root = open_root(&staged)?;
        {
            let _assigned = assign_managed_account_home(account_home.path())?;
            assert_eq!(
                assigned_account_home().as_deref(),
                Some(account_home.path())
            );
            let staging = stage(&mut root)?;
            let staged_cli = root.path().join("antigravity-home/.gemini/antigravity-cli");
            assert_eq!(fs::read(staged_cli.join(TOKEN_FILE))?, document.as_bytes());
            staging.cleanup()?;
        }
        assert!(assigned_account_home().is_none(), "guard restores the home");

        // Without an assignment the test build never reads an ambient home.
        let staging = stage(&mut root)?;
        assert!(!staging.oauth_staged);
        staging.cleanup()
    }

    #[test]
    fn assigned_managed_account_home_guards_nest_and_restore() -> Result<()> {
        let outer = private_dir()?;
        let inner = private_dir()?;
        let outer_guard = assign_managed_account_home(outer.path())?;
        {
            let _inner_guard = assign_managed_account_home(inner.path())?;
            assert_eq!(assigned_account_home().as_deref(), Some(inner.path()));
        }
        assert_eq!(assigned_account_home().as_deref(), Some(outer.path()));
        drop(outer_guard);
        assert!(assigned_account_home().is_none());
        Ok(())
    }

    #[test]
    fn antigravity_missing_token_fails_closed() -> Result<()> {
        let source = private_dir()?;
        write_mode(&source.path().join(STATE_FILE), b"state: 1\n", 0o600)?;
        let staged = private_dir()?;
        let mut root = open_root(&staged)?;
        let staging = stage_from_dir(&mut root, Some(source.path()))?;
        let mut environment = BTreeMap::new();
        assert!(apply_environment(&staging, &mut environment).is_err());
        assert!(environment.is_empty());
        assert!(seal_private_runtime_home(&mut process_spec(environment)).is_err());
        staging.cleanup()
    }

    fn assert_refused(source: &Path, expected: &str) -> Result<()> {
        let staged = private_dir()?;
        let mut root = open_root(&staged)?;
        let Err(error) = stage_from_dir(&mut root, Some(source)) else {
            bail!("unsafe session was staged");
        };
        let error = format!("{error:#}");
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains(ACCESS));
        assert_eq!(fs::read_dir(staged.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn antigravity_refuses_readable_token_file() -> Result<()> {
        let source = private_dir()?;
        let token = source.path().join(TOKEN_FILE);
        write_mode(&token, token_document().as_bytes(), 0o644)?;
        assert_refused(source.path(), "permissions are too broad")
    }

    #[test]
    fn antigravity_refuses_symlinked_token_file() -> Result<()> {
        let source = private_dir()?;
        let target = source.path().join("target");
        write_mode(&target, token_document().as_bytes(), 0o600)?;
        symlink(&target, source.path().join(TOKEN_FILE))?;
        assert_refused(source.path(), "is unavailable")
    }

    #[test]
    fn antigravity_refuses_oversized_and_empty_token_file() -> Result<()> {
        let source = private_dir()?;
        let token = source.path().join(TOKEN_FILE);
        write_mode(&token, &vec![b'a'; SESSION_FILE_LIMIT_BYTES + 1], 0o600)?;
        assert_refused(source.path(), "exceeds the bounded read limit")?;
        write_mode(&token, b"", 0o600)?;
        assert_refused(source.path(), "is empty")
    }

    #[test]
    fn catalog_staging_stages_private_home_tmp_env_and_cleans_up_on_drop() -> Result<()> {
        let runtime_dir = private_dir()?;
        let runtime_root = fs::canonicalize(runtime_dir.path())?;
        let ambient_home = private_dir()?;
        let source_cli = ambient_home.path().join(".gemini").join("antigravity-cli");
        fs::create_dir_all(&source_cli)?;
        fs::set_permissions(&source_cli, fs::Permissions::from_mode(0o700))?;
        let document = token_document();
        write_mode(&source_cli.join(TOKEN_FILE), document.as_bytes(), 0o600)?;
        write_mode(&source_cli.join(SESSION_FILE), b"session-data", 0o644)?;
        write_mode(&source_cli.join("history.jsonl"), b"private-history", 0o600)?;

        let staged_root_path;
        {
            let staging = AntigravityCatalogStaging::stage_under(
                &runtime_root,
                None,
                None,
                Some(ambient_home.path()),
            )?;
            staged_root_path = staging.root_path().to_path_buf();
            assert_eq!(staged_root_path.parent(), Some(runtime_root.as_path()));
            assert_eq!(
                fs::metadata(&staged_root_path)?.permissions().mode() & 0o777,
                0o700
            );

            let mut environment = BTreeMap::from([
                ("HOME".to_string(), "/ambient/home".to_string()),
                ("SSL_CERT_FILE".to_string(), "/etc/ssl/cert.pem".to_string()),
            ]);
            staging.apply_environment(&mut environment)?;
            let expected_home = staged_root_path.join("antigravity-home");
            let expected_tmp = staged_root_path.join("antigravity-tmp");
            assert_eq!(
                environment.get("HOME").map(Path::new),
                Some(expected_home.as_path())
            );
            assert_eq!(
                environment.get("TMPDIR").map(Path::new),
                Some(expected_tmp.as_path())
            );
            assert_eq!(
                environment.get("SSH_CONNECTION").map(String::as_str),
                Some("1")
            );
            assert_eq!(
                environment.get("SSL_CERT_FILE").map(String::as_str),
                Some("/etc/ssl/cert.pem")
            );

            let staged_cli = expected_home.join(".gemini").join("antigravity-cli");
            assert_eq!(fs::read_dir(&staged_cli)?.count(), 2);
            assert_eq!(fs::read(staged_cli.join(TOKEN_FILE))?, document.as_bytes());
            assert_eq!(fs::read(staged_cli.join(SESSION_FILE))?, b"session-data");
            assert!(!staged_cli.join("history.jsonl").exists());
            for name in [TOKEN_FILE, SESSION_FILE] {
                let mode = fs::metadata(staged_cli.join(name))?.permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            }

            // A read-only entry left inside the staging root must not block Drop cleanup.
            let read_only = staged_root_path.join("readonly-child");
            fs::create_dir(&read_only)?;
            fs::write(read_only.join("ephemeral"), b"x")?;
            fs::set_permissions(&read_only, fs::Permissions::from_mode(0o500))?;
        }

        assert!(
            !staged_root_path.exists(),
            "catalog staging directory must be removed on Drop"
        );
        assert!(source_cli.join(TOKEN_FILE).exists());
        Ok(())
    }

    #[test]
    fn catalog_staging_respects_home_precedence_and_fails_closed() -> Result<()> {
        let runtime_dir = private_dir()?;
        let runtime_root = fs::canonicalize(runtime_dir.path())?;

        let make_home = |tag: &str| -> Result<(tempfile::TempDir, String)> {
            let home = private_dir()?;
            let cli = home.path().join(".gemini").join("antigravity-cli");
            fs::create_dir_all(&cli)?;
            fs::set_permissions(&cli, fs::Permissions::from_mode(0o700))?;
            let doc = format!(r#"{{"access_token":"{ACCESS}-{tag}"}}"#);
            write_mode(&cli.join(TOKEN_FILE), doc.as_bytes(), 0o600)?;
            Ok((home, doc))
        };

        let (ambient_home, _ambient_doc) = make_home("ambient")?;
        let (mars_home, mars_doc) = make_home("mars")?;
        let (explicit_home, explicit_doc) = make_home("explicit")?;

        // MARS_ANTIGRAVITY_HOME (managed HOME style) wins over ambient HOME.
        {
            let staging = AntigravityCatalogStaging::stage_under(
                &runtime_root,
                None,
                Some(mars_home.path()),
                Some(ambient_home.path()),
            )?;
            let staged_token = staging
                .root_path()
                .join("antigravity-home/.gemini/antigravity-cli")
                .join(TOKEN_FILE);
            assert_eq!(fs::read(staged_token)?, mars_doc.as_bytes());
        }

        // MARS_ANTIGRAVITY_HOME (direct session directory style) also works.
        {
            let direct_session_dir = mars_home.path().join(".gemini").join("antigravity-cli");
            let staging = AntigravityCatalogStaging::stage_under(
                &runtime_root,
                None,
                Some(&direct_session_dir),
                Some(ambient_home.path()),
            )?;
            let staged_token = staging
                .root_path()
                .join("antigravity-home/.gemini/antigravity-cli")
                .join(TOKEN_FILE);
            assert_eq!(fs::read(staged_token)?, mars_doc.as_bytes());
        }

        // Explicit managed home wins over MARS_ANTIGRAVITY_HOME and ambient HOME.
        {
            let staging = AntigravityCatalogStaging::stage_under(
                &runtime_root,
                Some(explicit_home.path()),
                Some(mars_home.path()),
                Some(ambient_home.path()),
            )?;
            let staged_token = staging
                .root_path()
                .join("antigravity-home/.gemini/antigravity-cli")
                .join(TOKEN_FILE);
            assert_eq!(fs::read(staged_token)?, explicit_doc.as_bytes());
        }

        // Relative MARS_ANTIGRAVITY_HOME fails closed without falling back to ambient HOME.
        assert!(AntigravityCatalogStaging::stage_under(
            &runtime_root,
            None,
            Some(Path::new("relative/agy-home")),
            Some(ambient_home.path()),
        )
        .is_err());

        // Missing token fails closed without leaving any staging directory behind.
        let empty_home = private_dir()?;
        assert!(AntigravityCatalogStaging::stage_under(
            &runtime_root,
            None,
            None,
            Some(empty_home.path()),
        )
        .is_err());

        // Group/world-readable token fails closed.
        let loose_home = private_dir()?;
        let loose_cli = loose_home.path().join(".gemini").join("antigravity-cli");
        fs::create_dir_all(&loose_cli)?;
        write_mode(&loose_cli.join(TOKEN_FILE), mars_doc.as_bytes(), 0o644)?;
        assert!(AntigravityCatalogStaging::stage_under(
            &runtime_root,
            None,
            None,
            Some(loose_home.path()),
        )
        .is_err());

        assert_eq!(
            fs::read_dir(&runtime_root)?.count(),
            0,
            "failed or dropped catalog staging must leave runtime_root empty"
        );
        Ok(())
    }

    #[test]
    fn antigravity_host_relay_stages_synthetic_files_env_and_redaction() -> Result<()> {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let relay_token = "e5f6a7b8".repeat(8);
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41004);
        let staged = private_dir()?;
        let mut root = open_root(&staged)?;

        // Invalid relay tokens fail closed without leaving staged artifacts.
        assert!(stage_host_relay(&mut root, address, "too-short").is_err());
        assert!(stage_host_relay(&mut root, address, &format!("{relay_token}\n")).is_err());
        assert_eq!(fs::read_dir(staged.path())?.count(), 0);

        let staging = stage_host_relay(&mut root, address, &relay_token)?;
        let mut environment = BTreeMap::new();
        apply_environment(&staging, &mut environment)?;

        let home = root.path().join("antigravity-home");
        let tmp = root.path().join("antigravity-tmp");
        assert_eq!(environment.get("HOME").map(Path::new), Some(home.as_path()));
        assert_eq!(
            environment.get("TMPDIR").map(Path::new),
            Some(tmp.as_path())
        );
        assert_eq!(
            environment.get("SSH_CONNECTION").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            environment
                .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            environment.get("CLOUD_CODE_URL").map(String::as_str),
            Some("http://127.0.0.1:41004")
        );
        assert_eq!(
            environment
                .get("USER_INFO_OVERRIDE_URL")
                .map(String::as_str),
            Some("http://127.0.0.1:41004/userinfo")
        );

        let cli = home.join(".gemini/antigravity-cli");
        assert_eq!(fs::read_dir(&cli)?.count(), 2);
        let token_bytes = fs::read(cli.join(TOKEN_FILE))?;
        let token_json: serde_json::Value = serde_json::from_slice(&token_bytes)?;
        assert_eq!(token_json["unified"], true);
        assert_eq!(token_json["auth_method"], "consumer");
        assert_eq!(token_json["id_token_email"], "relay@local.invalid");
        assert_eq!(token_json["token"]["access_token"], relay_token);
        assert_eq!(token_json["token"]["token_type"], "Bearer");
        assert_eq!(token_json["token"]["refresh_token"], "mars-host-relay");
        assert_eq!(token_json["token"]["expiry"], "2099-01-01T00:00:00Z");
        assert!(fs::read(cli.join(SESSION_FILE))?.is_empty());
        for name in [TOKEN_FILE, SESSION_FILE] {
            let mode = fs::metadata(cli.join(name))?.permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{name}");
        }

        assert_eq!(
            staging.redaction_tokens(),
            std::slice::from_ref(&relay_token)
        );
        let redactor =
            CredentialRedactor::default().with_vibe_oidc_tokens(staging.redaction_tokens())?;
        let redacted = redactor.redact_string(&format!("Bearer {relay_token}"));
        assert!(!redacted.contains(&relay_token));
        assert!(redacted.contains("[REDACTED]"));

        let mut spec = process_spec(environment);
        seal_private_runtime_home(&mut spec)?;
        assert!(!spec.private_runtime_home);

        staging.cleanup()?;
        assert!(!home.exists() && !tmp.exists());

        // Catalog staging also supports host-relayed Antigravity without ambient guest files.
        let runtime_dir = private_dir()?;
        let runtime_root = fs::canonicalize(runtime_dir.path())?;
        {
            let cat_staging = AntigravityCatalogStaging::stage_under_host_relay(
                &runtime_root,
                address,
                &relay_token,
            )?;
            let mut cat_env = BTreeMap::new();
            cat_staging.apply_environment(&mut cat_env)?;
            assert_eq!(
                cat_env
                    .get("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")
                    .map(String::as_str),
                Some("1")
            );
            assert_eq!(
                cat_env.get("CLOUD_CODE_URL").map(String::as_str),
                Some("http://127.0.0.1:41004")
            );
            assert_eq!(
                cat_env.get("USER_INFO_OVERRIDE_URL").map(String::as_str),
                Some("http://127.0.0.1:41004/userinfo")
            );
        }
        assert_eq!(fs::read_dir(&runtime_root)?.count(), 0);
        Ok(())
    }
}
