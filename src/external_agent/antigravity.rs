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

/// Held private directories for one Antigravity attempt.
pub(super) struct AntigravityStaging {
    home: SecureOutputRoot,
    tmp: SecureOutputRoot,
    oauth_staged: bool,
    redaction_tokens: Vec<String>,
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

/// Stages the private home and tmp, plus the operator's OAuth session when one
/// exists. A missing session is refused later by [`apply_environment`].
pub(super) fn stage(staging_root: &mut SecureOutputRoot) -> Result<AntigravityStaging> {
    // A managed account assignment never falls back to the ambient operator
    // session. Unit tests never read the real operator home.
    let assigned = assigned_account_home().map(|home| session_dir_in_home(&home));
    #[cfg(test)]
    let source: Option<PathBuf> = assigned;
    #[cfg(not(test))]
    let source = assigned.or_else(|| {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .map(|home| session_dir_in_home(&home))
    });
    stage_from_dir(staging_root, source.as_deref())
}

fn session_dir_in_home(home: &Path) -> PathBuf {
    home.join(".gemini").join("antigravity-cli")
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
    // Antigravity CLI treats an SSH session as headless and selects its
    // file-backed OAuth store instead of the desktop keyring. No SSH
    // connection or agent is involved.
    environment.insert("SSH_CONNECTION".to_string(), "1".to_string());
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
    for key in ["HOME", "TMPDIR", "SSH_CONNECTION"] {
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
}
