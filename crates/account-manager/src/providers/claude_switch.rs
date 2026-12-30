//! Crash-safe two-file Claude Code switch helpers.
//!
//! Identity is split across `~/.claude/.credentials.json` (`claudeAiOauth`)
//! and `~/.claude.json` (`oauthAccount`) [verified-local]. The two vendor
//! files have independent locks and no cross-file transaction, so a switch
//! is one backup/journal/rollback unit owned by this Claude adapter.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
#[cfg(target_os = "macos")]
use zeroize::Zeroizing;

use crate::backup::{BackupId, BackupStore};
use crate::error::{Error, Result};
use crate::fsx;

pub(super) const CREDENTIALS_FILE: &str = ".credentials.json";
pub(super) const IDENTITY_FILE: &str = ".claude.json";
pub(super) const OAUTH_KEY: &str = "claudeAiOauth";
pub(super) const ACCOUNT_KEY: &str = "oauthAccount";

const JOURNAL_SCHEMA_VERSION: u32 = 1;
const JOURNAL_FILE: &str = "switch.journal";

/// Test-only injection that fires during `activate_account`.
///
/// Production builds do not carry this type on the adapter. Unit tests use
/// it to pin backup-before-write, mid-pair restore, and restore-on-failure
/// (`apps/desktop/docs/TESTING.md` §2, `NFR-4`).
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum SwitchFault {
    #[default]
    None,
    AfterSnapshot,
    AfterFirstWrite,
    AfterWrite,
}

#[derive(Debug, Serialize, Deserialize)]
struct SwitchJournal {
    schema_version: u32,
    backup_id: String,
}

pub(super) struct LivePaths {
    pub credentials: PathBuf,
    pub identity: PathBuf,
}

pub(super) struct LiveDocuments {
    pub credentials: Map<String, Value>,
    pub identity: Map<String, Value>,
}

pub(super) struct StoredPair {
    pub oauth: Value,
    pub account: Value,
    pub credentials: Map<String, Value>,
}

pub(super) fn live_paths(home: &Path) -> LivePaths {
    LivePaths {
        credentials: home.join(".claude").join(CREDENTIALS_FILE),
        identity: home.join(IDENTITY_FILE),
    }
}

pub(super) fn stored_paths(dir: &Path) -> LivePaths {
    LivePaths {
        credentials: dir.join(CREDENTIALS_FILE),
        identity: dir.join(IDENTITY_FILE),
    }
}

pub(super) fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join("claude-code").join(JOURNAL_FILE)
}

/// Compute the macOS Keychain service name Claude Code uses for OAuth
/// credentials: `"Claude Code-credentials"` for the default `~/.claude`
/// directory, or `"Claude Code-credentials-<first-8-sha256-hex>"` for a
/// custom `CLAUDE_CONFIG_DIR`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn claude_macos_keychain_service(dir: &Path, is_default_live_dir: bool) -> String {
    if is_default_live_dir {
        return "Claude Code-credentials".to_string();
    }
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(dir.to_string_lossy().as_bytes());
    let mut hex = String::with_capacity(8);
    for byte in &digest[..4] {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("Claude Code-credentials-{hex}")
}

#[cfg(target_os = "macos")]
fn macos_keychain_username() -> Option<String> {
    std::env::var("USER")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var("LOGNAME")
                .ok()
                .filter(|value| !value.is_empty())
        })
}

/// Read Claude Code OAuth credentials JSON bytes from macOS Keychain without
/// forwarding raw keyring errors or logging secret bytes.
#[cfg(target_os = "macos")]
pub(crate) fn read_macos_keychain_credentials(
    dir: &Path,
    is_default_live_dir: bool,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    use apple_native_keyring_store::keychain::Store as NativeStore;
    use keyring_core::api::CredentialStoreApi;

    let Some(user) = macos_keychain_username() else {
        return Ok(None);
    };
    let service = claude_macos_keychain_service(dir, is_default_live_dir);
    let store = NativeStore::new().map_err(|_| {
        config_read(
            "claude-code",
            "macOS Keychain credential store could not be opened",
        )
    })?;
    let entry = store.build(&service, &user, None).map_err(|_| {
        config_read(
            "claude-code",
            "macOS Keychain credential entry could not be addressed",
        )
    })?;
    match entry.get_secret() {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(_) => Err(config_read(
            "claude-code",
            "macOS Keychain credentials could not be read",
        )),
    }
}

/// Write raw Claude Code OAuth credentials JSON bytes to macOS Keychain.
#[cfg(target_os = "macos")]
pub(crate) fn write_macos_keychain_credentials_bytes(
    dir: &Path,
    is_default_live_dir: bool,
    bytes: &[u8],
) -> Result<()> {
    use apple_native_keyring_store::keychain::Store as NativeStore;
    use keyring_core::api::CredentialStoreApi;

    let user = macos_keychain_username().ok_or_else(|| {
        config_write(
            "claude-code",
            "macOS Keychain username is unavailable for credential update",
        )
    })?;
    let service = claude_macos_keychain_service(dir, is_default_live_dir);
    let store = NativeStore::new().map_err(|_| {
        config_write(
            "claude-code",
            "macOS Keychain credential store could not be opened",
        )
    })?;
    let entry = store.build(&service, &user, None).map_err(|_| {
        config_write(
            "claude-code",
            "macOS Keychain credential entry could not be addressed",
        )
    })?;
    entry.set_secret(bytes).map_err(|_| {
        config_write(
            "claude-code",
            "macOS Keychain credentials could not be written",
        )
    })
}

/// Delete Claude Code OAuth credentials from macOS Keychain if present.
#[cfg(target_os = "macos")]
pub(crate) fn delete_macos_keychain_credentials(
    dir: &Path,
    is_default_live_dir: bool,
) -> Result<()> {
    use apple_native_keyring_store::keychain::Store as NativeStore;
    use keyring_core::api::CredentialStoreApi;

    let Some(user) = macos_keychain_username() else {
        return Ok(());
    };
    let service = claude_macos_keychain_service(dir, is_default_live_dir);
    let store = NativeStore::new().map_err(|_| {
        config_write(
            "claude-code",
            "macOS Keychain credential store could not be opened",
        )
    })?;
    let entry = store.build(&service, &user, None).map_err(|_| {
        config_write(
            "claude-code",
            "macOS Keychain credential entry could not be addressed",
        )
    })?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
        Err(_) => Err(config_write(
            "claude-code",
            "macOS Keychain credentials could not be deleted",
        )),
    }
}

pub(super) fn config_read(provider: &str, reason: impl Into<String>) -> Error {
    Error::ConfigRead {
        provider: provider.to_string(),
        reason: reason.into(),
    }
}

pub(super) fn config_write(provider: &str, reason: impl Into<String>) -> Error {
    Error::ConfigWrite {
        provider: provider.to_string(),
        reason: reason.into(),
    }
}

/// Read a JSON object if the file exists.
///
/// Missing → `Ok(None)`. Present but unreadable, not JSON, or not an
/// object → `Error::ConfigRead`. Reason strings name the path and the
/// kind of failure only. The serde error text can echo a token from the
/// file; never include it (NFR-1).
pub(super) fn read_optional_object(
    path: &Path,
    provider: &str,
) -> Result<Option<Map<String, Value>>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(config_read(
                provider,
                format!("{} ({})", path.display(), error.kind()),
            ));
        }
    };
    let value: Value = serde_json::from_str(&text)
        .map_err(|_| config_read(provider, format!("{} is not valid JSON", path.display())))?;
    match value {
        Value::Object(object) => Ok(Some(object)),
        _ => Err(config_read(
            provider,
            format!("{} is not a JSON object", path.display()),
        )),
    }
}

/// Read a JSON object only when `path` is a regular non-symlink file.
///
/// Missing → `Ok(None)`. Symlink, non-regular file, unreadable, invalid UTF-8,
/// invalid JSON, or non-object → `Error::ConfigRead` without echoing secret
/// bytes or serde parse errors (NFR-1, SECURITY_MODEL T13).
pub(super) fn read_optional_regular_object(
    path: &Path,
    provider: &str,
) -> Result<Option<Map<String, Value>>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(config_read(
                provider,
                format!("{} ({})", path.display(), error.kind()),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(config_read(
            provider,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(config_read(
                provider,
                format!("{} ({})", path.display(), error.kind()),
            ));
        }
    };
    parse_object_bytes(&bytes, path, provider).map(Some)
}

pub(super) fn require_object_member<'a>(
    document: &'a Map<String, Value>,
    key: &str,
    path: &Path,
    provider: &str,
) -> Result<&'a Map<String, Value>> {
    match document.get(key) {
        Some(Value::Object(object)) => Ok(object),
        Some(_) => Err(config_read(
            provider,
            format!("{} {key} is not an object", path.display()),
        )),
        None => Err(config_read(
            provider,
            format!("{} is missing {key}", path.display()),
        )),
    }
}

pub(super) fn apply_member(
    document: &Map<String, Value>,
    key: &str,
    value: Value,
) -> Map<String, Value> {
    let mut next = document.clone();
    next.insert(key.to_string(), value);
    next
}

pub(super) fn write_json_object(
    path: &Path,
    object: &Map<String, Value>,
    provider: &str,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fsx::create_dir_all_private(parent).map_err(|error| {
            config_write(
                provider,
                format!("could not create {}: {error}", parent.display()),
            )
        })?;
    }
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(object.clone()))
        .map_err(|_| config_write(provider, format!("could not serialize {}", path.display())))?;
    bytes.push(b'\n');
    fsx::write_atomic(path, &bytes).map_err(|error| {
        config_write(
            provider,
            format!("could not write {}: {error}", path.display()),
        )
    })
}

pub(super) fn verify_json_object(
    path: &Path,
    expected: &Map<String, Value>,
    provider: &str,
) -> Result<()> {
    let got = read_optional_object(path, provider)?.ok_or_else(|| {
        config_write(
            provider,
            format!("{} was missing after write", path.display()),
        )
    })?;
    if &got != expected {
        return Err(config_write(
            provider,
            format!(
                "{} did not match the intended document after write",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Live documents a switch may edit. A missing credentials file is an
/// empty object (create only `claudeAiOauth`). A missing identity file
/// is refused so this adapter does not invent `userID` / `machineID`.
pub(super) fn load_live_for_switch(paths: &LivePaths, provider: &str) -> Result<LiveDocuments> {
    let credentials = match read_optional_object(&paths.credentials, provider)? {
        Some(object) => object,
        None => Map::new(),
    };
    let identity = match read_optional_object(&paths.identity, provider)? {
        Some(object) => object,
        None => {
            return Err(config_write(
                provider,
                format!(
                    "{} is missing; refusing to invent Claude machine identity fields",
                    paths.identity.display()
                ),
            ));
        }
    };
    Ok(LiveDocuments {
        credentials,
        identity,
    })
}

pub(super) fn stored_pair_from_objects(
    credentials: &Map<String, Value>,
    identity: &Map<String, Value>,
    credentials_path: &Path,
    identity_path: &Path,
    provider: &str,
) -> Result<StoredPair> {
    let oauth = require_object_member(credentials, OAUTH_KEY, credentials_path, provider)?;
    if !matches!(
        oauth.get("accessToken"),
        Some(Value::String(raw)) if !raw.trim().is_empty()
    ) {
        return Err(config_read(
            provider,
            format!(
                "{} {OAUTH_KEY} is missing a non-empty accessToken string",
                credentials_path.display()
            ),
        ));
    }
    let account = require_object_member(identity, ACCOUNT_KEY, identity_path, provider)?;
    Ok(StoredPair {
        oauth: Value::Object(oauth.clone()),
        account: Value::Object(account.clone()),
        credentials: credentials.clone(),
    })
}

/// Parse an already-read JSON document as a JSON object without echoing file
/// content or serde error text (NFR-1).
pub(super) fn parse_object_bytes(
    bytes: &[u8],
    path: &Path,
    provider: &str,
) -> Result<Map<String, Value>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| config_read(provider, format!("{} is not valid UTF-8", path.display())))?;
    let value: Value = serde_json::from_str(text)
        .map_err(|_| config_read(provider, format!("{} is not valid JSON", path.display())))?;
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(config_read(
            provider,
            format!("{} is not a JSON object", path.display()),
        )),
    }
}

/// Parse a complete managed pair directly from bytes captured in a single
/// consistent filesystem observation so callers never re-read disk to derive a
/// legacy slot token.
pub(super) fn parse_stored_pair_bytes(
    credentials_bytes: &[u8],
    identity_bytes: &[u8],
    dir: &Path,
    provider: &str,
) -> Result<StoredPair> {
    let paths = stored_paths(dir);
    let credentials = parse_object_bytes(credentials_bytes, &paths.credentials, provider)?;
    let identity = parse_object_bytes(identity_bytes, &paths.identity, provider)?;
    stored_pair_from_objects(
        &credentials,
        &identity,
        &paths.credentials,
        &paths.identity,
        provider,
    )
}

#[cfg(test)]
pub(super) fn load_stored_pair(dir: &Path, provider: &str) -> Result<Option<StoredPair>> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(config_read(
                provider,
                format!("{} ({})", dir.display(), error.kind()),
            ));
        }
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(config_read(
            provider,
            format!("{} is not a regular directory", dir.display()),
        ));
    }
    let paths = stored_paths(dir);
    let credentials = match read_optional_regular_object(&paths.credentials, provider)? {
        Some(object) => object,
        None => return Ok(None),
    };
    let identity = match read_optional_regular_object(&paths.identity, provider)? {
        Some(object) => object,
        None => return Ok(None),
    };
    stored_pair_from_objects(
        &credentials,
        &identity,
        &paths.credentials,
        &paths.identity,
        provider,
    )
    .map(Some)
}

pub(super) fn write_journal(path: &Path, backup_id: &BackupId, provider: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fsx::create_dir_all_private(parent).map_err(|error| {
            config_write(
                provider,
                format!("could not create {}: {error}", parent.display()),
            )
        })?;
    }
    let journal = SwitchJournal {
        schema_version: JOURNAL_SCHEMA_VERSION,
        backup_id: backup_id.as_str().to_string(),
    };
    let mut bytes = serde_json::to_vec(&journal)
        .map_err(|_| config_write(provider, format!("could not serialize {}", path.display())))?;
    bytes.push(b'\n');
    fsx::write_atomic(path, &bytes).map_err(|error| {
        config_write(
            provider,
            format!("could not write {}: {error}", path.display()),
        )
    })
}

pub(super) fn clear_journal(path: &Path, provider: &str) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(config_write(
            provider,
            format!(
                "could not remove switch journal {} ({})",
                path.display(),
                error.kind()
            ),
        )),
    }
}

/// Restore both live files from the journaled backup, then drop the journal.
///
/// A missing journal is a no-op. A journal that cannot be parsed or whose
/// backup cannot be restored is left in place so the next operation retries.
pub(super) fn recover(store: &BackupStore, journal: &Path, provider: &str) -> Result<()> {
    let metadata = match fs::symlink_metadata(journal) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(config_read(
                provider,
                format!("{} ({})", journal.display(), error.kind()),
            ));
        }
    };
    if !metadata.is_file() {
        return Err(config_read(
            provider,
            format!("{} is not a regular file", journal.display()),
        ));
    }
    let bytes = fs::read(journal).map_err(|error| {
        config_read(
            provider,
            format!("{} ({})", journal.display(), error.kind()),
        )
    })?;
    let parsed: SwitchJournal = serde_json::from_slice(&bytes).map_err(|_| {
        config_read(
            provider,
            format!("{} is not a valid switch journal", journal.display()),
        )
    })?;
    if parsed.schema_version != JOURNAL_SCHEMA_VERSION {
        return Err(config_read(
            provider,
            format!(
                "{} has unsupported schema version {}; refusing to guess",
                journal.display(),
                parsed.schema_version
            ),
        ));
    }
    let backup_id = BackupId::parse(&parsed.backup_id).map_err(|_| {
        config_read(
            provider,
            format!("{} names an invalid backup id", journal.display()),
        )
    })?;
    store.restore(&backup_id).map_err(|error| {
        config_write(
            provider,
            format!(
                "could not restore the paired Claude files from backup {}: {error}",
                backup_id.as_str()
            ),
        )
    })?;
    clear_journal(journal, provider)
}

/// Restore both files from `backup` and keep or clear the journal so a
/// failed switch never leaves a half-applied pair.
pub(super) fn abort_switch(
    store: &BackupStore,
    backup: &BackupId,
    journal: &Path,
    provider: &str,
    reason: impl Into<String>,
) -> Error {
    let reason = reason.into();
    match store.restore(backup) {
        Ok(()) => match clear_journal(journal, provider) {
            Ok(()) => config_write(
                provider,
                format!("{reason}; the previous account is still active"),
            ),
            Err(clear_error) => config_write(
                provider,
                format!(
                    "{reason}; the previous account was restored but the switch journal remains: {clear_error}"
                ),
            ),
        },
        Err(restore_error) => config_write(
            provider,
            format!("{reason}; restore of the previous account also failed: {restore_error}"),
        ),
    }
}

/// Whether the live documents hold the same identity objects as `stored`.
pub(super) fn live_matches_stored(
    credentials: &Map<String, Value>,
    identity: Option<&Map<String, Value>>,
    stored: &StoredPair,
) -> bool {
    let Some(live_oauth) = credentials.get(OAUTH_KEY) else {
        return false;
    };
    let Some(identity) = identity else {
        return false;
    };
    let Some(live_account) = identity.get(ACCOUNT_KEY) else {
        return false;
    };
    live_oauth == &stored.oauth && live_account == &stored.account
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::BackupStore;
    use serde_json::json;

    fn write_file(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(path, body).expect("write");
    }

    #[test]
    fn apply_member_replaces_only_the_named_key() {
        let live = json!({
            "claudeAiOauth": {"accessToken": "old"},
            "keep": 1
        })
        .as_object()
        .unwrap()
        .clone();
        let next = apply_member(&live, OAUTH_KEY, json!({"accessToken": "new"}));
        assert_eq!(next.get("keep"), Some(&json!(1)));
        assert_eq!(next.get(OAUTH_KEY), Some(&json!({"accessToken": "new"})));
        assert_eq!(next.len(), 2);
    }

    #[test]
    fn recover_restores_both_files_and_clears_the_journal() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let data = root.path().join("data");
        let paths = live_paths(&home);
        write_file(&paths.credentials, r#"{"keep":"credentials"}"#);
        write_file(&paths.identity, r#"{"keep":"identity"}"#);

        let store = BackupStore::new(data.join("backups"));
        let backup = store
            .snapshot(
                "claude-code",
                &[paths.credentials.clone(), paths.identity.clone()],
            )
            .expect("snapshot");
        write_file(&paths.credentials, r#"{"keep":"partial"}"#);
        write_file(&paths.identity, r#"{"keep":"partial"}"#);

        let journal = journal_path(&data);
        write_journal(&journal, &backup, "claude-code").expect("journal");
        recover(&store, &journal, "claude-code").expect("recover");

        let credentials = read_optional_object(&paths.credentials, "claude-code")
            .expect("read credentials")
            .expect("credentials");
        let identity = read_optional_object(&paths.identity, "claude-code")
            .expect("read identity")
            .expect("identity");
        assert_eq!(credentials.get("keep"), Some(&json!("credentials")));
        assert_eq!(identity.get("keep"), Some(&json!("identity")));
        assert!(fs::symlink_metadata(&journal).is_err());
    }

    #[test]
    fn recover_is_a_noop_when_the_journal_is_missing() {
        let root = tempfile::tempdir().expect("tempdir");
        let store = BackupStore::new(root.path().join("backups"));
        recover(&store, &journal_path(root.path()), "claude-code").expect("missing journal");
    }

    #[test]
    fn recover_refuses_an_unknown_journal_version() {
        let root = tempfile::tempdir().expect("tempdir");
        let journal = journal_path(root.path());
        write_file(
            &journal,
            r#"{"schema_version":2,"backup_id":"claude-code-1"}"#,
        );
        let store = BackupStore::new(root.path().join("backups"));
        let error = recover(&store, &journal, "claude-code").expect_err("unknown version");
        assert!(
            matches!(error, Error::ConfigRead { .. }),
            "expected ConfigRead, got {error:?}"
        );
        assert!(
            error.to_string().contains("unsupported schema version"),
            "{error}"
        );
        assert!(journal.is_file(), "unreadable journal must remain");
    }

    #[test]
    fn claude_macos_keychain_service_matches_expected_sha256_prefix() {
        assert_eq!(
            claude_macos_keychain_service(Path::new("/tmp/default-claude"), true),
            "Claude Code-credentials"
        );
        // sha256("/tmp/test-claude-dir") = 12369221... (verified via sha2::Sha256)
        use sha2::{Digest, Sha256};
        let path = Path::new("/tmp/test-claude-dir");
        let digest = Sha256::digest(b"/tmp/test-claude-dir");
        let expected_prefix = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            digest[0], digest[1], digest[2], digest[3]
        );
        assert_eq!(
            claude_macos_keychain_service(path, false),
            format!("Claude Code-credentials-{expected_prefix}")
        );
    }
}
