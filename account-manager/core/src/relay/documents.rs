//! Strict loaders for the durable, non-secret relay documents.
//!
//! `route-rules.json` and `relay-settings.json` are schema-version-1 documents
//! shared by the desktop application and the headless relay. Both loaders
//! reject unknown fields and unsupported versions, repeat rule validation, and
//! never put file content or filesystem paths into an error.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::backup;
use crate::error::{Error, Result};
use crate::model::{RelaySettings, RouteRule};
use crate::paths;
use crate::providers;
use crate::router::{self, RouteError, RouteRuleField};
use crate::storage::encrypted_file::{self, EncryptedFileStore};

/// File name of the route-rule document inside the application data directory.
pub const ROUTE_RULES_FILE: &str = "route-rules.json";
/// File name of the relay-settings document inside the application data directory.
pub const RELAY_SETTINGS_FILE: &str = "relay-settings.json";

const ROUTE_RULES_SCHEMA_VERSION: u32 = 1;
const RELAY_SETTINGS_SCHEMA_VERSION: u32 = 1;
/// Both documents are small, non-secret metadata; anything larger is refused.
const MAX_DOCUMENT_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RouteRulesDocument {
    schema_version: u32,
    rules: Vec<RouteRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RelaySettingsDocument {
    schema_version: u32,
    settings: RelaySettings,
}

/// Load the ordered rule list. A missing file is the valid empty list.
pub fn load_route_rules(path: &Path) -> Result<Vec<RouteRule>> {
    match read_document(path, "router")? {
        Some(bytes) => parse_route_rules(&bytes),
        None => Ok(Vec::new()),
    }
}

/// Load the ordered rule list from an explicitly requested file.
/// A missing file is an error rather than the empty list.
pub fn require_route_rules(path: &Path) -> Result<Vec<RouteRule>> {
    match read_document(path, "router")? {
        Some(bytes) => parse_route_rules(&bytes),
        None => Err(read_error("router", "the file does not exist")),
    }
}

/// Load FR-9 relay defaults. A missing file is the default (empty) settings.
pub fn load_relay_settings(path: &Path) -> Result<RelaySettings> {
    match read_document(path, "relay")? {
        Some(bytes) => parse_relay_settings(&bytes),
        None => Ok(RelaySettings::default()),
    }
}

/// Load FR-9 relay defaults from an explicitly requested file.
/// A missing file is an error rather than the default settings.
pub fn require_relay_settings(path: &Path) -> Result<RelaySettings> {
    match read_document(path, "relay")? {
        Some(bytes) => parse_relay_settings(&bytes),
        None => Err(read_error("relay", "the file does not exist")),
    }
}

fn parse_route_rules(bytes: &[u8]) -> Result<Vec<RouteRule>> {
    let document: RouteRulesDocument = serde_json::from_slice(bytes)
        .map_err(|_| read_error("router", "invalid or unsupported document"))?;
    if document.schema_version != ROUTE_RULES_SCHEMA_VERSION {
        return Err(read_error("router", "invalid or unsupported document"));
    }
    validate_route_rules(&document.rules)?;
    Ok(document.rules)
}

fn parse_relay_settings(bytes: &[u8]) -> Result<RelaySettings> {
    let document: RelaySettingsDocument = serde_json::from_slice(bytes)
        .map_err(|_| read_error("relay", "invalid or unsupported relay settings"))?;
    if document.schema_version != RELAY_SETTINGS_SCHEMA_VERSION {
        return Err(read_error("relay", "unsupported relay settings version"));
    }
    if document
        .settings
        .default_reasoning_budget
        .as_ref()
        .is_some_and(|budget| !router::reasoning_budget_is_valid(budget))
    {
        return Err(read_error("relay", "invalid default reasoning budget"));
    }
    Ok(document.settings)
}

fn validate_route_rules(rules: &[RouteRule]) -> Result<()> {
    if let Err(error) = router::validate_rules(rules) {
        let (position, category) = match error {
            RouteError::InvalidRule { rule_index, field } => {
                (rule_index + 1, field_category(field))
            }
            _ => (1, "invalid rule"),
        };
        return Err(read_error(
            "router",
            &format!("rule {position}: {category}"),
        ));
    }
    for (index, rule) in rules.iter().enumerate() {
        if providers::find(&rule.provider_id).is_none() {
            return Err(read_error(
                "router",
                &format!("rule {}: unregistered provider id", index + 1),
            ));
        }
    }
    Ok(())
}

fn field_category(field: RouteRuleField) -> &'static str {
    match field {
        RouteRuleField::MatchModel => "invalid model pattern",
        RouteRuleField::ProviderId => "invalid provider id",
        RouteRuleField::TargetModel => "invalid target model",
        RouteRuleField::MaxUtilization => "invalid quota ceiling",
        RouteRuleField::ReasoningBudget => "invalid reasoning budget",
    }
}

/// Read a bounded regular file. `Ok(None)` means the path does not exist.
///
/// Symlinks are followed (container config mounts commonly are links), but the
/// resolved target must never point into a managed vendor home, backup tree,
/// credential store, or standard vendor home directory, and must be a regular
/// file opened nonblocking on Unix so a FIFO can never stall the loader.
fn read_document(path: &Path, provider: &str) -> Result<Option<Vec<u8>>> {
    let canonical = match fs::canonicalize(path) {
        Ok(canonical) => canonical,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(read_error(provider, "the file could not be read")),
    };
    if is_forbidden_document_path(&canonical) {
        return Err(read_error(
            provider,
            "relay documents may not resolve into managed vendor or credential paths",
        ));
    }
    let metadata = match fs::metadata(&canonical) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(read_error(provider, "the file could not be read")),
    };
    if !metadata.is_file() {
        return Err(read_error(provider, "the path is not a regular file"));
    }
    if metadata.len() > MAX_DOCUMENT_BYTES {
        return Err(read_error(provider, "the file is too large"));
    }
    let file = open_nonblocking(&canonical).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            read_error(provider, "the file does not exist")
        } else {
            read_error(provider, "the file could not be read")
        }
    })?;
    let opened = file
        .metadata()
        .map_err(|_| read_error(provider, "the file could not be read"))?;
    if !opened.is_file() {
        return Err(read_error(provider, "the path is not a regular file"));
    }
    if opened.len() > MAX_DOCUMENT_BYTES {
        return Err(read_error(provider, "the file is too large"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_DOCUMENT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| read_error(provider, "the file could not be read"))?;
    if bytes.len() as u64 > MAX_DOCUMENT_BYTES {
        return Err(read_error(provider, "the file is too large"));
    }
    Ok(Some(bytes))
}

fn open_nonblocking(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

fn is_forbidden_document_path(canonical: &Path) -> bool {
    let data_dir = paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf());
    let home_dir = directories::BaseDirs::new().map(|base| base.home_dir().to_path_buf());
    let cwd = std::env::current_dir().ok();
    let mut roots = forbidden_document_roots_with(
        data_dir.as_deref(),
        home_dir.as_deref(),
        cwd.as_deref(),
        |name| std::env::var_os(name),
    );
    if let Some(backups) = backup::default_root() {
        roots.push(backups);
    }
    if let Ok(encrypted_store) = EncryptedFileStore::default_path() {
        roots.push(encrypted_store);
    }
    matches_any_forbidden_root(canonical, roots)
}

fn forbidden_document_roots_with(
    data_dir: Option<&Path>,
    home_dir: Option<&Path>,
    cwd: Option<&Path>,
    env_lookup: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(data_dir) = data_dir {
        roots.push(data_dir.join("accounts"));
        roots.push(data_dir.join("backups"));
        roots.push(data_dir.join(encrypted_file::FILE_NAME));
        roots.push(paths::stored_accounts_path(data_dir));
        roots.push(data_dir.join("claude-code"));
    }
    if let Some(home) = home_dir {
        for name in [
            ".codex",
            ".claude",
            ".claude.json",
            ".grok",
            ".gemini",
            ".cursor",
            ".copilot",
        ] {
            roots.push(home.join(name));
        }
        roots.push(home.join(".config").join("cursor"));
    }
    for env_name in [
        "CODEX_HOME",
        "CLAUDE_CONFIG_DIR",
        "CLAUDE_SECURESTORAGE_CONFIG_DIR",
        "GROK_HOME",
        "GROK_AUTH_PATH",
        "CURSOR_CONFIG_DIR",
    ] {
        if let Some(value) = env_lookup(env_name) {
            if !value.is_empty() {
                roots.push(PathBuf::from(value));
            }
        }
    }
    // `GEMINI_CLI_HOME` relocates the parent home of `.gemini/`, not `.gemini/` itself.
    if let Some(value) = env_lookup("GEMINI_CLI_HOME") {
        if !value.is_empty() {
            roots.push(PathBuf::from(value).join(".gemini"));
        }
    }
    // Reuse Gemini CLI's canonical system-settings resolution so both platform
    // defaults and the derived sibling `system-defaults.json` are refused.
    let base_cwd = cwd.unwrap_or_else(|| Path::new(""));
    let (default_system, default_system_defaults) =
        providers::gemini_cli::resolve_system_settings_paths(base_cwd, None, None);
    roots.push(default_system);
    roots.push(default_system_defaults);
    let gemini_settings_override =
        env_lookup("GEMINI_CLI_SYSTEM_SETTINGS_PATH").filter(|value| !value.is_empty());
    let gemini_defaults_override =
        env_lookup("GEMINI_CLI_SYSTEM_DEFAULTS_PATH").filter(|value| !value.is_empty());
    let (resolved_system, resolved_system_defaults) =
        providers::gemini_cli::resolve_system_settings_paths(
            base_cwd,
            gemini_settings_override.as_deref(),
            gemini_defaults_override.as_deref(),
        );
    roots.push(resolved_system);
    roots.push(resolved_system_defaults);
    roots
}

fn matches_any_forbidden_root(canonical: &Path, roots: Vec<PathBuf>) -> bool {
    roots.into_iter().any(|root| {
        let resolved = fs::canonicalize(&root).unwrap_or(root);
        canonical.starts_with(&resolved)
    })
}

fn read_error(provider: &str, reason: &str) -> Error {
    Error::ConfigRead {
        provider: provider.to_owned(),
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).expect("write fixture");
        path
    }

    #[test]
    fn missing_default_is_empty_but_required_fails() {
        let dir = tempfile::tempdir().expect("dir");
        let rules = dir.path().join(ROUTE_RULES_FILE);
        let settings = dir.path().join(RELAY_SETTINGS_FILE);
        assert!(load_route_rules(&rules).expect("empty").is_empty());
        assert_eq!(
            load_relay_settings(&settings).expect("default"),
            RelaySettings::default()
        );
        assert!(require_route_rules(&rules).is_err());
        assert!(require_relay_settings(&settings).is_err());
    }

    #[test]
    fn rules_are_strict() {
        let dir = tempfile::tempdir().expect("dir");
        let ok = write(
            dir.path(),
            "ok.json",
            r#"{"schemaVersion":1,"rules":[{"matchModel":"gpt-*","providerId":"codex-cli","targetModel":"m"}]}"#,
        );
        assert_eq!(require_route_rules(&ok).expect("valid").len(), 1);
        for (name, body) in [
            ("unknown", r#"{"schemaVersion":1,"rules":[],"x":1}"#),
            ("version", r#"{"schemaVersion":2,"rules":[]}"#),
            (
                "provider",
                r#"{"schemaVersion":1,"rules":[{"matchModel":"a","providerId":"nope","targetModel":"m"}]}"#,
            ),
            ("garbage", "not json"),
        ] {
            let path = write(dir.path(), name, body);
            assert!(require_route_rules(&path).is_err(), "{name}");
        }
    }

    #[test]
    fn settings_are_strict_and_errors_hide_paths_and_content() {
        let dir = tempfile::tempdir().expect("dir");
        let bad = write(
            dir.path(),
            "bad.json",
            r#"{"schemaVersion":1,"settings":{"secretField":"hunter2"}}"#,
        );
        let error = require_relay_settings(&bad)
            .expect_err("unknown field")
            .to_string();
        assert!(!error.contains("hunter2"));
        assert!(!error.contains(dir.path().to_string_lossy().as_ref()));
        let big = write(
            dir.path(),
            "big.json",
            &" ".repeat(MAX_DOCUMENT_BYTES as usize + 1),
        );
        assert!(require_relay_settings(&big).is_err());
        assert!(require_relay_settings(dir.path()).is_err());
        let ok = write(
            dir.path(),
            "ok.json",
            r#"{"schemaVersion":1,"settings":{}}"#,
        );
        assert_eq!(
            require_relay_settings(&ok).expect("valid"),
            RelaySettings::default()
        );
    }

    #[test]
    fn forbidden_document_roots_cover_canonical_storage_and_provider_paths() {
        let dir = tempfile::tempdir().expect("dir");
        let data_dir = dir.path().join("app-data");
        let home_dir = dir.path().join("home");
        let cursor_override = dir.path().join("custom-cursor");
        let grok_auth_override = dir.path().join("standalone-grok-auth.json");
        let codex_override = dir.path().join("custom-codex");
        let gemini_home_override = dir.path().join("custom-gemini-home");
        let gemini_system_dir = dir.path().join("gemini-system");
        let gemini_system_override = gemini_system_dir.join("settings.json");
        let gemini_derived_defaults = gemini_system_dir.join("system-defaults.json");

        for subdir in [
            data_dir.join("accounts/codex-cli/acct-1"),
            data_dir.join("backups/2026"),
            data_dir.join("claude-code"),
            home_dir.join(".codex"),
            home_dir.join(".claude"),
            home_dir.join(".grok"),
            home_dir.join(".gemini"),
            home_dir.join(".cursor"),
            home_dir.join(".config/cursor"),
            home_dir.join(".copilot"),
            cursor_override.clone(),
            codex_override.clone(),
            gemini_home_override.join(".gemini"),
            gemini_system_dir.clone(),
        ] {
            fs::create_dir_all(&subdir).expect("mkdir");
        }

        let protected_files = [
            data_dir.join(encrypted_file::FILE_NAME),
            data_dir.join("accounts/codex-cli/acct-1/auth.json"),
            data_dir.join("backups/2026/snap.json"),
            paths::stored_accounts_path(&data_dir),
            data_dir.join("claude-code/switch-journal.json"),
            home_dir.join(".codex/auth.json"),
            home_dir.join(".claude/.credentials.json"),
            home_dir.join(".claude.json"),
            home_dir.join(".grok/auth.json"),
            home_dir.join(".gemini/settings.json"),
            home_dir.join(".cursor/auth.json"),
            home_dir.join(".config/cursor/cli-config.json"),
            home_dir.join(".copilot/config.json"),
            cursor_override.join("cli-config.json"),
            grok_auth_override.clone(),
            codex_override.join("auth.json"),
            gemini_home_override.join(".gemini/settings.json"),
            gemini_system_override.clone(),
            gemini_derived_defaults.clone(),
        ];
        for file in &protected_files {
            fs::write(file, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        }

        let allowed_files = [
            data_dir.join(ROUTE_RULES_FILE),
            data_dir.join(RELAY_SETTINGS_FILE),
            gemini_home_override.join(ROUTE_RULES_FILE),
        ];
        for file in &allowed_files {
            fs::write(file, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        }

        let lookup = |name: &str| match name {
            "CODEX_HOME" => Some(codex_override.as_os_str().to_os_string()),
            "CURSOR_CONFIG_DIR" => Some(cursor_override.as_os_str().to_os_string()),
            "GROK_AUTH_PATH" => Some(grok_auth_override.as_os_str().to_os_string()),
            "GEMINI_CLI_HOME" => Some(gemini_home_override.as_os_str().to_os_string()),
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH" => {
                Some(gemini_system_override.as_os_str().to_os_string())
            }
            _ => None,
        };

        for file in &protected_files {
            let canonical = fs::canonicalize(file).expect("canonicalize");
            let roots = forbidden_document_roots_with(
                Some(&data_dir),
                Some(&home_dir),
                Some(dir.path()),
                lookup,
            );
            assert!(
                matches_any_forbidden_root(&canonical, roots),
                "expected protected path to be refused: {}",
                file.display()
            );
        }

        // Platform-default Gemini system paths are always included even when
        // no Gemini environment override is set.
        let (platform_system, platform_defaults) =
            providers::gemini_cli::resolve_system_settings_paths(dir.path(), None, None);
        let default_roots = forbidden_document_roots_with(
            Some(&data_dir),
            Some(&home_dir),
            Some(dir.path()),
            |_| None,
        );
        assert!(default_roots.contains(&platform_system));
        assert!(default_roots.contains(&platform_defaults));

        for file in &allowed_files {
            let canonical = fs::canonicalize(file).expect("canonicalize");
            let roots = forbidden_document_roots_with(
                Some(&data_dir),
                Some(&home_dir),
                Some(dir.path()),
                lookup,
            );
            assert!(
                !matches_any_forbidden_root(&canonical, roots),
                "expected relay document path to be allowed: {}",
                file.display()
            );
        }
    }
}
