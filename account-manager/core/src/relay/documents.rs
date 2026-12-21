//! Strict loaders for the durable, non-secret relay documents.
//!
//! `route-rules.json` and `relay-settings.json` are schema-version-1 documents
//! shared by the desktop application and the headless relay. Both loaders
//! reject unknown fields and unsupported versions, repeat rule validation, and
//! never put file content or filesystem paths into an error.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::model::{RelaySettings, RouteRule};
use crate::paths;
use crate::providers;
use crate::router::{self, RouteError, RouteRuleField};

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
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(dirs) = paths::project_dirs() {
        let data_dir = dirs.data_dir();
        roots.push(data_dir.join("accounts"));
        roots.push(data_dir.join("backups"));
        roots.push(data_dir.join("credentials.enc"));
        roots.push(paths::stored_accounts_path(data_dir));
    }
    if let Some(base) = directories::BaseDirs::new() {
        let home = base.home_dir();
        for name in [
            ".codex",
            ".claude",
            ".claude.json",
            ".grok",
            ".gemini",
            ".cursor",
        ] {
            roots.push(home.join(name));
        }
    }
    for env_name in [
        "CODEX_HOME",
        "GROK_HOME",
        "GEMINI_CLI_HOME",
        "CLAUDE_CONFIG_DIR",
    ] {
        if let Some(value) = std::env::var_os(env_name) {
            if !value.is_empty() {
                roots.push(PathBuf::from(value));
            }
        }
    }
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
}
