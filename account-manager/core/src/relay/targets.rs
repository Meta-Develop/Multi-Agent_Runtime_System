//! Resolve routed relay upstream targets from managed accounts (M5).
//!
//! Explicit `CODING_AGENT_MANAGER_RELAY_TARGET_<PROVIDER>_*` environment
//! bindings always take precedence when present. For any provider in the
//! routing rules without an environment override, this module resolves ONLY
//! through the configured [`StoredAccountRegistry`] authority, acquires a live
//! [`SelectedUseLease`] bound to the exact [`SelectedAccountBinding`], and
//! loads credentials from verified no-follow file handles or `CredentialStore`
//! strictly inside native Rust core (never crossing IPC or diagnostics).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::server::{RelayTarget, RelayUpstreamAuth, RoutedRelayTarget};
use super::WireFormat;
use crate::account_authority::{
    open_file_identity_matches_path, SelectedAccountBinding, SelectedUseLease,
    StoredAccountRegistry,
};
use crate::error::{Error, Result};
use crate::model::{AuthKind, RouteRule, StoredAccountMaterial, StoredAccountMetadata};
use crate::providers::account_id_is_safe;
use crate::storage::{CredentialStore, Secret, SecretRef};

const MAX_CREDENTIAL_FILE_BYTES: u64 = 256 * 1024;
const CODEX_DIALECT_ENV: &str = "CODING_AGENT_MANAGER_RELAY_CODEX_DIALECT";

/// Live selected-account binding + cross-process shared use lease held by a
/// running routed relay for the lifetime of its upstream targets.
pub struct LeasedRelayBinding {
    pub binding: SelectedAccountBinding,
    pub account: StoredAccountMetadata,
    _lease: SelectedUseLease,
}

impl std::fmt::Debug for LeasedRelayBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LeasedRelayBinding")
            .field("binding", &self.binding)
            .finish()
    }
}

/// One resolved target bundled inseparably with its [`LeasedRelayBinding`]
/// whenever it originated from an account authority.
pub(super) enum ResolvedTargetEntry {
    Explicit(RoutedRelayTarget),
    Managed {
        target: RoutedRelayTarget,
        leased: LeasedRelayBinding,
    },
}

impl ResolvedTargetEntry {
    fn target(&self) -> &RoutedRelayTarget {
        match self {
            Self::Explicit(target) | Self::Managed { target, .. } => target,
        }
    }
}

/// Opaque bundle of resolved routed relay targets and their inseparable
/// [`SelectedUseLease`] bindings.
///
/// Fields are deliberately private and managed entries carry their target and
/// lease in a single enum variant so managed credentials and leases cannot be
/// separated anywhere in the crate.
#[derive(Default)]
pub struct ResolvedRoutedTargets {
    entries: Vec<ResolvedTargetEntry>,
}

impl ResolvedRoutedTargets {
    /// Wrap explicit non-authority targets (for example environment overrides or
    /// caller-supplied test targets).
    pub fn from_explicit_targets(targets: Vec<RoutedRelayTarget>) -> Self {
        Self {
            entries: targets
                .into_iter()
                .map(ResolvedTargetEntry::Explicit)
                .collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn leased_binding_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| matches!(entry, ResolvedTargetEntry::Managed { .. }))
            .count()
    }

    /// Non-secret `(provider_id, account_id)` identities of resolved targets.
    pub fn target_identities(&self) -> Vec<(&str, &str)> {
        self.entries
            .iter()
            .map(|entry| {
                let target = entry.target();
                (target.provider_id(), target.account_id())
            })
            .collect()
    }

    /// Non-secret metadata for leased managed accounts (used for quota warming).
    pub(super) fn leased_accounts(&self) -> Vec<StoredAccountMetadata> {
        self.entries
            .iter()
            .filter_map(|entry| match entry {
                ResolvedTargetEntry::Managed { leased, .. } => Some(leased.account.clone()),
                ResolvedTargetEntry::Explicit(_) => None,
            })
            .collect()
    }

    /// Relay-module-only consumption keeping each managed target inseparable
    /// from its live [`LeasedRelayBinding`].
    pub(super) fn into_entries(self) -> Vec<ResolvedTargetEntry> {
        self.entries
    }

    #[cfg(test)]
    pub(super) fn rebind_provider_target_for_test(
        &mut self,
        provider_id: &str,
        replacement: RoutedRelayTarget,
    ) {
        for entry in &mut self.entries {
            match entry {
                ResolvedTargetEntry::Explicit(target)
                | ResolvedTargetEntry::Managed { target, .. }
                    if target.provider_id() == provider_id =>
                {
                    *target = replacement;
                    return;
                }
                _ => {}
            }
        }
        self.entries
            .push(ResolvedTargetEntry::Explicit(replacement));
    }
}

/// Resolve targets strictly through the configured account authority.
///
/// Explicit environment targets always win. When `registry` is `None` (for
/// example under a remote authority that exposes no local credentials), only
/// explicit environment targets are returned — local disk/keychain state is
/// never consulted.
pub fn resolve_routed_targets_from_authority(
    rules: &[RouteRule],
    env_targets: Vec<RoutedRelayTarget>,
    registry: Option<&StoredAccountRegistry>,
    data_dir: Option<&Path>,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<ResolvedRoutedTargets> {
    let mut covered: HashSet<String> = env_targets
        .iter()
        .map(|target| target.provider_id().to_owned())
        .collect();
    let mut resolved = ResolvedRoutedTargets::from_explicit_targets(env_targets);

    let Some(registry) = registry else {
        return Ok(resolved);
    };
    let authority_root = registry
        .metadata_path()
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Error::ConfigRead {
            provider: "relay".to_owned(),
            reason: "account authority metadata path has no backing data directory".to_owned(),
        })?;
    if let Some(supplied_dir) = data_dir {
        let same_root = match (
            fs::canonicalize(authority_root),
            fs::canonicalize(supplied_dir),
        ) {
            (Ok(left), Ok(right)) => left == right,
            _ => authority_root == supplied_dir,
        };
        if !same_root {
            return Err(Error::ConfigRead {
                provider: "relay".to_owned(),
                reason:
                    "relay credential directory does not match the configured account authority"
                        .to_owned(),
            });
        }
    }
    let data_dir = authority_root;

    for rule in rules {
        if !covered.insert(rule.provider_id.clone()) {
            continue;
        }
        let Some(binding) = registry.selected_binding(&rule.provider_id)? else {
            continue;
        };
        let (lease, selected) = registry.acquire_selected_use_snapshot(&binding)?;
        if let Some(target) = target_for_selected_account(&selected, data_dir, credential_store)? {
            resolved.entries.push(ResolvedTargetEntry::Managed {
                target,
                leased: LeasedRelayBinding {
                    binding,
                    account: selected,
                    _lease: lease,
                },
            });
        }
    }

    Ok(resolved)
}

fn target_for_selected_account(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<RoutedRelayTarget>> {
    if !account_id_is_safe(&account.id) {
        return Err(Error::ConfigRead {
            provider: account.provider_id.clone(),
            reason: "selected account id is not a safe path component".to_owned(),
        });
    }
    let (endpoint, dialect, auth) = match account.provider_id.as_str() {
        "codex-cli" => {
            let dialect = resolve_codex_managed_dialect()?;
            let Some(secret) = load_codex_secret(account, data_dir, credential_store)? else {
                return Ok(None);
            };
            (
                "https://api.openai.com/",
                dialect,
                RelayUpstreamAuth::bearer(secret),
            )
        }
        "claude-code" => {
            let Some((secret, use_api_key_header)) =
                load_claude_secret(account, data_dir, credential_store)?
            else {
                return Ok(None);
            };
            let auth = if use_api_key_header {
                RelayUpstreamAuth::header("x-api-key", secret)?
            } else {
                RelayUpstreamAuth::bearer(secret)
            };
            (
                "https://api.anthropic.com/",
                WireFormat::AnthropicMessages,
                auth,
            )
        }
        "gemini-cli" => {
            let Some((secret, use_api_key_header)) =
                load_gemini_secret(account, data_dir, credential_store)?
            else {
                return Ok(None);
            };
            let auth = if use_api_key_header {
                RelayUpstreamAuth::header("x-goog-api-key", secret)?
            } else {
                RelayUpstreamAuth::bearer(secret)
            };
            (
                "https://generativelanguage.googleapis.com/",
                WireFormat::GeminiGenerateContent,
                auth,
            )
        }
        "grok-cli" => {
            let Some(secret) = load_grok_secret(account, credential_store)? else {
                return Ok(None);
            };
            (
                "https://api.x.ai/",
                WireFormat::OpenAiChatCompletions,
                RelayUpstreamAuth::bearer(secret),
            )
        }
        "cursor" => {
            let Some(secret) = load_cursor_secret(account, data_dir, credential_store)? else {
                return Ok(None);
            };
            (
                "https://api.cursor.com/",
                WireFormat::OpenAiChatCompletions,
                RelayUpstreamAuth::bearer(secret),
            )
        }
        _ => return Ok(None),
    };

    let relay_target = RelayTarget::new(endpoint, dialect)?.with_auth(auth)?;
    Ok(Some(RoutedRelayTarget::new(
        account.provider_id.clone(),
        account.id.clone(),
        relay_target,
    )?))
}

fn unsupported_auth_material(account: &StoredAccountMetadata) -> Error {
    Error::ConfigRead {
        provider: account.provider_id.clone(),
        reason: "selected account has an unsupported or ambiguous auth/material combination"
            .to_owned(),
    }
}

fn load_credential_store_secret(
    account: &StoredAccountMetadata,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<Secret>> {
    let Some(store) = credential_store else {
        return Ok(None);
    };
    let secret_ref = SecretRef::for_account(&account.provider_id, &account.id);
    match store.get(&secret_ref)? {
        Some(secret) if !secret.expose().is_empty() => Ok(Some(secret)),
        _ => Ok(None),
    }
}

fn non_empty_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

fn parse_codex_managed_dialect(
    raw: std::result::Result<String, std::env::VarError>,
) -> Result<WireFormat> {
    match raw {
        Ok(value) => match value.as_str() {
            "openai-chat-completions" => Ok(WireFormat::OpenAiChatCompletions),
            "openai-responses" => Ok(WireFormat::OpenAiResponses),
            _ => Err(Error::ConfigRead {
                provider: "codex-cli".to_owned(),
                reason: "relay Codex upstream dialect configuration is unsupported".to_owned(),
            }),
        },
        Err(std::env::VarError::NotPresent) => Ok(WireFormat::OpenAiChatCompletions),
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::ConfigRead {
            provider: "codex-cli".to_owned(),
            reason: "relay Codex upstream dialect configuration is not valid Unicode".to_owned(),
        }),
    }
}

fn resolve_codex_managed_dialect() -> Result<WireFormat> {
    parse_codex_managed_dialect(std::env::var(CODEX_DIALECT_ENV))
}

fn load_codex_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<Secret>> {
    match (account.auth_kind, account.material) {
        (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
            load_credential_store_secret(account, credential_store)
        }
        (AuthKind::ApiKey, StoredAccountMaterial::VendorHome) => {
            let Some(doc) = read_verified_managed_json(
                data_dir,
                &account.provider_id,
                &account.id,
                &[],
                "auth.json",
            )?
            else {
                return Ok(None);
            };
            let api_key = non_empty_str(doc.get("OPENAI_API_KEY"));
            let oauth = non_empty_str(
                doc.get("tokens")
                    .and_then(Value::as_object)
                    .and_then(|tokens| tokens.get("access_token")),
            );
            if oauth.is_some() {
                return Err(unsupported_auth_material(account));
            }
            Ok(api_key.map(|value| Secret::new(value.as_bytes().to_vec())))
        }
        // ChatGPT OAuth tokens in Codex managed homes are session credentials for
        // the ChatGPT/Codex CLI backend, not OpenAI Platform API (`https://api.openai.com/`)
        // bearer tokens. Fail closed by omitting an upstream target unless an
        // API key account or explicit env relay target is configured.
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => Ok(None),
        _ => Err(unsupported_auth_material(account)),
    }
}

fn load_claude_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<(Secret, bool)>> {
    match (account.auth_kind, account.material) {
        (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
            Ok(load_credential_store_secret(account, credential_store)?
                .map(|secret| (secret, true)))
        }
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
            let Some(doc) = read_verified_managed_json(
                data_dir,
                &account.provider_id,
                &account.id,
                &[],
                ".credentials.json",
            )?
            else {
                return Ok(None);
            };
            let token = non_empty_str(
                doc.get("claudeAiOauth")
                    .and_then(Value::as_object)
                    .and_then(|oauth| oauth.get("accessToken")),
            );
            Ok(token.map(|value| (Secret::new(value.as_bytes().to_vec()), false)))
        }
        _ => Err(unsupported_auth_material(account)),
    }
}

fn load_gemini_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<(Secret, bool)>> {
    match (account.auth_kind, account.material) {
        (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
            Ok(load_credential_store_secret(account, credential_store)?
                .map(|secret| (secret, true)))
        }
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
            let Some(doc) = read_verified_managed_json(
                data_dir,
                &account.provider_id,
                &account.id,
                &[".gemini"],
                "oauth_creds.json",
            )?
            else {
                return Ok(None);
            };
            let token = non_empty_str(doc.get("access_token"));
            Ok(token.map(|value| (Secret::new(value.as_bytes().to_vec()), false)))
        }
        _ => Err(unsupported_auth_material(account)),
    }
}

fn load_grok_secret(
    account: &StoredAccountMetadata,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<Secret>> {
    match (account.auth_kind, account.material) {
        (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
            load_credential_store_secret(account, credential_store)
        }
        // SECURITY_MODEL.md §§4 & 7 forbid interpreting or extracting credential
        // values from stored Grok vendor homes. Fail closed by omitting a
        // managed relay upstream unless a CredentialStore API key or explicit
        // environment relay target is configured.
        (AuthKind::OAuth | AuthKind::ApiKey, StoredAccountMaterial::VendorHome) => Ok(None),
        _ => Err(unsupported_auth_material(account)),
    }
}

fn load_cursor_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<Secret>> {
    match (account.auth_kind, account.material) {
        (AuthKind::ApiKey, StoredAccountMaterial::CredentialStore) => {
            load_credential_store_secret(account, credential_store)
        }
        (AuthKind::OAuth, StoredAccountMaterial::VendorHome) => {
            let Some(doc) = read_verified_managed_json(
                data_dir,
                &account.provider_id,
                &account.id,
                &[".cursor"],
                "auth.json",
            )?
            else {
                return Ok(None);
            };
            if non_empty_str(doc.get("apiKey")).is_some()
                || non_empty_str(doc.get("api_key")).is_some()
            {
                return Err(unsupported_auth_material(account));
            }
            let token = non_empty_str(doc.get("accessToken"))
                .or_else(|| non_empty_str(doc.get("access_token")));
            Ok(token.map(|value| Secret::new(value.as_bytes().to_vec())))
        }
        _ => Err(unsupported_auth_material(account)),
    }
}

fn verify_managed_dir_chain(
    data_dir: &Path,
    provider_id: &str,
    account_id: &str,
    extra_dirs: &[&str],
) -> Result<Option<PathBuf>> {
    let mut current = data_dir.to_path_buf();
    let mut segments = Vec::with_capacity(3 + extra_dirs.len());
    segments.push("accounts");
    segments.push(provider_id);
    segments.push(account_id);
    segments.extend_from_slice(extra_dirs);

    for segment in segments {
        current = current.join(segment);
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(Error::Io(io::Error::new(
                    error.kind(),
                    "managed account directory could not be inspected",
                )));
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "managed account directory chain contains a symlink or non-directory",
            )));
        }
    }
    Ok(Some(current))
}

fn read_verified_managed_json(
    data_dir: &Path,
    provider_id: &str,
    account_id: &str,
    extra_dirs: &[&str],
    file_name: &str,
) -> Result<Option<Map<String, Value>>> {
    let Some(dir) = verify_managed_dir_chain(data_dir, provider_id, account_id, extra_dirs)? else {
        return Ok(None);
    };
    let path = dir.join(file_name);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Error::Io(io::Error::new(
                error.kind(),
                "managed account credential file could not be inspected",
            )));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed account credential file must be a regular non-symlink file",
        )));
    }
    if metadata.len() > MAX_CREDENTIAL_FILE_BYTES {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed account credential file exceeds size bound",
        )));
    }

    let file = File::open(&path).map_err(|error| {
        Error::Io(io::Error::new(
            error.kind(),
            "managed account credential file could not be opened",
        ))
    })?;
    if !open_file_identity_matches_path(&file, &path, "managed relay credential")? {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed account credential file changed during open",
        )));
    }

    let mut bytes = Zeroizing::new(Vec::new());
    (&file)
        .take(MAX_CREDENTIAL_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            Error::Io(io::Error::new(
                error.kind(),
                "managed account credential file could not be read",
            ))
        })?;
    if bytes.len() as u64 > MAX_CREDENTIAL_FILE_BYTES {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed account credential file exceeds size bound",
        )));
    }
    if !open_file_identity_matches_path(&file, &path, "managed relay credential")? {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed account credential file changed during read",
        )));
    }

    let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
        Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed account credential file is not valid JSON",
        ))
    })?;
    match value {
        Value::Object(map) => Ok(Some(map)),
        _ => Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "managed account credential file must be a JSON object",
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::model::{AuthKind, StoredAccountMaterial};

    #[derive(Default)]
    struct MemoryStore {
        entries: Mutex<HashMap<SecretRef, Vec<u8>>>,
    }

    impl CredentialStore for MemoryStore {
        fn id(&self) -> &'static str {
            "memory-test"
        }

        fn is_available(&self) -> bool {
            true
        }

        fn get(&self, key: &SecretRef) -> Result<Option<Secret>> {
            let guard = self.entries.lock().expect("lock");
            Ok(guard.get(key).cloned().map(Secret::new))
        }

        fn put(&self, key: &SecretRef, secret: &Secret) -> Result<()> {
            self.entries
                .lock()
                .expect("lock")
                .insert(key.clone(), secret.expose().to_vec());
            Ok(())
        }

        fn delete(&self, key: &SecretRef) -> Result<()> {
            self.entries.lock().expect("lock").remove(key);
            Ok(())
        }
    }

    fn rule(provider_id: &str) -> RouteRule {
        RouteRule {
            match_model: "*".to_owned(),
            provider_id: provider_id.to_owned(),
            target_model: "target-1".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        }
    }

    #[test]
    fn resolves_selected_complete_accounts_with_leases_and_skips_unselected_providers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = StoredAccountRegistry::new(dir.path().join("stored-accounts.json"));
        let store = MemoryStore::default();

        registry
            .begin_add(
                "gemini-cli",
                "gem-work",
                "Gemini Work",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin gemini");
        store
            .put(
                &SecretRef::for_account("gemini-cli", "gem-work"),
                &Secret::new(b"gem-secret".to_vec()),
            )
            .expect("put gemini");
        registry
            .complete_add("gemini-cli", "gem-work")
            .expect("complete gemini");
        registry
            .select_complete("gemini-cli", "gem-work")
            .expect("select gemini");

        registry
            .begin_add(
                "codex-cli",
                "codex-work",
                "Codex Work",
                AuthKind::ApiKey,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin codex");
        let codex_dir = dir.path().join("accounts/codex-cli/codex-work");
        fs::create_dir_all(&codex_dir).expect("mkdir codex");
        fs::write(
            codex_dir.join("auth.json"),
            br#"{"OPENAI_API_KEY":"sk-codex-work"}"#,
        )
        .expect("write codex auth");
        registry
            .complete_add("codex-cli", "codex-work")
            .expect("complete codex");
        registry
            .select_complete("codex-cli", "codex-work")
            .expect("select codex");

        // Managed Cursor OAuth credentials live under `.cursor/auth.json`.
        registry
            .begin_add(
                "cursor",
                "cursor-work",
                "Cursor Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin cursor");
        let cursor_dir = dir.path().join("accounts/cursor/cursor-work/.cursor");
        fs::create_dir_all(&cursor_dir).expect("mkdir cursor");
        fs::write(
            cursor_dir.join("auth.json"),
            br#"{"accessToken":"cursor-oauth-tok"}"#,
        )
        .expect("write cursor auth");
        registry
            .complete_add("cursor", "cursor-work")
            .expect("complete cursor");
        registry
            .select_complete("cursor", "cursor-work")
            .expect("select cursor");

        // Stored Grok vendor homes must never be read or extracted (SECURITY_MODEL.md §§4 & 7);
        // only CredentialStore Grok API keys resolve into managed relay targets.
        registry
            .begin_add(
                "grok-cli",
                "grok-vendor",
                "Grok Vendor Home",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin grok vendor");
        let grok_dir = dir.path().join("accounts/grok-cli/grok-vendor");
        fs::create_dir_all(&grok_dir).expect("mkdir grok");
        fs::write(
            grok_dir.join("auth.json"),
            br#"{"https://accounts.x.ai::client-1":{"key":"grok-scoped-tok","auth_mode":"oidc"}}"#,
        )
        .expect("write grok auth");
        registry
            .complete_add("grok-cli", "grok-vendor")
            .expect("complete grok vendor");
        registry
            .select_complete("grok-cli", "grok-vendor")
            .expect("select grok vendor");

        let vendor_grok_only = resolve_routed_targets_from_authority(
            &[rule("grok-cli")],
            Vec::new(),
            Some(&registry),
            Some(dir.path()),
            Some(&store),
        )
        .expect("vendor grok omits cleanly without extracting");
        assert!(vendor_grok_only.is_empty());
        assert_eq!(vendor_grok_only.leased_binding_count(), 0);

        registry
            .begin_add(
                "grok-cli",
                "grok-key",
                "Grok Key",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin grok key");
        store
            .put(
                &SecretRef::for_account("grok-cli", "grok-key"),
                &Secret::new(b"grok-api-key".to_vec()),
            )
            .expect("put grok key");
        registry
            .complete_add("grok-cli", "grok-key")
            .expect("complete grok key");
        registry
            .select_complete("grok-cli", "grok-key")
            .expect("select grok key");

        let rules = vec![
            rule("gemini-cli"),
            rule("codex-cli"),
            rule("cursor"),
            rule("grok-cli"),
            rule("claude-code"),
        ];
        let resolved = resolve_routed_targets_from_authority(
            &rules,
            Vec::new(),
            Some(&registry),
            Some(dir.path()),
            Some(&store),
        )
        .expect("resolve");
        assert_eq!(resolved.len(), 4);
        assert_eq!(resolved.leased_binding_count(), 4);
        assert_eq!(
            resolved.target_identities(),
            vec![
                ("gemini-cli", "gem-work"),
                ("codex-cli", "codex-work"),
                ("cursor", "cursor-work"),
                ("grok-cli", "grok-key"),
            ]
        );
    }

    #[test]
    fn omits_codex_chatgpt_oauth_and_refuses_ambiguous_dual_material_codex_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = StoredAccountRegistry::new(dir.path().join("stored-accounts.json"));
        registry
            .begin_add(
                "codex-cli",
                "codex-oauth",
                "Codex OAuth",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin codex oauth");
        let oauth_dir = dir.path().join("accounts/codex-cli/codex-oauth");
        fs::create_dir_all(&oauth_dir).expect("mkdir codex oauth");
        fs::write(
            oauth_dir.join("auth.json"),
            br#"{"tokens":{"access_token":"codex-oauth-tok"}}"#,
        )
        .expect("write codex oauth");
        registry
            .complete_add("codex-cli", "codex-oauth")
            .expect("complete codex oauth");
        registry
            .select_complete("codex-cli", "codex-oauth")
            .expect("select codex oauth");

        let rules = vec![rule("codex-cli")];
        let oauth_resolved = resolve_routed_targets_from_authority(
            &rules,
            Vec::new(),
            Some(&registry),
            Some(dir.path()),
            None,
        )
        .expect("codex oauth omits upstream cleanly");
        assert!(oauth_resolved.is_empty());
        assert_eq!(oauth_resolved.leased_binding_count(), 0);

        registry
            .begin_add(
                "codex-cli",
                "codex-mixed",
                "Codex Mixed",
                AuthKind::ApiKey,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin codex");
        let codex_dir = dir.path().join("accounts/codex-cli/codex-mixed");
        fs::create_dir_all(&codex_dir).expect("mkdir codex");
        fs::write(
            codex_dir.join("auth.json"),
            br#"{"OPENAI_API_KEY":"sk-conflict","tokens":{"access_token":"codex-oauth-tok"}}"#,
        )
        .expect("write codex auth");
        registry
            .complete_add("codex-cli", "codex-mixed")
            .expect("complete codex");
        registry
            .select_complete("codex-cli", "codex-mixed")
            .expect("select codex");

        assert!(resolve_routed_targets_from_authority(
            &rules,
            Vec::new(),
            Some(&registry),
            Some(dir.path()),
            None,
        )
        .is_err());

        // Passing `None` registry (remote authority mode) never reads local files.
        let remote =
            resolve_routed_targets_from_authority(&rules, Vec::new(), None, Some(dir.path()), None)
                .expect("remote none");
        assert!(remote.is_empty());
        assert_eq!(remote.leased_binding_count(), 0);
    }

    #[test]
    fn env_target_override_wins_over_managed_account() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = StoredAccountRegistry::new(dir.path().join("stored-accounts.json"));
        registry
            .begin_add(
                "codex-cli",
                "codex-work",
                "Codex Work",
                AuthKind::ApiKey,
                StoredAccountMaterial::CredentialStore,
            )
            .expect("begin");
        registry
            .complete_add("codex-cli", "codex-work")
            .expect("complete");
        registry
            .select_complete("codex-cli", "codex-work")
            .expect("select");

        let env_target = RoutedRelayTarget::new(
            "codex-cli",
            "env-account",
            RelayTarget::new(
                "https://override.example/",
                WireFormat::OpenAiChatCompletions,
            )
            .expect("target"),
        )
        .expect("routed");
        let resolved = resolve_routed_targets_from_authority(
            &[rule("codex-cli")],
            vec![env_target],
            Some(&registry),
            Some(dir.path()),
            None,
        )
        .expect("resolve");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved.leased_binding_count(), 0);
        assert_eq!(
            resolved.target_identities(),
            vec![("codex-cli", "env-account")]
        );
    }

    #[test]
    fn managed_codex_dialect_defaults_only_when_absent_and_rejects_invalid_values() {
        use std::ffi::OsString;

        assert_eq!(
            parse_codex_managed_dialect(Err(std::env::VarError::NotPresent)).expect("absent"),
            WireFormat::OpenAiChatCompletions
        );
        assert_eq!(
            parse_codex_managed_dialect(Ok("openai-chat-completions".to_owned()))
                .expect("chat completions"),
            WireFormat::OpenAiChatCompletions
        );
        assert_eq!(
            parse_codex_managed_dialect(Ok("openai-responses".to_owned())).expect("responses"),
            WireFormat::OpenAiResponses
        );

        let invalid = parse_codex_managed_dialect(Ok("secret-invalid-dialect".to_owned()))
            .expect_err("invalid dialect must fail closed");
        let invalid_msg = invalid.to_string();
        assert!(
            !invalid_msg.contains("secret-invalid-dialect"),
            "error must stay sanitized: {invalid_msg}"
        );

        let empty = parse_codex_managed_dialect(Ok(String::new()))
            .expect_err("empty dialect must fail closed");
        assert!(matches!(empty, Error::ConfigRead { .. }));

        let non_unicode = parse_codex_managed_dialect(Err(std::env::VarError::NotUnicode(
            OsString::from("non-unicode"),
        )))
        .expect_err("non-Unicode dialect must fail closed");
        assert!(matches!(non_unicode, Error::ConfigRead { .. }));
    }
}
