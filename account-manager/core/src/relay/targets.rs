//! Resolve routed relay upstream targets from managed accounts (M5).
//!
//! Explicit `CODING_AGENT_MANAGER_RELAY_TARGET_<PROVIDER>_*` environment
//! bindings always take precedence when present. For any provider in the
//! routing rules without an environment override, this module looks up the
//! single **selected complete** account in [`StoredAccountRegistry`] and
//! constructs a [`RoutedRelayTarget`] using credentials loaded strictly inside
//! native Rust core (never crossing IPC or entering diagnostics).

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use serde_json::Value;

use super::server::{RelayTarget, RelayUpstreamAuth, RoutedRelayTarget};
use super::WireFormat;
use crate::account_authority::StoredAccountRegistry;
use crate::error::{Error, Result};
use crate::model::{AuthKind, RouteRule, StoredAccountMaterial, StoredAccountMetadata};
use crate::storage::{CredentialStore, Secret, SecretRef};

const MAX_CREDENTIAL_FILE_BYTES: u64 = 1024 * 1024;
const CODEX_DIALECT_ENV: &str = "CODING_AGENT_MANAGER_RELAY_CODEX_DIALECT";

/// Resolve targets by combining explicit environment overrides with managed
/// selected accounts in `data_dir` and `credential_store`.
///
/// Providers with neither an environment target nor a usable selected managed
/// account are simply omitted so [`crate::router::RouterState`] fails closed
/// with `MissingRouteAccount` (no implicit fallback to unselected accounts).
pub fn resolve_routed_targets_from_accounts(
    rules: &[RouteRule],
    env_targets: Vec<RoutedRelayTarget>,
    data_dir: Option<&Path>,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Vec<RoutedRelayTarget>> {
    let mut covered: HashSet<String> = env_targets
        .iter()
        .map(|target| target.provider_id().to_owned())
        .collect();
    let mut targets = env_targets;

    let Some(data_dir) = data_dir else {
        return Ok(targets);
    };
    let registry_path = data_dir.join("stored-accounts.json");
    let registry = StoredAccountRegistry::new(&registry_path);

    for rule in rules {
        if !covered.insert(rule.provider_id.clone()) {
            continue;
        }
        let selected = match registry.selected(&rule.provider_id) {
            Ok(Some(account)) => account,
            Ok(None) => continue,
            Err(error) => return Err(error),
        };
        if let Some(target) = target_for_selected_account(&selected, data_dir, credential_store)? {
            targets.push(target);
        }
    }

    Ok(targets)
}

fn target_for_selected_account(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<RoutedRelayTarget>> {
    let (endpoint, dialect, auth) = match account.provider_id.as_str() {
        "codex-cli" => {
            let dialect = match std::env::var(CODEX_DIALECT_ENV).ok().as_deref() {
                Some("openai-responses") => WireFormat::OpenAiResponses,
                _ => WireFormat::OpenAiChatCompletions,
            };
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
            let Some(secret) = load_grok_secret(account, data_dir, credential_store)? else {
                return Ok(None);
            };
            (
                "https://api.x.ai/",
                WireFormat::OpenAiChatCompletions,
                RelayUpstreamAuth::bearer(secret),
            )
        }
        "cursor" => {
            let Some(secret) = load_credential_store_secret(account, credential_store)? else {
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

fn load_credential_store_secret(
    account: &StoredAccountMetadata,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<Secret>> {
    if account.material != StoredAccountMaterial::CredentialStore {
        return Ok(None);
    }
    let Some(store) = credential_store else {
        return Ok(None);
    };
    let secret_ref = SecretRef::for_account(&account.provider_id, &account.id);
    match store.get(&secret_ref)? {
        Some(secret) if !secret.expose().is_empty() => Ok(Some(secret)),
        _ => Ok(None),
    }
}

fn load_codex_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<Secret>> {
    if account.material == StoredAccountMaterial::CredentialStore {
        return load_credential_store_secret(account, credential_store);
    }
    let auth_path =
        managed_account_path(data_dir, &account.provider_id, &account.id).join("auth.json");
    let Some(doc) = read_optional_json_object(&auth_path)? else {
        return Ok(None);
    };
    let token = doc
        .get("OPENAI_API_KEY")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            doc.get("tokens")
                .and_then(Value::as_object)
                .and_then(|tokens| tokens.get("access_token"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
        });
    Ok(token.map(|value| Secret::new(value.as_bytes().to_vec())))
}

fn load_claude_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<(Secret, bool)>> {
    if account.material == StoredAccountMaterial::CredentialStore
        && account.auth_kind == AuthKind::ApiKey
    {
        return Ok(
            load_credential_store_secret(account, credential_store)?.map(|secret| (secret, true))
        );
    }
    let dir = managed_account_path(data_dir, &account.provider_id, &account.id);
    let credentials_path = dir.join(".credentials.json");
    let Some(doc) = read_optional_json_object(&credentials_path)? else {
        return Ok(None);
    };
    let token = doc
        .get("claudeAiOauth")
        .and_then(Value::as_object)
        .and_then(|oauth| oauth.get("accessToken"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    Ok(token.map(|value| (Secret::new(value.as_bytes().to_vec()), false)))
}

fn load_gemini_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<(Secret, bool)>> {
    if account.material == StoredAccountMaterial::CredentialStore
        && account.auth_kind == AuthKind::ApiKey
    {
        return Ok(
            load_credential_store_secret(account, credential_store)?.map(|secret| (secret, true))
        );
    }
    let oauth_path = managed_account_path(data_dir, &account.provider_id, &account.id)
        .join(".gemini")
        .join("oauth_creds.json");
    let Some(doc) = read_optional_json_object(&oauth_path)? else {
        return Ok(None);
    };
    let token = doc
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    Ok(token.map(|value| (Secret::new(value.as_bytes().to_vec()), false)))
}

fn load_grok_secret(
    account: &StoredAccountMetadata,
    data_dir: &Path,
    credential_store: Option<&dyn CredentialStore>,
) -> Result<Option<Secret>> {
    if account.material == StoredAccountMaterial::CredentialStore {
        return load_credential_store_secret(account, credential_store);
    }
    let auth_path =
        managed_account_path(data_dir, &account.provider_id, &account.id).join("auth.json");
    let Some(doc) = read_optional_json_object(&auth_path)? else {
        return Ok(None);
    };
    let token = doc
        .get("access_token")
        .and_then(Value::as_str)
        .or_else(|| {
            doc.get("tokens")
                .and_then(Value::as_object)
                .and_then(|tokens| tokens.get("access_token"))
                .and_then(Value::as_str)
        })
        .or_else(|| doc.get("api_key").and_then(Value::as_str))
        .map(str::trim)
        .filter(|value| !value.is_empty());
    Ok(token.map(|value| Secret::new(value.as_bytes().to_vec())))
}

fn managed_account_path(
    data_dir: &Path,
    provider_id: &str,
    account_id: &str,
) -> std::path::PathBuf {
    data_dir.join("accounts").join(provider_id).join(account_id)
}

fn read_optional_json_object(path: &Path) -> Result<Option<serde_json::Map<String, Value>>> {
    let metadata = match fs::symlink_metadata(path) {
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
    let bytes = fs::read(path).map_err(|error| {
        Error::Io(io::Error::new(
            error.kind(),
            "managed account credential file could not be read",
        ))
    })?;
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

    #[derive(Default)]
    struct MemoryStore {
        entries: Mutex<HashMap<SecretRef, Vec<u8>>>,
    }

    impl CredentialStore for MemoryStore {
        fn id(&self) -> &'static str {
            "memory"
        }

        fn is_available(&self) -> bool {
            true
        }

        fn put(&self, key: &SecretRef, secret: &Secret) -> Result<()> {
            self.entries
                .lock()
                .expect("lock")
                .insert(key.clone(), secret.expose().to_vec());
            Ok(())
        }

        fn get(&self, key: &SecretRef) -> Result<Option<Secret>> {
            Ok(self
                .entries
                .lock()
                .expect("lock")
                .get(key)
                .map(|bytes| Secret::new(bytes.clone())))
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
            target_model: "test-model".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        }
    }

    #[test]
    fn resolves_selected_gemini_api_key_and_codex_vendor_home_without_env() {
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
                &Secret::new(b"FAKE-gemini-key".to_vec()),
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
                "cdx-work",
                "Codex Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin codex");
        let codex_dir = dir.path().join("accounts/codex-cli/cdx-work");
        fs::create_dir_all(&codex_dir).expect("mkdir codex");
        fs::write(
            codex_dir.join("auth.json"),
            r#"{"tokens":{"access_token":"FAKE-codex-oauth"}}"#,
        )
        .expect("write codex auth");
        registry
            .complete_add("codex-cli", "cdx-work")
            .expect("complete codex");
        registry
            .select_complete("codex-cli", "cdx-work")
            .expect("select codex");

        let rules = vec![rule("gemini-cli"), rule("codex-cli"), rule("claude-code")];
        let resolved = resolve_routed_targets_from_accounts(
            &rules,
            Vec::new(),
            Some(dir.path()),
            Some(&store),
        )
        .expect("resolve");
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].provider_id(), "gemini-cli");
        assert_eq!(resolved[0].account_id(), "gem-work");
        assert_eq!(resolved[1].provider_id(), "codex-cli");
        assert_eq!(resolved[1].account_id(), "cdx-work");
    }

    #[test]
    fn explicit_env_target_takes_precedence_over_managed_account() {
        let dir = tempfile::tempdir().expect("tempdir");
        let registry = StoredAccountRegistry::new(dir.path().join("stored-accounts.json"));
        registry
            .begin_add(
                "codex-cli",
                "cdx-managed",
                "Codex Managed",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )
            .expect("begin");
        registry
            .complete_add("codex-cli", "cdx-managed")
            .expect("complete");
        registry
            .select_complete("codex-cli", "cdx-managed")
            .expect("select");

        let env_target = RoutedRelayTarget::new(
            "codex-cli",
            "cdx-env",
            RelayTarget::new("http://127.0.0.1:9999/", WireFormat::OpenAiChatCompletions)
                .expect("target"),
        )
        .expect("routed");

        let resolved = resolve_routed_targets_from_accounts(
            &[rule("codex-cli")],
            vec![env_target],
            Some(dir.path()),
            None,
        )
        .expect("resolve");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].account_id(), "cdx-env");
    }
}
