//! Integration tests for:
//! 1. Opt-in managed-account routed relay target resolution (`CredentialStore` API-key
//!    binding, cross-process `SelectedUseLease` retention, incarnation-scoped
//!    `ObservedQuotaCache` quota/429 tracking, and strict fail-closed refusal of
//!    vendor-home OAuth accounts and malformed/missing secrets).
//! 2. Live HTTP SSE cross-dialect streaming from `WireFormat::OpenAiResponses`
//!    upstreams (`response.in_progress`, multi-item tool indexing,
//!    `response.function_call_arguments.done`, `response.incomplete`, `response.failed`,
//!    and no-duplicate terminal framing) while preserving refusal of buffered
//!    `to == WireFormat::OpenAiResponses` cross-dialect streams.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
use coding_agent_manager_lib::account_selection::SelectionPolicyStore;
use coding_agent_manager_lib::error::{Error, Result};
use coding_agent_manager_lib::model::{
    AuthKind, QuotaSnapshot, QuotaSource, RelaySettings, RouteRule, StoredAccountMaterial,
};
use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
use coding_agent_manager_lib::relay::{
    resolve_all_managed_account_relay_targets, resolve_managed_account_relay_targets,
    resolve_managed_account_relay_targets_with_policy,
    resolve_routed_targets_preferring_environment, routed_targets_from_environment,
    AdapterQuotaSource, CoreTranslator, ManagedRelayEndpointPolicy, RelayConfig, RelayServer,
    RelayTarget, RoutedRelayTarget, SourceEvent, StreamTranslator, WireFormat,
};
use coding_agent_manager_lib::storage::{CredentialStore, Secret, SecretRef};
use futures_util::stream;
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::net::TcpListener;

#[derive(Default)]
struct MemoryCredentialStore {
    available: bool,
    entries: Mutex<HashMap<SecretRef, Vec<u8>>>,
}

impl MemoryCredentialStore {
    fn available() -> Self {
        Self {
            available: true,
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn id(&self) -> &'static str {
        "memory-test-store"
    }

    fn is_available(&self) -> bool {
        self.available
    }

    fn put(&self, key: &SecretRef, secret: &Secret) -> Result<()> {
        if !self.available {
            return Err(Error::CredentialStoreUnavailable("unavailable".to_owned()));
        }
        self.entries
            .lock()
            .unwrap()
            .insert(key.clone(), secret.expose().to_vec());
        Ok(())
    }

    fn get(&self, key: &SecretRef) -> Result<Option<Secret>> {
        if !self.available {
            return Err(Error::CredentialStoreUnavailable("unavailable".to_owned()));
        }
        Ok(self
            .entries
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .map(Secret::new))
    }

    fn delete(&self, key: &SecretRef) -> Result<()> {
        if !self.available {
            return Err(Error::CredentialStoreUnavailable("unavailable".to_owned()));
        }
        self.entries.lock().unwrap().remove(key);
        Ok(())
    }
}

#[derive(Default)]
struct CapturedUpstream {
    api_keys: Mutex<Vec<Option<String>>>,
    client_auths: Mutex<Vec<Option<String>>>,
    return_429: Mutex<bool>,
    return_malformed_headers: Mutex<bool>,
}

async fn fake_gemini_generate(
    State(captured): State<Arc<CapturedUpstream>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    captured.api_keys.lock().unwrap().push(
        headers
            .get("x-goog-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    );
    captured.client_auths.lock().unwrap().push(
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    );
    if *captured.return_429.lock().unwrap() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [
                ("content-type", "application/json"),
                ("retry-after", "30"),
                ("x-ratelimit-limit-requests", "100"),
                ("x-ratelimit-remaining-requests", "0"),
            ],
            json!({ "error": { "message": "rate limited" } }).to_string(),
        );
    }
    let limit_header = if *captured.return_malformed_headers.lock().unwrap() {
        "not-a-number"
    } else {
        "100"
    };
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("retry-after", "0"),
            ("x-ratelimit-limit-requests", limit_header),
            ("x-ratelimit-remaining-requests", "40"),
        ],
        json!({
            "responseId": "FAKE-gem-resp-1",
            "modelVersion": "gemini-2.5-pro",
            "candidates": [{
                "index": 0,
                "content": { "role": "model", "parts": [{ "text": "managed-ok" }] },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 5,
                "candidatesTokenCount": 2,
                "totalTokenCount": 7
            }
        })
        .to_string(),
    )
}

#[tokio::test]
async fn managed_gemini_api_key_target_injects_credential_retains_lease_and_scopes_incarnation_quota(
) {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();
    let sentinel = "FAKE-MANAGED-GEMINI-KEY-998877";
    registry
        .add_with_secret(
            "gemini-cli",
            "gem-work",
            "Gemini Work",
            AuthKind::ApiKey,
            &Secret::new(sentinel.as_bytes().to_vec()),
            &store,
        )
        .unwrap();
    let selected = registry
        .select_complete_revision("gemini-cli", "gem-work", None)
        .unwrap();

    // Start fake Gemini upstream on loopback.
    let captured = Arc::new(CapturedUpstream::default());
    let app = Router::new()
        .route("/v1beta/models/{model_action}", post(fake_gemini_generate))
        .with_state(Arc::clone(&captured));
    let upstream_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, app).await.unwrap();
    });

    let rules = vec![RouteRule {
        match_model: "gemini-*".to_owned(),
        provider_id: "gemini-cli".to_owned(),
        target_model: "gemini-2.5-pro".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let endpoints = ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("gemini-cli", format!("http://{upstream_addr}/"))
        .unwrap();
    let targets =
        resolve_managed_account_relay_targets(&rules, &registry, &store, &endpoints).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].provider_id(), "gemini-cli");
    assert_eq!(targets[0].account_id(), "gem-work");
    assert_eq!(
        targets[0].account_incarnation(),
        Some(selected.account_incarnation.as_str())
    );

    let cache = Arc::new(ObservedQuotaCache::new());
    let relay = RelayServer::start_routed_with_settings(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        rules,
        RelaySettings::default(),
        targets,
        Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
        Arc::clone(&cache),
        Arc::new(CoreTranslator),
    )
    .await
    .unwrap();
    let status = relay.status();

    // While the relay holds the managed target's SelectedUseLease, deleting the account is refused.
    assert!(
        registry.begin_delete("gemini-cli", "gem-work").is_err(),
        "active managed relay lease must block deleting the bound account"
    );

    // Send OpenAI Chat Completions request with a bogus client Authorization header.
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .post(format!(
            "http://{}:{}/v1/chat/completions",
            status.bind_address, status.port
        ))
        .header("authorization", "Bearer FAKE-CLIENT-SHOULD-BE-STRIPPED")
        .json(&json!({
            "model": "gemini-2.5-pro",
            "messages": [{ "role": "user", "content": "hi" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "managed-ok");

    // Upstream received the CredentialStore secret and NEVER saw client Authorization.
    assert_eq!(
        captured.api_keys.lock().unwrap().as_slice(),
        &[Some(sentinel.to_owned())]
    );
    assert_eq!(captured.client_auths.lock().unwrap().as_slice(), &[None]);

    // Live response-header quota was recorded under the EXACT account incarnation (NOT None or another incarnation).
    let now = OffsetDateTime::now_utc();
    let exact_snaps = cache.snapshots_for_account_incarnation_at(
        "gemini-cli",
        "gem-work",
        Some(&selected.account_incarnation),
        now,
    );
    assert_eq!(exact_snaps.len(), 1);
    assert_eq!(
        exact_snaps[0].account_incarnation.as_deref(),
        Some(selected.account_incarnation.as_str())
    );
    assert!(cache
        .snapshots_for_account_incarnation_at("gemini-cli", "gem-work", None, now)
        .is_empty());
    assert!(cache
        .snapshots_for_account_incarnation_at(
            "gemini-cli",
            "gem-work",
            Some("stale-other-incarnation"),
            now
        )
        .is_empty());

    // Seed a distinct incarnation's cached quota snapshot, then return malformed rate-limit
    // headers for the active bound incarnation; invalidation must clear ONLY the exact bound
    // incarnation and leave the sibling incarnation untouched.
    let other_incarnation = "0123456789abcdef0123456789abcdef";
    assert_ne!(selected.account_incarnation, other_incarnation);
    let seeded_at = OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    cache.record_all_for_incarnation(
        "gemini-cli",
        Some(other_incarnation),
        [QuotaSnapshot {
            account_id: "gem-work".to_owned(),
            model: Some("gemini-2.5-pro".to_owned()),
            utilization: 0.25,
            window_label: Some("requests".to_owned()),
            resets_at: None,
            captured_at: seeded_at,
            source: QuotaSource::Header,
            account_incarnation: Some(other_incarnation.to_owned()),
        }],
    );
    *captured.return_malformed_headers.lock().unwrap() = true;
    let resp_bad_hdr = client
        .post(format!(
            "http://{}:{}/v1/chat/completions",
            status.bind_address, status.port
        ))
        .json(&json!({
            "model": "gemini-2.5-pro",
            "messages": [{ "role": "user", "content": "malformed-headers" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bad_hdr.status(), StatusCode::OK);
    let after_malformed = OffsetDateTime::now_utc();
    assert!(
        cache
            .snapshots_for_account_incarnation_at(
                "gemini-cli",
                "gem-work",
                Some(&selected.account_incarnation),
                after_malformed,
            )
            .is_empty(),
        "malformed rate-limit headers must clear cached quota for the exact bound incarnation"
    );
    assert_eq!(
        cache
            .snapshots_for_account_incarnation_at(
                "gemini-cli",
                "gem-work",
                Some(other_incarnation),
                after_malformed,
            )
            .len(),
        1,
        "malformed rate-limit headers must not clobber a different incarnation's cached quota"
    );
    *captured.return_malformed_headers.lock().unwrap() = false;

    // Trigger HTTP 429 and confirm throttle cooldown is also scoped strictly to the exact incarnation.
    *captured.return_429.lock().unwrap() = true;
    let resp_429 = client
        .post(format!(
            "http://{}:{}/v1/chat/completions",
            status.bind_address, status.port
        ))
        .json(&json!({
            "model": "gemini-2.5-pro",
            "messages": [{ "role": "user", "content": "again" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
    let after = OffsetDateTime::now_utc();
    assert!(cache
        .throttle_until_for_incarnation_at(
            "gemini-cli",
            "gem-work",
            Some(&selected.account_incarnation),
            after
        )
        .is_some());
    assert!(cache
        .throttle_until_for_incarnation_at("gemini-cli", "gem-work", None, after)
        .is_none());

    // Stopping the relay releases SelectedUseLease so account deletion succeeds cleanly.
    relay.stop().await.unwrap();
    registry
        .delete("gemini-cli", "gem-work", Some(&store))
        .expect("stopping relay must release SelectedUseLease");
    upstream_task.abort();
}

#[test]
fn managed_relay_target_resolution_fails_closed_for_vendor_homes_missing_secrets_and_bad_urls() {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();

    // 1. Vendor-home OAuth account (e.g., gemini-cli OAuth or grok-cli) is strictly refused.
    let (_acc, _lease) = registry
        .begin_add_with_lease(
            "gemini-cli",
            "gem-oauth",
            "Gemini OAuth",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    let pending = registry.account("gemini-cli", "gem-oauth").unwrap();
    registry
        .complete_pending_with_commit(
            "gemini-cli",
            "gem-oauth",
            &pending.account_incarnation,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
            |_| Ok(()),
        )
        .unwrap();
    registry.select_complete("gemini-cli", "gem-oauth").unwrap();
    let gem_rules = vec![RouteRule {
        match_model: "gemini-*".to_owned(),
        provider_id: "gemini-cli".to_owned(),
        target_model: "gemini-2.5-pro".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let err = resolve_managed_account_relay_targets(
        &gem_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .err()
    .expect("vendor home must be refused");
    assert!(err.to_string().contains("vendor home"), "{err}");

    // 2. Unsupported vendor-home provider (grok-cli) is refused without touching disk.
    let grok_rules = vec![RouteRule {
        match_model: "grok-*".to_owned(),
        provider_id: "grok-cli".to_owned(),
        target_model: "grok-3".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    assert!(resolve_managed_account_relay_targets(
        &grok_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .is_err());

    // 3. Missing, empty, all-whitespace, or whitespace-padded secrets fail closed without echoing secret bytes.
    let secret_with_space = " FAKE-SECRET-DO-NOT-ECHO ";
    registry
        .add_with_secret(
            "gemini-cli",
            "gem-bad-key",
            "Gemini Bad Key",
            AuthKind::ApiKey,
            &Secret::new(secret_with_space.as_bytes().to_vec()),
            &store,
        )
        .unwrap();
    registry
        .select_complete("gemini-cli", "gem-bad-key")
        .unwrap();
    let bad_err = resolve_managed_account_relay_targets(
        &gem_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .err()
    .expect("whitespace-padded secret must be refused");
    assert!(
        !bad_err.to_string().contains("FAKE-SECRET-DO-NOT-ECHO"),
        "error must never echo secret bytes: {bad_err}"
    );

    // Empty secret fails closed.
    let secret_ref = SecretRef::for_account("gemini-cli", "gem-bad-key");
    store.put(&secret_ref, &Secret::new(Vec::new())).unwrap();
    assert!(resolve_managed_account_relay_targets(
        &gem_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .is_err());

    // All-whitespace secret fails closed.
    store
        .put(&secret_ref, &Secret::new(b"   \t ".to_vec()))
        .unwrap();
    assert!(resolve_managed_account_relay_targets(
        &gem_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .is_err());

    // Missing secret in CredentialStore fails closed with CredentialStoreUnavailable.
    store.delete(&secret_ref).unwrap();
    let missing_err = resolve_managed_account_relay_targets(
        &gem_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .err()
    .expect("missing secret must fail closed");
    assert!(
        matches!(missing_err, Error::CredentialStoreUnavailable(_)),
        "expected CredentialStoreUnavailable, got: {missing_err:?}"
    );

    // 4. Pending and Deleting accounts fail closed.
    let temp_states = tempfile::tempdir().unwrap();
    let state_registry =
        StoredAccountRegistry::new(temp_states.path().join("stored-accounts.json"));
    let state_store = MemoryCredentialStore::available();
    let (_pending_acc, pending_lease) = state_registry
        .begin_add_with_lease(
            "gemini-cli",
            "gem-pending",
            "Gemini Pending",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
        )
        .unwrap();
    assert!(
        resolve_managed_account_relay_targets(
            &gem_rules,
            &state_registry,
            &state_store,
            &ManagedRelayEndpointPolicy::new(),
        )
        .is_err(),
        "Pending account must never resolve"
    );
    drop(pending_lease);

    state_registry
        .add_with_secret(
            "gemini-cli",
            "gem-deleting",
            "Gemini Deleting",
            AuthKind::ApiKey,
            &Secret::new(b"FAKE-DELETING-KEY".to_vec()),
            &state_store,
        )
        .unwrap();
    state_registry
        .select_complete("gemini-cli", "gem-deleting")
        .unwrap();
    state_registry
        .begin_delete("gemini-cli", "gem-deleting")
        .unwrap();
    assert!(
        resolve_managed_account_relay_targets(
            &gem_rules,
            &state_registry,
            &state_store,
            &ManagedRelayEndpointPolicy::new(),
        )
        .is_err(),
        "Deleting account must fail closed"
    );

    // 5. Endpoint policy pins non-loopback HTTPS strictly to official vendor host(s) on port 443.
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("gemini-cli", "http://example.com/")
        .is_err());
    assert!(
        ManagedRelayEndpointPolicy::new()
            .with_endpoint_override("gemini-cli", "https://example.com/")
            .is_err(),
        "arbitrary third-party HTTPS host must be rejected to prevent API-key exfiltration"
    );
    assert!(
        ManagedRelayEndpointPolicy::new()
            .with_endpoint_override(
                "gemini-cli",
                "https://generativelanguage.googleapis.com:8443/"
            )
            .is_err(),
        "non-default port on vendor host must be rejected"
    );
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("gemini-cli", "https://generativelanguage.googleapis.com/")
        .is_ok());
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("gemini-cli", "http://127.0.0.1:8080/")
        .is_ok());
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("gemini-cli", "http://[::1]:8080/")
        .is_ok());

    // Claude Code API-key profile pins strictly to https://api.anthropic.com/ (port 443) or loopback.
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("claude-code", "http://api.anthropic.com/")
        .is_err());
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("claude-code", "https://example.com/")
        .is_err());
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("claude-code", "https://api.anthropic.com:8443/")
        .is_err());
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("claude-code", "https://api.anthropic.com/")
        .is_ok());
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("claude-code", "http://127.0.0.1:8081/")
        .is_ok());

    // 6. RoutedRelayTarget::with_account_incarnation enforces strict 32-char lowercase hex format.
    let make_dummy_target =
        || RelayTarget::new("http://127.0.0.1:8080/", WireFormat::GeminiGenerateContent).unwrap();
    assert!(
        RoutedRelayTarget::new("gemini-cli", "gem", make_dummy_target())
            .unwrap()
            .with_account_incarnation("not-a-valid-incarnation")
            .is_err()
    );
    assert!(
        RoutedRelayTarget::new("gemini-cli", "gem", make_dummy_target())
            .unwrap()
            .with_account_incarnation("0123456789ABCDEF0123456789ABCDEF")
            .is_err()
    );
    assert!(
        RoutedRelayTarget::new("gemini-cli", "gem", make_dummy_target())
            .unwrap()
            .with_account_incarnation("0123456789abcdef0123456789abcdef")
            .is_ok()
    );
}

#[tokio::test]
async fn unused_managed_target_does_not_retain_selected_use_lease_in_relay_server() {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();
    registry
        .add_with_secret(
            "gemini-cli",
            "gem-unused",
            "Gemini Unused",
            AuthKind::ApiKey,
            &Secret::new(b"FAKE-UNUSED-KEY".to_vec()),
            &store,
        )
        .unwrap();
    registry
        .select_complete("gemini-cli", "gem-unused")
        .unwrap();

    let gem_rules = vec![RouteRule {
        match_model: "gemini-*".to_owned(),
        provider_id: "gemini-cli".to_owned(),
        target_model: "gemini-2.5-pro".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let unused_managed = resolve_managed_account_relay_targets(
        &gem_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .unwrap();
    assert_eq!(unused_managed.len(), 1);

    // Start relay whose rules ONLY reference codex-cli, passing both codex-cli and the unused
    // gemini-cli managed target. RelayServer must drop the unreferenced managed target (and its
    // SelectedUseLease) rather than pinning an account no rule can route to.
    let codex_rules = vec![RouteRule {
        match_model: "gpt-*".to_owned(),
        provider_id: "codex-cli".to_owned(),
        target_model: "gpt-5".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let codex_target = RoutedRelayTarget::new(
        "codex-cli",
        "acct-codex",
        RelayTarget::new("http://127.0.0.1:9/", WireFormat::OpenAiResponses).unwrap(),
    )
    .unwrap();
    let mut targets = vec![codex_target];
    targets.extend(unused_managed);

    let cache = Arc::new(ObservedQuotaCache::new());
    let relay = RelayServer::start_routed_with_settings(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        codex_rules,
        RelaySettings::default(),
        targets,
        Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
        cache,
        Arc::new(CoreTranslator),
    )
    .await
    .unwrap();

    registry
        .delete("gemini-cli", "gem-unused", Some(&store))
        .expect("unreferenced managed target must not retain SelectedUseLease in RelayServer");

    relay.stop().await.unwrap();
}

struct RelayEnvGuard {
    keys: Vec<&'static str>,
}

impl RelayEnvGuard {
    fn clear(keys: &[&'static str]) -> Self {
        for key in keys {
            std::env::remove_var(key);
        }
        Self {
            keys: keys.to_vec(),
        }
    }
}

impl Drop for RelayEnvGuard {
    fn drop(&mut self) {
        for key in &self.keys {
            std::env::remove_var(key);
        }
    }
}

#[test]
fn resolve_routed_targets_preferring_environment_respects_env_managed_and_partial_fail_closed() {
    let _guard = RelayEnvGuard::clear(&[
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL",
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT",
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID",
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_HEADER",
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN",
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_URL",
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_DIALECT",
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_ACCOUNT_ID",
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_AUTH_HEADER",
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_AUTH_TOKEN",
    ]);

    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();
    registry
        .add_with_secret(
            "gemini-cli",
            "gem-managed",
            "Gemini Managed",
            AuthKind::ApiKey,
            &Secret::new(b"FAKE-MANAGED-PREFER-KEY".to_vec()),
            &store,
        )
        .unwrap();
    let selected = registry
        .select_complete_revision("gemini-cli", "gem-managed", None)
        .unwrap();

    let mixed_rules = vec![
        RouteRule {
            match_model: "gpt-*".to_owned(),
            provider_id: "codex-cli".to_owned(),
            target_model: "gpt-5".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        },
        RouteRule {
            match_model: "gemini-*".to_owned(),
            provider_id: "gemini-cli".to_owned(),
            target_model: "gemini-2.5-pro".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        },
    ];

    // 1. Default routed_targets_from_environment never touches CredentialStore or managed registry.
    assert!(routed_targets_from_environment(&mixed_rules)
        .unwrap()
        .is_empty());

    // 2. Env group for codex-cli + managed fallback for uncovered gemini-cli.
    std::env::set_var(
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL",
        "http://127.0.0.1:9001/",
    );
    std::env::set_var(
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT",
        "openai-responses",
    );
    std::env::set_var(
        "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID",
        "env-codex",
    );
    let combined = resolve_routed_targets_preferring_environment(
        &mixed_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .unwrap();
    assert_eq!(combined.len(), 2);
    let codex = combined
        .iter()
        .find(|t| t.provider_id() == "codex-cli")
        .unwrap();
    assert_eq!(codex.account_id(), "env-codex");
    assert_eq!(codex.account_incarnation(), None);
    let gemini = combined
        .iter()
        .find(|t| t.provider_id() == "gemini-cli")
        .unwrap();
    assert_eq!(gemini.account_id(), "gem-managed");
    assert_eq!(
        gemini.account_incarnation(),
        Some(selected.account_incarnation.as_str())
    );
    drop(combined);

    // 3. Explicit env group for gemini-cli takes precedence over managed account.
    std::env::set_var(
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_URL",
        "http://127.0.0.1:9002/",
    );
    std::env::set_var(
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_DIALECT",
        "gemini-generate-content",
    );
    std::env::set_var(
        "CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_ACCOUNT_ID",
        "env-gemini",
    );
    let env_preferred = resolve_routed_targets_preferring_environment(
        &mixed_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .unwrap();
    let gemini_env = env_preferred
        .iter()
        .find(|t| t.provider_id() == "gemini-cli")
        .unwrap();
    assert_eq!(gemini_env.account_id(), "env-gemini");
    assert_eq!(gemini_env.account_incarnation(), None);
    drop(env_preferred);

    // 4. Partial env group for gemini-cli fails closed instead of silently falling back to managed.
    std::env::remove_var("CODING_AGENT_MANAGER_RELAY_TARGET_GEMINI_CLI_DIALECT");
    let partial_err = resolve_routed_targets_preferring_environment(
        &mixed_rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .err()
    .expect("partial env group must fail closed rather than falling back to managed account");
    assert!(partial_err.to_string().contains("partial"), "{partial_err}");
}

#[tokio::test]
async fn live_http_sse_streaming_from_openai_responses_to_chat_anthropic_and_gemini() {
    // Realistic OpenAI Responses SSE ends by closing the stream right after `response.completed`
    // without a trailing `data: [DONE]` frame.
    let sse_payload_no_done = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_live_1\",\"model\":\"gpt-5\",\"created_at\":1700000001,\"status\":\"in_progress\",\"usage\":{\"input_tokens\":7,\"output_tokens\":0,\"total_tokens\":7}}}\n\n",
        "event: response.in_progress\n",
        "data: {\"type\":\"response.in_progress\",\"response\":{\"id\":\"resp_live_1\",\"status\":\"in_progress\"}}\n\n",
        "event: response.output_item.added\n",
        "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"msg_0\",\"type\":\"message\",\"role\":\"assistant\",\"status\":\"in_progress\",\"content\":[]}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"Hello \"}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"world\"}\n\n",
        "event: response.output_text.done\n",
        "data: {\"type\":\"response.output_text.done\",\"output_index\":0,\"content_index\":0,\"text\":\"Hello world\"}\n\n",
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_live_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":7,\"output_tokens\":4,\"total_tokens\":11}}}\n\n"
    )
    .to_owned();

    let sse_payload_with_done = format!("{sse_payload_no_done}data: [DONE]\n\n");

    let sse_payload_truncated = concat!(
        "event: response.created\n",
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_trunc_1\",\"model\":\"gpt-5\",\"created_at\":1700000001,\"status\":\"in_progress\"}}\n\n",
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"partial\"}\n\n"
    )
    .to_owned();

    let mode = Arc::new(Mutex::new((sse_payload_no_done, false)));
    let app = Router::new().route(
        "/v1/responses",
        post({
            let mode = Arc::clone(&mode);
            move || {
                let (payload, delay_eof) = mode.lock().unwrap().clone();
                async move {
                    let body = if delay_eof {
                        Body::from_stream(stream::unfold(Some(payload), |state| async move {
                            match state {
                                Some(chunk) => Some((Ok::<_, std::io::Error>(chunk), None)),
                                None => {
                                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                                    None
                                }
                            }
                        }))
                    } else {
                        Body::from(payload)
                    };
                    (
                        StatusCode::OK,
                        [("content-type", "text/event-stream; charset=utf-8")],
                        body,
                    )
                }
            }
        }),
    );
    let upstream_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, app).await.unwrap();
    });

    let rules = vec![RouteRule {
        match_model: "*".to_owned(),
        provider_id: "codex-cli".to_owned(),
        target_model: "gpt-5".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let target = RelayTarget::new(
        &format!("http://{upstream_addr}/"),
        WireFormat::OpenAiResponses,
    )
    .unwrap();
    let bound = RoutedRelayTarget::new("codex-cli", "acct-1", target).unwrap();
    let cache = Arc::new(ObservedQuotaCache::new());
    let relay = RelayServer::start_routed_with_settings(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        rules,
        RelaySettings::default(),
        vec![bound],
        Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
        cache,
        Arc::new(CoreTranslator),
    )
    .await
    .unwrap();
    let status = relay.status();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. Realistic Responses upstream closing cleanly right after `response.completed` (no `[DONE]`).
    let chat_resp = client
        .post(format!(
            "http://{}:{}/v1/chat/completions",
            status.bind_address, status.port
        ))
        .json(&json!({
            "model": "gpt-5",
            "stream": true,
            "messages": [{ "role": "user", "content": "hi" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(chat_resp.status(), StatusCode::OK);
    let chat_sse = chat_resp.text().await.unwrap();
    assert!(chat_sse.contains("\"content\":\"Hello \""), "{chat_sse}");
    assert!(chat_sse.contains("\"content\":\"world\""), "{chat_sse}");
    assert!(
        chat_sse.contains("\"finish_reason\":\"stop\""),
        "{chat_sse}"
    );
    assert_eq!(
        chat_sse.matches("data: [DONE]").count(),
        1,
        "EOF after response.completed must emit exactly one [DONE]: {chat_sse}"
    );

    let anth_resp = client
        .post(format!(
            "http://{}:{}/v1/messages",
            status.bind_address, status.port
        ))
        .json(&json!({
            "model": "claude-sonnet",
            "max_tokens": 128,
            "stream": true,
            "messages": [{ "role": "user", "content": "hi" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(anth_resp.status(), StatusCode::OK);
    let anth_sse = anth_resp.text().await.unwrap();
    assert!(anth_sse.contains("event: message_start"), "{anth_sse}");
    assert!(anth_sse.contains("\"text\":\"Hello \""), "{anth_sse}");
    assert!(anth_sse.contains("\"text\":\"world\""), "{anth_sse}");
    assert!(
        anth_sse.contains("\"stop_reason\":\"end_turn\""),
        "{anth_sse}"
    );
    assert_eq!(
        anth_sse.matches("event: message_stop").count(),
        1,
        "must emit exactly one message_stop: {anth_sse}"
    );

    let gem_resp = client
        .post(format!(
            "http://{}:{}/v1beta/models/gemini-2.5-pro:streamGenerateContent",
            status.bind_address, status.port
        ))
        .json(&json!({
            "contents": [{ "role": "user", "parts": [{ "text": "hi" }] }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(gem_resp.status(), StatusCode::OK);
    let gem_sse = gem_resp.text().await.unwrap();
    assert!(gem_sse.contains("\"text\":\"Hello \""), "{gem_sse}");
    assert!(gem_sse.contains("\"finishReason\":\"STOP\""), "{gem_sse}");

    // 2. Responses upstream WITH trailing `data: [DONE]` after `response.completed` still emits zero duplicate terminals.
    *mode.lock().unwrap() = (sse_payload_with_done, false);
    let chat_with_done = client
        .post(format!(
            "http://{}:{}/v1/chat/completions",
            status.bind_address, status.port
        ))
        .json(&json!({
            "model": "gpt-5",
            "stream": true,
            "messages": [{ "role": "user", "content": "hi" }]
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        chat_with_done.matches("data: [DONE]").count(),
        1,
        "trailing [DONE] after response.completed must not duplicate [DONE]: {chat_with_done}"
    );
    let anth_with_done = client
        .post(format!(
            "http://{}:{}/v1/messages",
            status.bind_address, status.port
        ))
        .json(&json!({
            "model": "claude-sonnet",
            "max_tokens": 128,
            "stream": true,
            "messages": [{ "role": "user", "content": "hi" }]
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        anth_with_done.matches("event: message_stop").count(),
        1,
        "trailing [DONE] after response.completed must not duplicate message_stop: {anth_with_done}"
    );

    // 3. Truncated Responses upstream closing cleanly mid-stream WITHOUT `response.completed` or `[DONE]`
    // MUST abort the downstream stream with an error instead of presenting a cut-off reply as complete
    // (tested both when EOF arrives immediately and when EOF arrives after headers + initial chunk flush).
    for delay_eof in [false, true] {
        *mode.lock().unwrap() = (sse_payload_truncated.clone(), delay_eof);
        for (url, payload) in [
            (
                format!(
                    "http://{}:{}/v1/chat/completions",
                    status.bind_address, status.port
                ),
                json!({
                    "model": "gpt-5",
                    "stream": true,
                    "messages": [{ "role": "user", "content": "trunc" }]
                }),
            ),
            (
                format!("http://{}:{}/v1/messages", status.bind_address, status.port),
                json!({
                    "model": "claude-sonnet",
                    "max_tokens": 128,
                    "stream": true,
                    "messages": [{ "role": "user", "content": "trunc" }]
                }),
            ),
            (
                format!(
                    "http://{}:{}/v1beta/models/gemini-2.5-pro:streamGenerateContent",
                    status.bind_address, status.port
                ),
                json!({
                    "contents": [{ "role": "user", "parts": [{ "text": "trunc" }] }]
                }),
            ),
        ] {
            let outcome = match client.post(url).json(&payload).send().await {
                Err(err) => Err(err),
                Ok(resp) => {
                    assert_eq!(resp.status(), StatusCode::OK);
                    resp.text().await
                }
            };
            assert!(
                outcome.is_err(),
                "truncated OpenAI Responses upstream EOF without response.completed (delay_eof={delay_eof}) must abort downstream stream, got: {outcome:?}"
            );
        }
    }

    relay.stop().await.unwrap();
    upstream_task.abort();
}

#[test]
fn openai_responses_stream_translator_rejects_mismatched_event_names_failures_and_out_of_order_events(
) {
    // Mismatched SSE event name vs JSON type fails closed.
    let mut tr = StreamTranslator::new(
        WireFormat::OpenAiResponses,
        WireFormat::OpenAiChatCompletions,
    );
    let err = tr
        .translate(SourceEvent {
            event_name: Some("response.in_progress"),
            data: br#"{"type":"response.created","response":{"id":"r1","model":"gpt-5"}}"#,
            terminal: false,
        })
        .unwrap_err();
    assert!(err.to_string().contains("event"), "{err}");

    // Event before response.created fails closed (even on Anthropic target).
    let mut tr_anth =
        StreamTranslator::new(WireFormat::OpenAiResponses, WireFormat::AnthropicMessages);
    assert!(tr_anth
        .translate(SourceEvent {
            event_name: Some("response.completed"),
            data: br#"{"type":"response.completed","response":{"status":"completed"}}"#,
            terminal: false,
        })
        .is_err());

    // response.failed fails closed explicitly.
    let mut tr_fail = StreamTranslator::new(
        WireFormat::OpenAiResponses,
        WireFormat::OpenAiChatCompletions,
    );
    tr_fail
        .translate(SourceEvent {
            event_name: Some("response.created"),
            data: br#"{"type":"response.created","response":{"id":"r2","model":"gpt-5"}}"#,
            terminal: false,
        })
        .unwrap();
    let fail_err = tr_fail
        .translate(SourceEvent {
            event_name: Some("response.failed"),
            data: br#"{"type":"response.failed","response":{"id":"r2","status":"failed"}}"#,
            terminal: false,
        })
        .unwrap_err();
    assert!(
        fail_err.to_string().contains("response.error"),
        "{fail_err}"
    );

    // Cross-dialect streaming INTO OpenAiResponses remains explicitly rejected (non-buffering invariant).
    let mut tr_to_resp =
        StreamTranslator::new(WireFormat::AnthropicMessages, WireFormat::OpenAiResponses);
    assert!(tr_to_resp
        .translate(SourceEvent {
            event_name: Some("message_start"),
            data: br#"{"type":"message_start","message":{"id":"m1","model":"claude"}}"#,
            terminal: false,
        })
        .is_err());

    // Duplicate response.created fails closed.
    let mut tr_dup = StreamTranslator::new(
        WireFormat::OpenAiResponses,
        WireFormat::OpenAiChatCompletions,
    );
    tr_dup
        .translate(SourceEvent {
            event_name: Some("response.created"),
            data: br#"{"type":"response.created","response":{"id":"r3","model":"gpt-5"}}"#,
            terminal: false,
        })
        .unwrap();
    assert!(tr_dup
        .translate(SourceEvent {
            event_name: Some("response.created"),
            data: br#"{"type":"response.created","response":{"id":"r3","model":"gpt-5"}}"#,
            terminal: false,
        })
        .is_err());

    // Early [DONE] before response.completed / response.incomplete fails closed.
    assert!(tr_dup
        .translate(SourceEvent {
            event_name: None,
            data: b"[DONE]",
            terminal: true,
        })
        .is_err());

    // Unsupported reasoning output_item.added fails closed (matching non-streaming translate.rs).
    assert!(tr_dup
        .translate(SourceEvent {
            event_name: Some("response.output_item.added"),
            data: br#"{"type":"response.output_item.added","output_index":0,"item":{"id":"rs_0","type":"reasoning","summary":[]}}"#,
            terminal: false,
        })
        .is_err());

    // Missing output_index on function_call item or function_call_arguments.delta fails closed.
    assert!(tr_dup
        .translate(SourceEvent {
            event_name: Some("response.output_item.added"),
            data: br#"{"type":"response.output_item.added","item":{"id":"fc_0","type":"function_call","call_id":"c0","name":"f"}}"#,
            terminal: false,
        })
        .is_err());
    tr_dup
        .translate(SourceEvent {
            event_name: Some("response.output_item.added"),
            data: br#"{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_0","type":"function_call","call_id":"c0","name":"f"}}"#,
            terminal: false,
        })
        .unwrap();
    assert!(tr_dup
        .translate(SourceEvent {
            event_name: Some("response.function_call_arguments.delta"),
            data: br#"{"type":"response.function_call_arguments.delta","delta":"{}"}"#,
            terminal: false,
        })
        .is_err());

    // Non-terminal event received AFTER response.completed fails closed.
    tr_dup
        .translate(SourceEvent {
            event_name: Some("response.completed"),
            data: br#"{"type":"response.completed","response":{"id":"r3","status":"completed"}}"#,
            terminal: false,
        })
        .unwrap();
    assert!(tr_dup
        .translate(SourceEvent {
            event_name: Some("response.output_text.delta"),
            data: br#"{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"late"}"#,
            terminal: false,
        })
        .is_err());
}

#[test]
fn openai_responses_to_anthropic_closes_tool_block_before_text_and_rejects_interleaved_tool_deltas()
{
    // 1. Text arriving after a tool call closes block 0 (tool_use) before opening block 1 (text).
    let mut tr = StreamTranslator::new(WireFormat::OpenAiResponses, WireFormat::AnthropicMessages);
    let mut emitted = Vec::new();
    for event in [
        SourceEvent {
            event_name: Some("response.created"),
            data: br#"{"type":"response.created","response":{"id":"r_order","model":"gpt-5"}}"#,
            terminal: false,
        },
        SourceEvent {
            event_name: Some("response.output_item.added"),
            data: br#"{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_0","type":"function_call","call_id":"call_1","name":"lookup"}}"#,
            terminal: false,
        },
        SourceEvent {
            event_name: Some("response.function_call_arguments.delta"),
            data: br#"{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"q\":\"ok\"}"}"#,
            terminal: false,
        },
        SourceEvent {
            event_name: Some("response.output_text.delta"),
            data: br#"{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"after-tool"}"#,
            terminal: false,
        },
        SourceEvent {
            event_name: Some("response.completed"),
            data: br#"{"type":"response.completed","response":{"id":"r_order","status":"completed"}}"#,
            terminal: false,
        },
    ] {
        emitted.extend(tr.translate(event).unwrap());
    }

    let names: Vec<Option<&str>> = emitted.iter().map(|e| e.event_name.as_deref()).collect();
    assert_eq!(
        names,
        vec![
            Some("message_start"),
            Some("content_block_start"),
            Some("content_block_delta"),
            Some("content_block_stop"),
            Some("content_block_start"),
            Some("content_block_delta"),
            Some("content_block_stop"),
            Some("message_delta"),
            Some("message_stop"),
        ]
    );
    let block0_start: Value = serde_json::from_slice(&emitted[1].data).unwrap();
    let block0_stop: Value = serde_json::from_slice(&emitted[3].data).unwrap();
    let block1_start: Value = serde_json::from_slice(&emitted[4].data).unwrap();
    let block1_delta: Value = serde_json::from_slice(&emitted[5].data).unwrap();
    let block1_stop: Value = serde_json::from_slice(&emitted[6].data).unwrap();
    assert_eq!(block0_start["index"], 0);
    assert_eq!(block0_start["content_block"]["type"], "tool_use");
    assert_eq!(block0_stop["index"], 0);
    assert_eq!(block1_start["index"], 1);
    assert_eq!(block1_start["content_block"]["type"], "text");
    assert_eq!(block1_delta["index"], 1);
    assert_eq!(block1_delta["delta"]["text"], "after-tool");
    assert_eq!(block1_stop["index"], 1);

    // 2. Interleaved tool argument delta for a non-active tool_use block fails closed.
    let mut tr_interleaved =
        StreamTranslator::new(WireFormat::OpenAiResponses, WireFormat::AnthropicMessages);
    tr_interleaved
        .translate(SourceEvent {
            event_name: Some("response.created"),
            data: br#"{"type":"response.created","response":{"id":"r_inter","model":"gpt-5"}}"#,
            terminal: false,
        })
        .unwrap();
    tr_interleaved
        .translate(SourceEvent {
            event_name: Some("response.output_item.added"),
            data: br#"{"type":"response.output_item.added","output_index":0,"item":{"id":"fc_0","type":"function_call","call_id":"call_a","name":"first"}}"#,
            terminal: false,
        })
        .unwrap();
    tr_interleaved
        .translate(SourceEvent {
            event_name: Some("response.output_item.added"),
            data: br#"{"type":"response.output_item.added","output_index":1,"item":{"id":"fc_1","type":"function_call","call_id":"call_b","name":"second"}}"#,
            terminal: false,
        })
        .unwrap();
    let interleaved_err = tr_interleaved
        .translate(SourceEvent {
            event_name: Some("response.function_call_arguments.delta"),
            data: br#"{"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"stale\":1}"}"#,
            terminal: false,
        })
        .unwrap_err();
    assert!(
        interleaved_err.to_string().contains("interleaved"),
        "{interleaved_err}"
    );
}

#[derive(Default)]
struct CapturedAnthropicUpstream {
    api_keys: Mutex<Vec<Option<String>>>,
    versions: Mutex<Vec<Option<String>>>,
    auth_headers: Mutex<Vec<Option<String>>>,
    return_429: Mutex<bool>,
}

async fn fake_anthropic_messages(
    State(captured): State<Arc<CapturedAnthropicUpstream>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    captured.api_keys.lock().unwrap().push(
        headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    );
    captured.versions.lock().unwrap().push(
        headers
            .get("anthropic-version")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    );
    captured.auth_headers.lock().unwrap().push(
        headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    );
    if *captured.return_429.lock().unwrap() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [
                ("content-type", "application/json"),
                ("retry-after", "45"),
                ("anthropic-ratelimit-requests-limit", "50"),
                ("anthropic-ratelimit-requests-remaining", "0"),
            ],
            json!({ "type": "error", "error": { "type": "rate_limit_error", "message": "slow down" } })
                .to_string(),
        );
    }
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("retry-after", "0"),
            ("anthropic-ratelimit-requests-limit", "50"),
            ("anthropic-ratelimit-requests-remaining", "25"),
        ],
        json!({
            "id": "msg_fake_claude_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-6",
            "content": [{ "type": "text", "text": "claude-managed-ok" }],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": { "input_tokens": 6, "output_tokens": 3 }
        })
        .to_string(),
    )
}

#[tokio::test]
async fn managed_claude_api_key_target_injects_x_api_key_retains_lease_and_refuses_vendor_home() {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();

    // 1. Claude OAuth vendor-home account is strictly refused without reading disk.
    let (_oauth, oauth_lease) = registry
        .begin_add_with_lease(
            "claude-code",
            "claude-oauth",
            "Claude OAuth",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .unwrap();
    let pending = registry.account("claude-code", "claude-oauth").unwrap();
    registry
        .complete_pending_with_commit(
            "claude-code",
            "claude-oauth",
            &pending.account_incarnation,
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
            |_| Ok(()),
        )
        .unwrap();
    drop(oauth_lease);
    registry
        .select_complete("claude-code", "claude-oauth")
        .unwrap();

    let rules = vec![RouteRule {
        match_model: "claude-*".to_owned(),
        provider_id: "claude-code".to_owned(),
        target_model: "claude-sonnet-4-6".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let oauth_err = resolve_managed_account_relay_targets(
        &rules,
        &registry,
        &store,
        &ManagedRelayEndpointPolicy::new(),
    )
    .err()
    .expect("Claude vendor-home OAuth must be refused");
    assert!(oauth_err.to_string().contains("vendor home"), "{oauth_err}");

    // 2. Complete selected CredentialStore API-key Claude account binds cleanly.
    let sentinel = "FAKE-MANAGED-ANTHROPIC-KEY-445566";
    registry
        .add_with_secret(
            "claude-code",
            "claude-api",
            "Claude API Key",
            AuthKind::ApiKey,
            &Secret::new(sentinel.as_bytes().to_vec()),
            &store,
        )
        .unwrap();
    let selected = registry
        .select_complete_revision("claude-code", "claude-api", None)
        .unwrap();

    let captured = Arc::new(CapturedAnthropicUpstream::default());
    let app = Router::new()
        .route("/v1/messages", post(fake_anthropic_messages))
        .with_state(Arc::clone(&captured));
    let upstream_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        axum::serve(upstream_listener, app).await.unwrap();
    });

    let endpoints = ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("claude-code", format!("http://{upstream_addr}/"))
        .unwrap();
    let targets =
        resolve_managed_account_relay_targets(&rules, &registry, &store, &endpoints).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].provider_id(), "claude-code");
    assert_eq!(targets[0].account_id(), "claude-api");
    assert_eq!(
        targets[0].account_incarnation(),
        Some(selected.account_incarnation.as_str())
    );

    let cache = Arc::new(ObservedQuotaCache::new());
    let relay = RelayServer::start_routed_with_settings(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        rules,
        RelaySettings::default(),
        targets,
        Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
        Arc::clone(&cache),
        Arc::new(CoreTranslator),
    )
    .await
    .unwrap();
    let status = relay.status();

    // Active SelectedUseLease prevents deletion while relay is running.
    assert!(registry.begin_delete("claude-code", "claude-api").is_err());

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let resp = client
        .post(format!(
            "http://{}:{}/v1/chat/completions",
            status.bind_address, status.port
        ))
        .header("x-api-key", "FAKE-CLIENT-KEY-MUST-BE-STRIPPED")
        .header(
            "authorization",
            "Bearer FAKE-CLIENT-BEARER-MUST-BE-STRIPPED",
        )
        .json(&json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 128,
            "messages": [{ "role": "user", "content": "hi" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["choices"][0]["message"]["content"],
        "claude-managed-ok"
    );

    assert_eq!(
        captured.api_keys.lock().unwrap().as_slice(),
        &[Some(sentinel.to_owned())]
    );
    assert_eq!(
        captured.versions.lock().unwrap().as_slice(),
        &[Some("2023-06-01".to_owned())]
    );
    assert_eq!(captured.auth_headers.lock().unwrap().as_slice(), &[None]);

    let now = OffsetDateTime::now_utc();
    assert_eq!(
        cache
            .snapshots_for_account_incarnation_at(
                "claude-code",
                "claude-api",
                Some(&selected.account_incarnation),
                now,
            )
            .len(),
        1
    );
    assert!(cache
        .snapshots_for_account_incarnation_at("claude-code", "claude-api", None, now)
        .is_empty());

    *captured.return_429.lock().unwrap() = true;
    let resp_429 = client
        .post(format!(
            "http://{}:{}/v1/chat/completions",
            status.bind_address, status.port
        ))
        .json(&json!({
            "model": "claude-sonnet-4-6",
            "max_tokens": 128,
            "messages": [{ "role": "user", "content": "retry" }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
    let after = OffsetDateTime::now_utc();
    assert!(cache
        .throttle_until_for_incarnation_at(
            "claude-code",
            "claude-api",
            Some(&selected.account_incarnation),
            after,
        )
        .is_some());
    assert!(cache
        .throttle_until_for_incarnation_at("claude-code", "claude-api", None, after)
        .is_none());

    relay.stop().await.unwrap();
    registry
        .delete("claude-code", "claude-api", Some(&store))
        .expect("stopping relay must release SelectedUseLease");
    upstream_task.abort();
}

fn gemini_rule() -> RouteRule {
    RouteRule {
        match_model: "gemini-*".to_owned(),
        provider_id: "gemini-cli".to_owned(),
        target_model: "gemini-2.5-pro".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }
}

fn register_gemini_accounts(
    registry: &StoredAccountRegistry,
    store: &MemoryCredentialStore,
    accounts: &[(&str, &str)],
) {
    for (id, key) in accounts {
        registry
            .add_with_secret(
                "gemini-cli",
                id,
                id,
                AuthKind::ApiKey,
                &Secret::new(key.as_bytes().to_vec()),
                store,
            )
            .unwrap();
    }
}

#[test]
fn auto_policy_resolves_every_complete_account_with_independent_leases() {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();
    register_gemini_accounts(
        &registry,
        &store,
        &[("gem-a", "FAKE-KEY-A"), ("gem-b", "FAKE-KEY-B")],
    );
    registry
        .select_complete_revision("gemini-cli", "gem-a", None)
        .unwrap();
    let rules = vec![gemini_rule()];
    let endpoints = ManagedRelayEndpointPolicy::new();

    // The legacy entry point still resolves only the selected account.
    let selected_only =
        resolve_managed_account_relay_targets(&rules, &registry, &store, &endpoints).unwrap();
    assert_eq!(selected_only.len(), 1);
    assert_eq!(selected_only[0].account_id(), "gem-a");
    drop(selected_only);

    let all =
        resolve_all_managed_account_relay_targets(&rules, &registry, &store, &endpoints).unwrap();
    let mut ids: Vec<&str> = all.iter().map(|target| target.account_id()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["gem-a", "gem-b"]);
    for target in &all {
        let account = registry.account("gemini-cli", target.account_id()).unwrap();
        assert_eq!(
            target.account_incarnation(),
            Some(account.account_incarnation.as_str())
        );
        // Each account holds its own lease, selected or not.
        assert!(registry
            .begin_delete("gemini-cli", target.account_id())
            .is_err());
    }
    drop(all);
    registry.begin_delete("gemini-cli", "gem-b").unwrap();
}

#[test]
fn selection_policy_chooses_all_accounts_or_only_the_pinned_account() {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();
    register_gemini_accounts(
        &registry,
        &store,
        &[("gem-a", "FAKE-KEY-A"), ("gem-b", "FAKE-KEY-B")],
    );
    registry
        .select_complete_revision("gemini-cli", "gem-a", None)
        .unwrap();
    let rules = vec![gemini_rule()];
    let endpoints = ManagedRelayEndpointPolicy::new();
    let data_dir = temp.path().join("data");
    let mut policies = SelectionPolicyStore::load(&data_dir).unwrap();

    let auto = resolve_managed_account_relay_targets_with_policy(
        &rules, &registry, &store, &endpoints, &policies,
    )
    .unwrap();
    assert_eq!(auto.len(), 2, "the default policy is Auto");
    drop(auto);

    // Pin the account that is NOT the registry-selected one.
    policies.set_pinned("gemini-cli", "gem-b").unwrap();
    let pinned = resolve_managed_account_relay_targets_with_policy(
        &rules, &registry, &store, &endpoints, &policies,
    )
    .unwrap();
    assert_eq!(pinned.len(), 1);
    assert_eq!(pinned[0].account_id(), "gem-b");
    // Only the pinned account is leased; the other can still be mutated.
    assert!(registry.begin_delete("gemini-cli", "gem-b").is_err());
    drop(pinned);

    policies.set_pinned("gemini-cli", "gem-missing").unwrap();
    assert!(resolve_managed_account_relay_targets_with_policy(
        &rules, &registry, &store, &endpoints, &policies,
    )
    .is_err());

    policies.set_auto("gemini-cli").unwrap();
    let back_to_auto = resolve_managed_account_relay_targets_with_policy(
        &rules, &registry, &store, &endpoints, &policies,
    )
    .unwrap();
    assert_eq!(back_to_auto.len(), 2);
}

#[test]
fn auto_policy_skips_unusable_accounts_but_fails_closed_when_none_remain() {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();
    register_gemini_accounts(
        &registry,
        &store,
        &[("gem-good", "FAKE-KEY-GOOD"), ("gem-bad", " FAKE-KEY-BAD ")],
    );
    let rules = vec![gemini_rule()];
    let endpoints = ManagedRelayEndpointPolicy::new();

    let targets =
        resolve_all_managed_account_relay_targets(&rules, &registry, &store, &endpoints).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].account_id(), "gem-good");
    drop(targets);

    let only_bad_temp = tempfile::tempdir().unwrap();
    let only_bad = StoredAccountRegistry::new(only_bad_temp.path().join("stored-accounts.json"));
    register_gemini_accounts(&only_bad, &store, &[("gem-bad", " FAKE-KEY-BAD ")]);
    let error = resolve_all_managed_account_relay_targets(&rules, &only_bad, &store, &endpoints)
        .err()
        .expect("no usable account must fail closed");
    assert!(!error.to_string().contains("FAKE-KEY"), "{error}");

    let empty_temp = tempfile::tempdir().unwrap();
    let empty = StoredAccountRegistry::new(empty_temp.path().join("stored-accounts.json"));
    assert!(resolve_all_managed_account_relay_targets(&rules, &empty, &store, &endpoints).is_err());
}

#[derive(Default)]
struct KeyedUpstream {
    keys: Mutex<Vec<String>>,
}

/// Rate-limits `FAKE-KEY-A` and serves every other key.
async fn keyed_gemini_generate(
    State(captured): State<Arc<KeyedUpstream>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let key = headers
        .get("x-goog-api-key")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    captured.keys.lock().unwrap().push(key.clone());
    if key == "FAKE-KEY-A" {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("content-type", "application/json"), ("retry-after", "120")],
            json!({ "error": { "message": "rate limited" } }).to_string(),
        );
    }
    (
        StatusCode::OK,
        [("content-type", "application/json"), ("retry-after", "0")],
        json!({
            "responseId": "FAKE-gem-resp-2",
            "modelVersion": "gemini-2.5-pro",
            "candidates": [{
                "index": 0,
                "content": { "role": "model", "parts": [{ "text": "sibling-ok" }] },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 1,
                "candidatesTokenCount": 1,
                "totalTokenCount": 2
            }
        })
        .to_string(),
    )
}

#[tokio::test]
async fn managed_multi_account_relay_fails_over_to_a_sibling_account_on_429() {
    let temp = tempfile::tempdir().unwrap();
    let registry = StoredAccountRegistry::new(temp.path().join("stored-accounts.json"));
    let store = MemoryCredentialStore::available();
    register_gemini_accounts(
        &registry,
        &store,
        &[("gem-a", "FAKE-KEY-A"), ("gem-b", "FAKE-KEY-B")],
    );
    registry
        .select_complete_revision("gemini-cli", "gem-a", None)
        .unwrap();

    let captured = Arc::new(KeyedUpstream::default());
    let app = Router::new()
        .route("/v1beta/models/{model_action}", post(keyed_gemini_generate))
        .with_state(Arc::clone(&captured));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let rules = vec![gemini_rule()];
    let endpoints = ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("gemini-cli", format!("http://{upstream_addr}/"))
        .unwrap();
    let targets =
        resolve_all_managed_account_relay_targets(&rules, &registry, &store, &endpoints).unwrap();
    assert_eq!(targets.len(), 2);

    let cache = Arc::new(ObservedQuotaCache::new());
    let relay = RelayServer::start_routed_with_settings(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        rules,
        RelaySettings::default(),
        targets,
        Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
        Arc::clone(&cache),
        Arc::new(CoreTranslator),
    )
    .await
    .unwrap();
    let status = relay.status();

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for _ in 0..2 {
        let response = client
            .post(format!(
                "http://{}:{}/v1/chat/completions",
                status.bind_address, status.port
            ))
            .json(&json!({
                "model": "gemini-2.5-pro",
                "messages": [{ "role": "user", "content": "hi" }]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["choices"][0]["message"]["content"], "sibling-ok");
    }
    // The first request hits the rate-limited account and fails over to its
    // sibling; the second skips the throttled account entirely.
    assert_eq!(
        captured.keys.lock().unwrap().as_slice(),
        ["FAKE-KEY-A", "FAKE-KEY-B", "FAKE-KEY-B"]
    );

    relay.stop().await.unwrap();
    upstream_task.abort();
}
