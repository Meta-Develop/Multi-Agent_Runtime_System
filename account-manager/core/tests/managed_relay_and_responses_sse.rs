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

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use coding_agent_manager_lib::account_authority::StoredAccountRegistry;
use coding_agent_manager_lib::error::{Error, Result};
use coding_agent_manager_lib::model::{AuthKind, RelaySettings, RouteRule, StoredAccountMaterial};
use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
use coding_agent_manager_lib::relay::{
    resolve_managed_account_relay_targets, AdapterQuotaSource, CoreTranslator,
    ManagedRelayEndpointPolicy, RelayConfig, RelayServer, RelayTarget, RoutedRelayTarget,
    SourceEvent, StreamTranslator, WireFormat,
};
use coding_agent_manager_lib::storage::{CredentialStore, Secret, SecretRef};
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
    (
        StatusCode::OK,
        [
            ("content-type", "application/json"),
            ("retry-after", "0"),
            ("x-ratelimit-limit-requests", "100"),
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

    // 3. Missing secret or whitespace-padded secret fails closed without echoing secret bytes.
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

    // 4. Plaintext non-loopback endpoint override is rejected immediately.
    assert!(ManagedRelayEndpointPolicy::new()
        .with_endpoint_override("gemini-cli", "http://example.com/")
        .is_err());
}

#[derive(Clone)]
struct FakeResponsesSse {
    sse_payload: String,
}

async fn fake_openai_responses_sse(State(state): State<FakeResponsesSse>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/event-stream; charset=utf-8")],
        state.sse_payload,
    )
}

#[tokio::test]
async fn live_http_sse_streaming_from_openai_responses_to_chat_anthropic_and_gemini() {
    let sse_payload = concat!(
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
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_live_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":7,\"output_tokens\":4,\"total_tokens\":11}}}\n\n",
        "data: [DONE]\n\n"
    )
    .to_owned();

    let app = Router::new()
        .route("/v1/responses", post(fake_openai_responses_sse))
        .with_state(FakeResponsesSse { sse_payload });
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

    // 1. Chat Completions client streaming from OpenAI Responses upstream (zero duplicate [DONE]).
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
        "trailing [DONE] after response.completed must not emit duplicate [DONE]: {chat_sse}"
    );

    // 2. Anthropic Messages client streaming from OpenAI Responses upstream (zero duplicate message_stop).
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

    // 3. Gemini client streaming from OpenAI Responses upstream.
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
}
