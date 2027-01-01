//! Integration tests for FR-5 quota observation, Claude LaunchTool switching,
//! FR-9 reasoning budget precedence, and live relay header quota capture.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use coding_agent_manager_lib::model::{
    AuthKind, QuotaSnapshot, QuotaSource, ReasoningBudgetConfig, ReasoningEffort, RelaySettings,
    RouteRule, StoredAccountMaterial, StoredAccountMetadata, StoredAccountState,
};
use coding_agent_manager_lib::paths::usage_ledger_path;
use coding_agent_manager_lib::providers::claude_code::ClaudeCodeAdapter;
use coding_agent_manager_lib::providers::codex_cli::{
    parse_codex_rate_limits_lines, CodexCliAdapter,
};
use coding_agent_manager_lib::providers::gemini_cli::{
    parse_gemini_user_quota_response, GeminiCliAdapter,
};
use coding_agent_manager_lib::providers::{launch_spec_for, ProviderAdapter};
use coding_agent_manager_lib::quota_cache::ObservedQuotaCache;
use coding_agent_manager_lib::relay::{
    translate_request, AdapterQuotaSource, CoreTranslator, RelayConfig, RelayServer, RelayTarget,
    RoutedRelayTarget, TranslationContext, WireFormat,
};
use coding_agent_manager_lib::reset_override::{
    ManualResetOverride, ResetOverrideSource, ResetOverrideStore,
};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

fn fixed_time() -> OffsetDateTime {
    OffsetDateTime::parse("2026-12-20T00:00:00Z", &Rfc3339).expect("fixed timestamp")
}

#[test]
fn codex_quota_runner_parses_primary_secondary_and_plan_label() {
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");

    fn stub_probe(_codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        Ok(concat!(
            "{\"id\":1,\"result\":{\"userAgent\":\"codex\"}}\n",
            "{\"id\":2,\"result\":{\"rateLimits\":{",
            "\"limitId\":\"codex\",",
            "\"planType\":\"pro\",",
            "\"primary\":{\"usedPercent\":24,\"windowDurationMins\":300,\"resetsAt\":1797735600},",
            "\"secondary\":{\"usedPercent\":60,\"windowDurationMins\":10080,\"resetsAt\":1798336800}",
            "}}}\n"
        )
        .as_bytes()
        .to_vec())
    }

    let adapter = CodexCliAdapter::with_home(home.path())
        .with_data_dir(data.path())
        .with_quota_runner(stub_probe);

    // Without a verified live `~/.codex/auth.json`, ambient quota must fail closed
    // with no signal rather than attributing an unverified identity.
    assert!(adapter.quota().expect("no live auth").is_empty());

    let auth_bytes = br#"{"tokens":{"access_token":"tok","account_id":"acct_123456"}}"#;
    std::fs::create_dir_all(home.path().join(".codex")).expect("mkdir live");
    std::fs::write(home.path().join(".codex/auth.json"), auth_bytes).expect("write live");

    let snapshots = adapter.quota().expect("codex quota");
    assert_eq!(snapshots.len(), 2);
    assert_eq!(snapshots[0].account_id, "codex-cli-on-disk");
    assert_eq!(snapshots[0].window_label.as_deref(), Some("codex:5h"));
    assert!((snapshots[0].utilization - 0.24).abs() < 1e-6);
    assert_eq!(snapshots[0].source, QuotaSource::Api);
    assert!(snapshots[0].resets_at.is_some());
    assert_eq!(snapshots[1].window_label.as_deref(), Some("codex:7d"));
    assert!((snapshots[1].utilization - 0.60).abs() < 1e-6);
    assert_eq!(adapter.plan_label().expect("plan").as_deref(), Some("pro"));

    let bad = br#"{"id":2,"result":{"rateLimits":{"primary":{"usedPercent":140}}}}"#;
    assert!(parse_codex_rate_limits_lines("acct", bad, fixed_time()).is_err());

    // When live `~/.codex/auth.json` matches a stored copy ("work"), ambient
    // quota attribution matches that active stored account ID instead of the
    // suppressed `codex-cli-on-disk` ID.
    let stored_dir = data.path().join("accounts/codex-cli/work");
    std::fs::create_dir_all(&stored_dir).expect("mkdir stored");
    std::fs::write(stored_dir.join("auth.json"), auth_bytes).expect("write stored");

    let active_snapshots = adapter.quota().expect("active stored quota");
    assert_eq!(active_snapshots.len(), 2);
    assert_eq!(active_snapshots[0].account_id, "work");

    // Damaged live auth.json must fail closed instead of substituting ON_DISK_ACCOUNT_ID.
    std::fs::write(home.path().join(".codex/auth.json"), b"{not valid json").expect("corrupt");
    assert!(adapter.quota().is_err());
}

#[test]
fn gemini_quota_parser_reads_buckets_and_ignores_synthesized_limit_placeholders() {
    let payload = json!({
        "buckets": [
            {
                "modelId": "gemini-2.5-pro",
                "tokenType": "REQUESTS",
                "remainingFraction": 0.35,
                "resetTime": "2026-12-20T05:00:00Z"
            },
            {
                "modelId": "gemini-2.5-flash",
                "limit": 100
            }
        ]
    });

    let snapshots =
        parse_gemini_user_quota_response("gem-acct", &payload, fixed_time()).expect("parse");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].account_id, "gem-acct");
    assert_eq!(snapshots[0].model.as_deref(), Some("gemini-2.5-pro"));
    assert_eq!(snapshots[0].window_label.as_deref(), Some("REQUESTS"));
    assert!((snapshots[0].utilization - 0.65).abs() < 1e-6);
    assert_eq!(
        snapshots[0].resets_at.as_deref(),
        Some("2026-12-20T05:00:00Z")
    );
    assert_eq!(snapshots[0].source, QuotaSource::Api);

    fn stub_gemini(_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        Ok(br#"{"buckets":[{"modelId":"gemini-2.5-pro","remainingFraction":0.8}]}"#.to_vec())
    }
    let home = tempfile::tempdir().expect("home");
    let adapter = GeminiCliAdapter::with_home(home.path()).with_quota_runner(stub_gemini);
    let live = adapter.quota().expect("gemini quota");
    assert_eq!(live.len(), 1);
    assert!((live[0].utilization - 0.2).abs() < 1e-6);

    let out_of_range = json!({"buckets": [{"remainingFraction": 1.5}]});
    assert!(parse_gemini_user_quota_response("gem-acct", &out_of_range, fixed_time()).is_err());
}

#[test]
fn claude_code_launch_spec_validates_isolated_oauth_and_api_key_accounts() {
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    let managed = data.path().join("accounts/claude-code/work");
    std::fs::create_dir_all(&managed).expect("mkdir managed");
    std::fs::write(
        managed.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"FAKE-token","refreshToken":"FAKE-refresh","expiresAt":1893456000000}}"#,
    )
    .expect("write credentials");
    std::fs::write(
        managed.join(".claude.json"),
        r#"{"oauthAccount":{"accountUuid":"acct-uuid","billingType":"max"}}"#,
    )
    .expect("write claude json");

    let adapter = ClaudeCodeAdapter::with_home(home.path()).with_data_dir(data.path());

    let oauth_account = StoredAccountMetadata {
        id: "work".to_owned(),
        provider_id: "claude-code".to_owned(),
        label: "Work".to_owned(),
        auth_kind: AuthKind::OAuth,
        state: StoredAccountState::Complete,
        material: StoredAccountMaterial::VendorHome,
        is_selected: true,
        account_incarnation: "0123456789abcdef0123456789abcdef".to_owned(),
    };
    let oauth_spec = launch_spec_for(&adapter, &oauth_account).expect("oauth launch spec");
    assert!(!oauth_spec.requires_credential());
    let oauth_removals = oauth_spec.environment_removals();
    assert!(oauth_removals.contains(&"ANTHROPIC_API_KEY".to_owned()));
    assert!(oauth_removals.contains(&"ANTHROPIC_AUTH_TOKEN".to_owned()));
    assert!(oauth_removals.contains(&"CLAUDE_CODE_OAUTH_TOKEN".to_owned()));
    let oauth_plain: Vec<String> = oauth_spec
        .plain_environment()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert!(oauth_plain.contains(&"CLAUDE_CONFIG_DIR".to_owned()));
    assert!(oauth_plain.contains(&"CLAUDE_SECURESTORAGE_CONFIG_DIR".to_owned()));

    // Registry selection must surface `is_selected_for_launch` on local Claude listings.
    let registry = coding_agent_manager_lib::account_authority::StoredAccountRegistry::new(
        data.path().join("stored-accounts.json"),
    );
    registry
        .begin_add(
            "claude-code",
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .expect("begin work");
    registry
        .complete_add("claude-code", "work")
        .expect("complete work");
    registry
        .select_complete("claude-code", "work")
        .expect("select work");
    let listed = adapter.list_accounts().expect("list claude");
    let work_row = listed
        .iter()
        .find(|row| row.id == "work")
        .expect("work row");
    assert!(work_row.is_selected_for_launch);

    let api_key_account = StoredAccountMetadata {
        id: "api-work".to_owned(),
        provider_id: "claude-code".to_owned(),
        label: "API Work".to_owned(),
        auth_kind: AuthKind::ApiKey,
        state: StoredAccountState::Complete,
        material: StoredAccountMaterial::CredentialStore,
        is_selected: false,
        account_incarnation: "fedcba9876543210fedcba9876543210".to_owned(),
    };
    let api_spec = launch_spec_for(&adapter, &api_key_account).expect("api launch spec");
    assert!(api_spec.requires_credential());
    let api_removals = api_spec.environment_removals();
    assert!(api_removals.contains(&"ANTHROPIC_AUTH_TOKEN".to_owned()));
    assert!(api_removals.contains(&"CLAUDE_CODE_OAUTH_TOKEN".to_owned()));
    let api_plan = adapter
        .managed_account_plan_for(AuthKind::ApiKey)
        .expect("claude-code manages ApiKey accounts in VendorHome");
    assert_eq!(api_plan.auth_kind, AuthKind::ApiKey);
    assert_eq!(api_plan.material, StoredAccountMaterial::VendorHome);

    let incomplete = StoredAccountMetadata {
        state: StoredAccountState::Pending,
        ..oauth_account
    };
    assert!(launch_spec_for(&adapter, &incomplete).is_err());
}

#[test]
fn fr9_reasoning_precedence_applies_on_same_and_cross_dialect_requests() {
    let default_low = ReasoningBudgetConfig::Effort {
        effort: ReasoningEffort::Low,
    };
    let route_high = ReasoningBudgetConfig::Effort {
        effort: ReasoningEffort::High,
    };
    let base_chat = serde_json::to_vec(&json!({
        "model": "gpt-5",
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .expect("json");

    // 1. User default applies on same-dialect when request & route omit reasoning.
    let same_default = translate_request(
        WireFormat::OpenAiChatCompletions,
        WireFormat::OpenAiChatCompletions,
        TranslationContext {
            target_model: Some("gpt-5"),
            default_reasoning: Some(&default_low),
            ..TranslationContext::default()
        },
        &base_chat,
    )
    .expect("same-dialect default");
    let parsed: Value = serde_json::from_slice(&same_default.body).expect("parse");
    assert_eq!(parsed["reasoning_effort"], "low");

    // 2. Per-route override beats user default.
    let same_route = translate_request(
        WireFormat::OpenAiChatCompletions,
        WireFormat::OpenAiChatCompletions,
        TranslationContext {
            target_model: Some("gpt-5"),
            default_reasoning: Some(&default_low),
            route_reasoning: Some(&route_high),
            ..TranslationContext::default()
        },
        &base_chat,
    )
    .expect("same-dialect route");
    let parsed: Value = serde_json::from_slice(&same_route.body).expect("parse");
    assert_eq!(parsed["reasoning_effort"], "high");

    // 3. Explicit inbound request field beats both per-route override and user default.
    let explicit_chat = serde_json::to_vec(&json!({
        "model": "gpt-5",
        "reasoning_effort": "minimal",
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .expect("json");
    let same_explicit = translate_request(
        WireFormat::OpenAiChatCompletions,
        WireFormat::OpenAiChatCompletions,
        TranslationContext {
            target_model: Some("gpt-5"),
            default_reasoning: Some(&default_low),
            route_reasoning: Some(&route_high),
            ..TranslationContext::default()
        },
        &explicit_chat,
    )
    .expect("same-dialect explicit");
    let parsed: Value = serde_json::from_slice(&same_explicit.body).expect("parse");
    assert_eq!(parsed["reasoning_effort"], "minimal");

    // 4. Cross-dialect (OpenAI -> Anthropic) injects route budget_tokens cleanly.
    let anthropic_budget = ReasoningBudgetConfig::BudgetTokens {
        budget_tokens: 2048,
    };
    let chat_with_max = serde_json::to_vec(&json!({
        "model": "claude-sonnet",
        "max_completion_tokens": 4096,
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .expect("json");
    let cross = translate_request(
        WireFormat::OpenAiChatCompletions,
        WireFormat::AnthropicMessages,
        TranslationContext {
            target_model: Some("claude-sonnet-4-6"),
            default_reasoning: Some(&default_low),
            route_reasoning: Some(&anthropic_budget),
            ..TranslationContext::default()
        },
        &chat_with_max,
    )
    .expect("cross-dialect route budget");
    let parsed: Value = serde_json::from_slice(&cross.body).expect("parse");
    assert_eq!(parsed["thinking"]["type"], "enabled");
    assert_eq!(parsed["thinking"]["budget_tokens"], 2048);

    // 5. Incompatible categorical effort on Anthropic target fails explicitly.
    let invalid_cross = translate_request(
        WireFormat::OpenAiChatCompletions,
        WireFormat::AnthropicMessages,
        TranslationContext {
            target_model: Some("claude-sonnet-4-6"),
            default_reasoning: Some(&default_low),
            ..TranslationContext::default()
        },
        &chat_with_max,
    );
    assert!(invalid_cross.is_err());

    // 6. Same-dialect OpenAI Responses with non-effort `reasoning` preserves sibling keys and injects effort.
    let responses_with_summary = serde_json::to_vec(&json!({
        "model": "gpt-5",
        "input": "hello",
        "reasoning": {"summary": "auto"}
    }))
    .expect("json");
    let responses_merged = translate_request(
        WireFormat::OpenAiResponses,
        WireFormat::OpenAiResponses,
        TranslationContext {
            target_model: Some("gpt-5"),
            default_reasoning: Some(&default_low),
            route_reasoning: Some(&route_high),
            ..TranslationContext::default()
        },
        &responses_with_summary,
    )
    .expect("responses merge");
    let parsed: Value = serde_json::from_slice(&responses_merged.body).expect("parse responses");
    assert_eq!(parsed["reasoning"]["summary"], "auto");
    assert_eq!(parsed["reasoning"]["effort"], "high");

    // 7. Image routes must explicitly reject reasoning overrides/defaults instead of
    // silently discarding them (ARCHITECTURE.md).
    let image_override_err = translate_request(
        WireFormat::OpenAiImagesGenerations,
        WireFormat::OpenAiImagesGenerations,
        TranslationContext {
            target_model: Some("gpt-image-1"),
            route_reasoning: Some(&route_high),
            ..TranslationContext::default()
        },
        br#"{"model":"gpt-image-1","prompt":"sunset"}"#,
    )
    .expect_err("explicit reasoning override on same-dialect image route must fail");
    assert!(image_override_err
        .to_string()
        .contains("image generation has no reasoning-budget field"));

    let cross_image_default_err = translate_request(
        WireFormat::OpenAiImagesGenerations,
        WireFormat::GeminiGenerateContent,
        TranslationContext {
            target_model: Some("gemini-2.5-flash-image"),
            default_reasoning: Some(&anthropic_budget),
            ..TranslationContext::default()
        },
        br#"{"model":"gpt-image-1","prompt":"sunset"}"#,
    )
    .expect_err("default reasoning policy on cross-dialect image route must fail");
    assert!(cross_image_default_err
        .to_string()
        .contains("image generation has no reasoning-budget field"));

    // 7. Same-dialect Gemini with non-budget `thinkingConfig` preserves sibling keys and injects budget.
    let gemini_with_thoughts = serde_json::to_vec(&json!({
        "contents": [{"role": "user", "parts": [{"text": "hello"}]}],
        "generationConfig": {"thinkingConfig": {"includeThoughts": true}}
    }))
    .expect("json");
    let gemini_merged = translate_request(
        WireFormat::GeminiGenerateContent,
        WireFormat::GeminiGenerateContent,
        TranslationContext {
            source_model: Some("gemini-2.5-pro"),
            target_model: Some("gemini-2.5-pro"),
            route_reasoning: Some(&anthropic_budget),
            ..TranslationContext::default()
        },
        &gemini_with_thoughts,
    )
    .expect("gemini merge");
    let parsed: Value = serde_json::from_slice(&gemini_merged.body).expect("parse gemini");
    assert_eq!(
        parsed["generationConfig"]["thinkingConfig"]["includeThoughts"],
        true
    );
    assert_eq!(
        parsed["generationConfig"]["thinkingConfig"]["thinkingBudget"],
        2048
    );
}

#[tokio::test]
async fn routed_relay_captures_rate_limit_headers_and_applies_fr9_defaults_and_overrides() {
    let seen_primary: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_primary_clone = Arc::clone(&seen_primary);

    let primary_app = Router::new().route(
        "/v1/chat/completions",
        post(move |body: Bytes| {
            let seen = Arc::clone(&seen_primary_clone);
            async move {
                let parsed: Value = serde_json::from_slice(&body).expect("upstream body json");
                seen.lock().expect("lock").push(parsed);
                let mut headers = HeaderMap::new();
                headers.insert("content-type", HeaderValue::from_static("application/json"));
                headers.insert("x-ratelimit-limit-requests", HeaderValue::from_static("100"));
                headers.insert(
                    "x-ratelimit-remaining-requests",
                    HeaderValue::from_static("5"),
                );
                headers.insert("x-ratelimit-reset-requests", HeaderValue::from_static("60s"));
                let response_body = serde_json::to_vec(&json!({
                    "id": "chatcmpl-1",
                    "object": "chat.completion",
                    "model": "upstream-primary",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "primary"}, "finish_reason": "stop"}]
                }))
                .expect("resp json");
                (StatusCode::OK, headers, response_body).into_response()
            }
        }),
    );

    let secondary_seen: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let secondary_seen_clone = Arc::clone(&secondary_seen);
    let secondary_app = Router::new().route(
        "/v1/chat/completions",
        post(move |body: Bytes| {
            let seen = Arc::clone(&secondary_seen_clone);
            async move {
                let parsed: Value = serde_json::from_slice(&body).expect("secondary body json");
                seen.lock().expect("lock").push(parsed);
                let mut headers = HeaderMap::new();
                headers.insert("content-type", HeaderValue::from_static("application/json"));
                let response_body = serde_json::to_vec(&json!({
                    "id": "chatcmpl-2",
                    "object": "chat.completion",
                    "model": "upstream-secondary",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "secondary"}, "finish_reason": "stop"}]
                }))
                .expect("resp json");
                (StatusCode::OK, headers, response_body).into_response()
            }
        }),
    );

    let primary_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind primary");
    let primary_addr = primary_listener.local_addr().expect("addr");
    let primary_task = tokio::spawn(async move {
        let _ = axum::serve(primary_listener, primary_app).await;
    });

    let secondary_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind secondary");
    let secondary_addr = secondary_listener.local_addr().expect("addr");
    let secondary_task = tokio::spawn(async move {
        let _ = axum::serve(secondary_listener, secondary_app).await;
    });

    let cache = Arc::new(ObservedQuotaCache::new());
    // Seed codex-cli below the 0.80 ceiling so rule 1 is eligible for the first request.
    cache.record_all(
        "codex-cli",
        [coding_agent_manager_lib::model::QuotaSnapshot {
            account_id: "acct-primary".to_owned(),
            model: Some("upstream-primary".to_owned()),
            utilization: 0.20,
            window_label: Some("requests".to_owned()),
            resets_at: None,
            captured_at: (OffsetDateTime::now_utc() - time::Duration::seconds(10))
                .format(&Rfc3339)
                .expect("seed timestamp"),
            source: QuotaSource::Header,
            account_incarnation: None,
        }],
    );

    let rules = vec![
        RouteRule {
            match_model: "work-*".to_owned(),
            provider_id: "codex-cli".to_owned(),
            target_model: "upstream-primary".to_owned(),
            max_utilization: Some(0.80),
            reasoning_budget: Some(ReasoningBudgetConfig::Effort {
                effort: ReasoningEffort::High,
            }),
        },
        RouteRule {
            match_model: "work-*".to_owned(),
            provider_id: "grok-cli".to_owned(),
            target_model: "upstream-secondary".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        },
    ];
    let targets = vec![
        RoutedRelayTarget::new(
            "codex-cli",
            "acct-primary",
            RelayTarget::new(
                &format!("http://{primary_addr}/"),
                WireFormat::OpenAiChatCompletions,
            )
            .expect("primary target"),
        )
        .expect("routed primary"),
        RoutedRelayTarget::new(
            "grok-cli",
            "acct-secondary",
            RelayTarget::new(
                &format!("http://{secondary_addr}/"),
                WireFormat::OpenAiChatCompletions,
            )
            .expect("secondary target"),
        )
        .expect("routed secondary"),
    ];
    let settings = RelaySettings {
        default_reasoning_budget: Some(ReasoningBudgetConfig::Effort {
            effort: ReasoningEffort::Low,
        }),
        ..RelaySettings::default()
    };

    let server = RelayServer::start_routed_with_settings(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        rules,
        settings,
        targets,
        Arc::new(AdapterQuotaSource::new(Arc::clone(&cache))),
        Arc::clone(&cache),
        Arc::new(CoreTranslator),
    )
    .await
    .expect("start relay");

    let status = server.status();
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{}/v1/chat/completions", status.port);
    let payload = json!({
        "model": "work-fast",
        "messages": [{"role": "user", "content": "hello"}]
    });

    // Request 1 hits primary (utilization 0.20 <= 0.80), receives per-route `high` reasoning,
    // and primary's response headers report 95/100 used (utilization 0.95) into `cache`.
    let first = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .expect("first request");
    assert_eq!(first.status(), StatusCode::OK);
    let first_body: Value = first.json().await.expect("first json");
    assert_eq!(first_body["choices"][0]["message"]["content"], "primary");

    // Request 2 sees the freshly captured 0.95 > 0.80 utilization on primary and routes to
    // secondary, which has no per-route override so it inherits user default `low` reasoning.
    let second = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .expect("second request");
    assert_eq!(second.status(), StatusCode::OK);
    let second_body: Value = second.json().await.expect("second json");
    assert_eq!(second_body["choices"][0]["message"]["content"], "secondary");

    {
        let primary_reqs = seen_primary.lock().expect("lock");
        assert_eq!(primary_reqs.len(), 1);
        assert_eq!(primary_reqs[0]["reasoning_effort"], "high");

        let secondary_reqs = secondary_seen.lock().expect("lock");
        assert_eq!(secondary_reqs.len(), 1);
        assert_eq!(secondary_reqs[0]["reasoning_effort"], "low");
    }

    let _ = server.stop().await;
    primary_task.abort();
    secondary_task.abort();
}

#[tokio::test]
async fn live_relay_releases_exhaustion_and_429_cooldown_after_manual_reset() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_for_upstream = Arc::clone(&hits);
    let app = Router::new().route(
        "/work/v1/chat/completions",
        post(move || {
            let hits = Arc::clone(&hits_for_upstream);
            async move {
                if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        [
                            ("retry-after", "3600"),
                            ("x-ratelimit-limit-requests", "100"),
                            ("x-ratelimit-remaining-requests", "0"),
                            ("x-ratelimit-reset-requests", "3600s"),
                        ],
                    )
                        .into_response();
                }
                relay_quota_test_completion("work")
            }
        }),
    );
    let (upstream, upstream_task) = start_relay_quota_test_upstream(app).await;
    let dir = tempfile::tempdir().expect("reset store directory");
    let cache = Arc::new(ObservedQuotaCache::with_persistence(usage_ledger_path(
        dir.path(),
    )));
    let server = start_manual_reset_test_relay(upstream, &["work"], &cache).await;
    let before = OffsetDateTime::now_utc();

    let initial = request_manual_reset_test_relay(&server).await;
    assert_eq!(initial.status(), StatusCode::TOO_MANY_REQUESTS);
    let boundary = OffsetDateTime::now_utc();
    let snapshots = cache.snapshots_for_account_incarnation_at("codex-cli", "work", None, boundary);
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].utilization, 1.0);
    assert!(cache.is_throttled_at("codex-cli", "work", boundary));
    assert_eq!(
        request_manual_reset_test_relay(&server).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Write an announcement with a boundary after the observed 429, already
    // passed by the time the relay loads it. No wall-clock wait is needed.
    announce_manual_reset(dir.path(), "work", before, boundary);
    let recovered = request_manual_reset_test_relay(&server).await;
    assert_eq!(recovered.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(!cache.is_throttled_at("codex-cli", "work", boundary));
    assert!(cache
        .snapshots_for_account_incarnation_at("codex-cli", "work", None, boundary)
        .is_empty());

    server.stop().await.expect("stop relay");
    upstream_task.abort();
}

#[tokio::test]
async fn live_relay_prefers_account_with_expiring_manual_reset() {
    let app = Router::new()
        .route(
            "/fresh/v1/chat/completions",
            post(|| async { relay_quota_test_completion("fresh") }),
        )
        .route(
            "/work/v1/chat/completions",
            post(|| async { relay_quota_test_completion("work") }),
        );
    let (upstream, upstream_task) = start_relay_quota_test_upstream(app).await;
    let dir = tempfile::tempdir().expect("reset store directory");
    let cache = Arc::new(ObservedQuotaCache::with_persistence(usage_ledger_path(
        dir.path(),
    )));
    let now = OffsetDateTime::now_utc();
    cache.record_all(
        "codex-cli",
        [("fresh", 0.05), ("work", 0.45)].map(|(account, utilization)| QuotaSnapshot {
            account_id: account.to_owned(),
            model: None,
            utilization,
            window_label: Some("5h".to_owned()),
            resets_at: Some((now + Duration::hours(5)).format(&Rfc3339).expect("reset")),
            captured_at: now.format(&Rfc3339).expect("capture"),
            source: QuotaSource::Header,
            account_incarnation: None,
        }),
    );
    let server = start_manual_reset_test_relay(upstream, &["fresh", "work"], &cache).await;
    let initial: Value = request_manual_reset_test_relay(&server)
        .await
        .json()
        .await
        .expect("initial upstream response");
    assert_eq!(initial["choices"][0]["message"]["content"], "fresh");

    announce_manual_reset(dir.path(), "work", now, now + Duration::minutes(15));
    let expiring: Value = request_manual_reset_test_relay(&server)
        .await
        .json()
        .await
        .expect("expiring upstream response");
    assert_eq!(expiring["choices"][0]["message"]["content"], "work");

    server.stop().await.expect("stop relay");
    upstream_task.abort();
}

fn relay_quota_test_completion(account: &str) -> Response {
    let body = json!({
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "model": "upstream",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": account}, "finish_reason": "stop"}]
    });
    ([("content-type", "application/json")], body.to_string()).into_response()
}

async fn start_relay_quota_test_upstream(app: Router) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve upstream");
    });
    (addr, task)
}

async fn start_manual_reset_test_relay(
    upstream: SocketAddr,
    accounts: &[&str],
    cache: &Arc<ObservedQuotaCache>,
) -> RelayServer {
    let targets = accounts
        .iter()
        .map(|account| {
            let target = RelayTarget::new(
                &format!("http://{upstream}/{account}/"),
                WireFormat::OpenAiChatCompletions,
            )
            .expect("upstream target");
            RoutedRelayTarget::new("codex-cli", *account, target).expect("routed target")
        })
        .collect();
    RelayServer::start_routed(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        vec![RouteRule {
            match_model: "*".to_owned(),
            provider_id: "codex-cli".to_owned(),
            target_model: "upstream".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        }],
        targets,
        Arc::new(AdapterQuotaSource::new(Arc::clone(cache))),
        Arc::new(CoreTranslator),
    )
    .await
    .expect("start routed relay")
}

async fn request_manual_reset_test_relay(server: &RelayServer) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!(
            "http://127.0.0.1:{}/v1/chat/completions",
            server.status().port
        ))
        .json(&json!({
            "model": "work",
            "messages": [{"role": "user", "content": "hello"}]
        }))
        .send()
        .await
        .expect("relay request")
}

fn announce_manual_reset(
    dir: &Path,
    account: &str,
    announced: OffsetDateTime,
    boundary: OffsetDateTime,
) {
    ResetOverrideStore::load(dir)
        .expect("reset override store")
        .set_override(
            ManualResetOverride {
                provider_id: "codex-cli".to_owned(),
                account_id: Some(account.to_owned()),
                resets_at: boundary.format(&Rfc3339).expect("reset boundary"),
                created_at: announced.format(&Rfc3339).expect("announcement time"),
                source: ResetOverrideSource::Manual,
                note: None,
            },
            announced,
        )
        .expect("save reset override");
}

#[tokio::test]
async fn routed_relay_fails_closed_when_explicit_runtime_target_is_missing() {
    let rules = vec![RouteRule {
        match_model: "work-*".to_owned(),
        provider_id: "codex-cli".to_owned(),
        target_model: "gpt-5".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let error = RelayServer::start_routed(
        RelayConfig {
            bind_address: "127.0.0.1".to_owned(),
            port: 0,
            auth_token: None,
        },
        rules,
        Vec::new(),
        Arc::new(AdapterQuotaSource::new(Arc::new(ObservedQuotaCache::new()))),
        Arc::new(CoreTranslator),
    )
    .await
    .err()
    .expect("missing explicit runtime target must fail closed");
    assert!(
        error.to_string().contains("no configured account target"),
        "unexpected error: {error}"
    );
}

#[test]
fn managed_codex_quota_discards_results_when_credentials_change_or_disappear_during_probe() {
    fn mutating_probe(codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        std::fs::write(
            codex_home.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-replaced","account_id":"acct-replaced"}}"#,
        )?;
        Ok(concat!(
            "{\"id\":2,\"result\":{\"rateLimits\":{",
            "\"limitId\":\"codex\",\"planType\":\"pro\",",
            "\"primary\":{\"usedPercent\":25,\"windowDurationMins\":300}",
            "}}}\n"
        )
        .as_bytes()
        .to_vec())
    }

    fn deleting_probe(codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        std::fs::remove_file(codex_home.join("auth.json"))?;
        Ok(concat!(
            "{\"id\":2,\"result\":{\"rateLimits\":{",
            "\"limitId\":\"codex\",\"planType\":\"pro\",",
            "\"primary\":{\"usedPercent\":25,\"windowDurationMins\":300}",
            "}}}\n"
        )
        .as_bytes()
        .to_vec())
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let managed_dir = data.join("accounts/codex-cli/work");
    std::fs::create_dir_all(&managed_dir).expect("mkdir managed");
    let account = StoredAccountMetadata {
        id: "work".to_owned(),
        provider_id: "codex-cli".to_owned(),
        label: "Work".to_owned(),
        auth_kind: AuthKind::OAuth,
        material: StoredAccountMaterial::VendorHome,
        state: StoredAccountState::Complete,
        is_selected: true,
        account_incarnation: "inc-work-1".to_owned(),
    };

    // Case 1: credentials replaced mid-probe -> discard snapshots and plan.
    std::fs::write(
        managed_dir.join("auth.json"),
        br#"{"tokens":{"access_token":"tok-initial","account_id":"acct-initial"}}"#,
    )
    .expect("write initial auth");
    let mutating_adapter = CodexCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_quota_runner(mutating_probe);
    let (snaps, plan) = mutating_adapter
        .quota_and_plan_for_account(&account)
        .expect("mid-probe replacement discards cleanly");
    assert!(
        snaps.is_empty(),
        "replaced credential probe must discard snapshots"
    );
    assert_eq!(plan, None, "replaced credential probe must discard plan");

    // Case 2: credentials removed mid-probe -> discard snapshots and plan.
    std::fs::write(
        managed_dir.join("auth.json"),
        br#"{"tokens":{"access_token":"tok-initial","account_id":"acct-initial"}}"#,
    )
    .expect("write initial auth");
    let deleting_adapter = CodexCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_quota_runner(deleting_probe);
    let (snaps, plan) = deleting_adapter
        .quota_and_plan_for_account(&account)
        .expect("mid-probe deletion discards cleanly");
    assert!(
        snaps.is_empty(),
        "removed credential probe must discard snapshots"
    );
    assert_eq!(plan, None, "removed credential probe must discard plan");
}

#[test]
fn codex_quota_handshake_awaits_initialize_sends_initialized_and_preserves_distinct_limit_ids() {
    use coding_agent_manager_lib::providers::codex_cli::run_codex_rate_limits_handshake;

    // Official `codex app-server` wire protocol omits `"jsonrpc"` on responses.
    let server_replies = concat!(
        "{\"id\":1,\"result\":{\"userAgent\":\"codex-app-server\"}}\n",
        "{\"method\":\"account/rateLimits/updated\",\"params\":{\"rateLimits\":{",
        "\"limitId\":\"stale\",\"planType\":\"free\",\"primary\":{\"usedPercent\":99,\"windowDurationMins\":300}",
        "}}}\n",
        "{\"id\":2,\"result\":{\"rateLimitsByLimitId\":{",
        "\"codex\":{\"limitId\":\"codex\",\"planType\":\"pro\",\"primary\":{\"usedPercent\":82,\"windowDurationMins\":300}},",
        "\"codex_mini\":{\"limitId\":\"codex_mini\",\"planType\":\"pro\",\"primary\":{\"usedPercent\":15,\"windowDurationMins\":300}}",
        "}}}\n"
    );
    let mut sent = Vec::new();
    let received =
        run_codex_rate_limits_handshake(&mut sent, server_replies.as_bytes()).expect("handshake");
    let sent_text = String::from_utf8(sent).expect("utf8");
    let sent_lines: Vec<Value> = sent_text
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(sent_lines.len(), 3);
    assert_eq!(sent_lines[0]["method"], "initialize");
    assert_eq!(sent_lines[1]["method"], "initialized");
    assert_eq!(sent_lines[2]["method"], "account/rateLimits/read");

    // Correlated id=2 response must override the earlier account/rateLimits/updated notification.
    let (snapshots, plan) =
        parse_codex_rate_limits_lines("work", &received, fixed_time()).expect("parse");
    assert_eq!(plan.as_deref(), Some("pro"));
    assert_eq!(snapshots.len(), 2);

    let cache = ObservedQuotaCache::new();
    cache.record_all("codex-cli", snapshots);
    let cached = cache.snapshots_for_provider_at("codex-cli", fixed_time());
    assert_eq!(cached.len(), 2);
    let labels: Vec<&str> = cached
        .iter()
        .filter_map(|s| s.window_label.as_deref())
        .collect();
    assert!(labels.contains(&"codex:5h"));
    assert!(labels.contains(&"codex_mini:5h"));

    // Handshake must fail closed on wrong jsonrpc version, null/missing result,
    // empty rateLimits bucket, premature EOF, and >512 KiB stream.
    let mut scratch = Vec::new();
    let bad_version = b"{\"jsonrpc\":\"1.0\",\"id\":1,\"result\":{}}\n";
    assert!(run_codex_rate_limits_handshake(&mut scratch, &bad_version[..]).is_err());

    let missing_result = b"{\"id\":1,\"result\":null}\n";
    assert!(run_codex_rate_limits_handshake(&mut scratch, &missing_result[..]).is_err());

    let empty_bucket = b"{\"id\":2,\"result\":{\"rateLimits\":{}}}\n";
    assert!(parse_codex_rate_limits_lines("work", empty_bucket, fixed_time()).is_err());

    let eof_after_init = b"{\"id\":1,\"result\":{}}\n";
    let eof_err = run_codex_rate_limits_handshake(&mut scratch, &eof_after_init[..])
        .expect_err("eof before id=2 must fail");
    assert_eq!(eof_err.kind(), std::io::ErrorKind::UnexpectedEof);

    let oversized = vec![b'x'; 600 * 1024];
    let size_err = run_codex_rate_limits_handshake(&mut scratch, &oversized[..])
        .expect_err("oversized stream must fail before allocating");
    assert_eq!(size_err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn claude_plan_label_for_account_reads_managed_home_not_ambient_home() {
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    std::fs::write(
        home.path().join(".claude.json"),
        br#"{"oauthAccount":{"billingType":"ambient-tier"}}"#,
    )
    .expect("ambient");
    let managed_dir = data.path().join("accounts/claude-code/work");
    std::fs::create_dir_all(&managed_dir).expect("mkdir");
    std::fs::write(
        managed_dir.join(".claude.json"),
        br#"{"oauthAccount":{"billingType":"managed-pro"}}"#,
    )
    .expect("managed");

    let adapter = ClaudeCodeAdapter::with_home(home.path()).with_data_dir(data.path());
    assert_eq!(
        adapter.plan_label().expect("ambient").as_deref(),
        Some("ambient-tier")
    );
    let account = StoredAccountMetadata {
        id: "work".to_owned(),
        provider_id: "claude-code".to_owned(),
        label: "Work".to_owned(),
        auth_kind: AuthKind::OAuth,
        state: StoredAccountState::Complete,
        material: StoredAccountMaterial::VendorHome,
        is_selected: true,
        account_incarnation: "inc-claude-1".to_owned(),
    };
    // Orphaned .claude.json without usable .credentials.json must return None.
    assert_eq!(
        adapter
            .plan_label_for_account(&account)
            .expect("missing credentials fails closed"),
        None
    );

    // Empty, blank, or malformed credentials must also refuse to attribute a plan.
    for payload in [
        b"{}".as_slice(),
        br#"{"claudeAiOauth":{}}"#.as_slice(),
        br#"{"claudeAiOauth":{"accessToken":"   "}}"#.as_slice(),
        b"{not valid json".as_slice(),
    ] {
        std::fs::write(managed_dir.join(".credentials.json"), payload).expect("write bad creds");
        assert_eq!(
            adapter
                .plan_label_for_account(&account)
                .expect("unusable credentials fails closed"),
            None
        );
    }

    // Valid usable OAuth credentials alongside .claude.json yield the managed plan.
    std::fs::write(
        managed_dir.join(".credentials.json"),
        br#"{"claudeAiOauth":{"accessToken":"tok-managed-valid"}}"#,
    )
    .expect("write valid creds");
    assert_eq!(
        adapter
            .plan_label_for_account(&account)
            .expect("managed")
            .as_deref(),
        Some("managed-pro")
    );
    let absent = StoredAccountMetadata {
        id: "other".to_owned(),
        ..account
    };
    assert_eq!(
        adapter.plan_label_for_account(&absent).expect("absent"),
        None
    );
}

#[test]
fn codex_ambient_quota_probe_discards_results_when_live_auth_changes_mid_probe() {
    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    let codex_dir = home.path().join(".codex");
    std::fs::create_dir_all(&codex_dir).expect("mkdir .codex");
    std::fs::write(
        codex_dir.join("auth.json"),
        br#"{"tokens":{"access_token":"tok-before","account_id":"acct-before"}}"#,
    )
    .expect("write initial auth");

    fn mutating_probe(codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        // Simulate the live account changing while the subprocess probe is running.
        std::fs::write(
            codex_home.join("auth.json"),
            br#"{"tokens":{"access_token":"tok-after","account_id":"acct-after"}}"#,
        )?;
        Ok(concat!(
            "{\"id\":2,\"result\":{\"rateLimits\":{",
            "\"limitId\":\"codex\",\"planType\":\"pro\",",
            "\"primary\":{\"usedPercent\":40,\"windowDurationMins\":300}",
            "}}}\n"
        )
        .as_bytes()
        .to_vec())
    }

    let adapter = CodexCliAdapter::with_home(home.path())
        .with_data_dir(data.path())
        .with_quota_runner(mutating_probe);
    let (snapshots, plan) = adapter.quota_and_plan().expect("quota_and_plan");
    assert!(
        snapshots.is_empty() && plan.is_none(),
        "snapshots must be discarded when ambient auth changes mid-probe"
    );
}

#[test]
fn account_observe_uses_single_bounded_codex_probe_and_enforces_deadline() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use coding_agent_manager_lib::account_authority::{
        AccountObserveRequest, ObservationOutcome, ObserveCategory, StoredAccountRegistry,
    };
    use coding_agent_manager_lib::error::Error;
    use coding_agent_manager_lib::model::{
        Account, InstallState, ProviderDescriptor, QuotaSnapshot,
    };
    use coding_agent_manager_lib::providers::{
        observe_selected_account, observe_selected_account_with_deadline,
    };

    static PROBE_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn counting_probe(_codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        PROBE_CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(concat!(
            "{\"id\":2,\"result\":{\"rateLimits\":{",
            "\"limitId\":\"codex\",\"planType\":\"plus\",",
            "\"primary\":{\"usedPercent\":35,\"windowDurationMins\":300}",
            "}}}\n"
        )
        .as_bytes()
        .to_vec())
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let data = dir.path().join("data");
    let registry = StoredAccountRegistry::new(data.join("stored-accounts.json"));
    registry
        .begin_add(
            "codex-cli",
            "work",
            "Work",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )
        .expect("begin");
    let managed_dir = data.join("accounts/codex-cli/work");
    std::fs::create_dir_all(&managed_dir).expect("mkdir managed");
    std::fs::write(
        managed_dir.join("auth.json"),
        br#"{"tokens":{"access_token":"tok-managed","account_id":"acct-managed"}}"#,
    )
    .expect("write managed auth");
    registry
        .complete_add("codex-cli", "work")
        .expect("complete");
    registry
        .select_complete("codex-cli", "work")
        .expect("select");
    let binding = registry
        .selected_binding("codex-cli")
        .expect("binding")
        .expect("selected");

    let adapter = CodexCliAdapter::with_home(&home)
        .with_data_dir(&data)
        .with_quota_runner(counting_probe);

    PROBE_CALLS.store(0, Ordering::SeqCst);
    let observed = observe_selected_account(
        &registry,
        &adapter,
        AccountObserveRequest {
            binding: binding.clone(),
            categories: vec![ObserveCategory::Quota],
        },
        None,
    )
    .expect("observe codex");
    assert_eq!(
        PROBE_CALLS.load(Ordering::SeqCst),
        1,
        "account.observe must run one combined Codex probe for both snapshots and plan label"
    );
    let quota = observed.quota.expect("quota category");
    assert_eq!(quota.outcome, ObservationOutcome::Observed);
    let content = quota.content.expect("quota content");
    assert_eq!(content.snapshots.len(), 1);
    assert_eq!(content.plan_label.as_deref(), Some("plus"));

    // An exhausted adapter deadline must fail closed as a category failure without
    // launching the probe (deterministic, independent of global registry lock contention).
    let stored_meta = registry.account("codex-cli", "work").expect("stored meta");
    PROBE_CALLS.store(0, Ordering::SeqCst);
    let adapter_timed_out = adapter
        .observe_account_with_deadline(
            &stored_meta,
            &std::collections::BTreeSet::from([ObserveCategory::Quota]),
            None,
            Some(Instant::now() + Duration::from_millis(10)),
        )
        .expect("adapter deadline exceeded surfaces as category failure");
    assert_eq!(PROBE_CALLS.load(Ordering::SeqCst), 0);
    assert!(matches!(
        adapter_timed_out.quota.expect("quota").outcome,
        ObservationOutcome::Failed { .. }
    ));

    // End-to-end exhausted authority request deadline must also fail closed without
    // launching the probe (either busy at lease acquisition or category failure).
    PROBE_CALLS.store(0, Ordering::SeqCst);
    match observe_selected_account_with_deadline(
        &registry,
        &adapter,
        AccountObserveRequest {
            binding,
            categories: vec![ObserveCategory::Quota],
        },
        None,
        Some(Instant::now() + Duration::from_millis(10)),
    ) {
        Ok(timed_out) => assert!(matches!(
            timed_out.quota.expect("quota").outcome,
            ObservationOutcome::Failed { .. }
        )),
        Err(coding_agent_manager_lib::error::Error::AccountAuthorityBusy { .. }) => {}
        Err(other) => panic!("unexpected error for exhausted deadline: {other:?}"),
    }
    assert_eq!(PROBE_CALLS.load(Ordering::SeqCst), 0);

    // Generic adapters whose `plan_label_for_account` fails must surface Failed, not swallow it.
    struct PlanFailureAdapter;
    impl ProviderAdapter for PlanFailureAdapter {
        fn id(&self) -> &'static str {
            "plan-fail"
        }
        fn descriptor(&self) -> ProviderDescriptor {
            unimplemented!("unused")
        }
        fn config_paths(&self) -> Vec<std::path::PathBuf> {
            Vec::new()
        }
        fn detect(&self) -> InstallState {
            InstallState::Unknown
        }
        fn list_accounts(&self) -> coding_agent_manager_lib::error::Result<Vec<Account>> {
            Ok(Vec::new())
        }
        fn activate_account(
            &self,
            _account_id: &str,
        ) -> coding_agent_manager_lib::error::Result<()> {
            Err(Error::NotImplemented("activate"))
        }
        fn quota_for_account(
            &self,
            account: &StoredAccountMetadata,
        ) -> coding_agent_manager_lib::error::Result<Vec<QuotaSnapshot>> {
            Ok(vec![QuotaSnapshot {
                account_id: account.id.clone(),
                model: None,
                utilization: 0.25,
                window_label: Some("5h".to_owned()),
                resets_at: None,
                captured_at: fixed_time().format(&Rfc3339).expect("ts"),
                source: QuotaSource::LocalFile,
                account_incarnation: None,
            }])
        }
        fn plan_label_for_account(
            &self,
            _account: &StoredAccountMetadata,
        ) -> coding_agent_manager_lib::error::Result<Option<String>> {
            Err(Error::ConfigRead {
                provider: "plan-fail".to_owned(),
                reason: "plan lookup failed".to_owned(),
            })
        }
    }

    let pf_registry = StoredAccountRegistry::new(dir.path().join("pf-accounts.json"));
    pf_registry
        .begin_add(
            "plan-fail",
            "work",
            "Work",
            AuthKind::ApiKey,
            StoredAccountMaterial::CredentialStore,
        )
        .expect("begin pf");
    pf_registry
        .complete_add("plan-fail", "work")
        .expect("complete pf");
    pf_registry
        .select_complete("plan-fail", "work")
        .expect("select pf");
    let pf_binding = pf_registry
        .selected_binding("plan-fail")
        .expect("pf binding")
        .expect("pf selected");
    let pf_observed = observe_selected_account(
        &pf_registry,
        &PlanFailureAdapter,
        AccountObserveRequest {
            binding: pf_binding,
            categories: vec![ObserveCategory::Quota],
        },
        None,
    )
    .expect("observe plan-fail");
    assert!(matches!(
        pf_observed.quota.expect("quota").outcome,
        ObservationOutcome::Failed { .. }
    ));
}

#[test]
fn codex_quota_rejects_unusable_auth_documents_without_invoking_runner() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static RUNNER_CALLS: AtomicUsize = AtomicUsize::new(0);
    fn forbidden_probe(_codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        RUNNER_CALLS.fetch_add(1, Ordering::SeqCst);
        Ok(concat!(
            "{\"id\":2,\"result\":{\"rateLimits\":{",
            "\"limitId\":\"codex\",\"planType\":\"pro\",",
            "\"primary\":{\"usedPercent\":10,\"windowDurationMins\":300}",
            "}}}\n"
        )
        .as_bytes()
        .to_vec())
    }

    let cases: &[(&str, &[u8], AuthKind)] = &[
        ("empty object", b"{}", AuthKind::OAuth),
        ("empty tokens object", br#"{"tokens":{}}"#, AuthKind::OAuth),
        (
            "tokens without access or refresh token",
            br#"{"tokens":{"account_id":"acct-only"}}"#,
            AuthKind::OAuth,
        ),
        (
            "blank access token",
            br#"{"tokens":{"access_token":"   "}}"#,
            AuthKind::OAuth,
        ),
        (
            "blank api key",
            br#"{"OPENAI_API_KEY":"   "}"#,
            AuthKind::ApiKey,
        ),
        (
            "ambiguous dual material",
            br#"{"OPENAI_API_KEY":"sk-live","tokens":{"access_token":"tok-live"}}"#,
            AuthKind::OAuth,
        ),
    ];

    for (label, payload, registered_kind) in cases {
        let home = tempfile::tempdir().expect("home");
        let data = tempfile::tempdir().expect("data");
        std::fs::create_dir_all(home.path().join(".codex")).expect("mkdir live");
        std::fs::write(home.path().join(".codex/auth.json"), payload).expect("write live");

        let adapter = CodexCliAdapter::with_home(home.path())
            .with_data_dir(data.path())
            .with_quota_runner(forbidden_probe);

        RUNNER_CALLS.store(0, Ordering::SeqCst);
        let ambient_err = adapter
            .quota_and_plan()
            .expect_err(&format!("ambient must reject {label}"));
        assert!(
            matches!(
                ambient_err,
                coding_agent_manager_lib::error::Error::ConfigRead { .. }
            ),
            "expected ConfigRead for ambient {label}, got {ambient_err:?}"
        );
        assert_eq!(
            RUNNER_CALLS.load(Ordering::SeqCst),
            0,
            "ambient quota runner must never be invoked for {label}"
        );

        let managed_dir = data.path().join("accounts/codex-cli/managed-bad");
        std::fs::create_dir_all(&managed_dir).expect("mkdir managed");
        std::fs::write(managed_dir.join("auth.json"), payload).expect("write managed");
        let stored = StoredAccountMetadata {
            id: "managed-bad".to_owned(),
            provider_id: "codex-cli".to_owned(),
            label: "Bad".to_owned(),
            auth_kind: *registered_kind,
            material: StoredAccountMaterial::VendorHome,
            state: StoredAccountState::Complete,
            is_selected: true,
            account_incarnation: "inc-bad".to_owned(),
        };
        let managed_err = adapter
            .quota_and_plan_for_account(&stored)
            .expect_err(&format!("managed must reject {label}"));
        assert!(
            matches!(
                managed_err,
                coding_agent_manager_lib::error::Error::ConfigRead { .. }
            ),
            "expected ConfigRead for managed {label}, got {managed_err:?}"
        );
        assert_eq!(
            RUNNER_CALLS.load(Ordering::SeqCst),
            0,
            "managed quota runner must never be invoked for {label}"
        );
    }
}

#[test]
fn codex_ambient_live_switch_produces_distinct_opaque_observation_identities() {
    fn stub_probe(_codex_home: &std::path::Path) -> std::io::Result<Vec<u8>> {
        Ok(concat!(
            "{\"id\":2,\"result\":{\"rateLimits\":{",
            "\"limitId\":\"codex\",\"planType\":\"pro\",",
            "\"primary\":{\"usedPercent\":40,\"windowDurationMins\":300}",
            "}}}\n"
        )
        .as_bytes()
        .to_vec())
    }

    let home = tempfile::tempdir().expect("home");
    let data = tempfile::tempdir().expect("data");
    std::fs::create_dir_all(home.path().join(".codex")).expect("mkdir live");
    std::fs::write(
        home.path().join(".codex/auth.json"),
        br#"{"tokens":{"access_token":"tok-account-a","account_id":"acct-alpha-0001"}}"#,
    )
    .expect("write account A");

    let adapter = CodexCliAdapter::with_home(home.path())
        .with_data_dir(data.path())
        .with_quota_runner(stub_probe);

    let listed_a = adapter.list_accounts().expect("list A");
    assert_eq!(listed_a.len(), 1);
    assert_eq!(listed_a[0].id, "codex-cli-on-disk");
    let token_a = listed_a[0]
        .account_incarnation
        .clone()
        .expect("ambient account A carries opaque observation identity");
    assert!(token_a.starts_with("ambient:"));

    // Switch live auth.json to account B before listQuota runs.
    std::fs::write(
        home.path().join(".codex/auth.json"),
        br#"{"tokens":{"access_token":"tok-account-b","account_id":"acct-bravo-0002"}}"#,
    )
    .expect("write account B");

    let obs_b = adapter.quota_and_plan_with_owner().expect("observe B");
    assert_eq!(obs_b.snapshots.len(), 1);
    assert_eq!(obs_b.snapshots[0].account_id, "codex-cli-on-disk");
    let token_b = obs_b.snapshots[0]
        .account_incarnation
        .clone()
        .expect("ambient snapshot B carries opaque observation identity");
    assert!(token_b.starts_with("ambient:"));
    assert_ne!(
        token_a, token_b,
        "switching unregistered live accounts must yield distinct ambient tokens"
    );
    assert_eq!(
        obs_b.owner,
        Some(("codex-cli-on-disk".to_owned(), Some(token_b)))
    );
}

#[tokio::test]
async fn start_routed_shares_production_quota_source_cache_with_header_recorder() {
    let primary_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let primary_hits_clone = Arc::clone(&primary_hits);
    let primary_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let hits = Arc::clone(&primary_hits_clone);
            async move {
                let hit = hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut headers = HeaderMap::new();
                headers.insert("content-type", HeaderValue::from_static("application/json"));
                headers.insert("x-ratelimit-limit-requests", HeaderValue::from_static("100"));
                // Hit 0 (warmup): advertise low utilization (0.10 <= 0.80) so the next
                // quota-gated request can select primary ONLY if the cache is genuinely shared.
                // Hit 1 (first gated request): advertise high utilization (0.95 > 0.80) so
                // the subsequent gated request fails over to secondary.
                let remaining = if hit == 0 { "90" } else { "5" };
                headers.insert(
                    "x-ratelimit-remaining-requests",
                    HeaderValue::from_static(remaining),
                );
                headers.insert("x-ratelimit-reset-requests", HeaderValue::from_static("60s"));
                let body = serde_json::to_vec(&json!({
                    "id": format!("chatcmpl-primary-{hit}"),
                    "object": "chat.completion",
                    "model": "upstream-primary",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "from-primary"}, "finish_reason": "stop"}]
                }))
                .expect("primary json");
                (StatusCode::OK, headers, body).into_response()
            }
        }),
    );

    let secondary_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let secondary_hits_clone = Arc::clone(&secondary_hits);
    let secondary_app = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let hits = Arc::clone(&secondary_hits_clone);
            async move {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut headers = HeaderMap::new();
                headers.insert("content-type", HeaderValue::from_static("application/json"));
                let body = serde_json::to_vec(&json!({
                    "id": "chatcmpl-secondary",
                    "object": "chat.completion",
                    "model": "upstream-secondary",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "from-secondary"}, "finish_reason": "stop"}]
                }))
                .expect("secondary json");
                (StatusCode::OK, headers, body).into_response()
            }
        }),
    );

    let primary_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind primary");
    let primary_addr = primary_listener.local_addr().expect("primary addr");
    let primary_task = tokio::spawn(async move {
        let _ = axum::serve(primary_listener, primary_app).await;
    });

    let secondary_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind secondary");
    let secondary_addr = secondary_listener.local_addr().expect("secondary addr");
    let secondary_task = tokio::spawn(async move {
        let _ = axum::serve(secondary_listener, secondary_app).await;
    });

    let rules = vec![
        RouteRule {
            match_model: "warmup".to_owned(),
            provider_id: "codex-cli".to_owned(),
            target_model: "upstream-primary".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        },
        RouteRule {
            match_model: "smart".to_owned(),
            provider_id: "codex-cli".to_owned(),
            target_model: "upstream-primary".to_owned(),
            max_utilization: Some(0.80),
            reasoning_budget: None,
        },
        RouteRule {
            match_model: "smart".to_owned(),
            provider_id: "claude-code".to_owned(),
            target_model: "upstream-secondary".to_owned(),
            max_utilization: None,
            reasoning_budget: None,
        },
    ];
    let make_targets = || {
        vec![
            RoutedRelayTarget::new(
                "codex-cli",
                "acct-primary",
                RelayTarget::new(
                    &format!("http://{primary_addr}/"),
                    WireFormat::OpenAiChatCompletions,
                )
                .expect("primary target"),
            )
            .expect("routed primary"),
            RoutedRelayTarget::new(
                "claude-code",
                "acct-secondary",
                RelayTarget::new(
                    &format!("http://{secondary_addr}/"),
                    WireFormat::OpenAiChatCompletions,
                )
                .expect("secondary target"),
            )
            .expect("routed secondary"),
        ]
    };

    // Mismatched caches must be rejected at construction time.
    let mismatch = RelayServer::start_routed_with_settings(
        RelayConfig {
            port: 0,
            ..RelayConfig::default()
        },
        rules.clone(),
        RelaySettings::default(),
        make_targets(),
        Arc::new(AdapterQuotaSource::new(Arc::new(ObservedQuotaCache::new()))),
        Arc::new(ObservedQuotaCache::new()),
        Arc::new(CoreTranslator),
    )
    .await;
    assert!(
        mismatch.is_err(),
        "start_routed_with_settings must reject mismatched source and recorder caches"
    );

    // Public `RelayServer::start_routed` must share the production AdapterQuotaSource cache
    // with response-header recording automatically.
    let quota_source = Arc::new(AdapterQuotaSource::new(Arc::new(ObservedQuotaCache::new())));
    let server = RelayServer::start_routed(
        RelayConfig {
            port: 0,
            ..RelayConfig::default()
        },
        rules,
        make_targets(),
        quota_source,
        Arc::new(CoreTranslator),
    )
    .await
    .expect("start_routed");

    let client = reqwest::Client::new();
    let url = format!(
        "http://{}:{}/v1/chat/completions",
        server.status().bind_address,
        server.status().port
    );

    // 1. Initial ungated request hits primary and records LOW utilization (0.10 <= 0.80).
    let warmup: Value = client
        .post(&url)
        .json(&json!({
            "model": "warmup",
            "messages": [{"role": "user", "content": "warm"}]
        }))
        .send()
        .await
        .expect("warmup request")
        .json()
        .await
        .expect("warmup json");
    assert_eq!(warmup["choices"][0]["message"]["content"], "from-primary");
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(secondary_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 2. First quota-gated request MUST select primary (proving the router consumed the
    // 0.10 observation from the shared cache — an empty/disconnected cache would fall back
    // to secondary) and primary's response now records HIGH utilization (0.95 > 0.80).
    let gated_primary: Value = client
        .post(&url)
        .json(&json!({
            "model": "smart",
            "messages": [{"role": "user", "content": "gated-low"}]
        }))
        .send()
        .await
        .expect("first gated request")
        .json()
        .await
        .expect("first gated json");
    assert_eq!(
        gated_primary["choices"][0]["message"]["content"],
        "from-primary"
    );
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(secondary_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // 3. Subsequent quota-gated request observes the 0.95 utilization recorded on hit 2
    // and fails over to secondary.
    let gated_fallback: Value = client
        .post(&url)
        .json(&json!({
            "model": "smart",
            "messages": [{"role": "user", "content": "gated-high"}]
        }))
        .send()
        .await
        .expect("second gated request")
        .json()
        .await
        .expect("second gated json");
    assert_eq!(
        gated_fallback["choices"][0]["message"]["content"],
        "from-secondary"
    );
    assert_eq!(primary_hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(secondary_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    let _ = server.stop().await;
    primary_task.abort();
    secondary_task.abort();
}

/// A relay header observation for a registered (incarnation-bound) target is
/// durable the moment it is received: a restart before the dashboard ever
/// copies it from the relay cache loses nothing.
#[tokio::test]
async fn relay_header_observations_are_durable_on_receipt_and_survive_a_restart() {
    const INC: &str = "0123456789abcdef0123456789abcdef";
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert("x-ratelimit-limit-requests", HeaderValue::from_static("100"));
            headers.insert(
                "x-ratelimit-remaining-requests",
                HeaderValue::from_static("5"),
            );
            headers.insert("x-ratelimit-reset-requests", HeaderValue::from_static("60s"));
            let body = serde_json::to_vec(&json!({
                "id": "chatcmpl-1",
                "object": "chat.completion",
                "model": "upstream-primary",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
            }))
            .expect("response json");
            (StatusCode::OK, headers, body).into_response()
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let upstream = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let data = tempfile::tempdir().expect("data dir");
    let ledger = coding_agent_manager_lib::paths::usage_ledger_path(data.path());
    // The relay's own cache is the durable one: nothing copies it anywhere.
    let cache = Arc::new(ObservedQuotaCache::with_persistence(ledger.clone()));
    let rules = vec![RouteRule {
        match_model: "work-*".to_owned(),
        provider_id: "codex-cli".to_owned(),
        target_model: "upstream-primary".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let targets = vec![RoutedRelayTarget::new(
        "codex-cli",
        "acct-primary",
        RelayTarget::new(
            &format!("http://{addr}/"),
            WireFormat::OpenAiChatCompletions,
        )
        .expect("target"),
    )
    .expect("routed target")
    .with_account_incarnation(INC)
    .expect("incarnation")];
    let server = RelayServer::start_routed_with_settings(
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
    .expect("start relay");
    let port = server.status().port;
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
        .json(&json!({"model": "work-fast", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::OK);
    let _ = server.stop().await;
    upstream.abort();

    // A fresh process: nothing but the file on disk.
    drop(cache);
    let restarted = ObservedQuotaCache::with_persistence(ledger);
    let observed = restarted.snapshots_for_account_incarnation_at(
        "codex-cli",
        "acct-primary",
        Some(INC),
        OffsetDateTime::now_utc(),
    );
    assert!(
        observed.iter().any(|snapshot| {
            snapshot.source == QuotaSource::Header
                && (snapshot.utilization - 0.95).abs() < 1.0e-6
                && snapshot.account_incarnation.as_deref() == Some(INC)
        }),
        "the header observation was lost across a restart: {observed:?}"
    );
}

/// A 429 whose quota headers are malformed drops only the malformed snapshots:
/// its own cooldown is still recorded and survives a restart.
#[tokio::test]
async fn a_429_with_malformed_quota_headers_still_records_and_persists_its_cooldown() {
    const INC: &str = "0123456789abcdef0123456789abcdef";
    let app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", HeaderValue::from_static("application/json"));
            headers.insert("retry-after", HeaderValue::from_static("600"));
            headers.insert(
                "x-ratelimit-limit-requests",
                HeaderValue::from_static("100"),
            );
            headers.insert(
                "x-ratelimit-remaining-requests",
                HeaderValue::from_static("5"),
            );
            headers.insert(
                "x-ratelimit-reset-requests",
                HeaderValue::from_static("garbage-reset"),
            );
            (StatusCode::TOO_MANY_REQUESTS, headers, b"{}".to_vec()).into_response()
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let upstream = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let data = tempfile::tempdir().expect("data dir");
    let ledger = coding_agent_manager_lib::paths::usage_ledger_path(data.path());
    let cache = Arc::new(ObservedQuotaCache::with_persistence(ledger.clone()));
    // A previously observed low-utilization window the malformed headers retire.
    cache.record_all_for_incarnation(
        "codex-cli",
        Some(INC),
        [coding_agent_manager_lib::model::QuotaSnapshot {
            account_id: "acct-primary".to_owned(),
            model: None,
            utilization: 0.10,
            window_label: Some("5h".to_owned()),
            resets_at: Some(
                (OffsetDateTime::now_utc() + time::Duration::hours(2))
                    .format(&Rfc3339)
                    .expect("reset"),
            ),
            captured_at: (OffsetDateTime::now_utc() - time::Duration::seconds(30))
                .format(&Rfc3339)
                .expect("captured"),
            source: QuotaSource::Header,
            account_incarnation: Some(INC.to_owned()),
        }],
    );
    let rules = vec![RouteRule {
        match_model: "work-*".to_owned(),
        provider_id: "codex-cli".to_owned(),
        target_model: "upstream-primary".to_owned(),
        max_utilization: None,
        reasoning_budget: None,
    }];
    let targets = vec![RoutedRelayTarget::new(
        "codex-cli",
        "acct-primary",
        RelayTarget::new(
            &format!("http://{addr}/"),
            WireFormat::OpenAiChatCompletions,
        )
        .expect("target"),
    )
    .expect("routed target")
    .with_account_incarnation(INC)
    .expect("incarnation")];
    let server = RelayServer::start_routed_with_settings(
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
    .expect("start relay");
    let port = server.status().port;
    let response = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
        .json(&json!({"model": "work-fast", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let _ = server.stop().await;
    upstream.abort();

    let now = OffsetDateTime::now_utc();
    drop(cache);
    let restarted = ObservedQuotaCache::with_persistence(ledger);
    assert!(
        restarted
            .snapshots_for_account_incarnation_at("codex-cli", "acct-primary", Some(INC), now)
            .is_empty(),
        "the malformed headers must drop the stale snapshot"
    );
    assert!(
        restarted
            .throttle_until_for_incarnation_at("codex-cli", "acct-primary", Some(INC), now)
            .is_some(),
        "the 429's own cooldown must be recorded and persisted"
    );
}
