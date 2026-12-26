//! Offline protocol regressions. Every broker response here is synthetic;
//! these fixtures cannot establish provider billing or production qualification.
//!
//! Contracts checked on 2026-12-05:
//! - https://platform.claude.com/docs/en/build-with-claude/streaming
//!   message_start can report nonzero output; message_delta usage is cumulative.
//! - https://code.claude.com/docs/en/agent-sdk/typescript
//!   complete subagent messages carry parent_tool_use_id / agent_id.
//!   A single API message can emit several assistant wrappers with unique UUIDs.
//! - https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback
//!   fallback blocks and usage.iterations expose model handoffs.
//!
//! Local Windows CLI --version is 2.1.322; --help confirms stream-json, partial
//! messages, and the explicit --tools allowlist. It does not qualify or replace
//! the separately pinned Linux managed executable, version 2.1.137.

use super::tests::{broker_binding, broker_request, exact_stream, identity_stream};
use super::*;
use serde_json::json;
use std::collections::BTreeSet;

fn sse(events: &[Value]) -> Vec<u8> {
    events
        .iter()
        .filter_map(|event| event.get("event"))
        .map(|event| format!("data: {event}\n\n"))
        .collect::<String>()
        .into_bytes()
}

fn witnessed(events: Vec<Value>) -> ClaudeNativeEvidence {
    let mut evidence = collect_native_stream(&exact_stream(events.clone()), false);
    let binding = broker_binding();
    let grant = ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
    let mut broker = ClaudeParentBroker::new(grant);
    broker
        .handle_http(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n", |_| {
            unreachable!("local HEAD")
        })
        .unwrap();
    broker
        .handle_http(&broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[]), |_| {
            Ok(ClaudeBrokerUpstreamResponse {
                status: 200,
                content_type: "text/event-stream".to_string(),
                body: sse(&events),
                truncated: false,
            })
        })
        .unwrap();
    let witness = broker.seal(ClaudeBrokerTerminalSeal {
        child_exit_observed: true,
        listener_closed: true,
        upstream_quiescent: true,
        interrupted: false,
    });
    evidence.attach_whole_call_witness(&witness, &binding);
    evidence
}

#[test]
fn cumulative_output_includes_start_and_replaces_deltas_without_double_counting() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"]["output_tokens"] = json!(1);
    let mut intermediate = events[1].clone();
    intermediate["event"]["usage"]["output_tokens"] = json!(3);
    events.insert(1, intermediate);
    let raw = collect_native_stream(&exact_stream(events.clone()), false);
    assert_eq!(raw.usage_lower_bound().unwrap().output_tokens, 7);
    assert!(!raw.complete());
    assert_eq!(
        raw.failures,
        BTreeSet::from([ClaudeCoverageFailure::NativeCoverageWitnessMissing])
    );

    let evidence = witnessed(events);
    assert!(evidence.complete(), "{:?}", evidence.failures);
    let usage = evidence.complete_usage().unwrap();
    assert_eq!(
        (usage.input_tokens, usage.output_tokens, usage.total_tokens),
        (18, 7, 25)
    );
    assert_eq!(evidence.observed_effort, None);
}

#[test]
fn assistant_fragments_share_raw_usage_but_require_distinct_wrapper_identities() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[3]["uuid"] = json!("00000000-0000-4000-8000-000000000001");
    events[3]["message"]["content"] = json!([{"type":"text","text":"first"}]);
    let mut fragment = events[3].clone();
    fragment["uuid"] = json!("00000000-0000-4000-8000-000000000002");
    fragment["message"]["content"] = json!([{"type":"text","text":"second"}]);
    events.insert(4, fragment);
    let evidence = witnessed(events.clone());
    assert!(evidence.complete(), "{:?}", evidence.failures);
    assert_eq!(evidence.messages.len(), 1);
    assert_eq!(evidence.complete_usage().unwrap().total_tokens, 25);

    for uuid in [events[3]["uuid"].clone(), Value::Null] {
        let mut replay = events.clone();
        replay[4]["uuid"] = uuid;
        let evidence = witnessed(replay);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::DuplicateMessage));
        assert!(evidence.complete_usage().is_none());
    }
    let mut unidentifiable = events;
    unidentifiable[3].as_object_mut().unwrap().remove("uuid");
    assert!(witnessed(unidentifiable)
        .failures
        .contains(&ClaudeCoverageFailure::DuplicateMessage));
}

#[test]
fn output_regression_refuses_coverage_but_preserves_the_highest_observation() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    let mut regression = events[1].clone();
    regression["event"]["usage"]["output_tokens"] = json!(6);
    events.insert(2, regression);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::AggregateCounterConflict));
    assert_eq!(evidence.usage_lower_bound().unwrap().output_tokens, 7);
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn start_only_output_is_retained_but_never_finalized_by_a_stop() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"]["output_tokens"] = json!(2);
    events.remove(1);
    let raw = collect_native_stream(&exact_stream(events.clone()), true);
    assert_eq!(raw.usage_lower_bound().unwrap().output_tokens, 2);
    assert!(raw.messages[0].usage.presence.output_tokens);
    assert!(raw
        .failures
        .contains(&ClaudeCoverageFailure::MissingCounter));
    let upstream = parse_broker_sse(&sse(&events));
    assert_eq!(upstream.message.unwrap().usage.output_tokens, 2);
    assert!(upstream
        .failures
        .contains(&ClaudeCoverageFailure::MessageNotStopped));
}

#[test]
fn wholly_missing_usage_never_becomes_an_observed_zero() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"] = json!({});
    events[1]["event"]["usage"] = json!({});
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::MissingCounter));
    assert!(!evidence.messages[0].usage.has_observed_tokens());
    assert!(evidence.usage_lower_bound().is_none());
    assert!(evidence.complete_usage().is_none());

    let mut failures = BTreeSet::new();
    let result = parse_result_usage(json!({"inputTokens":0}).as_object().unwrap(), &mut failures);
    assert!(result.presence.input_tokens);
    assert!(!result.presence.output_tokens);
    assert!(!result.presence.cache_read_input_tokens);
    assert!(failures.contains(&ClaudeCoverageFailure::MissingCounter));
}

#[test]
fn malformed_output_counter_never_overwrites_an_observed_floor() {
    for malformed in [json!(-1), json!(1.5), json!("7"), Value::Null] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[0]["event"]["message"]["usage"]["output_tokens"] = json!(2);
        events[1]["event"]["usage"]["output_tokens"] = malformed;
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::InvalidCounter));
        assert_eq!(evidence.usage_lower_bound().unwrap().output_tokens, 2);
        assert!(evidence.complete_usage().is_none());
    }
}

#[test]
fn malformed_or_truncated_native_tail_keeps_only_partial_accounting() {
    let events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    for tail in [b"\n{\"type\":\"result\"".as_slice(), b"\n\xff"] {
        let mut bytes = exact_stream(events.clone());
        bytes.extend_from_slice(tail);
        let evidence = collect_native_stream(&bytes, true);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::MalformedJson));
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::CaptureTruncated));
        assert_eq!(evidence.usage_lower_bound().unwrap().total_tokens, 25);
        assert!(evidence.complete_usage().is_none());
    }
    let mut upstream = sse(&events);
    upstream.pop();
    let evidence = parse_broker_sse(&upstream);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::BrokerResponseCoverage));
    assert_eq!(evidence.message.unwrap().usage.output_tokens, 7);
}

#[test]
fn output_events_after_terminal_markers_cannot_complete_the_witness() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    let delta = events[1].clone();
    events.remove(1);
    events.insert(2, delta);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::UnexpectedEventOrder));
    assert!(evidence.complete_usage().is_none());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events.push(json!({"type":"rate_limit_event","session_id":"session-1"}));
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::UnexpectedEventOrder));
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn subagent_attribution_cannot_be_laundered_through_the_parent_session() {
    for key in ["parent_tool_use_id", "agent_id"] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[3][key] = json!("nested-agent");
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::DelegationObserved));
        assert!(evidence.complete_usage().is_none());
    }
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    for event in &mut events {
        event["parent_tool_use_id"] = Value::Null;
    }
    assert!(witnessed(events).complete());
}

#[test]
fn forbidden_tool_use_is_rejected_in_raw_and_complete_messages() {
    for tool in ["Agent", "Task", "mcp__external__run"] {
        let block = json!({"type":"tool_use","id":"tool-1","name":tool,"input":{}});
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events.insert(
            1,
            json!({"type":"stream_event","session_id":"session-1","event":{
                "type":"content_block_start","index":0,"content_block":block
            }}),
        );
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
        assert!(evidence.complete_usage().is_none());

        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[3]["message"]["content"] = json!([block]);
        assert!(witnessed(events)
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
    }
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[3]["message"]["content"] = json!([{
        "type":"tool_use","id":"tool-1","name":"Read","input":{"file_path":"bounded.txt"}
    }]);
    assert!(witnessed(events).complete());
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[3]["message"]["content"] = json!([{
        "type":"tool_use","id":"tool-1","name":"Bash","input":{"command":"echo ok"}
    }]);
    assert!(witnessed(events).complete());
    for kind in ["server_tool_use", "mcp_tool_use"] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[3]["message"]["content"] = json!([{
            "type":kind,"id":"tool-remote","name":"Read","input":{}
        }]);
        let evidence = witnessed(events);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
        assert!(evidence.complete_usage().is_none());
    }
}

#[test]
fn malformed_effective_tool_or_mcp_lists_cannot_attest_no_delegation() {
    for tools in [
        json!(["Read", "Glob", "Grep", "Edit", "Write", null]),
        json!(["Read", "Glob", "Grep", "Edit", "Write", "Read"]),
        json!(["Read", "Glob", "Grep", "Edit", null]),
    ] {
        let mut events: Vec<Value> =
            String::from_utf8(exact_stream(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
        events[0]["tools"] = tools;
        let bytes = events
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let evidence = collect_native_stream(bytes.as_bytes(), false);
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveToolsConflict));
    }
    for mcp in [Value::Null, json!({}), json!([{"name":"external"}])] {
        let mut collector = NativeCollector::default();
        collector.collect_init(
            json!({"session_id":"session-1","tools":CLAUDE_NATIVE_TOOLS,
            "mcp_servers":mcp})
            .as_object()
            .unwrap(),
        );
        assert!(collector
            .failures
            .contains(&ClaudeCoverageFailure::EffectiveMcpConfiguration));
    }
}

#[test]
fn model_changes_and_fallback_attempts_never_inherit_the_initial_model_identity() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["delta"] = json!({"model":"claude-other"});
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::ConflictingObservedModel));
    assert!(evidence.observed_model().is_none());
    assert!(evidence
        .identity_publication_refusal(Some(CLAUDE_MANAGED_PRIMARY_MODEL), Some("high"))
        .is_some());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"]["iterations"] = json!([{
        "type":"fallback_message","model":"claude-other","output_tokens":7
    }]);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::FallbackObserved));
    assert!(evidence.observed_model().is_none());
    assert!(evidence.complete_usage().is_none());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"]["iterations"] = json!([{
        "type":"fallback_message","model":"claude-other","output_tokens":1
    }]);
    let evidence = witnessed(events);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::FallbackObserved));
    assert!(evidence.observed_model().is_none());
    assert!(evidence.complete_usage().is_none());

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events.insert(
        1,
        json!({"type":"stream_event","session_id":"session-1","event":{
            "type":"content_block_start","index":0,"content_block":{"type":"fallback",
                "from":{"model":CLAUDE_MANAGED_PRIMARY_MODEL},"to":{"model":"claude-other"}}
        }}),
    );
    let evidence = witnessed(events);
    assert!(evidence.observed_model().is_none());
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn native_byte_limit_stops_parsing_later_messages() {
    let mut bytes = vec![b' '; MAX_NATIVE_STREAM_BYTES];
    bytes.push(b'\n');
    bytes.extend_from_slice(&exact_stream(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)));
    let evidence = collect_native_stream(&bytes, false);
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::StreamTooLarge));
    assert!(evidence.messages.is_empty());
    assert!(evidence.observed_model().is_none());
    assert!(evidence.usage_lower_bound().is_none());
}

#[test]
fn immutable_worker_contract_rejects_widened_tools_directories_and_environment() {
    let config = RuntimeAdapterConfig::defaults_for(AdapterId::ClaudeCode);
    let cwd = std::env::current_dir().unwrap();
    let context = LaunchContext {
        prompt: Path::new("prompt"),
        model: Some(CLAUDE_MANAGED_PRIMARY_MODEL),
        effort: Some("high"),
        cwd: &cwd,
        output: Path::new("output"),
    };
    assert!(prove_managed_launch(&config, &context).is_some());
    for additions in [
        vec!["--add-dir", ".."],
        vec!["--agents", "{}"],
        vec!["--tools", "Read,Glob,Grep,Edit,Write,Agent"],
        vec!["--allowedTools", "Bash"],
    ] {
        let mut drifted = config.clone();
        drifted
            .argument_template
            .extend(additions.into_iter().map(str::to_string));
        assert!(prove_managed_launch(&drifted, &context).is_none());
    }
    let mut drifted = config.clone();
    drifted
        .env_passthrough
        .push("CLAUDE_CODE_AGENT_TEAMS".to_string());
    assert!(prove_managed_launch(&drifted, &context).is_none());
    let mut drifted = config;
    drifted.working_dir_flag = Some("--add-dir".to_string());
    assert!(prove_managed_launch(&drifted, &context).is_none());
}

#[test]
fn benign_system_status_and_thinking_tokens_telemetry_preserve_complete_evidence() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events.insert(
        0,
        json!({
            "type": "system",
            "subtype": "status",
            "status": "requesting",
            "session_id": "session-1",
            "uuid": "00000000-0000-4000-8000-000000000101"
        }),
    );
    events.insert(
        2,
        json!({
            "type": "system",
            "subtype": "thinking_tokens",
            "estimated_tokens": 512,
            "session_id": "session-1",
            "uuid": "00000000-0000-4000-8000-000000000102"
        }),
    );
    events.insert(
        4,
        json!({
            "type": "system",
            "subtype": "status",
            "status": null,
            "session_id": "session-1",
            "uuid": "00000000-0000-4000-8000-000000000103"
        }),
    );

    let evidence = witnessed(events);
    assert!(evidence.complete(), "{:?}", evidence.failures);
    assert!(evidence.failures.is_empty());
    assert_eq!(evidence.session_id.as_deref(), Some("session-1"));
    assert_eq!(
        evidence.observed_model(),
        Some(CLAUDE_MANAGED_PRIMARY_MODEL)
    );
    let usage = evidence.complete_usage().unwrap();
    assert_eq!(
        (usage.input_tokens, usage.output_tokens, usage.total_tokens),
        (18, 7, 25)
    );
}

#[test]
fn system_status_compacting_fails_closed_with_compaction_observed() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events.insert(
        0,
        json!({
            "type": "system",
            "subtype": "status",
            "status": "compacting",
            "session_id": "session-1"
        }),
    );

    let evidence = witnessed(events);
    assert!(!evidence.complete());
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::CompactionObserved));
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn system_telemetry_events_enforce_session_binding() {
    for telemetry in [
        json!({"type": "system", "subtype": "status", "status": "requesting", "session_id": "session-other"}),
        json!({"type": "system", "subtype": "thinking_tokens", "estimated_tokens": 512, "session_id": "session-other"}),
    ] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events.insert(0, telemetry);
        let evidence = witnessed(events);
        assert!(!evidence.complete());
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::ConflictingSessionId));
        assert!(evidence.complete_usage().is_none());
    }

    for telemetry in [
        json!({"type": "system", "subtype": "status", "status": "requesting"}),
        json!({"type": "system", "subtype": "thinking_tokens", "estimated_tokens": 512}),
    ] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events.insert(0, telemetry);
        let evidence = witnessed(events);
        assert!(!evidence.complete());
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::MissingSessionId));
        assert!(evidence.complete_usage().is_none());
    }
}

#[test]
fn system_telemetry_events_enforce_delegation_guards() {
    for key in ["parent_tool_use_id", "agent_id"] {
        for mut telemetry in [
            json!({"type": "system", "subtype": "status", "status": "requesting", "session_id": "session-1"}),
            json!({"type": "system", "subtype": "thinking_tokens", "estimated_tokens": 512, "session_id": "session-1"}),
        ] {
            telemetry[key] = json!("nested-agent");
            let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
            events.insert(0, telemetry);
            let evidence = witnessed(events);
            assert!(!evidence.complete());
            assert!(evidence
                .failures
                .contains(&ClaudeCoverageFailure::DelegationObserved));
            assert!(evidence.complete_usage().is_none());
        }
    }
}

#[test]
fn system_telemetry_events_enforce_event_ordering() {
    let telemetry_events = [
        json!({"type": "system", "subtype": "status", "status": "requesting", "session_id": "session-1"}),
        json!({"type": "system", "subtype": "thinking_tokens", "estimated_tokens": 512, "session_id": "session-1"}),
    ];

    for telemetry in &telemetry_events {
        // Before system:init
        let mut raw = serde_json::to_vec(telemetry).unwrap();
        raw.push(b'\n');
        raw.extend_from_slice(&exact_stream(identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)));
        let evidence = collect_native_stream(&raw, false);
        assert!(!evidence.complete());
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::UnexpectedEventOrder));
        assert!(evidence.complete_usage().is_none());

        // After result
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events.push(telemetry.clone());
        let evidence = witnessed(events);
        assert!(!evidence.complete());
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::UnexpectedEventOrder));
        assert!(evidence.complete_usage().is_none());
    }
}

#[test]
fn unknown_system_subtypes_still_fail_closed() {
    for subtype in [
        "hook_started",
        "hook_response",
        "task_started",
        "unknown_telemetry",
    ] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events.insert(
            0,
            json!({
                "type": "system",
                "subtype": subtype,
                "session_id": "session-1"
            }),
        );
        let evidence = witnessed(events);
        assert!(!evidence.complete());
        assert!(evidence
            .failures
            .contains(&ClaudeCoverageFailure::UnknownStreamEvent));
        assert!(evidence.complete_usage().is_none());
    }

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events.insert(
        0,
        json!({
            "type": "system",
            "subtype": "compact_boundary",
            "session_id": "session-1"
        }),
    );
    let evidence = witnessed(events);
    assert!(!evidence.complete());
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::CompactionObserved));
    assert!(evidence
        .failures
        .contains(&ClaudeCoverageFailure::UnknownStreamEvent));
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn message_delta_usage_with_all_live_cumulative_fields_passes_coverage() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"] = serde_json::json!({
        "input_tokens": 10,
        "cache_creation_input_tokens": 5,
        "cache_read_input_tokens": 3,
        "output_tokens": 7,
        "output_tokens_details": {"thinking_tokens": 3}
    });
    let evidence = witnessed(events);
    assert!(evidence.complete(), "{:?}", evidence.failures);
    let usage = evidence.complete_usage().unwrap();
    assert_eq!(usage.output_tokens, 7);
    assert_eq!(usage.input_tokens, 18);
}

#[test]
fn message_delta_conflicting_echoed_input_tokens_fails_closed() {
    for (field, value) in [
        ("input_tokens", serde_json::json!(99u64)),
        ("cache_creation_input_tokens", serde_json::json!(99u64)),
        ("cache_read_input_tokens", serde_json::json!(99u64)),
    ] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[1]["event"]["usage"][field] = value;
        let evidence = witnessed(events);
        assert!(
            evidence
                .failures
                .contains(&ClaudeCoverageFailure::AggregateCounterConflict),
            "field {field} with conflict must fail"
        );
        assert!(evidence.complete_usage().is_none());
    }
}

#[test]
fn message_delta_unstarted_input_token_in_delta_fails_closed() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[0]["event"]["message"]["usage"] = serde_json::json!({
        "input_tokens": 10,
        "cache_read_input_tokens": 0,
        "output_tokens": 0,
        "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}
    });
    events[1]["event"]["usage"] = serde_json::json!({
        "cache_creation_input_tokens": 5,
        "output_tokens": 7
    });
    let evidence = witnessed(events);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::DuplicateCounter),
        "unstarted cache_creation_input_tokens in delta must fail: {:?}",
        evidence.failures
    );
}

#[test]
fn message_delta_thinking_tokens_exceeding_output_tokens_fails_closed() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"] = serde_json::json!({
        "output_tokens": 7,
        "output_tokens_details": {"thinking_tokens": 100}
    });
    let evidence = witnessed(events);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::AggregateCounterConflict),
        "thinking_tokens > output_tokens must fail: {:?}",
        evidence.failures
    );
    assert!(evidence.complete_usage().is_none());
}

#[test]
fn message_delta_malformed_output_tokens_details_fails_closed() {
    for malformed in [
        serde_json::json!("not-an-object"),
        serde_json::json!(42),
        serde_json::json!(true),
    ] {
        let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
        events[1]["event"]["usage"]["output_tokens_details"] = malformed;
        let evidence = witnessed(events);
        assert!(
            evidence
                .failures
                .contains(&ClaudeCoverageFailure::InvalidCounter),
            "non-object output_tokens_details must fail"
        );
    }

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"]["output_tokens_details"] =
        serde_json::json!({"thinking_tokens": "not-a-number"});
    let evidence = witnessed(events);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::InvalidCounter),
        "non-u64 thinking_tokens must fail"
    );

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"]["output_tokens_details"] =
        serde_json::json!({"thinking_tokens": 3, "unknown_field": 0});
    let evidence = witnessed(events);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::DuplicateCounter),
        "unknown key in output_tokens_details must fail"
    );

    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"]["unknown_top_level_key"] = serde_json::json!(0);
    let evidence = witnessed(events);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::DuplicateCounter),
        "unknown top-level key in delta usage must fail"
    );
}

#[test]
fn message_delta_null_output_tokens_details_passes() {
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    events[1]["event"]["usage"]["output_tokens_details"] = serde_json::json!(null);
    let evidence = witnessed(events);
    assert!(evidence.complete(), "{:?}", evidence.failures);
}

fn count_tokens_request(model: &str, tools: &[&str], with_beta: bool) -> Vec<u8> {
    let tools = tools
        .iter()
        .map(|name| json!({"name": name, "input_schema": {"type": "object"}}))
        .collect::<Vec<_>>();
    let body = serde_json::to_vec(&json!({
        "model": model,
        "messages": [{"role": "user", "content": "count me"}],
        "tools": tools
    }))
    .unwrap();
    let path = if with_beta {
        "/v1/messages/count_tokens?beta=true"
    } else {
        "/v1/messages/count_tokens"
    };
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nx-api-key: fake-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    request
}

#[test]
fn count_tokens_authenticated_primary_model_returns_local_404_without_witness_failure() {
    for with_beta in [false, true] {
        let binding = broker_binding();
        let grant =
            ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
        let mut broker = ClaudeParentBroker::new(grant);
        broker
            .handle_http(
                b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                |_| -> Result<ClaudeBrokerUpstreamResponse, String> { unreachable!() },
            )
            .unwrap();
        let response = broker
            .handle_http(
                &count_tokens_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[], with_beta),
                |_| panic!("count_tokens must not be forwarded"),
            )
            .expect("count_tokens must succeed locally");
        assert!(
            response.starts_with(b"HTTP/1.1 404 Not Found\r\n"),
            "count_tokens response must be 404"
        );
        assert!(response
            .windows(b"not_found_error".len())
            .any(|w| w == b"not_found_error"));
        broker
            .handle_http(&broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[]), |_| {
                Ok(ClaudeBrokerUpstreamResponse {
                    status: 200,
                    content_type: "text/event-stream".to_string(),
                    body: sse(&identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)),
                    truncated: false,
                })
            })
            .unwrap();
        let witness = broker.seal(ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: true,
            upstream_quiescent: true,
            interrupted: false,
        });
        let summary = witness.summarize(&binding);
        assert!(
            summary.failures.is_empty(),
            "count_tokens capture must not add failures: {:?}",
            summary.failures
        );
    }
}

#[test]
fn count_tokens_unauthenticated_fails_in_handle_http() {
    let body = serde_json::to_vec(&json!({
        "model": CLAUDE_MANAGED_PRIMARY_MODEL,
        "messages": [{"role": "user", "content": "count me"}]
    }))
    .unwrap();
    let mut request = format!(
        "POST /v1/messages/count_tokens HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    let binding = broker_binding();
    let grant = ClaudeTransportCredentialGrant::new(binding, b"fake-key".to_vec()).unwrap();
    let mut broker = ClaudeParentBroker::new(grant);
    let error = broker
        .handle_http(&request, |_| {
            panic!("unauthenticated must not be forwarded")
        })
        .unwrap_err();
    assert!(
        error.contains("unauthenticated"),
        "expected unauthenticated error, got: {error}"
    );
}

#[test]
fn count_tokens_unauthenticated_fails_closed_in_summarize() {
    let binding = broker_binding();
    // HEAD / (probe), then unauthenticated count_tokens (Err), then valid forwarded messages.
    let witness = sealed_broker_with(binding.clone(), |broker| {
        let body = serde_json::to_vec(&json!({
            "model": CLAUDE_MANAGED_PRIMARY_MODEL,
            "messages": [{"role": "user", "content": "count me"}]
        }))
        .unwrap();
        let mut unauthenticated = format!(
            "POST /v1/messages/count_tokens HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        unauthenticated.extend_from_slice(&body);
        let error = broker
            .handle_http(&unauthenticated, |_| {
                panic!("unauthenticated must not be forwarded")
            })
            .unwrap_err();
        assert!(
            error.contains("unauthenticated"),
            "expected unauthenticated error, got: {error}"
        );
    });
    let summary = witness.summarize(&binding);
    assert!(
        summary
            .failures
            .contains(&ClaudeCoverageFailure::BrokerRequestCoverage),
        "unauthenticated count_tokens must cause BrokerRequestCoverage in summarize: {:?}",
        summary.failures
    );
}

#[test]
fn count_tokens_unqualified_model_fails_in_handle_http() {
    let binding = broker_binding();
    let grant = ClaudeTransportCredentialGrant::new(binding, b"fake-key".to_vec()).unwrap();
    let mut broker = ClaudeParentBroker::new(grant);
    let error = broker
        .handle_http(
            &count_tokens_request("claude-totally-unknown-model", &[], false),
            |_| panic!("unqualified model must not be forwarded"),
        )
        .unwrap_err();
    assert!(
        error.contains("unqualified model"),
        "expected unqualified model error, got: {error}"
    );
}

#[test]
fn count_tokens_disallowed_tool_fails_in_handle_http() {
    let binding = broker_binding();
    let grant = ClaudeTransportCredentialGrant::new(binding, b"fake-key".to_vec()).unwrap();
    let mut broker = ClaudeParentBroker::new(grant);
    let error = broker
        .handle_http(
            &count_tokens_request(CLAUDE_MANAGED_PRIMARY_MODEL, &["NotAValidTool"], false),
            |_| panic!("disallowed tool must not be forwarded"),
        )
        .unwrap_err();
    assert!(
        error.contains("unqualified model or tool set"),
        "expected unqualified tool error, got: {error}"
    );
}

fn count_tokens_request_with_tools(model: &str, tools: Vec<Value>) -> Vec<u8> {
    let body = serde_json::to_vec(&json!({
        "model": model,
        "messages": [{"role": "user", "content": "count me"}],
        "tools": tools
    }))
    .unwrap();
    let mut request = format!(
        "POST /v1/messages/count_tokens HTTP/1.1\r\nHost: 127.0.0.1\r\nx-api-key: fake-key\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(&body);
    request
}

fn deferred_tool_placeholder() -> Value {
    json!({
        "name": "DeferredToolPlaceholder",
        "defer_loading": true,
        "input_schema": {"type": "object", "properties": {}}
    })
}

fn primary_stream() -> ClaudeBrokerUpstreamResponse {
    ClaudeBrokerUpstreamResponse {
        status: 200,
        content_type: "text/event-stream".to_string(),
        body: sse(&identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL)),
        truncated: false,
    }
}

fn sealed_broker_with(
    binding: ClaudeBrokerBinding,
    extra_requests: impl FnOnce(&mut ClaudeParentBroker),
) -> ClaudeWholeCallWitness {
    let grant = ClaudeTransportCredentialGrant::new(binding, b"fake-key".to_vec()).unwrap();
    let mut broker = ClaudeParentBroker::new(grant);
    broker
        .handle_http(
            b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            |_| -> Result<ClaudeBrokerUpstreamResponse, String> { unreachable!() },
        )
        .unwrap();
    extra_requests(&mut broker);
    broker
        .handle_http(&broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[]), |_| {
            Ok(primary_stream())
        })
        .unwrap();
    broker.seal(ClaudeBrokerTerminalSeal {
        child_exit_observed: true,
        listener_closed: true,
        upstream_quiescent: true,
        interrupted: false,
    })
}

#[test]
fn count_tokens_with_deferred_placeholder_alongside_allowed_tool_produces_no_witness_failure() {
    let binding = broker_binding();
    let witness = sealed_broker_with(binding.clone(), |broker| {
        let request = count_tokens_request_with_tools(
            CLAUDE_MANAGED_PRIMARY_MODEL,
            vec![
                deferred_tool_placeholder(),
                json!({"name": "Read", "input_schema": {"type": "object"}}),
            ],
        );
        let response = broker
            .handle_http(&request, |_| panic!("count_tokens must not be forwarded"))
            .expect("count_tokens with deferred placeholder must succeed locally");
        assert!(
            response.starts_with(b"HTTP/1.1 404 Not Found\r\n"),
            "count_tokens response must be 404"
        );
    });
    let summary = witness.summarize(&binding);
    assert!(
        summary.failures.is_empty(),
        "deferred placeholder + allowed tool must not add witness failures: {:?}",
        summary.failures
    );
}

#[test]
fn count_tokens_witness_adds_fallback_failure_for_unqualified_model() {
    let binding = broker_binding();

    // Unqualified model → FallbackOrAuxiliaryModel in witness summary.
    let witness = sealed_broker_with(binding.clone(), |broker| {
        let _ = broker.handle_http(
            &count_tokens_request("claude-totally-unknown-model", &[], false),
            |_| panic!("unqualified model must not be forwarded"),
        );
    });
    let summary = witness.summarize(&binding);
    assert!(
        summary
            .failures
            .contains(&ClaudeCoverageFailure::FallbackOrAuxiliaryModel),
        "unqualified model must add FallbackOrAuxiliaryModel: {:?}",
        summary.failures
    );

    // Disallowed tool on primary model → BrokerRequestCoverage in witness summary.
    let witness = sealed_broker_with(binding.clone(), |broker| {
        let _ = broker.handle_http(
            &count_tokens_request(CLAUDE_MANAGED_PRIMARY_MODEL, &["NotAValidTool"], false),
            |_| panic!("disallowed tool must not be forwarded"),
        );
    });
    let summary = witness.summarize(&binding);
    assert!(
        summary
            .failures
            .contains(&ClaudeCoverageFailure::BrokerRequestCoverage),
        "disallowed tool must add BrokerRequestCoverage: {:?}",
        summary.failures
    );

    // count_tokens capture with forwarded: true → BrokerRequestCoverage in witness summary.
    // The broker never forwards count_tokens, so construct the witness directly.
    let witness = ClaudeWholeCallWitness {
        binding: binding.clone(),
        captures: vec![
            ClaudeBrokerCapture {
                request: ClaudeBrokerRequest {
                    method: "HEAD".into(),
                    path: "/".into(),
                    body: vec![],
                    model: None,
                    declared_tools: BTreeSet::new(),
                },
                forwarded: false,
                response: None,
            },
            ClaudeBrokerCapture {
                request: ClaudeBrokerRequest {
                    method: "POST".into(),
                    path: "/v1/messages/count_tokens".into(),
                    body: vec![],
                    model: Some(CLAUDE_MANAGED_PRIMARY_MODEL.into()),
                    declared_tools: BTreeSet::new(),
                },
                forwarded: true,
                response: None,
            },
        ],
        unclassified_requests: 0,
        seal: ClaudeBrokerTerminalSeal {
            child_exit_observed: true,
            listener_closed: true,
            upstream_quiescent: true,
            interrupted: false,
        },
    };
    let summary = witness.summarize(&binding);
    assert!(
        summary
            .failures
            .contains(&ClaudeCoverageFailure::BrokerRequestCoverage),
        "forwarded count_tokens must add BrokerRequestCoverage: {:?}",
        summary.failures
    );
}

fn witnessed_two_calls(
    native_events: Vec<Value>,
    sse1_events: Vec<Value>,
    sse2_events: Vec<Value>,
) -> ClaudeNativeEvidence {
    let mut evidence = collect_native_stream(&exact_stream(native_events), false);
    let binding = broker_binding();
    let grant = ClaudeTransportCredentialGrant::new(binding.clone(), b"fake-key".to_vec()).unwrap();
    let mut broker = ClaudeParentBroker::new(grant);
    broker
        .handle_http(b"HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n", |_| {
            unreachable!("local HEAD")
        })
        .unwrap();
    broker
        .handle_http(&broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[]), |_| {
            Ok(ClaudeBrokerUpstreamResponse {
                status: 200,
                content_type: "text/event-stream".to_string(),
                body: sse(&sse1_events),
                truncated: false,
            })
        })
        .unwrap();
    broker
        .handle_http(&broker_request(CLAUDE_MANAGED_PRIMARY_MODEL, &[]), |_| {
            Ok(ClaudeBrokerUpstreamResponse {
                status: 200,
                content_type: "text/event-stream".to_string(),
                body: sse(&sse2_events),
                truncated: false,
            })
        })
        .unwrap();
    let witness = broker.seal(ClaudeBrokerTerminalSeal {
        child_exit_observed: true,
        listener_closed: true,
        upstream_quiescent: true,
        interrupted: false,
    });
    evidence.attach_whole_call_witness(&witness, &binding);
    evidence
}

#[test]
fn parallel_tool_use_two_calls_passes() {
    // 2 API messages; message 1 emits 2 distinct tool_use blocks with distinct IDs
    // followed by 2 "user" events; num_turns=3 (user_events+1);
    // begun_message_ids=["msg-1","msg-2"] -> passes with evidence.complete()
    let usage1 = json!({"input_tokens":10,"cache_creation_input_tokens":5,
        "cache_read_input_tokens":3,"output_tokens":0,
        "cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3}});
    let usage2 = usage1.clone();
    let msg1_start = json!({"type":"stream_event","session_id":"session-1","event":{
        "type":"message_start","message":{"id":"msg-1","model":CLAUDE_MANAGED_PRIMARY_MODEL,"usage":usage1}}});
    let msg1_delta = json!({"type":"stream_event","session_id":"session-1","event":{
        "type":"message_delta","usage":{"output_tokens":7}}});
    let msg1_stop = json!({"type":"stream_event","session_id":"session-1","event":{
        "type":"message_stop"}});
    let msg2_start = json!({"type":"stream_event","session_id":"session-1","event":{
        "type":"message_start","message":{"id":"msg-2","model":CLAUDE_MANAGED_PRIMARY_MODEL,"usage":usage2}}});
    let msg2_delta = json!({"type":"stream_event","session_id":"session-1","event":{
        "type":"message_delta","usage":{"output_tokens":7}}});
    let msg2_stop = json!({"type":"stream_event","session_id":"session-1","event":{
        "type":"message_stop"}});
    let native_events = vec![
        msg1_start.clone(),
        msg1_delta.clone(),
        msg1_stop.clone(),
        json!({"type":"assistant","session_id":"session-1","uuid":"uuid-1","message":{
        "id":"msg-1","model":CLAUDE_MANAGED_PRIMARY_MODEL,
        "content":[
            {"type":"tool_use","id":"tu-1","name":"Edit","input":{}},
            {"type":"tool_use","id":"tu-2","name":"Bash","input":{}}
        ]}}),
        json!({"type":"user","session_id":"session-1"}),
        json!({"type":"user","session_id":"session-1"}),
        msg2_start.clone(),
        msg2_delta.clone(),
        msg2_stop.clone(),
        json!({"type":"assistant","session_id":"session-1","uuid":"uuid-2","message":{
            "id":"msg-2","model":CLAUDE_MANAGED_PRIMARY_MODEL,"content":[]}}),
        json!({"type":"result","subtype":"success","is_error":false,"session_id":"session-1",
            "num_turns":3,"begun_message_ids":["msg-1","msg-2"],"result":"done",
            "modelUsage":{(CLAUDE_MANAGED_PRIMARY_MODEL):{
                "inputTokens":20,"cacheCreationInputTokens":10,
                "cacheReadInputTokens":6,"outputTokens":14}}}),
    ];
    let evidence = witnessed_two_calls(
        native_events,
        vec![msg1_start, msg1_delta, msg1_stop],
        vec![msg2_start, msg2_delta, msg2_stop],
    );
    assert!(evidence.complete(), "{:?}", evidence.failures);
}

#[test]
fn excess_num_turns_without_parallel_tool_use_fails() {
    // 1 message, 0 tool_use blocks, 0 user events, num_turns=2 -> TurnCountConflict
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    *events.last_mut().unwrap() = json!({"type":"result","subtype":"success","is_error":false,
        "session_id":"session-1","num_turns":2,"result":"done",
        "modelUsage":{(CLAUDE_MANAGED_PRIMARY_MODEL):{"inputTokens":10,"cacheCreationInputTokens":5,
            "cacheReadInputTokens":3,"outputTokens":7}}});
    let evidence = collect_native_stream(&exact_stream(events), false);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::TurnCountConflict),
        "excess num_turns without parallel tool_use must fail: {:?}",
        evidence.failures
    );
}

#[test]
fn unbacked_user_events_exceeding_tool_use_ids_fails() {
    // 1 message, 0 tool_use, 2 user events, num_turns=3 -> TurnCountConflict
    // user_events(2) <= tool_use_ids.len()(0) is false
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    let result = events.pop().unwrap();
    events.push(json!({"type":"user","session_id":"session-1"}));
    events.push(json!({"type":"user","session_id":"session-1"}));
    let mut result_obj = result.clone();
    result_obj["num_turns"] = json!(3);
    events.push(result_obj);
    let evidence = collect_native_stream(&exact_stream(events), false);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::TurnCountConflict),
        "unbacked user events must fail: {:?}",
        evidence.failures
    );
}

#[test]
fn begun_message_ids_mismatch_fails() {
    // Wrong ID in begun_message_ids -> TurnCountConflict
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    let result = events.pop().unwrap();
    let mut result_obj = result.clone();
    result_obj["begun_message_ids"] = json!(["wrong-id"]);
    events.push(result_obj);
    let wrong_id = collect_native_stream(&exact_stream(events.clone()), false);
    assert!(
        wrong_id
            .failures
            .contains(&ClaudeCoverageFailure::TurnCountConflict),
        "wrong begun_message_id must fail: {:?}",
        wrong_id.failures
    );

    // Non-string entry in begun_message_ids -> TurnCountConflict
    let mut events2 = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    let result2 = events2.pop().unwrap();
    let mut result_obj2 = result2.clone();
    result_obj2["begun_message_ids"] = json!([1]);
    events2.push(result_obj2);
    let non_string = collect_native_stream(&exact_stream(events2), false);
    assert!(
        non_string
            .failures
            .contains(&ClaudeCoverageFailure::TurnCountConflict),
        "non-string begun_message_ids entry must fail: {:?}",
        non_string.failures
    );
}

#[test]
fn undercount_num_turns_fails() {
    // num_turns=0 for 1 message -> TurnCountConflict
    let mut events = identity_stream(CLAUDE_MANAGED_PRIMARY_MODEL);
    *events.last_mut().unwrap() = json!({"type":"result","subtype":"success","is_error":false,
        "session_id":"session-1","num_turns":0,"result":"done",
        "modelUsage":{(CLAUDE_MANAGED_PRIMARY_MODEL):{"inputTokens":10,"cacheCreationInputTokens":5,
            "cacheReadInputTokens":3,"outputTokens":7}}});
    let evidence = collect_native_stream(&exact_stream(events), false);
    assert!(
        evidence
            .failures
            .contains(&ClaudeCoverageFailure::TurnCountConflict),
        "undercount num_turns must fail: {:?}",
        evidence.failures
    );
}
