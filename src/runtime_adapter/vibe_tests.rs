//! Pure tests for the Vibe runtime adapter helpers.

use std::path::{Path, PathBuf};

use super::{
    config_document, export_directory, extract_read_only_inspected_paths, final_assistant_text,
    immutable_argument_template, insert_thinking_argument, parse_outcome, parse_usage,
    read_only_argument_template, render_thinking_arguments, stop_message, validate_model,
    validate_thinking_arguments, validate_thinking_level, verify_read_only_stream,
    verify_thinking_arguments, VibeUsage,
};

const MODEL_A: &str = "deepseek-v4-1-flash-1017";
const MODEL_B: &str = "zai-glm-5-3";

#[test]
fn vibe_operator_overrides_keep_only_the_binary() -> anyhow::Result<()> {
    use crate::runtime_adapter::{AdapterId, RuntimeAdapterConfig};

    let config = RuntimeAdapterConfig::try_from_adapter_environment_vars(
        AdapterId::Vibe,
        &[
            ("MARS_VIBE_BIN", "/operator/bin/vibe"),
            ("MARS_VIBE_ARGS", "--enabled-tools task --resume owner"),
            ("MARS_VIBE_ENV", "HOME,MISTRAL_API_KEY,VIBE_HOME"),
            ("MARS_VIBE_CWD_FLAG", "--add-dir"),
            ("MARS_VIBE_OUTPUT_CAPTURE", "stdout_and_stderr"),
            ("MARS_VIBE_STDIN_PROMPT", "true"),
        ],
    )?;
    let mut expected = RuntimeAdapterConfig::defaults_for(AdapterId::Vibe);
    expected.binary = Some(PathBuf::from("/operator/bin/vibe"));
    assert_eq!(config, expected);
    Ok(())
}

#[test]
fn vibe_render_binds_two_models_and_refuses_contract_mutation() -> anyhow::Result<()> {
    use crate::runtime_adapter::{LaunchContext, RuntimeAdapterConfig, RuntimeId};

    let temp = tempfile::tempdir()?;
    let workspace = temp.path().join("workspace");
    std::fs::create_dir(&workspace)?;
    let prompt = temp.path().join("prompt.md");
    let output = temp.path().join("last-message.raw");
    let export = export_directory(&output);
    for model in [MODEL_A, MODEL_B] {
        let config = RuntimeAdapterConfig::defaults(RuntimeId::Vibe);
        let context = LaunchContext {
            prompt: &prompt,
            model: Some(model),
            effort: Some("high"),
            cwd: &workspace,
            output: &output,
        };
        let launch = config.render(&context)?;
        for pair in [
            ["--model", model],
            ["--workdir", workspace.to_str().unwrap()],
            ["--prompt-file", prompt.to_str().unwrap()],
            ["--output-dir", export.to_str().unwrap()],
        ] {
            assert!(launch.argv.windows(2).any(|window| window == pair));
        }
        assert!(!launch.argv.iter().any(|arg| arg == "high"));
        assert!(launch.env.is_empty());

        let mut changed = config.clone();
        changed.argument_template.push("--resume".into());
        assert!(changed.vibe_launch_contract(&context).is_err());
        let mut changed = config.clone();
        changed.env_passthrough.push("MISTRAL_API_KEY".into());
        assert!(changed.vibe_launch_contract(&context).is_err());
        let mut changed = config.clone();
        changed.feed_prompt_on_stdin = true;
        assert!(changed.vibe_launch_contract(&context).is_err());

        // A real existing executable reaches the guard without being spawned.
        let mut uncontained = config;
        uncontained.binary = Some(std::env::current_exe()?);
        let error = uncontained
            .execute(&context)
            .expect_err("Vibe needs containment");
        assert!(error.to_string().contains("uncontained Vibe"));
    }
    Ok(())
}

fn vibe_export(usage: &str) -> Vec<u8> {
    format!(r#"{{"usage":{usage},"cost_usd":0.0,"session_id":"s-1","model":"{MODEL_A}"}}"#)
        .into_bytes()
}

fn vibe_stream(lines: &[&str]) -> Vec<u8> {
    let mut stream = String::new();
    for line in lines {
        stream.push_str(line);
        stream.push('\n');
    }
    stream.into_bytes()
}

#[test]
fn vibe_argument_template_is_exact_and_repeats_enabled_tools() {
    let template = immutable_argument_template();
    assert_eq!(
        template,
        vec![
            "--workdir",
            "{cwd}",
            "--trust",
            "--model",
            "{model}",
            "--agent",
            "auto-approve",
            "--auto-approve",
            "--enabled-tools",
            "bash",
            "--enabled-tools",
            "read_file",
            "--enabled-tools",
            "write_file",
            "--enabled-tools",
            "edit",
            "--max-turns",
            "200",
            "--max-tokens",
            "10000000",
            "--time-limit",
            "3600",
            "--output",
            "streaming",
            "--output-dir",
            "{vibe_output_dir}",
            "--prompt-file",
            "{prompt}",
        ]
    );
    let enabled_tools = template
        .iter()
        .filter(|argument| argument.as_str() == "--enabled-tools")
        .count();
    assert_eq!(enabled_tools, 4);

    let mut worker: Vec<std::ffi::OsString> = template.iter().map(Into::into).collect();
    super::journaled_worker_arguments(&mut worker);
    let tools: Vec<_> = worker
        .windows(2)
        .filter(|pair| pair[0] == "--enabled-tools")
        .map(|pair| pair[1].to_str().unwrap())
        .collect();
    assert_eq!(tools, ["bash", "read_file"]);
    let mut expected: Vec<std::ffi::OsString> = template.iter().map(Into::into).collect();
    expected.drain(12..16);
    assert_eq!(worker, expected);
}

#[test]
fn vibe_journaled_config_encodes_the_per_attempt_shell_as_data() {
    let shell = Path::new("/private/attempt 'quoted' \\\"/journal-shell");
    let config = super::journaled_config_document(MODEL_A, shell).unwrap();
    let base = config_document(MODEL_A).unwrap();
    let table_prefix = format!(
        "\n[tools.bash]\ndefault_timeout = {}\nmax_timeout_seconds = {}\nshell = ",
        super::JOURNALED_BASH_DEFAULT_TIMEOUT_SECONDS,
        super::JOURNALED_BASH_MAX_TIMEOUT_SECONDS
    );
    assert_eq!(
        config
            .matches(&format!(
                "default_timeout = {}",
                super::JOURNALED_BASH_DEFAULT_TIMEOUT_SECONDS
            ))
            .count(),
        1
    );
    assert_eq!(
        config
            .matches(&format!(
                "max_timeout_seconds = {}",
                super::JOURNALED_BASH_MAX_TIMEOUT_SECONDS
            ))
            .count(),
        1
    );
    let encoded = config
        .strip_prefix(&base)
        .unwrap()
        .strip_prefix(&table_prefix)
        .unwrap()
        .trim_end();
    // The generated TOML basic string uses the JSON string escape subset.
    let decoded: String = serde_json::from_str(encoded).unwrap();
    assert_eq!(decoded, shell.to_str().unwrap());
}

#[test]
fn vibe_export_directory_appends_suffix_and_keeps_parent() {
    assert_eq!(
        export_directory(Path::new("/tmp/run/output")),
        PathBuf::from("/tmp/run/output.vibe-export")
    );
    assert_eq!(
        export_directory(Path::new("output")),
        PathBuf::from("output.vibe-export")
    );
    assert_eq!(
        export_directory(Path::new("/tmp/run/output")).parent(),
        Some(Path::new("/tmp/run"))
    );
}

#[test]
fn vibe_validate_model_accepts_provider_ids() {
    assert_eq!(validate_model(Some(MODEL_A)).unwrap(), MODEL_A);
    assert_eq!(validate_model(Some(MODEL_B)).unwrap(), MODEL_B);
    assert_eq!(
        validate_model(Some("mistral/mistral-large-2411")).unwrap(),
        "mistral/mistral-large-2411"
    );
}

#[test]
fn vibe_validate_model_rejects_missing_empty_and_oversized_ids() {
    assert!(validate_model(None).is_err());
    assert!(validate_model(Some("")).is_err());
    let oversized = "a".repeat(257);
    assert!(validate_model(Some(&oversized)).is_err());
    let bounded = "a".repeat(256);
    assert!(validate_model(Some(&bounded)).is_ok());
}

#[test]
fn vibe_validate_model_rejects_injection_and_traversal() {
    for model in [
        "deepseek v4",
        "model;rm -rf /",
        "model\n--trust",
        "model$(id)",
        "model`id`",
        "../etc/passwd",
        "mistral/../../secret",
        "..",
        "model*",
        "model.*",
        "^model",
        "model|cat",
        "model\"quoted",
        "model'quoted",
        "/absolute/model",
        "trailing/",
        ".hidden",
    ] {
        assert!(
            validate_model(Some(model)).is_err(),
            "expected rejection for {model:?}"
        );
    }
}

#[test]
fn vibe_config_document_pins_model_and_disables_subsystems() {
    let document = config_document(MODEL_A).unwrap();
    assert!(document.contains(&format!("active_model = \"{MODEL_A}\"")));
    assert!(document.contains(&format!("allowed_models = [\"{MODEL_A}\"]")));
    for flag in [
        "enable_subagents = false",
        "enable_mcp = false",
        "enable_connectors = false",
        "enable_telemetry = false",
        "enable_otel = false",
        "enable_update_checks = false",
        "enable_auto_update = false",
        "enable_background_processes = false",
        "mcp_servers = []",
        "connectors = []",
        "generate_titles = false",
        "title = \"active\"",
        "smart_approve = \"active\"",
    ] {
        assert!(document.contains(flag), "missing {flag}");
    }
    assert!(document.contains(&format!("name = \"{MODEL_A}\"")));
    assert!(document.contains(&format!("alias = \"{MODEL_A}\"")));
    assert!(document.contains("provider = \"mistral\""));
    assert!(!document.contains("api_key"));
    assert!(!document.contains("cost"));
}

#[test]
fn vibe_config_document_differs_per_model_and_rejects_injection() {
    let first = config_document(MODEL_A).unwrap();
    let second = config_document(MODEL_B).unwrap();
    assert_ne!(first, second);
    assert!(second.contains(&format!("active_model = \"{MODEL_B}\"")));
    assert!(!second.contains(MODEL_A));
    assert!(config_document("model\"\nactive_model = \"evil").is_err());
    assert!(config_document("").is_err());
}

#[test]
fn vibe_parse_usage_reads_all_four_counters() {
    let bytes = vibe_export(
        r#"{"input_tokens":1200,"output_tokens":300,"cached_input_tokens":200,"total_tokens":1500}"#,
    );
    let usage = parse_usage(&bytes).unwrap();
    assert_eq!(
        usage,
        VibeUsage {
            input_tokens: 1200,
            output_tokens: 300,
            cached_input_tokens: 200,
            total_tokens: 1500,
        }
    );
}

#[test]
fn vibe_parse_usage_treats_cached_as_subset_not_additive() {
    let bytes = vibe_export(
        r#"{"input_tokens":1000,"output_tokens":500,"cached_input_tokens":1000,"total_tokens":1500}"#,
    );
    let usage = parse_usage(&bytes).unwrap();
    assert_eq!(usage.total_tokens, 1500);
    assert_eq!(usage.cached_input_tokens, 1000);
    assert_ne!(
        usage.total_tokens,
        usage.input_tokens + usage.cached_input_tokens
    );
}

#[test]
fn vibe_parse_usage_ignores_zero_and_nonzero_cost() {
    let zero = vibe_export(
        r#"{"input_tokens":10,"output_tokens":5,"cached_input_tokens":0,"total_tokens":15}"#,
    );
    let nonzero = br#"{"usage":{"input_tokens":10,"output_tokens":5,"cached_input_tokens":0,"total_tokens":15},"cost_usd":9.99}"#;
    assert_eq!(parse_usage(&zero).unwrap(), parse_usage(nonzero).unwrap());
}

#[test]
fn vibe_parse_usage_rejects_missing_malformed_and_inconsistent_blocks() {
    assert!(parse_usage(b"").is_err());
    assert!(parse_usage(b"{}").is_err());
    assert!(parse_usage(b"not json").is_err());
    assert!(parse_usage(br#"{"usage":null}"#).is_err());
    assert!(parse_usage(br#"{"usage":{}}"#).is_err());
    assert!(parse_usage(
        br#"{"usage":{"input_tokens":1,"output_tokens":1,"cached_input_tokens":0}}"#
    )
    .is_err());
    assert!(parse_usage(
        br#"{"usage":{"input_tokens":-1,"output_tokens":1,"cached_input_tokens":0,"total_tokens":0}}"#
    )
    .is_err());
    assert!(parse_usage(
        br#"{"usage":{"input_tokens":"1","output_tokens":1,"cached_input_tokens":0,"total_tokens":2}}"#
    )
    .is_err());
    // cached exceeds input
    assert!(parse_usage(
        br#"{"usage":{"input_tokens":10,"output_tokens":5,"cached_input_tokens":11,"total_tokens":15}}"#
    )
    .is_err());
    // total does not equal input + output
    assert!(parse_usage(
        br#"{"usage":{"input_tokens":10,"output_tokens":5,"cached_input_tokens":0,"total_tokens":16}}"#
    )
    .is_err());
    // Typed deserialization rejects ambiguous duplicate usage keys.
    let duplicate = br#"{"usage":{"input_tokens":10,"output_tokens":5,"cached_input_tokens":0,"total_tokens":15},"usage":{"input_tokens":1,"output_tokens":1,"cached_input_tokens":0,"total_tokens":2}}"#;
    assert!(parse_usage(duplicate).is_err());
}

#[test]
fn vibe_parse_usage_rejects_oversized_export() {
    let mut bytes = vibe_export(
        r#"{"input_tokens":1,"output_tokens":1,"cached_input_tokens":0,"total_tokens":2}"#,
    );
    bytes.resize(4 * 1024 * 1024 + 1, b' ');
    assert!(parse_usage(&bytes).is_err());
}

#[test]
fn vibe_final_assistant_text_returns_last_completed_message() {
    let stream = vibe_stream(&[
        r#"{"type":"message","role":"user","content":[{"type":"text","text":"do the thing"}]}"#,
        r#"{"type":"reasoning","text":"thinking"}"#,
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"first answer"}]}"#,
        r#"{"type":"tool_call","name":"bash","arguments":{"command":"ls"}}"#,
        r#"{"type":"effect","kind":"file_write","path":"out.txt"}"#,
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"final part one"},{"type":"text","text":"final part two"}]}"#,
    ]);
    assert_eq!(
        final_assistant_text(&stream).unwrap(),
        "final part one\n\nfinal part two"
    );
}

#[test]
fn vibe_final_assistant_text_accepts_non_message_entries_with_other_field_shapes() {
    // Field shapes emitted by Vibe 3.2.3 `--output streaming`.
    let answer = r#"{"type":"message","role":"assistant","generationStatus":"completed","outcome":{"type":"committed"},"content":[{"type":"text","text":"report"}]}"#;
    let agent_result =
        r#"{"type":"agent_result","agent":"explore","outcome":"completed","content":"done"}"#;
    assert_eq!(
        final_assistant_text(&vibe_stream(&[agent_result, answer])).unwrap(),
        "report"
    );

    // Another entry type never supplies the report, and a `message` stays strictly decoded.
    assert!(final_assistant_text(&vibe_stream(&[agent_result])).is_err());
    for malformed in [
        r#"{"type":"message","role":"assistant","generationStatus":"completed","outcome":"committed","content":[{"type":"text","text":"forged"}]}"#,
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":"forged"}"#,
        r#"{"outcome":"completed"}"#,
    ] {
        assert!(final_assistant_text(&vibe_stream(&[answer, malformed])).is_err());
    }
}

#[test]
fn vibe_final_assistant_text_skips_discarded_and_incomplete_messages() {
    let stream = vibe_stream(&[
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"kept"}]}"#,
        r#"{"type":"message","role":"assistant","generationStatus":"completed","outcome":{"type":"discarded"},"content":[{"type":"text","text":"discarded"}]}"#,
        r#"{"type":"message","role":"assistant","generationStatus":"streaming","content":[{"type":"text","text":"partial"}]}"#,
        r#"{"type":"message","role":"user","content":[{"type":"text","text":"later user"}]}"#,
    ]);
    assert_eq!(final_assistant_text(&stream).unwrap(), "kept");
}

#[test]
fn vibe_final_assistant_text_ignores_non_text_blocks() {
    let stream = vibe_stream(&[
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"reasoning","text":"hidden"},{"type":"text","text":"visible"}]}"#,
    ]);
    assert_eq!(final_assistant_text(&stream).unwrap(), "visible");
}

#[test]
fn vibe_final_assistant_text_rejects_malformed_and_truncated_streams() {
    assert!(final_assistant_text(b"").is_err());
    assert!(final_assistant_text(b"{\"type\":\"message\"}").is_err());
    let truncated = vibe_stream(&[
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"answer"}]}"#,
    ]);
    let mut cut = truncated.clone();
    cut.pop();
    assert!(final_assistant_text(&cut).is_err());
    let malformed = vibe_stream(&[
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"answer"}]}"#,
        "not json",
    ]);
    assert!(final_assistant_text(&malformed).is_err());
    let no_assistant = vibe_stream(&[
        r#"{"type":"message","role":"user","content":[{"type":"text","text":"hi"}]}"#,
    ]);
    assert!(final_assistant_text(&no_assistant).is_err());
}

#[test]
fn vibe_final_assistant_text_rejects_oversized_stream_and_text() {
    let mut oversized = vibe_stream(&[
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"answer"}]}"#,
    ]);
    oversized.resize(8 * 1024 * 1024 + 1, b' ');
    assert!(final_assistant_text(&oversized).is_err());

    let long_text = "x".repeat(256 * 1024 + 1);
    let line = format!(
        r#"{{"type":"message","role":"assistant","generationStatus":"completed","content":[{{"type":"text","text":"{long_text}"}}]}}"#
    );
    assert!(final_assistant_text(&vibe_stream(&[line.as_str()])).is_err());
}

#[test]
fn vibe_final_assistant_text_byte_boundary() {
    const CAP: usize = 256 * 1024;
    // A single text block whose UTF-8 encoding is exactly the cap: the multibyte
    // character straddles the boundary, so a byte-wise truncation would split it.
    let mut single = "x".repeat(CAP - 'é'.len_utf8());
    single.push('é');
    assert_eq!(single.len(), CAP);
    let single_line = serde_json::json!({
        "type": "message",
        "role": "assistant",
        "generationStatus": "completed",
        "content": [{"type": "text", "text": single}],
    })
    .to_string();
    let stream = vibe_stream(&[single_line.as_str()]);
    assert!(stream.len() <= 8 * 1024 * 1024);
    assert_eq!(final_assistant_text(&stream).unwrap(), single);

    // Two text blocks whose joined output, including the two-newline separator,
    // is exactly the cap.
    let first = "a".repeat(CAP / 2 - 1);
    let second = format!("{}é", "b".repeat(CAP - first.len() - 2 - 'é'.len_utf8()));
    assert_eq!(first.len() + 2 + second.len(), CAP);
    let joined = format!("{first}\n\n{second}");
    assert_eq!(joined.len(), CAP);
    let two_line = serde_json::json!({
        "type": "message",
        "role": "assistant",
        "generationStatus": "completed",
        "content": [
            {"type": "text", "text": first},
            {"type": "text", "text": second},
        ],
    })
    .to_string();
    let stream = vibe_stream(&[two_line.as_str()]);
    assert!(stream.len() <= 8 * 1024 * 1024);
    assert_eq!(final_assistant_text(&stream).unwrap(), joined);

    // One complete multibyte character past the joined-text cap is rejected.
    // The overflow stays in the second block so the two-block aggregation path,
    // including the two-newline separator, is what crosses the cap.
    let over_second = format!("{second}é");
    assert_eq!(over_second.len(), second.len() + 'é'.len_utf8());
    let over_joined = format!("{first}\n\n{over_second}");
    assert_eq!(over_joined.len(), CAP + 'é'.len_utf8());
    let over_line = serde_json::json!({
        "type": "message",
        "role": "assistant",
        "generationStatus": "completed",
        "content": [
            {"type": "text", "text": first},
            {"type": "text", "text": over_second},
        ],
    })
    .to_string();
    let stream = vibe_stream(&[over_line.as_str()]);
    assert!(stream.len() <= 8 * 1024 * 1024);
    assert!(final_assistant_text(&stream).is_err());
}

fn vibe_export_with_outcome(usage: &str, outcome: &str) -> Vec<u8> {
    format!(r#"{{"usage":{usage},"outcome":{outcome}}}"#).into_bytes()
}

#[test]
fn vibe_parse_outcome_reads_the_top_level_outcome_string() {
    let bytes = vibe_export_with_outcome(
        r#"{"input_tokens":10,"output_tokens":5,"cached_input_tokens":0,"total_tokens":15}"#,
        "\"token_limit\"",
    );
    assert_eq!(parse_outcome(&bytes).as_deref(), Some("token_limit"));
}

#[test]
fn vibe_parse_outcome_rejects_missing_nonstring_invalid_and_oversized_values() {
    let usage =
        r#"{"input_tokens":10,"output_tokens":5,"cached_input_tokens":0,"total_tokens":15}"#;
    // Missing outcome.
    assert_eq!(
        parse_outcome(vibe_export(usage).as_slice()),
        None,
        "missing outcome"
    );
    // Non-string outcome.
    assert_eq!(
        parse_outcome(vibe_export_with_outcome(usage, "3").as_slice()),
        None,
        "non-string outcome"
    );
    // Uppercase letters.
    assert_eq!(
        parse_outcome(vibe_export_with_outcome(usage, "\"Token_Limit\"").as_slice()),
        None,
        "uppercase outcome"
    );
    // Spaces.
    assert_eq!(
        parse_outcome(vibe_export_with_outcome(usage, "\"token limit\"").as_slice()),
        None,
        "outcome with a space"
    );
    // Oversized document.
    let mut oversized = vibe_export_with_outcome(usage, "\"token_limit\"");
    oversized.resize(4 * 1024 * 1024 + 1, b' ');
    assert_eq!(parse_outcome(&oversized), None, "oversized document");
}

#[test]
fn vibe_stop_message_names_each_limit_outcome_with_the_template_numbers() {
    let template = immutable_argument_template();
    let value = |flag: &str| {
        template
            .iter()
            .position(|argument| argument == flag)
            .map(|index| template[index + 1].clone())
            .unwrap()
    };
    let expected = |outcome: &str| {
        format!(
            "Vibe stopped without finishing: run outcome {outcome}; MARS launches Vibe with --max-turns {}, --max-tokens {} and --time-limit {}",
            value("--max-turns"),
            value("--max-tokens"),
            value("--time-limit")
        )
    };
    for outcome in [
        "turn_limit",
        "token_limit",
        "price_limit",
        "deadline",
        "terminated",
        "length",
        "refusal",
    ] {
        assert_eq!(
            stop_message(outcome).as_deref(),
            Some(expected(outcome).as_str())
        );
    }
    // The template numbers are the documented launch limits.
    assert_eq!(value("--max-turns"), "200");
    assert_eq!(value("--max-tokens"), "10000000");
    assert_eq!(value("--time-limit"), "3600");
}

#[test]
fn vibe_stop_message_returns_none_for_other_outcomes() {
    assert_eq!(stop_message("finished"), None);
    assert_eq!(stop_message("aborted"), None);
}

#[test]
fn vibe_read_only_template_and_stream_verifier_admit_only_read_file() {
    let template = read_only_argument_template();
    let enabled_tools: Vec<&str> = template
        .windows(2)
        .filter(|pair| pair[0] == "--enabled-tools")
        .map(|pair| pair[1].as_str())
        .collect();
    assert_eq!(enabled_tools, vec!["read_file"]);
    assert!(!template
        .iter()
        .any(|arg| arg == "bash" || arg == "write_file"));

    let valid_stream = vibe_stream(&[
        r#"{"type":"tool_call","name":"read_file","arguments":{"path":"src/lib.rs"}}"#,
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"{\"status\":\"ok\"}"}]}"#,
    ]);
    let final_text = verify_read_only_stream(&valid_stream).expect("read_file allowed");
    assert_eq!(final_text, "{\"status\":\"ok\"}");

    for disallowed in ["bash", "write_file", "edit", "search_replace", "task"] {
        let stream = vibe_stream(&[
            &format!(r#"{{"type":"tool_call","name":"{disallowed}"}}"#),
            r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"done"}]}"#,
        ]);
        let error = verify_read_only_stream(&stream)
            .expect_err("disallowed tool in read-only vibe stream must fail");
        assert!(
            error.to_string().contains(disallowed),
            "expected disallowed tool name in error: {error:#}"
        );
    }

    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("ws");
    let src_dir = workspace.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let lib_file = src_dir.join("lib.rs");
    std::fs::write(&lib_file, "pub fn ok() {}\n").unwrap();
    let errored_file = src_dir.join("errored.rs");
    std::fs::write(&errored_file, "pub fn err() {}\n").unwrap();
    let idless_file = src_dir.join("idless.rs");
    std::fs::write(&idless_file, "pub fn idless() {}\n").unwrap();
    let unanswered_file = src_dir.join("unanswered.rs");
    std::fs::write(&unanswered_file, "pub fn pending() {}\n").unwrap();
    let outside_file = outer.path().join("escape.rs");
    std::fs::write(&outside_file, "pub fn secret() {}\n").unwrap();
    let effect_ok_file = src_dir.join("effect_ok.rs");
    std::fs::write(&effect_ok_file, "pub fn effect_ok() {}\n").unwrap();
    let effect_name_file = src_dir.join("effect_name.rs");
    std::fs::write(&effect_name_file, "pub fn effect_name() {}\n").unwrap();
    let effect_failed_file = src_dir.join("effect_failed.rs");
    std::fs::write(&effect_failed_file, "pub fn effect_failed() {}\n").unwrap();
    let effect_running_file = src_dir.join("effect_running.rs");
    std::fs::write(&effect_running_file, "pub fn effect_running() {}\n").unwrap();
    let canonical_lib = std::fs::canonicalize(&lib_file).unwrap();
    let canonical_effect_ok = std::fs::canonicalize(&effect_ok_file).unwrap();
    let canonical_effect_name = std::fs::canonicalize(&effect_name_file).unwrap();

    // Native Vibe 3.2.3 effect events: file_read/read_file is allowed; shell/file_write/file_edit are refused.
    let valid_effect_stream = vibe_stream(&[
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/effect_ok.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"{\"status\":\"ok\"}"}]}"#,
    ]);
    assert_eq!(
        verify_read_only_stream(&valid_effect_stream).expect("native file_read effect allowed"),
        "{\"status\":\"ok\"}"
    );
    for bad_effect in [
        r#"{"type":"effect","detail":{"kind":"shell","toolName":"bash","input":{"command":"ls"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_write","toolName":"write_file","input":{"filePath":"out.txt"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","kind":"file_write","path":"out.txt"}"#,
        r#"{"type":"effect","kind":"file_read","path":"src/lib.rs"}"#,
        r#"{"type":"effect","kind":null,"detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/lib.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","kind":42,"detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/lib.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","tool_name":"bash","input":{"filePath":"src/lib.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","name":"bash","input":{"filePath":"src/lib.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"message","role":"assistant","content":[{"type":"tool_call","name":"read_file","tool_name":"bash"}]}"#,
        r#"{"type":"message","role":"assistant","content":[{"type":"tool_call","name":"read_file","toolName":"bash"}]}"#,
        r#"{"type":"tool_result","id":"c1","name":"bash","is_error":false}"#,
        r#"{"type":"tool_use","name":"bash"}"#,
        r#"{"type":"function_call","name":"bash"}"#,
        r#"{"type":"tool_call","id":"dup_key","name":"bash","name":"read_file"}"#,
        r#"{"type":"effect","detail":{"toolName":"read_file","input":{"filePath":"src/lib.rs"}},"state":{"status":"completed"}}"#,
    ] {
        let stream = vibe_stream(&[
            bad_effect,
            r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"done"}]}"#,
        ]);
        assert!(
            verify_read_only_stream(&stream).is_err(),
            "prohibited or malformed native effect must be refused: {bad_effect}"
        );
    }

    let inspected_stream = vibe_stream(&[
        r#"{"type":"tool_call","id":"c1","name":"read_file","arguments":{"path":"src/lib.rs"}}"#,
        r#"{"type":"tool_result","id":"c1","is_error":false}"#,
        r#"{"type":"tool_call","id":"c2","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"c2","is_error":true}"#,
        r#"{"type":"tool_call","id":"c2b","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"c2b","status":"failed"}"#,
        r#"{"type":"tool_call","id":"c2c","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"c2c","status":"running"}"#,
        r#"{"type":"tool_call","id":"c2d","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"c2d","status":null}"#,
        r#"{"type":"tool_call","id":"c2e","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"c2e","is_error":"true"}"#,
        r#"{"type":"tool_call","id":"c2f","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"c2f","name":"bash","is_error":false}"#,
        r#"{"type":"tool_call","id":"dup","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_call","id":"dup","name":"read_file","arguments":{"path":"src/idless.rs"}}"#,
        r#"{"type":"tool_result","id":"dup","is_error":false}"#,
        r#"{"type":"tool_call","id":"dup_escape","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_call","id":"dup_escape","name":"read_file","arguments":{"path":"../escape.rs"}}"#,
        r#"{"type":"tool_result","id":"dup_escape","is_error":false}"#,
        r#"{"type":"tool_call","id":"post_dup","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"post_dup","is_error":false}"#,
        r#"{"type":"tool_call","id":"post_dup","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_call","id":"alias_dup","name":"read_file","arguments":{"path":"src/errored.rs"}}"#,
        r#"{"type":"tool_result","id":"alias_dup","is_error":false}"#,
        r#"{"type":"tool_result","id":"other","tool_call_id":"alias_dup","is_error":true}"#,
        r#"{"type":"tool_call","id":"path_conflict","name":"read_file","arguments":{"path":"src/errored.rs","file_path":"src/idless.rs"}}"#,
        r#"{"type":"tool_result","id":"path_conflict","is_error":false}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/errored.rs","path":"src/idless.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/errored.rs"},"arguments":{"path":"src/idless.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"tool_call","id":"dup_path_key","name":"read_file","arguments":{"path":"src/errored.rs","path":"src/idless.rs"}}"#,
        r#"{"type":"tool_result","id":"dup_path_key","is_error":false}"#,
        r#"{"type":"tool_call","id":"c3","name":"read_file","arguments":{"path":"../escape.rs"}}"#,
        r#"{"type":"tool_result","id":"c3","is_error":false}"#,
        r#"{"type":"tool_call","name":"read_file","arguments":{"path":"src/idless.rs"}}"#,
        r#"{"type":"tool_call","id":"c4","name":"read_file","arguments":{"path":"src/unanswered.rs"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/effect_ok.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","name":"read_file","input":{"filePath":"src/effect_name.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/effect_failed.rs"}},"state":{"status":"failed"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/effect_running.rs"}},"state":{"status":"running"}}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"src/effect_running.rs"}},"status":"completed"}"#,
        r#"{"type":"effect","detail":{"kind":"file_read","toolName":"read_file","input":{"filePath":"../escape.rs"}},"state":{"status":"completed"}}"#,
    ]);
    let inspected = extract_read_only_inspected_paths(&inspected_stream, &workspace);
    assert_eq!(
        inspected,
        std::collections::BTreeSet::from([
            canonical_lib,
            canonical_effect_ok,
            canonical_effect_name
        ])
    );
}

#[test]
fn vibe_3_2_4_namespaced_file_system_read_file_effects_are_admitted_and_extracted() {
    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("ws");
    let src_dir = workspace.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let rel_file = src_dir.join("rel.rs");
    std::fs::write(&rel_file, "pub fn rel() {}\n").unwrap();
    let abs_file = src_dir.join("abs.rs");
    std::fs::write(&abs_file, "pub fn abs() {}\n").unwrap();
    let blocked_file = src_dir.join("blocked.rs");
    std::fs::write(&blocked_file, "pub fn blocked() {}\n").unwrap();

    let canonical_rel = std::fs::canonicalize(&rel_file).unwrap();
    let canonical_abs = std::fs::canonicalize(&abs_file).unwrap();

    let abs_effect = serde_json::json!({
        "type": "effect",
        "title": "file_system.read_file",
        "detail": {
            "kind": "file_read",
            "toolName": "file_system.read_file",
            "input": { "filePath": abs_file.to_str().unwrap() }
        },
        "state": { "status": "completed" }
    })
    .to_string();

    let valid_stream = vibe_stream(&[
        r#"{"type":"effect","title":"file_system.read_file","detail":{"kind":"file_read","toolName":"file_system.read_file","input":{"filePath":"src/rel.rs"}},"state":{"status":"completed"}}"#,
        abs_effect.as_str(),
        r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"{\"status\":\"ok\"}"}]}"#,
    ]);
    assert_eq!(
        verify_read_only_stream(&valid_stream)
            .expect("Vibe 3.2.4 file_system.read_file effect must be accepted"),
        "{\"status\":\"ok\"}"
    );
    assert_eq!(
        extract_read_only_inspected_paths(&valid_stream, &workspace),
        std::collections::BTreeSet::from([canonical_rel, canonical_abs])
    );

    for bad_effect in [
        r#"{"type":"effect","title":"file_system.write_file","detail":{"kind":"file_write","toolName":"file_system.write_file","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.write_file","detail":{"kind":"file_read","toolName":"file_system.write_file","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.edit","detail":{"kind":"file_edit","toolName":"file_system.edit","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.edit","detail":{"kind":"file_read","toolName":"file_system.edit","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.read_file","detail":{"kind":"file_read","toolName":"file_system.read_file","name":"bash","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.read_file","detail":{"kind":"file_read","toolName":"file_system.read_file","tool_name":"file_system.write_file","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.read_file","detail":{"kind":"file_write","toolName":"file_system.read_file","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.read_file","detail":{"kind":"shell","toolName":"file_system.read_file","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","title":"file_system.read_file","detail":{"kind":"file_read","input":{"filePath":"src/blocked.rs"}},"state":{"status":"completed"}}"#,
    ] {
        let stream = vibe_stream(&[
            bad_effect,
            r#"{"type":"message","role":"assistant","generationStatus":"completed","content":[{"type":"text","text":"done"}]}"#,
        ]);
        assert!(
            verify_read_only_stream(&stream).is_err(),
            "disallowed namespaced effect must be refused: {bad_effect}"
        );
        assert!(
            extract_read_only_inspected_paths(&stream, &workspace).is_empty(),
            "disallowed namespaced effect must be ignored by path extraction: {bad_effect}"
        );
    }
}

#[test]
fn extract_read_only_inspected_paths_rejects_conflicting_tool_aliases_and_effect_headers() {
    let outer = tempfile::tempdir().unwrap();
    let workspace = outer.path().join("ws");
    let src_dir = workspace.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let target_file = src_dir.join("target.rs");
    std::fs::write(&target_file, "pub fn target() {}\n").unwrap();

    // Conflicting tool-name aliases on tool_call must not receive read credit
    // even when followed by a successful tool_result with matching id.
    let conflicting_tool_call = vibe_stream(&[
        r#"{"type":"tool_call","id":"x","name":"file_system.read_file","tool_name":"bash","arguments":{"path":"src/target.rs"}}"#,
        r#"{"type":"tool_result","id":"x","is_error":false}"#,
    ]);
    assert!(
        extract_read_only_inspected_paths(&conflicting_tool_call, &workspace).is_empty(),
        "tool_call with conflicting disallowed tool_name alias must not be credited"
    );

    // Completed effects with conflicting top-level kind or tool aliases must
    // not receive read credit even when detail is a valid file_read.
    for bad_effect in [
        r#"{"type":"effect","kind":"file_write","detail":{"kind":"file_read","toolName":"file_system.read_file","input":{"filePath":"src/target.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","kind":null,"detail":{"kind":"file_read","toolName":"file_system.read_file","input":{"filePath":"src/target.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","toolName":"bash","detail":{"kind":"file_read","toolName":"file_system.read_file","input":{"filePath":"src/target.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","name":"bash","detail":{"kind":"file_read","toolName":"file_system.read_file","input":{"filePath":"src/target.rs"}},"state":{"status":"completed"}}"#,
        r#"{"type":"effect","tool_name":"bash","detail":{"kind":"file_read","toolName":"file_system.read_file","input":{"filePath":"src/target.rs"}},"state":{"status":"completed"}}"#,
    ] {
        let stream = vibe_stream(&[bad_effect]);
        assert!(
            extract_read_only_inspected_paths(&stream, &workspace).is_empty(),
            "effect with conflicting top-level header must not be credited: {bad_effect}"
        );
    }
}

#[test]
fn vibe_model_catalog_cache_selects_newest_entry_and_rejects_symlinks_or_traversal(
) -> anyhow::Result<()> {
    use super::{discover_vibe_model_catalog_from_home, parse_vibe_model_catalog_cache};

    let payload = serde_json::json!({
        "oidc:v1:older-key": {
            "stored_at_timestamp": 1_700_000_000i64,
            "payload": {
                "models": [
                    {
                        "id": "mistral-large-4-0",
                        "publisher": "mistral",
                        "max_context_length": 1_048_576u64,
                        "parameters": {"reasoning": ["low", "medium", "high"]}
                    }
                ]
            }
        },
        "oidc:v1:newer-key": {
            "stored_at_timestamp": 1_797_809_898i64,
            "payload": {
                "models": [
                    {
                        "id": "deepseek-v4-1-flash-1017",
                        "publisher": "deepseek",
                        "max_context_length": 1_048_576u64,
                        "parameters": {"reasoning": ["none", "low", "high", "max"]}
                    },
                    {
                        "id": "zai-glm-5-3-flash-vibe-free",
                        "publisher": "zai",
                        "max_context_length": 262_144u64,
                        "parameters": {"reasoning": ["low", "high", "max"]}
                    }
                ]
            }
        }
    });
    let bytes = serde_json::to_vec(&payload)?;
    let parsed = parse_vibe_model_catalog_cache(&bytes, 1_797_889_999_000)?;
    assert_eq!(parsed.stored_at_timestamp(), Some(1_797_809_898));
    let slugs: Vec<&str> = parsed.slugs().collect();
    assert_eq!(
        slugs,
        vec!["deepseek-v4-1-flash-1017", "zai-glm-5-3-flash-vibe-free"]
    );
    assert_eq!(
        parsed.models()[0].supported_efforts,
        vec!["none", "low", "high", "max"]
    );
    assert_eq!(parsed.models()[0].publisher.as_deref(), Some("deepseek"));

    // Missing cache returns Ok(None).
    let temp = tempfile::tempdir()?;
    assert!(discover_vibe_model_catalog_from_home(temp.path(), 1_797_889_999_000)?.is_none());

    // Regular file succeeds.
    let cache_path = temp.path().join("model_catalog_cache.json");
    std::fs::write(&cache_path, &bytes)?;
    let discovered = discover_vibe_model_catalog_from_home(temp.path(), 1_797_889_999_000)?
        .expect("discovered vibe catalog");
    assert_eq!(discovered, parsed);

    // Path traversal id is rejected.
    let bad_id = serde_json::to_vec(&serde_json::json!({
        "oidc:v1:k": {"stored_at_timestamp": 1, "payload": {"models": [{"id": "../escape"}]}}
    }))?;
    assert!(parse_vibe_model_catalog_cache(&bad_id, 1).is_err());

    // Symlink cache file is rejected fail-closed on Unix.
    #[cfg(unix)]
    {
        let symlink_home = temp.path().join("symlink-home");
        std::fs::create_dir(&symlink_home)?;
        std::os::unix::fs::symlink(&cache_path, symlink_home.join("model_catalog_cache.json"))?;
        assert!(discover_vibe_model_catalog_from_home(&symlink_home, 1_797_889_999_000).is_err());
    }
    Ok(())
}

fn rendered_vibe_argv_from_template(template: Vec<String>, model: &str) -> Vec<String> {
    template
        .into_iter()
        .map(|arg| match arg.as_str() {
            "{cwd}" => "/tmp/vibe-workdir".to_string(),
            "{model}" => model.to_string(),
            "{vibe_output_dir}" => "/tmp/vibe-export".to_string(),
            "{prompt}" => "/tmp/vibe-prompt.md".to_string(),
            _ => arg,
        })
        .collect()
}

#[test]
fn vibe_validate_thinking_level_maps_every_valid_effort_and_rejects_invalid() {
    for (effort, expected) in [
        ("none", "off"),
        ("off", "off"),
        ("low", "low"),
        ("medium", "medium"),
        ("high", "high"),
        ("xhigh", "xhigh"),
        ("max", "max"),
    ] {
        assert_eq!(
            validate_thinking_level(effort).expect("valid reasoning effort"),
            expected,
            "effort {effort:?} should map to {expected:?}"
        );
    }

    for invalid in [
        "",
        "minimal",
        "ultra",
        "persistent",
        "auto",
        "default",
        "on",
        "true",
        "false",
        "0",
        "1",
        "NONE",
        "None",
        "OFF",
        "Off",
        "LOW",
        "Medium",
        "HIGH",
        "XHIGH",
        "MAX",
        " off",
        "off ",
        " high ",
        "high\n",
        "\thigh",
        "--off",
        "--thinking",
        "high --trust",
    ] {
        assert!(
            validate_thinking_level(invalid).is_err(),
            "invalid effort {invalid:?} must fail closed"
        );
    }
}

#[test]
fn vibe_insert_and_render_thinking_arguments_place_flag_immediately_after_model(
) -> anyhow::Result<()> {
    for base in [
        rendered_vibe_argv_from_template(immutable_argument_template(), MODEL_A),
        rendered_vibe_argv_from_template(read_only_argument_template(), MODEL_B),
    ] {
        assert_eq!(validate_thinking_arguments(&base)?, None);
        assert_eq!(verify_thinking_arguments(&base, None)?, None);
        assert_eq!(render_thinking_arguments(base.clone(), None)?, base);

        let expected_model = base[4].clone();
        assert_eq!(base[3], "--model");
        assert_eq!(base[5], "--agent");

        for (effort, expected_level) in [
            ("none", "off"),
            ("off", "off"),
            ("low", "low"),
            ("medium", "medium"),
            ("high", "high"),
            ("xhigh", "xhigh"),
            ("max", "max"),
        ] {
            let mut inserted = base.clone();
            let level = insert_thinking_argument(&mut inserted, effort)?;
            assert_eq!(level, expected_level);
            assert_eq!(inserted.len(), base.len() + 2);
            assert_eq!(&inserted[..5], &base[..5]);
            assert_eq!(inserted[3], "--model");
            assert_eq!(inserted[4], expected_model);
            assert_eq!(inserted[5], "--thinking");
            assert_eq!(inserted[6], expected_level);
            assert_eq!(&inserted[7..], &base[5..]);

            assert_eq!(
                validate_thinking_arguments(&inserted)?,
                Some(expected_level)
            );
            assert_eq!(
                verify_thinking_arguments(&inserted, Some(effort))?,
                Some(expected_level)
            );
            assert_eq!(
                verify_thinking_arguments(&inserted, Some(expected_level))?,
                Some(expected_level)
            );
            if expected_level == "off" {
                assert_eq!(
                    verify_thinking_arguments(&inserted, Some("none"))?,
                    Some("off")
                );
                assert_eq!(
                    verify_thinking_arguments(&inserted, Some("off"))?,
                    Some("off")
                );
            }

            let rendered = render_thinking_arguments(base.clone(), Some(effort))?;
            assert_eq!(rendered, inserted);
        }
    }

    // Verify OsString argv compatibility across journaled_worker_arguments tool stripping.
    let base_os: Vec<std::ffi::OsString> =
        rendered_vibe_argv_from_template(immutable_argument_template(), MODEL_A)
            .into_iter()
            .map(Into::into)
            .collect();

    let mut strip_then_insert = base_os.clone();
    super::journaled_worker_arguments(&mut strip_then_insert);
    assert_eq!(
        insert_thinking_argument(&mut strip_then_insert, "xhigh")?,
        "xhigh"
    );

    let mut insert_then_strip = base_os;
    assert_eq!(
        insert_thinking_argument(&mut insert_then_strip, "xhigh")?,
        "xhigh"
    );
    super::journaled_worker_arguments(&mut insert_then_strip);

    assert_eq!(strip_then_insert, insert_then_strip);
    assert_eq!(
        verify_thinking_arguments(&strip_then_insert, Some("xhigh"))?,
        Some("xhigh")
    );
    let enabled_tools: Vec<&str> = strip_then_insert
        .windows(2)
        .filter(|pair| pair[0] == "--enabled-tools")
        .map(|pair| pair[1].to_str().expect("utf8 tool name"))
        .collect();
    assert_eq!(enabled_tools, vec!["bash", "read_file"]);

    Ok(())
}

#[test]
fn vibe_thinking_argv_helpers_reject_duplicate_tampered_and_malformed_flags_fail_closed() {
    let valid_base = rendered_vibe_argv_from_template(immutable_argument_template(), MODEL_A);

    // Unsupported or malformed effort leaves argv untouched.
    for bad_effort in ["", "minimal", "ultra", "HIGH", " off", "off "] {
        let mut candidate = valid_base.clone();
        assert!(insert_thinking_argument(&mut candidate, bad_effort).is_err());
        assert_eq!(candidate, valid_base);
        assert!(render_thinking_arguments(valid_base.clone(), Some(bad_effort)).is_err());
        assert!(verify_thinking_arguments(&valid_base, Some(bad_effort)).is_err());
    }

    // Re-inserting into an argv that already carries --thinking fails closed without mutation.
    let mut already_inserted = valid_base.clone();
    assert_eq!(
        insert_thinking_argument(&mut already_inserted, "high").expect("initial insert"),
        "high"
    );
    let snapshot = already_inserted.clone();
    assert!(insert_thinking_argument(&mut already_inserted, "high").is_err());
    assert_eq!(already_inserted, snapshot);
    assert!(insert_thinking_argument(&mut already_inserted, "off").is_err());
    assert_eq!(already_inserted, snapshot);
    assert!(render_thinking_arguments(already_inserted.clone(), Some("high")).is_err());
    assert!(render_thinking_arguments(already_inserted.clone(), None).is_err());

    // Expected effort mismatches are rejected by verify_thinking_arguments.
    assert!(verify_thinking_arguments(&valid_base, Some("off")).is_err());
    assert!(verify_thinking_arguments(&valid_base, Some("none")).is_err());
    assert!(verify_thinking_arguments(&already_inserted, None).is_err());
    assert!(verify_thinking_arguments(&already_inserted, Some("low")).is_err());

    let malformed_argvs: Vec<(&str, Vec<&str>)> = vec![
        (
            "duplicate --thinking adjacent",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking",
                "low",
                "--thinking",
                "high",
            ],
        ),
        (
            "duplicate --thinking separated",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking",
                "low",
                "--agent",
                "auto-approve",
                "--thinking",
                "low",
            ],
        ),
        (
            "inline --thinking=high",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking=high",
            ],
        ),
        (
            "inline --thinking=off",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking=off",
            ],
        ),
        (
            "inline empty --thinking=",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking=",
            ],
        ),
        (
            "abbreviated --think",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--think",
                "high",
            ],
        ),
        (
            "abbreviated --think=low",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--think=low",
            ],
        ),
        (
            "uppercase --THINKING",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--THINKING",
                "high",
            ],
        ),
        (
            "single-dash -thinking",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "-thinking",
                "high",
            ],
        ),
        (
            "unmapped raw 'none' level in argv",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking",
                "none",
            ],
        ),
        (
            "unsupported 'minimal' level in argv",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking",
                "minimal",
            ],
        ),
        (
            "missing --thinking value at end of argv",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking",
            ],
        ),
        (
            "--thinking value collides with next flag",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--thinking",
                "--agent",
                "auto-approve",
            ],
        ),
        (
            "misplaced --thinking before --model",
            vec!["--workdir", "/w", "--thinking", "high", "--model", MODEL_A],
        ),
        (
            "misplaced --thinking after --agent",
            vec![
                "--workdir",
                "/w",
                "--trust",
                "--model",
                MODEL_A,
                "--agent",
                "auto-approve",
                "--thinking",
                "high",
            ],
        ),
        (
            "--thinking after end-of-options separator",
            vec![
                "--workdir",
                "/w",
                "--model",
                MODEL_A,
                "--",
                "--thinking",
                "high",
            ],
        ),
        (
            "tampered --thinking=high after end-of-options separator",
            vec![
                "--workdir",
                "/w",
                "--model",
                MODEL_A,
                "--",
                "--thinking=high",
            ],
        ),
        ("missing --model", vec!["--workdir", "/w", "--trust"]),
        (
            "duplicate --model",
            vec!["--workdir", "/w", "--model", MODEL_A, "--model", MODEL_B],
        ),
        (
            "inline --model=...",
            vec!["--workdir", "/w", "--model=deepseek-v4-1-flash-1017"],
        ),
        (
            "short -m model flag",
            vec!["--workdir", "/w", "-m", MODEL_A],
        ),
        (
            "uppercase --MODEL flag",
            vec!["--workdir", "/w", "--MODEL", MODEL_A],
        ),
        (
            "--model missing value at end",
            vec!["--workdir", "/w", "--model"],
        ),
        (
            "--model value collides with flag",
            vec!["--workdir", "/w", "--model", "--trust"],
        ),
        (
            "--model has unrendered placeholder",
            vec!["--workdir", "/w", "--model", "{model}"],
        ),
        (
            "--model has path traversal",
            vec!["--workdir", "/w", "--model", "../escape"],
        ),
        (
            "--model after end-of-options separator",
            vec!["--workdir", "/w", "--", "--model", MODEL_A],
        ),
    ];

    for (label, raw_case) in malformed_argvs {
        let owned: Vec<String> = raw_case.iter().map(|item| (*item).to_string()).collect();
        assert!(
            validate_thinking_arguments(&owned).is_err(),
            "case {label:?} must be rejected by validate_thinking_arguments"
        );
        assert!(
            verify_thinking_arguments(&owned, None).is_err(),
            "case {label:?} must be rejected by verify_thinking_arguments(..., None)"
        );
        assert!(
            verify_thinking_arguments(&owned, Some("high")).is_err(),
            "case {label:?} must be rejected by verify_thinking_arguments(..., Some(\"high\"))"
        );
        assert!(
            render_thinking_arguments(owned.clone(), None).is_err(),
            "case {label:?} must be rejected by render_thinking_arguments(..., None)"
        );
        assert!(
            render_thinking_arguments(owned.clone(), Some("high")).is_err(),
            "case {label:?} must be rejected by render_thinking_arguments(..., Some(\"high\"))"
        );
        let mut untouched = owned.clone();
        assert!(
            insert_thinking_argument(&mut untouched, "high").is_err(),
            "case {label:?} must be rejected by insert_thinking_argument"
        );
        assert_eq!(
            untouched, owned,
            "case {label:?} must not mutate argv on failure"
        );
    }
}
