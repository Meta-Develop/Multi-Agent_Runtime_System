//! Black-box tests for the standalone `cam-relay` binary (M7 FR-10).

use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const RELAY_TOKEN: &str = "FAKE-relay-token-0123456789";
const UPSTREAM_TOKEN: &str = "FAKE-upstream-token-9876543210";

struct Sandbox {
    home: tempfile::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().expect("sandbox"),
        }
    }

    fn file(&self, name: &str, body: &str) -> PathBuf {
        let path = self.home.path().join(name);
        std::fs::write(&path, body).expect("write fixture");
        path
    }

    fn empty_documents(&self) -> (PathBuf, PathBuf) {
        (
            self.file("empty-rules.json", r#"{"schemaVersion":1,"rules":[]}"#),
            self.file(
                "empty-settings.json",
                r#"{"schemaVersion":1,"settings":{}}"#,
            ),
        )
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cam-relay"));
        command
            .env_clear()
            .env("HOME", self.home.path())
            .env("XDG_DATA_HOME", self.home.path().join("data"))
            .env("USERPROFILE", self.home.path())
            .args(args)
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut command = self.command(args);
        command.envs(envs.iter().copied());
        command.output().expect("run cam-relay")
    }

    /// Run with explicit empty relay documents so Windows Known Folders can
    /// never bleed ambient developer configuration into unrelated CLI tests.
    fn run_with_empty_documents(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let (rules, settings) = self.empty_documents();
        let rules_str = rules.to_str().expect("utf8");
        let settings_str = settings.to_str().expect("utf8");
        let mut full = Vec::with_capacity(args.len() + 4);
        full.extend_from_slice(args);
        full.extend_from_slice(&["--route-rules", rules_str, "--relay-settings", settings_str]);
        self.run(&full, envs)
    }
}

fn assert_clean(output: &Output, sandbox: &Sandbox) {
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for secret in [RELAY_TOKEN, UPSTREAM_TOKEN] {
        assert!(!all.contains(secret), "secret leaked: {all}");
    }
    assert!(
        !all.contains(sandbox.home.path().to_string_lossy().as_ref()),
        "local path leaked: {all}"
    );
}

fn assert_failure(output: &Output, expected_code: i32, expected_stderr: &str) {
    assert_failure_for(output, expected_code, expected_stderr, "invocation");
}

fn assert_failure_for(output: &Output, expected_code: i32, expected_stderr: &str, label: &str) {
    assert_eq!(
        output.status.code(),
        Some(expected_code),
        "{label}: unexpected exit status: {output:?}"
    );
    assert!(
        output.stdout.is_empty(),
        "{label}: expected empty stdout, got: {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        expected_stderr,
        "{label}: unexpected stderr"
    );
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run a command with a bounded deadline, killing and reaping the child via
/// `Drop` if it hangs (for example, if a parser regression starts a listener).
fn run_with_timeout(command: &mut Command, timeout: Duration) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut guard = ChildGuard(command.spawn().expect("spawn cam-relay"));
    let mut stdout_pipe = guard.0.stdout.take().expect("stdout pipe");
    let mut stderr_pipe = guard.0.stderr.take().expect("stderr pipe");
    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = guard.0.try_wait().expect("poll child") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "cam-relay did not exit within {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    let stdout = stdout_thread.join().expect("join stdout reader");
    let stderr = stderr_thread.join().expect("join stderr reader");
    Output {
        status,
        stdout,
        stderr,
    }
}

const RULES: &str = r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","reasoningBudget":{"kind":"effort","effort":"high"}}]}"#;
const SETTINGS: &str =
    r#"{"schemaVersion":1,"settings":{"defaultReasoningBudget":{"kind":"effort","effort":"low"}}}"#;

fn routed_envs(url: &str) -> Vec<(String, String)> {
    vec![
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL".into(),
            url.into(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT".into(),
            "openai-chat-completions".into(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID".into(),
            "acct-1".into(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN".into(),
            UPSTREAM_TOKEN.into(),
        ),
    ]
}

fn as_refs(envs: &[(String, String)]) -> Vec<(&str, &str)> {
    envs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

#[test]
fn help_and_version_exit_zero() {
    let sandbox = Sandbox::new();
    let help = sandbox.run(&["--help"], &[]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--allow-non-loopback"));
    let version = sandbox.run(&["--version"], &[]);
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("cam-relay "));
}

#[test]
fn rejects_malformed_invocations() {
    let sandbox = Sandbox::new();
    let cases: &[(&[&str], i32, &str, bool)] = &[
        (
            &["--bogus"],
            2,
            "cam-relay: unknown argument\nTry `cam-relay --help`.\n",
            true,
        ),
        (
            &["--port", "70000"],
            1,
            "cam-relay: the port must be an integer from 0 to 65535\n",
            true,
        ),
        (
            &["--port", "abc"],
            1,
            "cam-relay: the port must be an integer from 0 to 65535\n",
            true,
        ),
        (
            &["--bind", "not-an-ip"],
            1,
            "cam-relay: the bind address must be an IP address\n",
            true,
        ),
        (
            &["--port", "1", "--port", "2"],
            2,
            "cam-relay: duplicate flag --port\nTry `cam-relay --help`.\n",
            true,
        ),
        (
            &["--check-config", "--check-config"],
            2,
            "cam-relay: duplicate flag --check-config\nTry `cam-relay --help`.\n",
            true,
        ),
        (
            &["--bind"],
            2,
            "cam-relay: --bind requires a value\nTry `cam-relay --help`.\n",
            false,
        ),
        (
            &["--mode", "auto"],
            1,
            "cam-relay: the mode must be `routed` or `fixed`\n",
            true,
        ),
        (
            &["--allow-non-loopback=1"],
            2,
            "cam-relay: --allow-non-loopback does not take a value\nTry `cam-relay --help`.\n",
            true,
        ),
        (
            &["--auth-token-env", "bad name"],
            2,
            "cam-relay: --auth-token-env must be a valid variable name\nTry `cam-relay --help`.\n",
            true,
        ),
        (
            &["--auth-token-env", "ABSENT_TOKEN_VAR_X"],
            1,
            "cam-relay: the configured auth token environment variable is not set\n",
            true,
        ),
        (
            &["--mode", "fixed", "--route-rules", "x.json"],
            1,
            "cam-relay: route rules and relay settings apply only to routed mode\n",
            false,
        ),
    ];
    for &(args, expected_code, expected_stderr, attach_empty_docs) in cases {
        let mut full = vec!["--check-config"];
        full.extend_from_slice(args);
        let output = if attach_empty_docs {
            sandbox.run_with_empty_documents(&full, &[])
        } else {
            sandbox.run(&full, &[])
        };
        assert_failure(&output, expected_code, expected_stderr);
        assert_clean(&output, &sandbox);
    }

    // Missing a separate document argument must never consume `--check-config`
    // and accidentally start a listener during a validation-only invocation.
    let _decoy = sandbox.file("--check-config", r#"{"schemaVersion":1,"rules":[]}"#);
    for (flag, expected_stderr) in [
        (
            "--route-rules",
            "cam-relay: --route-rules requires a value\nTry `cam-relay --help`.\n",
        ),
        (
            "--relay-settings",
            "cam-relay: --relay-settings requires a value\nTry `cam-relay --help`.\n",
        ),
    ] {
        let mut command = sandbox.command(&[flag, "--check-config"]);
        command.current_dir(sandbox.home.path());
        let output = run_with_timeout(&mut command, Duration::from_secs(5));
        assert_failure_for(&output, 2, expected_stderr, flag);
        assert_clean(&output, &sandbox);
    }
}

#[test]
fn rejects_invalid_environment_values() {
    let sandbox = Sandbox::new();
    for (name, value, expected_stderr) in [
        (
            "CODING_AGENT_MANAGER_RELAY_ALLOW_NON_LOOPBACK",
            "yes",
            "cam-relay: CODING_AGENT_MANAGER_RELAY_ALLOW_NON_LOOPBACK must be one of 1, true, 0, false\n",
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_PORT",
            "99999",
            "cam-relay: the port must be an integer from 0 to 65535\n",
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_BIND",
            "nope",
            "cam-relay: the bind address must be an IP address\n",
        ),
    ] {
        let output = sandbox.run_with_empty_documents(&["--check-config"], &[(name, value)]);
        assert_failure(&output, 1, expected_stderr);
        assert_clean(&output, &sandbox);
    }
}

#[test]
fn env_var_cannot_implicitly_enable_fixed_mode() {
    let sandbox = Sandbox::new();
    let output = sandbox.run_with_empty_documents(
        &["--check-config"],
        &[
            ("CODING_AGENT_MANAGER_RELAY_MODE", "fixed"),
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL",
                "http://127.0.0.1:9/",
            ),
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_DIALECT",
                "openai-chat-completions",
            ),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("mode=routed"));
    assert_clean(&output, &sandbox);
}

#[test]
fn custom_auth_token_env_errors_never_echo_identifier_shaped_argument() {
    let sandbox = Sandbox::new();
    let sentinel = "FAKE_SECRET_314159";
    for (envs, expected_stderr) in [
        (
            &[][..],
            "cam-relay: the configured auth token environment variable is not set\n",
        ),
        (
            &[(sentinel, "")][..],
            "cam-relay: the configured auth token environment variable is set but empty\n",
        ),
    ] {
        let output = sandbox
            .run_with_empty_documents(&["--check-config", "--auth-token-env", sentinel], envs);
        assert_failure(&output, 1, expected_stderr);
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !combined.contains(sentinel),
            "custom auth-token-env argument leaked: {combined}"
        );
    }
}

#[test]
fn documents_resolving_into_managed_or_vendor_homes_are_refused() {
    let sandbox = Sandbox::new();
    let (_, empty_settings) = sandbox.empty_documents();
    let settings_arg = empty_settings.to_str().expect("utf8");

    let codex_dir = sandbox.home.path().join("vendor-codex");
    let cursor_dir = sandbox.home.path().join("vendor-cursor");
    let xdg_config_dir = sandbox.home.path().join("vendor-xdg-config");
    let xdg_cursor_dir = xdg_config_dir.join("cursor");
    let copilot_dir = sandbox.home.path().join("vendor-copilot");
    let copilot_providers = sandbox.home.path().join("vendor-copilot-providers.json");
    let grok_auth = sandbox.home.path().join("grok-auth-override.json");
    let gemini_system_dir = sandbox.home.path().join("vendor-gemini-system");
    let gemini_system_settings = gemini_system_dir.join("settings.json");
    let gemini_derived_defaults = gemini_system_dir.join("system-defaults.json");
    std::fs::create_dir_all(&codex_dir).expect("mkdir");
    std::fs::create_dir_all(&cursor_dir).expect("mkdir");
    std::fs::create_dir_all(&xdg_cursor_dir).expect("mkdir");
    std::fs::create_dir_all(&copilot_dir).expect("mkdir");
    std::fs::create_dir_all(&gemini_system_dir).expect("mkdir");
    let codex_target = codex_dir.join("rules.json");
    let cursor_target = cursor_dir.join("rules.json");
    let xdg_cursor_target = xdg_cursor_dir.join("cli-config.json");
    let copilot_target = copilot_dir.join("config.json");
    for path in [
        &codex_target,
        &cursor_target,
        &xdg_cursor_target,
        &copilot_target,
        &copilot_providers,
        &grok_auth,
        &gemini_system_settings,
        &gemini_derived_defaults,
    ] {
        std::fs::write(path, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
    }

    let env_cases = [
        (
            "CODEX_HOME",
            codex_dir.as_path(),
            codex_target.as_path(),
            "codex",
        ),
        (
            "CURSOR_CONFIG_DIR",
            cursor_dir.as_path(),
            cursor_target.as_path(),
            "cursor",
        ),
        (
            "XDG_CONFIG_HOME",
            xdg_config_dir.as_path(),
            xdg_cursor_target.as_path(),
            "xdg-cursor",
        ),
        (
            "COPILOT_HOME",
            copilot_dir.as_path(),
            copilot_target.as_path(),
            "copilot",
        ),
        (
            "COPILOT_PROVIDERS_CONFIG",
            copilot_providers.as_path(),
            copilot_providers.as_path(),
            "copilot-providers",
        ),
        (
            "GROK_AUTH_PATH",
            grok_auth.as_path(),
            grok_auth.as_path(),
            "grok-auth",
        ),
        (
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
            gemini_system_settings.as_path(),
            gemini_derived_defaults.as_path(),
            "gemini-derived-defaults",
        ),
    ];
    const FORBIDDEN_DOC_ERR: &str = "cam-relay: configuration for `router` could not be read: relay documents may not resolve into managed vendor or credential paths\n";
    for (env_name, env_path, doc_path, label) in env_cases {
        let env_str = env_path.to_str().expect("utf8");
        let output = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                doc_path.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[(env_name, env_str)],
        );
        assert_failure_for(&output, 1, FORBIDDEN_DOC_ERR, label);
        assert_clean(&output, &sandbox);

        #[cfg(unix)]
        {
            let link = sandbox.home.path().join(format!("linked-{label}.json"));
            std::os::unix::fs::symlink(doc_path, &link).expect("symlink");
            let output = sandbox.run(
                &[
                    "--check-config",
                    "--route-rules",
                    link.to_str().expect("utf8"),
                    "--relay-settings",
                    settings_arg,
                ],
                &[(env_name, env_str)],
            );
            assert_failure_for(&output, 1, FORBIDDEN_DOC_ERR, label);
            assert_clean(&output, &sandbox);
        }
    }

    // Explicitly empty `GEMINI_CLI_SYSTEM_SETTINGS_PATH=""` derives
    // `<cwd>/system-defaults.json`: refuse that file while still allowing a
    // sibling relay document in `<cwd>`.
    let cwd_defaults = sandbox.file("system-defaults.json", r#"{"schemaVersion":1,"rules":[]}"#);
    let cwd_rules = sandbox.file("cwd-rules.json", r#"{"schemaVersion":1,"rules":[]}"#);
    let mut cmd_refused = sandbox.command(&[
        "--check-config",
        "--route-rules",
        cwd_defaults.to_str().expect("utf8"),
        "--relay-settings",
        settings_arg,
    ]);
    cmd_refused
        .current_dir(sandbox.home.path())
        .env("GEMINI_CLI_SYSTEM_SETTINGS_PATH", "");
    let refused = cmd_refused.output().expect("run cam-relay");
    assert_failure(&refused, 1, FORBIDDEN_DOC_ERR);
    assert_clean(&refused, &sandbox);

    let mut cmd_allowed = sandbox.command(&[
        "--check-config",
        "--route-rules",
        cwd_rules.to_str().expect("utf8"),
        "--relay-settings",
        settings_arg,
    ]);
    cmd_allowed
        .current_dir(sandbox.home.path())
        .env("GEMINI_CLI_SYSTEM_SETTINGS_PATH", "");
    let allowed = cmd_allowed.output().expect("run cam-relay");
    assert!(allowed.status.success(), "{allowed:?}");
    assert_clean(&allowed, &sandbox);

    // Explicitly empty `CODEX_HOME=""` resolves `<cwd>/auth.json` and
    // `<cwd>/config.toml`: refuse both while allowing `<cwd>/cwd-rules.json`.
    let cwd_codex_auth = sandbox.file("auth.json", r#"{"schemaVersion":1,"rules":[]}"#);
    let cwd_codex_config = sandbox.file("config.toml", r#"{"schemaVersion":1,"rules":[]}"#);
    for (label, target) in [
        ("empty-codex-auth", &cwd_codex_auth),
        ("empty-codex-config", &cwd_codex_config),
    ] {
        let mut cmd = sandbox.command(&[
            "--check-config",
            "--route-rules",
            target.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ]);
        cmd.current_dir(sandbox.home.path()).env("CODEX_HOME", "");
        let output = cmd.output().expect("run cam-relay");
        assert_failure_for(&output, 1, FORBIDDEN_DOC_ERR, label);
        assert_clean(&output, &sandbox);
    }
    let mut cmd_codex_allowed = sandbox.command(&[
        "--check-config",
        "--route-rules",
        cwd_rules.to_str().expect("utf8"),
        "--relay-settings",
        settings_arg,
    ]);
    cmd_codex_allowed
        .current_dir(sandbox.home.path())
        .env("CODEX_HOME", "");
    let codex_allowed = cmd_codex_allowed.output().expect("run cam-relay");
    assert!(codex_allowed.status.success(), "{codex_allowed:?}");
    assert_clean(&codex_allowed, &sandbox);

    // Workspace Gemini settings (`<cwd>/.gemini/settings.json`, distinct from
    // `$HOME/.gemini`) are refused directly and via symlinks while unrelated
    // documents in `<cwd>` succeed.
    let workspace_dir = sandbox.home.path().join("workspace");
    let workspace_gemini_dir = workspace_dir.join(".gemini");
    std::fs::create_dir_all(&workspace_gemini_dir).expect("mkdir workspace/.gemini");
    let workspace_gemini_settings = workspace_gemini_dir.join("settings.json");
    let workspace_rules = workspace_dir.join("workspace-rules.json");
    std::fs::write(
        &workspace_gemini_settings,
        r#"{"schemaVersion":1,"rules":[]}"#,
    )
    .expect("write");
    std::fs::write(&workspace_rules, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
    let mut cmd_ws_gemini = sandbox.command(&[
        "--check-config",
        "--route-rules",
        workspace_gemini_settings.to_str().expect("utf8"),
        "--relay-settings",
        settings_arg,
    ]);
    cmd_ws_gemini.current_dir(&workspace_dir);
    let ws_gemini = cmd_ws_gemini.output().expect("run cam-relay");
    assert_failure_for(&ws_gemini, 1, FORBIDDEN_DOC_ERR, "workspace-gemini");
    assert_clean(&ws_gemini, &sandbox);

    #[cfg(unix)]
    {
        let link = workspace_dir.join("linked-workspace-gemini.json");
        std::os::unix::fs::symlink(&workspace_gemini_settings, &link).expect("symlink");
        let mut cmd_link = sandbox.command(&[
            "--check-config",
            "--route-rules",
            link.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ]);
        cmd_link.current_dir(&workspace_dir);
        let ws_gemini_link = cmd_link.output().expect("run cam-relay");
        assert_failure_for(
            &ws_gemini_link,
            1,
            FORBIDDEN_DOC_ERR,
            "workspace-gemini-link",
        );
        assert_clean(&ws_gemini_link, &sandbox);
    }

    let mut cmd_ws_allowed = sandbox.command(&[
        "--check-config",
        "--route-rules",
        workspace_rules.to_str().expect("utf8"),
        "--relay-settings",
        settings_arg,
    ]);
    cmd_ws_allowed.current_dir(&workspace_dir);
    let ws_allowed = cmd_ws_allowed.output().expect("run cam-relay");
    assert!(ws_allowed.status.success(), "{ws_allowed:?}");
    assert_clean(&ws_allowed, &sandbox);

    // When `<cwd>/.gemini/settings.json` is itself a symlink pointing outside
    // `.gemini/`, both the symlink path and its external target are refused,
    // while unrelated documents in `<cwd>` still succeed.
    #[cfg(unix)]
    {
        let symlink_ws = sandbox.home.path().join("workspace-symlinked-gemini");
        let symlink_ws_gemini = symlink_ws.join(".gemini");
        std::fs::create_dir_all(&symlink_ws_gemini).expect("mkdir");
        let external_settings = sandbox.file(
            "external-workspace-gemini-settings.json",
            r#"{"schemaVersion":1,"rules":[]}"#,
        );
        let ws_settings_link = symlink_ws_gemini.join("settings.json");
        std::os::unix::fs::symlink(&external_settings, &ws_settings_link).expect("symlink");
        let sibling_rules = symlink_ws.join("sibling-rules.json");
        std::fs::write(&sibling_rules, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");

        for (label, target) in [
            ("ws-gemini-symlink-path", &ws_settings_link),
            ("ws-gemini-symlink-target", &external_settings),
        ] {
            let mut cmd = sandbox.command(&[
                "--check-config",
                "--route-rules",
                target.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ]);
            cmd.current_dir(&symlink_ws);
            let output = cmd.output().expect("run cam-relay");
            assert_failure_for(&output, 1, FORBIDDEN_DOC_ERR, label);
            assert_clean(&output, &sandbox);
        }

        let mut cmd_sibling = sandbox.command(&[
            "--check-config",
            "--route-rules",
            sibling_rules.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ]);
        cmd_sibling.current_dir(&symlink_ws);
        let sibling = cmd_sibling.output().expect("run cam-relay");
        assert!(sibling.status.success(), "{sibling:?}");
        assert_clean(&sibling, &sandbox);

        // Relocated Claude `.claude.json` and Grok `models_cache.json`
        // symlinks pointing outside their vendor directories must refuse both
        // the symlink path and the external target directly.
        let claude_dir = sandbox.home.path().join("vendor-claude");
        let grok_dir = sandbox.home.path().join("vendor-grok");
        std::fs::create_dir_all(&claude_dir).expect("mkdir claude");
        std::fs::create_dir_all(&grok_dir).expect("mkdir grok");
        let ext_claude = sandbox.file("ext-claude.json", r#"{"schemaVersion":1,"rules":[]}"#);
        let ext_grok = sandbox.file("ext-grok-cache.json", r#"{"schemaVersion":1,"rules":[]}"#);
        let claude_link = claude_dir.join(".claude.json");
        let grok_link = grok_dir.join("models_cache.json");
        std::os::unix::fs::symlink(&ext_claude, &claude_link).expect("symlink claude");
        std::os::unix::fs::symlink(&ext_grok, &grok_link).expect("symlink grok");
        for (env_name, env_dir, target, label) in [
            (
                "CLAUDE_CONFIG_DIR",
                &claude_dir,
                &claude_link,
                "claude-leaf-link",
            ),
            (
                "CLAUDE_CONFIG_DIR",
                &claude_dir,
                &ext_claude,
                "claude-leaf-target",
            ),
            ("GROK_HOME", &grok_dir, &grok_link, "grok-cache-link"),
            ("GROK_HOME", &grok_dir, &ext_grok, "grok-cache-target"),
        ] {
            let output = sandbox.run(
                &[
                    "--check-config",
                    "--route-rules",
                    target.to_str().expect("utf8"),
                    "--relay-settings",
                    settings_arg,
                ],
                &[(env_name, env_dir.to_str().expect("utf8"))],
            );
            assert_failure_for(&output, 1, FORBIDDEN_DOC_ERR, label);
            assert_clean(&output, &sandbox);
        }

        // An intermediate directory symlink below a protected vendor home
        // pointing outside must still be refused when traversed through the
        // vendor subtree, while opening the outside file directly succeeds.
        let outside_dir = sandbox.home.path().join("outside-dir-symlink-target");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
        let outside_rules = outside_dir.join("rules.json");
        std::fs::write(&outside_rules, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        let subdir_link = claude_dir.join("nested-link");
        std::os::unix::fs::symlink(&outside_dir, &subdir_link).expect("symlink dir");
        let traversed = subdir_link.join("rules.json");
        let refused = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                traversed.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[("CLAUDE_CONFIG_DIR", claude_dir.to_str().expect("utf8"))],
        );
        assert_failure_for(&refused, 1, FORBIDDEN_DOC_ERR, "vendor-dir-symlink");
        assert_clean(&refused, &sandbox);

        let direct = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                outside_rules.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[("CLAUDE_CONFIG_DIR", claude_dir.to_str().expect("utf8"))],
        );
        assert!(direct.status.success(), "{direct:?}");
        assert_clean(&direct, &sandbox);

        // `<symlink>/..` follows kernel resolution from the symlink target's
        // parent: stepping into a protected sibling vendor home and out via a
        // directory symlink is refused, while stepping into an allowed sibling
        // succeeds.
        let dotdot_tree = sandbox.home.path().join("dotdot-tree");
        let safe_sibling = dotdot_tree.join("safe-sibling");
        let protected_sibling = dotdot_tree.join("protected-claude");
        let allowed_sibling = dotdot_tree.join("allowed-sibling");
        std::fs::create_dir_all(&safe_sibling).expect("mkdir safe");
        std::fs::create_dir_all(&protected_sibling).expect("mkdir protected");
        std::fs::create_dir_all(&allowed_sibling).expect("mkdir allowed");
        let allowed_sibling_rules = allowed_sibling.join("rules.json");
        std::fs::write(&allowed_sibling_rules, r#"{"schemaVersion":1,"rules":[]}"#)
            .expect("write allowed");
        let escape_link = protected_sibling.join("escape");
        std::os::unix::fs::symlink(&outside_dir, &escape_link).expect("symlink escape");
        let entry_link = sandbox.home.path().join("entry-to-safe");
        std::os::unix::fs::symlink(&safe_sibling, &entry_link).expect("symlink entry");

        let via_dotdot_refused = entry_link
            .join("..")
            .join("protected-claude")
            .join("escape")
            .join("rules.json");
        let dotdot_refused = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                via_dotdot_refused.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[(
                "CLAUDE_CONFIG_DIR",
                protected_sibling.to_str().expect("utf8"),
            )],
        );
        assert_failure_for(
            &dotdot_refused,
            1,
            FORBIDDEN_DOC_ERR,
            "symlink-dotdot-vendor",
        );
        assert_clean(&dotdot_refused, &sandbox);

        let via_dotdot_allowed = entry_link
            .join("..")
            .join("allowed-sibling")
            .join("rules.json");
        let dotdot_allowed = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                via_dotdot_allowed.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[(
                "CLAUDE_CONFIG_DIR",
                protected_sibling.to_str().expect("utf8"),
            )],
        );
        assert!(dotdot_allowed.status.success(), "{dotdot_allowed:?}");
        assert_clean(&dotdot_allowed, &sandbox);

        // Multi-hop symlink chain crossing a protected vendor home and ending
        // outside (`chain-entry.json -> protected-claude/mid-escape.json ->
        // outside/rules.json`) must still be refused.
        let mid_escape = protected_sibling.join("mid-escape.json");
        let chain_entry = sandbox.home.path().join("chain-entry.json");
        std::os::unix::fs::symlink(&outside_rules, &mid_escape).expect("symlink mid");
        std::os::unix::fs::symlink(&mid_escape, &chain_entry).expect("symlink chain");
        let chain_refused = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                chain_entry.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[(
                "CLAUDE_CONFIG_DIR",
                protected_sibling.to_str().expect("utf8"),
            )],
        );
        assert_failure_for(&chain_refused, 1, FORBIDDEN_DOC_ERR, "symlink-chain-vendor");
        assert_clean(&chain_refused, &sandbox);

        // Symlink targets using Windows verbatim (`\\?\`) or device (`\\.\`)
        // paths with `.` or `..` must fail at the CLI even when a valid JSON
        // file with that literal relative name exists on Unix (so removing the
        // symlink-target guard would make `--check-config` succeed).
        for (label, link_name, target_name) in [
            (
                "cli-verbatim-dot-symlink",
                "cli-verbatim-dot-link.json",
                r"\\?\C:\dir\.\rules.json",
            ),
            (
                "cli-device-dotdot-symlink",
                "cli-device-dotdot-link.json",
                r"\\.\C:\dir\sub\..\rules.json",
            ),
        ] {
            let _existing_target = sandbox.file(target_name, r#"{"schemaVersion":1,"rules":[]}"#);
            let link = sandbox.home.path().join(link_name);
            std::os::unix::fs::symlink(target_name, &link).expect("symlink verbatim target");
            let output = sandbox.run(
                &[
                    "--check-config",
                    "--route-rules",
                    link.to_str().expect("utf8"),
                    "--relay-settings",
                    settings_arg,
                ],
                &[],
            );
            assert_failure_for(
                &output,
                1,
                "cam-relay: configuration for `router` could not be read: the file could not be read\n",
                label,
            );
            assert_clean(&output, &sandbox);
        }
    }

    // Native Windows CLI coverage for Win32 lexical `..` normalization with
    // NTFS directory junctions (requiring no elevated privileges).
    #[cfg(windows)]
    {
        let win_tree = sandbox.home.path().join("win-dotdot-tree");
        let protected_claude = win_tree.join("protected-claude");
        let protected_sub = protected_claude.join("sub");
        let safe_sibling = win_tree.join("safe-sibling");
        let allowed_sibling = win_tree.join("allowed-sibling");
        std::fs::create_dir_all(&protected_sub).expect("mkdir protected/sub");
        std::fs::create_dir_all(&safe_sibling).expect("mkdir safe");
        std::fs::create_dir_all(&allowed_sibling).expect("mkdir allowed");
        let protected_rules = protected_claude.join("rules.json");
        let allowed_rules = allowed_sibling.join("rules.json");
        std::fs::write(&protected_rules, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        std::fs::write(&allowed_rules, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        let junction_to_protected = win_tree.join("junction-to-protected");
        let junction_to_safe = win_tree.join("junction-to-safe");
        for (link, target) in [
            (&junction_to_protected, &protected_sub),
            (&junction_to_safe, &safe_sibling),
        ] {
            let status = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .status()
                .expect("mklink /J");
            assert!(status.success(), "mklink /J failed");
        }
        let win_allowed_arg = junction_to_protected
            .join("..")
            .join("allowed-sibling")
            .join("rules.json");
        let allowed = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                win_allowed_arg.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[(
                "CLAUDE_CONFIG_DIR",
                protected_claude.to_str().expect("utf8"),
            )],
        );
        assert!(allowed.status.success(), "{allowed:?}");
        assert_clean(&allowed, &sandbox);

        let win_refused_arg = junction_to_safe
            .join("..")
            .join("protected-claude")
            .join("rules.json");
        let refused = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                win_refused_arg.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[(
                "CLAUDE_CONFIG_DIR",
                protected_claude.to_str().expect("utf8"),
            )],
        );
        assert_failure_for(&refused, 1, FORBIDDEN_DOC_ERR, "win-junction-dotdot");
        assert_clean(&refused, &sandbox);

        // Traverse directly through the NTFS junction into `protected-claude\sub`
        // (without `..`) so the junction expansion branch is exercised end-to-end.
        let sub_rules = protected_sub.join("rules.json");
        std::fs::write(&sub_rules, r#"{"schemaVersion":1,"rules":[]}"#).expect("write sub");
        let through_junction = junction_to_protected.join("rules.json");
        let junction_refused = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                through_junction.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[(
                "CLAUDE_CONFIG_DIR",
                protected_claude.to_str().expect("utf8"),
            )],
        );
        assert_failure_for(
            &junction_refused,
            1,
            FORBIDDEN_DOC_ERR,
            "win-junction-direct",
        );
        assert_clean(&junction_refused, &sandbox);

        // Windows verbatim (`\\?\`) and device (`\\.\`) paths containing `.`
        // or `..` segments must be rejected rather than rewritten.
        let canon_win = std::fs::canonicalize(&win_tree).expect("canon win_tree");
        let canon_win_str = canon_win.to_string_lossy();
        let plain_win = canon_win_str
            .strip_prefix(r"\\?\")
            .unwrap_or(&canon_win_str);
        let verbatim_dot = format!(r"{}\allowed-sibling\.\rules.json", canon_win.display());
        let verbatim_dotdot = format!(
            r"{}\safe-sibling\..\allowed-sibling\rules.json",
            canon_win.display()
        );
        let device_dot = format!(r"\\.\{}\allowed-sibling\.\rules.json", plain_win);
        let device_dotdot = format!(
            r"\\.\{}\safe-sibling\..\allowed-sibling\rules.json",
            plain_win
        );
        for (label, arg) in [
            ("win-verbatim-dot", verbatim_dot.as_str()),
            ("win-verbatim-dotdot", verbatim_dotdot.as_str()),
            ("win-device-dot", device_dot.as_str()),
            ("win-device-dotdot", device_dotdot.as_str()),
        ] {
            let output = sandbox.run(
                &[
                    "--check-config",
                    "--route-rules",
                    arg,
                    "--relay-settings",
                    settings_arg,
                ],
                &[],
            );
            assert_failure_for(
                &output,
                1,
                "cam-relay: configuration for `router` could not be read: the file could not be read\n",
                label,
            );
            assert_clean(&output, &sandbox);
        }
    }

    // Trailing separators and `<file>/.` must fail on all platforms rather than
    // silently opening a regular file.
    {
        let trailing_slash = format!("{}/", cwd_rules.to_str().expect("utf8"));
        let trailing_dot = format!("{}/.", cwd_rules.to_str().expect("utf8"));
        let mut dir_indicator_cases = vec![
            ("trailing-slash-file", trailing_slash),
            ("trailing-dot-file", trailing_dot),
        ];
        #[cfg(windows)]
        {
            let trailing_backslash = format!(r"{}\", cwd_rules.to_str().expect("utf8"));
            let trailing_backslash_dot = format!(r"{}\.", cwd_rules.to_str().expect("utf8"));
            dir_indicator_cases.push(("trailing-backslash-file", trailing_backslash));
            dir_indicator_cases.push(("trailing-backslash-dot-file", trailing_backslash_dot));
        }
        #[cfg(unix)]
        {
            let through_file = cwd_rules.join("..").join("cwd-rules.json");
            dir_indicator_cases.push((
                "dotdot-through-file",
                through_file.to_str().expect("utf8").to_owned(),
            ));
        }
        for (label, arg) in dir_indicator_cases {
            let output = sandbox.run(
                &[
                    "--check-config",
                    "--route-rules",
                    &arg,
                    "--relay-settings",
                    settings_arg,
                ],
                &[],
            );
            assert_failure_for(
                &output,
                1,
                "cam-relay: configuration for `router` could not be read: the file could not be read\n",
                label,
            );
            assert_clean(&output, &sandbox);
        }
    }

    // On Unix, `HOME` and `XDG_DATA_HOME` redirect default vendor and app-data
    // directories cleanly inside the sandbox.
    #[cfg(unix)]
    {
        let copilot_dir = sandbox.home.path().join(".copilot");
        std::fs::create_dir_all(&copilot_dir).expect("mkdir");
        let copilot_file = copilot_dir.join("config.json");
        std::fs::write(&copilot_file, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        let output = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                copilot_file.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[],
        );
        assert_failure(&output, 1, FORBIDDEN_DOC_ERR);
        assert_clean(&output, &sandbox);

        #[cfg(target_os = "macos")]
        let sandbox_data_dir = sandbox
            .home
            .path()
            .join("Library/Application Support/dev.metadevelop.coding-agent-manager");
        #[cfg(not(target_os = "macos"))]
        let sandbox_data_dir = sandbox.home.path().join("data/coding-agent-manager");

        std::fs::create_dir_all(&sandbox_data_dir).expect("mkdir");
        let encrypted_store = sandbox_data_dir.join("credentials.enc.json");
        std::fs::write(&encrypted_store, r#"{"schemaVersion":1,"rules":[]}"#).expect("write");
        let output = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                encrypted_store.to_str().expect("utf8"),
                "--relay-settings",
                settings_arg,
            ],
            &[],
        );
        assert_failure(&output, 1, FORBIDDEN_DOC_ERR);
        assert_clean(&output, &sandbox);
    }
}

#[cfg(unix)]
#[test]
fn rejects_non_utf8_environment() {
    use std::os::unix::ffi::OsStrExt;
    let sandbox = Sandbox::new();
    let (empty_rules, empty_settings) = sandbox.empty_documents();
    let rules_arg = empty_rules.to_str().expect("utf8");
    let settings_arg = empty_settings.to_str().expect("utf8");

    let mut command = sandbox.command(&[
        "--check-config",
        "--route-rules",
        rules_arg,
        "--relay-settings",
        settings_arg,
    ]);
    command.env(
        "CODING_AGENT_MANAGER_RELAY_BIND",
        std::ffi::OsStr::from_bytes(b"\xff\xfe"),
    );
    let output = command.output().expect("run");
    assert_failure(
        &output,
        1,
        "cam-relay: environment variable CODING_AGENT_MANAGER_RELAY_BIND is not valid UTF-8\n",
    );
    assert_clean(&output, &sandbox);

    let mut command = sandbox.command(&[
        "--check-config",
        "--route-rules",
        rules_arg,
        "--relay-settings",
        settings_arg,
    ]);
    command.env(
        "CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN",
        std::ffi::OsStr::from_bytes(b"\xff\xfe"),
    );
    let output = command.output().expect("run");
    assert_failure(
        &output,
        1,
        "cam-relay: the configured auth token environment variable is not valid UTF-8\n",
    );
    assert_clean(&output, &sandbox);
}

#[test]
fn check_config_accepts_valid_routed_and_fixed_configuration() {
    let sandbox = Sandbox::new();
    let rules = sandbox.file("rules.json", RULES);
    let settings = sandbox.file("settings.json", SETTINGS);
    let envs = routed_envs("http://127.0.0.1:9/");
    let output = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            rules.to_str().expect("utf8"),
            "--relay-settings",
            settings.to_str().expect("utf8"),
        ],
        &as_refs(&envs),
    );
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("mode=routed"));
    assert_clean(&output, &sandbox);

    let fixed = sandbox.run(
        &["--check-config", "--mode", "fixed"],
        &[
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL",
                "http://127.0.0.1:9/",
            ),
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_DIALECT",
                "openai-chat-completions",
            ),
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_AUTH_TOKEN",
                UPSTREAM_TOKEN,
            ),
            // Inherited routed-only environment variables must not break fixed mode.
            (
                "CODING_AGENT_MANAGER_RELAY_ROUTE_RULES",
                "unused-rules.json",
            ),
            (
                "CODING_AGENT_MANAGER_RELAY_SETTINGS",
                "unused-settings.json",
            ),
        ],
    );
    assert!(fixed.status.success(), "{fixed:?}");
    assert!(String::from_utf8_lossy(&fixed.stderr).contains("mode=fixed"));
    assert_clean(&fixed, &sandbox);

    // IPv6 loopback HTTP upstreams (`[::1]`) are accepted in both fixed and
    // routed modes, while non-loopback IPv6 HTTP upstreams are rejected.
    let fixed_ipv6 = sandbox.run(
        &["--check-config", "--mode", "fixed"],
        &[
            ("CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL", "http://[::1]:9/"),
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_DIALECT",
                "openai-chat-completions",
            ),
        ],
    );
    assert!(fixed_ipv6.status.success(), "{fixed_ipv6:?}");
    assert_clean(&fixed_ipv6, &sandbox);

    let envs_ipv6 = routed_envs("http://[::1]:9/");
    let routed_ipv6 = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            rules.to_str().expect("utf8"),
            "--relay-settings",
            settings.to_str().expect("utf8"),
        ],
        &as_refs(&envs_ipv6),
    );
    assert!(routed_ipv6.status.success(), "{routed_ipv6:?}");
    assert_clean(&routed_ipv6, &sandbox);

    // RFC 6761 §6.3 qualified localhost names (`localhost.`, `<sub...>.localhost`)
    // are accepted for loopback HTTP targets.
    for qualified in ["http://localhost.:9/", "http://api.localhost:9/"] {
        let qualified_envs = routed_envs(qualified);
        let qualified_ok = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                rules.to_str().expect("utf8"),
                "--relay-settings",
                settings.to_str().expect("utf8"),
            ],
            &as_refs(&qualified_envs),
        );
        assert!(
            qualified_ok.status.success(),
            "expected `{qualified}` accepted: {qualified_ok:?}"
        );
        assert_clean(&qualified_ok, &sandbox);
    }

    // Reserved protocol headers such as `content-type` must be refused as
    // custom upstream auth headers during `--check-config`.
    for reserved in [
        "content-type",
        "anthropic-version",
        "accept",
        "via",
        "proxy-connection",
        "proxy-authentication-info",
    ] {
        let mut bad_header_envs = routed_envs("http://127.0.0.1:9/");
        bad_header_envs.push((
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_HEADER".into(),
            reserved.into(),
        ));
        let bad_header = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                rules.to_str().expect("utf8"),
                "--relay-settings",
                settings.to_str().expect("utf8"),
            ],
            &as_refs(&bad_header_envs),
        );
        assert_failure(
            &bad_header,
            1,
            "cam-relay: i/o error: upstream credential header name is not allowed\n",
        );
        assert_clean(&bad_header, &sandbox);
    }

    // Self-targeting upstream endpoints (pointing back to the relay's own
    // bind address and port) must be rejected in both routed and fixed modes.
    for self_url in ["http://127.0.0.1:8787/", "http://localhost:8787/"] {
        let self_routed_envs = routed_envs(self_url);
        let self_routed = sandbox.run(
            &[
                "--check-config",
                "--route-rules",
                rules.to_str().expect("utf8"),
                "--relay-settings",
                settings.to_str().expect("utf8"),
            ],
            &as_refs(&self_routed_envs),
        );
        assert_failure(
            &self_routed,
            1,
            "cam-relay: relay upstream endpoint cannot target the relay listener itself\n",
        );
        assert_clean(&self_routed, &sandbox);

        let self_fixed = sandbox.run(
            &["--check-config", "--mode", "fixed"],
            &[
                ("CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL", self_url),
                (
                    "CODING_AGENT_MANAGER_RELAY_UPSTREAM_DIALECT",
                    "openai-chat-completions",
                ),
            ],
        );
        assert_failure(
            &self_fixed,
            1,
            "cam-relay: relay upstream endpoint cannot target the relay listener itself\n",
        );
        assert_clean(&self_fixed, &sandbox);
    }

    let bad_ipv6 = sandbox.run(
        &["--check-config", "--mode", "fixed"],
        &[
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL",
                "http://[2001:db8::1]:9/",
            ),
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_DIALECT",
                "openai-chat-completions",
            ),
        ],
    );
    assert_failure(
        &bad_ipv6,
        1,
        "cam-relay: i/o error: relay upstream endpoint must use HTTPS (HTTP is allowed only on loopback)\n",
    );
    assert_clean(&bad_ipv6, &sandbox);
}

// On Unix, `directories::ProjectDirs` honors `HOME` and `XDG_DATA_HOME`, so
// the sandbox safely isolates the default application data directory. On
// Windows, `ProjectDirs` queries Known Folders directly (ignoring environment
// overrides), so missing-default loading is tested via library unit tests while
// cross-platform CLI tests pass explicit fixture paths.
#[cfg(unix)]
#[test]
fn missing_default_documents_mean_no_rules() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--check-config"], &[]);
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("rules=0"));
    assert_clean(&output, &sandbox);
}

#[test]
fn fixed_mode_requires_explicit_flag_and_upstream() {
    let sandbox = Sandbox::new();
    // The legacy singleton variables never imply fixed mode.
    let output = sandbox.run_with_empty_documents(
        &["--check-config"],
        &[
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_URL",
                "http://127.0.0.1:9/",
            ),
            (
                "CODING_AGENT_MANAGER_RELAY_UPSTREAM_DIALECT",
                "openai-chat-completions",
            ),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("mode=routed"));
    assert_clean(&output, &sandbox);
    // Fixed mode without an upstream fails closed.
    assert!(!sandbox
        .run(&["--check-config", "--mode", "fixed"], &[])
        .status
        .success());
}

#[test]
fn routed_rule_without_target_fails_closed() {
    let sandbox = Sandbox::new();
    let rules = sandbox.file("rules.json", RULES);
    let (_, empty_settings) = sandbox.empty_documents();
    let output = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            rules.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings.to_str().expect("utf8"),
        ],
        &[],
    );
    assert_failure(
        &output,
        1,
        "cam-relay: a route rule names a provider with no CODING_AGENT_MANAGER_RELAY_TARGET_* configuration\n",
    );
}

#[test]
fn quota_gated_rules_require_an_ungated_route_for_same_provider_and_target_model() {
    let sandbox = Sandbox::new();
    let (_, empty_settings) = sandbox.empty_documents();
    let settings_arg = empty_settings.to_str().expect("utf8");
    let envs = routed_envs("http://127.0.0.1:9/");

    let gated_only = sandbox.file(
        "gated-only.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8}]}"#,
    );
    let refused = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            gated_only.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    const QUOTA_GATED_ERR: &str = "cam-relay: a route rule sets maxUtilization but is shadowed or its provider lacks a reachable ungated seed route; standalone cam-relay populates quota observations only from forwarded upstream response headers\n";
    assert_failure(&refused, 1, QUOTA_GATED_ERR);
    assert_clean(&refused, &sandbox);

    // An earlier catch-all ungated rule on the same provider shadows both the
    // quota-gated rule and any later ungated rule for that provider.
    let shadowed_seed = sandbox.file(
        "shadowed-seed.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"*","providerId":"codex-cli","targetModel":"other-model"},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let shadowed = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            shadowed_seed.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert_failure(&shadowed, 1, QUOTA_GATED_ERR);
    assert_clean(&shadowed, &sandbox);

    // Placing the ungated rule BEFORE the quota-gated rule for the same
    // provider and covering pattern shadows the gated rule permanently.
    let shadowed_gated = sandbox.file(
        "shadowed-gated.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8}]}"#,
    );
    let gated_shadowed = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            shadowed_gated.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert_failure(&gated_shadowed, 1, QUOTA_GATED_ERR);
    assert_clean(&gated_shadowed, &sandbox);

    // A reachable ungated route for another model on the same provider is
    // accepted because account-wide unified headers (`model: None`) can seed
    // every model on that account.
    let cross_model_seed = sandbox.file(
        "cross-model-seed.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"opus","providerId":"codex-cli","targetModel":"model-a","maxUtilization":0.8},{"matchModel":"sonnet","providerId":"codex-cli","targetModel":"model-b"}]}"#,
    );
    let cross_model_ok = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            cross_model_seed.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert!(cross_model_ok.status.success(), "{cross_model_ok:?}");
    assert_clean(&cross_model_ok, &sandbox);

    // Existing v1 documents with padded `targetModel` remain backward-compatible
    // and match trimmed quota observations using one normalized representation.
    let padded_model = sandbox.file(
        "padded-model.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":" upstream-model ","maxUtilization":0.8},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let padded = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            padded_model.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert!(padded.status.success(), "{padded:?}");
    assert_clean(&padded, &sandbox);

    let gated_with_seed = sandbox.file(
        "gated-with-seed.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let allowed = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            gated_with_seed.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert!(allowed.status.success(), "{allowed:?}");
    assert_clean(&allowed, &sandbox);

    // An earlier gated rule for the same provider and normalized target model
    // with a higher or equal ceiling permanently hides a covered later gated
    // rule.
    let shadowed_by_higher_gated = sandbox.file(
        "shadowed-by-higher-gated.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":" upstream-model ","maxUtilization":0.8},{"matchModel":"work-fast","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.5},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let refused_higher_gated = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            shadowed_by_higher_gated.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert_failure(&refused_higher_gated, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_higher_gated, &sandbox);

    let shadowed_by_equal_gated = sandbox.file(
        "shadowed-by-equal-gated.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let refused_equal_gated = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            shadowed_by_equal_gated.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert_failure(&refused_equal_gated, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_equal_gated, &sandbox);

    // Positive controls: a strictly tighter earlier ceiling (`0.5 < 0.8`) or a
    // different normalized target model leaves the later gated rule reachable.
    let escalating_ceilings = sandbox.file(
        "escalating-ceilings.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.5},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let allowed_escalating = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            escalating_ceilings.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert!(
        allowed_escalating.status.success(),
        "{allowed_escalating:?}"
    );
    assert_clean(&allowed_escalating, &sandbox);

    let distinct_target_models = sandbox.file(
        "distinct-target-models.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"model-a","maxUtilization":0.8},{"matchModel":"work-fast","providerId":"codex-cli","targetModel":"model-b","maxUtilization":0.5},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"model-b"}]}"#,
    );
    let allowed_distinct = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            distinct_target_models.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&envs),
    );
    assert!(allowed_distinct.status.success(), "{allowed_distinct:?}");
    assert_clean(&allowed_distinct, &sandbox);

    // An intervening fallback rule on another reachable provider whose pattern
    // overlaps the later rule allows provider A's short 429 cooldown to expire
    // while provider B handles its attempt, making the later gated rule
    // reachable. A non-overlapping intervening rule on B does not unblock it.
    let mut two_provider_envs = envs.clone();
    two_provider_envs.extend([
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_DIALECT".to_owned(),
            "openai-chat-completions".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_ACCOUNT_ID".to_owned(),
            "acct-2".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
    ]);
    let intervening_fallback = sandbox.file(
        "intervening-fallback-unblocks.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8},{"matchModel":"work-*","providerId":"claude-code","targetModel":"claude-model"},{"matchModel":"work-fast","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.5},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let allowed_intervening = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            intervening_fallback.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&two_provider_envs),
    );
    assert!(
        allowed_intervening.status.success(),
        "{allowed_intervening:?}"
    );
    assert_clean(&allowed_intervening, &sandbox);

    let non_overlapping_intervening = sandbox.file(
        "non-overlapping-intervening-still-shadowed.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.8},{"matchModel":"other-*","providerId":"claude-code","targetModel":"claude-model"},{"matchModel":"work-fast","providerId":"codex-cli","targetModel":"upstream-model","maxUtilization":0.5},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model"}]}"#,
    );
    let refused_non_overlapping = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            non_overlapping_intervening.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&two_provider_envs),
    );
    assert_failure(&refused_non_overlapping, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_non_overlapping, &sandbox);

    // Even when an intervening provider B overlaps part of the later gated
    // rule's pattern (`work-x*`), if a narrower rule on provider A blocks that
    // exact overlap (`work-x*`) between B and the gated rule, no model can
    // reach the gated rule.
    let mut blocked_overlap_envs = vec![
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT".to_owned(),
            "openai-images-generations".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID".to_owned(),
            "acct-img".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_DIALECT".to_owned(),
            "openai-chat-completions".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_ACCOUNT_ID".to_owned(),
            "acct-chat".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
    ];
    let blocked_overlap = sandbox.file(
        "blocked-fallback-overlap.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"gpt-image-1"},{"matchModel":"work-x*","providerId":"claude-code","targetModel":"claude-model"},{"matchModel":"work-x*","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8}]}"#,
    );
    let refused_blocked_overlap = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            blocked_overlap.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&blocked_overlap_envs),
    );
    assert_failure(&refused_blocked_overlap, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_blocked_overlap, &sandbox);

    // Positive control: if the intervening blocker on A is strictly narrower
    // (`work-xy*`) than B's overlap (`work-x*`), models such as `work-xz` still
    // flow past B into the later gated rule on A.
    let partial_blocker = sandbox.file(
        "partial-blocker-leaves-gap.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":"gpt-image-1"},{"matchModel":"work-x*","providerId":"claude-code","targetModel":"claude-model"},{"matchModel":"work-xy*","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8}]}"#,
    );
    let allowed_partial_blocker = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            partial_blocker.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&blocked_overlap_envs),
    );
    assert!(
        allowed_partial_blocker.status.success(),
        "{allowed_partial_blocker:?}"
    );
    assert_clean(&allowed_partial_blocker, &sandbox);

    // Skipped fallback: when image providers A and B each have distinct seeds,
    // ordering `[A unforwardable, B unforwardable, B forwardable, A gated]` on
    // one work model requires BOTH A and B to be throttled to pass the first
    // two rules, so `select_next` skips B's forwardable rule in-memory without
    // advancing the clock and A's gated rule remains unreachable.
    let two_image_envs = vec![
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT".to_owned(),
            "openai-images-generations".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID".to_owned(),
            "acct-img-a".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_DIALECT".to_owned(),
            "openai-images-generations".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_ACCOUNT_ID".to_owned(),
            "acct-img-b".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
    ];
    let skipped_fallback = sandbox.file(
        "skipped-fallback-unreachable.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"seed-a","providerId":"codex-cli","targetModel":"gpt-image-1"},{"matchModel":"seed-b","providerId":"claude-code","targetModel":"gpt-image-1"},{"matchModel":"work","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"work","providerId":"claude-code","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"work","providerId":"claude-code","targetModel":"gpt-image-1"},{"matchModel":"work","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8}]}"#,
    );
    let refused_skipped_fallback = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            skipped_fallback.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&two_image_envs),
    );
    assert_failure(&refused_skipped_fallback, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_skipped_fallback, &sandbox);

    // Incompatible-dialect fallback: no single inbound request body can
    // translate to both Anthropic Messages (which requires `max_tokens` /
    // `maxOutputTokens`) and OpenAI Images (which rejects `maxOutputTokens` and
    // rejects non-image / non-Gemini inputs). Thus an intervening Anthropic
    // Messages rule between an unforwardable Images rule on A and a gated
    // Images rule on A cannot advance the clock for a request reaching A.
    let image_and_anthropic_envs = vec![
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT".to_owned(),
            "openai-images-generations".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID".to_owned(),
            "acct-img-a".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_DIALECT".to_owned(),
            "anthropic-messages".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_ACCOUNT_ID".to_owned(),
            "acct-anthropic".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
    ];
    let incompatible_dialect_fallback = sandbox.file(
        "incompatible-dialect-fallback.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"seed-a","providerId":"codex-cli","targetModel":"gpt-image-1"},{"matchModel":"seed-b","providerId":"claude-code","targetModel":"claude-3-5-sonnet"},{"matchModel":"work","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"work","providerId":"claude-code","targetModel":"claude-3-5-sonnet"},{"matchModel":"work","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8}]}"#,
    );
    let refused_incompatible_dialect = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            incompatible_dialect_fallback.to_str().expect("utf8"),
            "--relay-settings",
            settings_arg,
        ],
        &as_refs(&image_and_anthropic_envs),
    );
    assert_failure(&refused_incompatible_dialect, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_incompatible_dialect, &sandbox);
    blocked_overlap_envs.clear();
}

#[test]
fn quota_gated_rules_exclude_statically_unforwardable_image_seeds() {
    let sandbox = Sandbox::new();
    let (_, empty_settings) = sandbox.empty_documents();
    let empty_settings_arg = empty_settings.to_str().expect("utf8");
    let default_budget_settings = sandbox.file("default-budget-settings.json", SETTINGS);
    let default_budget_settings_arg = default_budget_settings.to_str().expect("utf8");
    const QUOTA_GATED_ERR: &str = "cam-relay: a route rule sets maxUtilization but is shadowed or its provider lacks a reachable ungated seed route; standalone cam-relay populates quota observations only from forwarded upstream response headers\n";
    const UNFORWARDABLE_GATED_IMAGE_ERR: &str = "cam-relay: a route rule sets maxUtilization on an openai-images-generations target with an effective reasoning budget; image generation rejects reasoning budgets before forwarding\n";

    let image_envs = vec![
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_DIALECT".to_owned(),
            "openai-images-generations".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_ACCOUNT_ID".to_owned(),
            "acct-img".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CODEX_CLI_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
    ];

    // 1. Sole ungated image route carries a per-route reasoning budget:
    // image translation always rejects it before forwarding, so it cannot seed
    // the quota cache for a gated image rule without a reasoning budget.
    let per_route_budget_seed = sandbox.file(
        "image-per-route-budget-seed.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"img-gated","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8},{"matchModel":"img-seed","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}}]}"#,
    );
    let refused_per_route = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            per_route_budget_seed.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_arg,
        ],
        &as_refs(&image_envs),
    );
    assert_failure(&refused_per_route, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_per_route, &sandbox);

    // 2. Global `defaultReasoningBudget` in relay-settings.json makes any
    // gated image route statically unforwardable before forwarding.
    let image_rules_no_per_route_budget = sandbox.file(
        "image-no-per-route-budget.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"img-*","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8},{"matchModel":"img-*","providerId":"codex-cli","targetModel":"gpt-image-1"}]}"#,
    );
    let refused_default_budget = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            image_rules_no_per_route_budget.to_str().expect("utf8"),
            "--relay-settings",
            default_budget_settings_arg,
        ],
        &as_refs(&image_envs),
    );
    assert_failure(&refused_default_budget, 1, UNFORWARDABLE_GATED_IMAGE_ERR);
    assert_clean(&refused_default_budget, &sandbox);

    // 3. A gated image rule with a per-route reasoning budget placed before a
    // budget-free ungated seed would start failing every request with HTTP 400
    // as soon as quota is seeded; reject it during configuration validation.
    let gated_image_with_per_route_budget = sandbox.file(
        "image-gated-per-route-budget.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"img-*","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8,"reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"img-*","providerId":"codex-cli","targetModel":"gpt-image-1"}]}"#,
    );
    let refused_gated_image_budget = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            gated_image_with_per_route_budget.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_arg,
        ],
        &as_refs(&image_envs),
    );
    assert_failure(
        &refused_gated_image_budget,
        1,
        UNFORWARDABLE_GATED_IMAGE_ERR,
    );
    assert_clean(&refused_gated_image_budget, &sandbox);

    // 4. An earlier unforwardable catch-all image rule still shadows a later
    // forwardable ungated image rule on the same provider.
    let unforwardable_shadows_seed = sandbox.file(
        "image-unforwardable-shadows-seed.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"img-*","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"img-seed","providerId":"codex-cli","targetModel":"gpt-image-1"},{"matchModel":"other-img","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8}]}"#,
    );
    let refused_shadowed_seed = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            unforwardable_shadows_seed.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_arg,
        ],
        &as_refs(&image_envs),
    );
    assert_failure(&refused_shadowed_seed, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_shadowed_seed, &sandbox);

    // 5. An earlier catch-all unforwardable rule on a provider that can never
    // forward (and therefore can never be 429-throttled) permanently shadows
    // covered routes even on later providers.
    let mut cross_provider_envs = image_envs.clone();
    cross_provider_envs.extend([
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_DIALECT".to_owned(),
            "openai-chat-completions".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_ACCOUNT_ID".to_owned(),
            "acct-chat".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
    ]);
    let cross_provider_shadowed = sandbox.file(
        "cross-provider-unforwardable-shadow.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"*","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"work-*","providerId":"claude-code","targetModel":"gpt-5","maxUtilization":0.8},{"matchModel":"work-*","providerId":"claude-code","targetModel":"gpt-5"}]}"#,
    );
    let refused_cross_provider = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            cross_provider_shadowed.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_arg,
        ],
        &as_refs(&cross_provider_envs),
    );
    assert_failure(&refused_cross_provider, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_cross_provider, &sandbox);

    // 6. Circular cross-provider shadowing deadlock: provider A's only seed is
    // preceded by an unforwardable B rule on `x`, and provider B's only seed is
    // preceded by an unforwardable A rule on `y`. Neither can send the first
    // upstream request at cold start, so a gated rule for A is unreachable.
    let mut circular_image_envs = image_envs.clone();
    circular_image_envs.extend([
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_URL".to_owned(),
            "http://127.0.0.1:9/".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_DIALECT".to_owned(),
            "openai-images-generations".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_ACCOUNT_ID".to_owned(),
            "acct-img-2".to_owned(),
        ),
        (
            "CODING_AGENT_MANAGER_RELAY_TARGET_CLAUDE_CODE_AUTH_TOKEN".to_owned(),
            UPSTREAM_TOKEN.to_owned(),
        ),
    ]);
    let circular_deadlock = sandbox.file(
        "circular-image-deadlock.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"x","providerId":"claude-code","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"x","providerId":"codex-cli","targetModel":"gpt-image-1"},{"matchModel":"y","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"y","providerId":"claude-code","targetModel":"gpt-image-1"},{"matchModel":"z","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8}]}"#,
    );
    let refused_circular = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            circular_deadlock.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_arg,
        ],
        &as_refs(&circular_image_envs),
    );
    assert_failure(&refused_circular, 1, QUOTA_GATED_ERR);
    assert_clean(&refused_circular, &sandbox);

    // 7. Positive control (acyclic cold-start reachability): if provider B has
    // an unshadowed cold-start seed (`seed-b`), B can be throttled, unblocking
    // A's seed on `x` and allowing A's gated rule on `z`.
    let acyclic_cross_provider = sandbox.file(
        "acyclic-image-reachability.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"x","providerId":"claude-code","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"x","providerId":"codex-cli","targetModel":"gpt-image-1"},{"matchModel":"z","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8},{"matchModel":"seed-b","providerId":"claude-code","targetModel":"gpt-image-1"}]}"#,
    );
    let allowed_acyclic = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            acyclic_cross_provider.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_arg,
        ],
        &as_refs(&circular_image_envs),
    );
    assert!(allowed_acyclic.status.success(), "{allowed_acyclic:?}");
    assert_clean(&allowed_acyclic, &sandbox);

    // 8. Positive control: with no default reasoning budget and a reachable
    // forwardable ungated image route (even alongside an unrelated
    // unforwardable rule on a disjoint model pattern), `--check-config` passes.
    let valid_image_with_seed = sandbox.file(
        "image-valid-seed.json",
        r#"{"schemaVersion":1,"rules":[{"matchModel":"img-gated","providerId":"codex-cli","targetModel":"gpt-image-1","maxUtilization":0.8},{"matchModel":"img-bad","providerId":"codex-cli","targetModel":"gpt-image-1","reasoningBudget":{"kind":"effort","effort":"low"}},{"matchModel":"img-good","providerId":"codex-cli","targetModel":"gpt-image-1"}]}"#,
    );
    let allowed = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            valid_image_with_seed.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_arg,
        ],
        &as_refs(&image_envs),
    );
    assert!(allowed.status.success(), "{allowed:?}");
    assert_clean(&allowed, &sandbox);
}

#[test]
fn explicit_missing_or_malformed_documents_fail_closed() {
    let sandbox = Sandbox::new();
    let (empty_rules, empty_settings) = sandbox.empty_documents();
    let empty_rules_str = empty_rules.to_str().expect("utf8");
    let empty_settings_str = empty_settings.to_str().expect("utf8");
    let missing = sandbox.home.path().join("absent.json");
    let missing = missing.to_str().expect("utf8");
    assert!(!sandbox
        .run(
            &[
                "--check-config",
                "--route-rules",
                missing,
                "--relay-settings",
                empty_settings_str,
            ],
            &[],
        )
        .status
        .success());
    assert!(!sandbox
        .run(
            &[
                "--check-config",
                "--route-rules",
                empty_rules_str,
                "--relay-settings",
                missing,
            ],
            &[],
        )
        .status
        .success());
    let bad_rules = sandbox.file("bad-rules.json", r#"{"schemaVersion":1,"rules":[],"x":1}"#);
    let bad_settings = sandbox.file("bad-settings.json", r#"{"schemaVersion":2,"settings":{}}"#);
    let output = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            bad_rules.to_str().expect("utf8"),
            "--relay-settings",
            empty_settings_str,
        ],
        &[],
    );
    assert!(!output.status.success());
    assert_clean(&output, &sandbox);
    assert!(!sandbox
        .run(
            &[
                "--check-config",
                "--route-rules",
                empty_rules_str,
                "--relay-settings",
                bad_settings.to_str().expect("utf8"),
            ],
            &[],
        )
        .status
        .success());
    // The environment form behaves identically, and flags take precedence.
    assert!(!sandbox
        .run(
            &["--check-config", "--relay-settings", empty_settings_str],
            &[("CODING_AGENT_MANAGER_RELAY_ROUTE_RULES", missing)],
        )
        .status
        .success());
    assert!(sandbox
        .run(
            &[
                "--check-config",
                "--route-rules",
                empty_rules_str,
                "--relay-settings",
                empty_settings_str,
            ],
            &[("CODING_AGENT_MANAGER_RELAY_ROUTE_RULES", missing)],
        )
        .status
        .success());
}

#[test]
fn non_loopback_requires_explicit_opt_in_and_token() {
    let sandbox = Sandbox::new();
    let token_env = [("CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN", RELAY_TOKEN)];

    // Token alone is not enough.
    let output =
        sandbox.run_with_empty_documents(&["--check-config", "--bind", "0.0.0.0"], &token_env);
    assert_failure(
        &output,
        1,
        "cam-relay: a non-loopback bind requires explicit --allow-non-loopback (or CODING_AGENT_MANAGER_RELAY_ALLOW_NON_LOOPBACK=1)\n",
    );
    assert_clean(&output, &sandbox);

    // Opt-in alone is not enough.
    let output = sandbox.run_with_empty_documents(
        &[
            "--check-config",
            "--bind",
            "0.0.0.0",
            "--allow-non-loopback",
        ],
        &[],
    );
    assert_failure(
        &output,
        1,
        "cam-relay: a non-loopback bind requires a non-empty auth token\n",
    );
    let output = sandbox.run_with_empty_documents(
        &[
            "--check-config",
            "--bind",
            "0.0.0.0",
            "--allow-non-loopback",
        ],
        &[("CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN", "")],
    );
    assert_failure(
        &output,
        1,
        "cam-relay: the configured auth token environment variable is set but empty\n",
    );

    // Both together pass, via flag or environment.
    let output = sandbox.run_with_empty_documents(
        &[
            "--check-config",
            "--bind",
            "0.0.0.0",
            "--allow-non-loopback",
        ],
        &token_env,
    );
    assert!(output.status.success(), "{output:?}");
    assert_clean(&output, &sandbox);
    let output = sandbox.run_with_empty_documents(
        &["--check-config"],
        &[
            ("CODING_AGENT_MANAGER_RELAY_BIND", "::"),
            ("CODING_AGENT_MANAGER_RELAY_ALLOW_NON_LOOPBACK", "true"),
            ("CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN", RELAY_TOKEN),
        ],
    );
    assert!(output.status.success(), "{output:?}");

    // A custom token variable name works; the raw secret is never an argument.
    let output = sandbox.run_with_empty_documents(
        &[
            "--check-config",
            "--bind",
            "0.0.0.0",
            "--allow-non-loopback",
            "--auth-token-env",
            "MY_RELAY_TOKEN",
        ],
        &[("MY_RELAY_TOKEN", RELAY_TOKEN)],
    );
    assert!(output.status.success(), "{output:?}");
    assert_clean(&output, &sandbox);

    // Invalid RFC 6750 bearer tokens (spaces, newlines) are rejected without echoing them.
    for bad_token in ["FAKE-bad\ntoken", "synthetic demo"] {
        let output = sandbox.run_with_empty_documents(
            &[
                "--check-config",
                "--bind",
                "0.0.0.0",
                "--allow-non-loopback",
            ],
            &[("CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN", bad_token)],
        );
        assert_failure(
            &output,
            1,
            "cam-relay: i/o error: relay auth token must be a valid RFC 6750 bearer token\n",
        );
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!combined.contains("FAKE-bad") && !combined.contains("synthetic demo"));
    }
}

#[cfg(unix)]
mod live_tests {
    use super::*;

    use std::io::{BufRead, BufReader};
    use std::net::SocketAddr;
    use std::path::Path;
    use std::process::ExitStatus;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};

    use axum::body::Bytes;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::Router;
    use serde_json::{json, Value};
    use tokio::net::TcpListener;

    struct Relay {
        child: Child,
        port: u16,
        stderr: mpsc::Receiver<String>,
    }

    impl Relay {
        fn start(sandbox: &Sandbox, args: &[&str], envs: &[(&str, &str)]) -> Self {
            let mut command = sandbox.command(args);
            command.envs(envs.iter().copied());
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let child = command.spawn().expect("spawn cam-relay");
            // Transfer ownership into `Relay` immediately so any readiness
            // timeout or parse panic kills and reaps the child via `Drop`.
            let (_unused_tx, empty_rx) = mpsc::channel();
            let mut relay = Self {
                child,
                port: 0,
                stderr: empty_rx,
            };
            let stderr = relay.child.stderr.take().expect("stderr pipe");
            let (sender, receiver) = mpsc::channel();
            relay.stderr = receiver;
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    if sender.send(line).is_err() {
                        break;
                    }
                }
            });
            let deadline = Instant::now() + Duration::from_secs(20);
            while relay.port == 0 {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let line = relay
                    .stderr
                    .recv_timeout(remaining)
                    .expect("relay announced its listener");
                if let Some(rest) = line.strip_prefix("cam-relay: listening on ") {
                    let address = rest.split_whitespace().next().expect("address");
                    let address: SocketAddr = address.parse().expect("socket address");
                    relay.port = address.port();
                }
            }
            relay
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/v1/chat/completions", self.port)
        }

        fn terminate(&mut self, signal: &str) -> (ExitStatus, String) {
            let status = Command::new("kill")
                .arg(format!("-{signal}"))
                .arg(self.child.id().to_string())
                .status()
                .expect("kill");
            assert!(status.success());
            let deadline = Instant::now() + Duration::from_secs(15);
            let exit = loop {
                if let Some(exit) = self.child.try_wait().expect("wait") {
                    break exit;
                }
                assert!(Instant::now() < deadline, "relay did not exit");
                std::thread::sleep(Duration::from_millis(50));
            };
            let mut log = String::new();
            while let Ok(line) = self.stderr.recv_timeout(Duration::from_millis(200)) {
                log.push_str(&line);
                log.push('\n');
            }
            (exit, log)
        }
    }

    impl Drop for Relay {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    type Seen = Arc<Mutex<Vec<(Value, HeaderMap)>>>;

    async fn mock_upstream() -> (SocketAddr, Seen) {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::clone(&seen);
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap, body: Bytes| {
                let state = Arc::clone(&state);
                async move {
                    let parsed: Value = serde_json::from_slice(&body).expect("upstream json");
                    state.lock().expect("lock").push((parsed, headers));
                    let mut out = HeaderMap::new();
                    out.insert("content-type", HeaderValue::from_static("application/json"));
                    let body = serde_json::to_vec(&json!({
                        "id": "chatcmpl-1",
                        "object": "chat.completion",
                        "model": "upstream-model",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
                    }))
                    .expect("json");
                    (StatusCode::OK, out, body).into_response()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (address, seen)
    }

    async fn start_in_background(
        sandbox: Sandbox,
        args: Vec<String>,
        envs: Vec<(String, String)>,
    ) -> (Relay, Sandbox) {
        tokio::task::spawn_blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let relay = Relay::start(&sandbox, &args, &as_refs(&envs));
            (relay, sandbox)
        })
        .await
        .expect("start relay")
    }

    fn write_documents(sandbox: &Sandbox) -> (PathBuf, PathBuf) {
        (
            sandbox.file("rules.json", RULES),
            sandbox.file("settings.json", SETTINGS),
        )
    }

    fn path_str(path: &Path) -> &str {
        path.to_str().expect("utf8 path")
    }

    fn loopback_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("loopback client")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn live_routed_relay_applies_fr9_budget_and_exits_cleanly_on_sigterm() {
        let (upstream, seen) = mock_upstream().await;
        let sandbox = Sandbox::new();
        let (rules, settings) = write_documents(&sandbox);
        let envs = routed_envs(&format!("http://{upstream}/"));
        let rules_arg = path_str(&rules).to_owned();
        let settings_arg = path_str(&settings).to_owned();
        let mut relay = start_in_background(
            sandbox,
            vec![
                "--port".into(),
                "0".into(),
                "--route-rules".into(),
                rules_arg,
                "--relay-settings".into(),
                settings_arg,
            ],
            envs,
        )
        .await;
        let relay_ref = &mut relay.0;

        let client = loopback_client();
        let response = client
            .post(relay_ref.url())
            .header("api-key", "FAKE-inbound-azure-key")
            .header("x-custom-secret", "FAKE-inbound-secret")
            .json(&json!({"model": "work-fast", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .expect("request");
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.expect("json");
        assert_eq!(body["choices"][0]["message"]["content"], "ok");
        {
            let seen = seen.lock().expect("lock");
            assert_eq!(seen.len(), 1);
            // Per-route `high` beats the user default `low`; the rule's target model is applied.
            assert_eq!(seen[0].0["reasoning_effort"], "high");
            assert_eq!(seen[0].0["model"], "upstream-model");
            assert_eq!(
                seen[0].1.get("authorization").and_then(|v| v.to_str().ok()),
                Some(&*format!("Bearer {UPSTREAM_TOKEN}"))
            );
            assert!(seen[0].1.get("api-key").is_none());
            assert!(seen[0].1.get("x-custom-secret").is_none());
        }

        let (status, log) = relay_ref.terminate("TERM");
        assert!(status.success(), "{status:?}\n{log}");
        assert!(log.contains("shutting down"));
        assert!(!log.contains(UPSTREAM_TOKEN) && !log.contains(RELAY_TOKEN));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn live_relay_enforces_bearer_auth_and_exits_cleanly_on_sigint() {
        let (upstream, seen) = mock_upstream().await;
        let sandbox = Sandbox::new();
        let (rules, settings) = write_documents(&sandbox);
        let envs = routed_envs(&format!("http://{upstream}/"));
        let mut all: Vec<(String, String)> = envs;
        all.push((
            "CODING_AGENT_MANAGER_RELAY_AUTH_TOKEN".into(),
            RELAY_TOKEN.into(),
        ));
        let rules_arg = path_str(&rules).to_owned();
        let settings_arg = path_str(&settings).to_owned();
        let mut relay = start_in_background(
            sandbox,
            vec![
                "--port".into(),
                "0".into(),
                "--route-rules".into(),
                rules_arg,
                "--relay-settings".into(),
                settings_arg,
            ],
            all,
        )
        .await;
        let relay_ref = &mut relay.0;

        let client = loopback_client();
        let payload =
            json!({"model": "work-fast", "messages": [{"role": "user", "content": "hi"}]});
        let denied = client
            .post(relay_ref.url())
            .json(&payload)
            .send()
            .await
            .expect("unauthenticated");
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        let wrong = client
            .post(relay_ref.url())
            .bearer_auth("FAKE-wrong-token")
            .json(&payload)
            .send()
            .await
            .expect("wrong token");
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(seen.lock().expect("lock").is_empty());
        let allowed = client
            .post(relay_ref.url())
            .bearer_auth(RELAY_TOKEN)
            .json(&payload)
            .send()
            .await
            .expect("authenticated");
        assert_eq!(allowed.status(), StatusCode::OK);
        assert_eq!(seen.lock().expect("lock").len(), 1);

        let (status, log) = relay_ref.terminate("INT");
        assert!(status.success(), "{status:?}\n{log}");
        assert!(!log.contains(RELAY_TOKEN) && !log.contains(UPSTREAM_TOKEN));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn live_loopback_http_upstream_bypasses_inherited_http_proxy() {
        let (upstream, seen) = mock_upstream().await;
        // Bind a decoy HTTP proxy listener that records any unexpected request.
        let proxy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let proxy_hits_inner = Arc::clone(&proxy_hits);
        let proxy_app = Router::new().fallback(axum::routing::any(move || {
            let hits = Arc::clone(&proxy_hits_inner);
            async move {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                StatusCode::FORBIDDEN
            }
        }));
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
        tokio::spawn(async move {
            let _ = axum::serve(proxy_listener, proxy_app).await;
        });

        let sandbox = Sandbox::new();
        let (rules, settings) = write_documents(&sandbox);
        let mut envs = routed_envs(&format!("http://{upstream}/"));
        let proxy_url = format!("http://{proxy_addr}");
        envs.push(("HTTP_PROXY".into(), proxy_url.clone()));
        envs.push(("http_proxy".into(), proxy_url.clone()));
        envs.push(("ALL_PROXY".into(), proxy_url));
        let rules_arg = path_str(&rules).to_owned();
        let settings_arg = path_str(&settings).to_owned();
        let mut relay = start_in_background(
            sandbox,
            vec![
                "--port".into(),
                "0".into(),
                "--route-rules".into(),
                rules_arg,
                "--relay-settings".into(),
                settings_arg,
            ],
            envs,
        )
        .await;
        let relay_ref = &mut relay.0;

        let client = loopback_client();
        let response = client
            .post(relay_ref.url())
            .json(&json!({"model": "work-fast", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .expect("request");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(seen.lock().expect("lock").len(), 1);
        assert_eq!(
            proxy_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "loopback HTTP upstream must never traverse an inherited proxy"
        );

        let (status, log) = relay_ref.terminate("TERM");
        assert!(status.success(), "{status:?}\n{log}");
        assert!(!log.contains(UPSTREAM_TOKEN));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn live_ungated_seed_populates_quota_cache_and_unlocks_gated_rule() {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::clone(&seen);
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap, body: Bytes| {
                let state = Arc::clone(&state);
                async move {
                    let parsed: Value = serde_json::from_slice(&body).expect("upstream json");
                    state.lock().expect("lock").push((parsed, headers));
                    let mut out = HeaderMap::new();
                    out.insert("content-type", HeaderValue::from_static("application/json"));
                    // 10% utilization (`(100 - 90) / 100 = 0.1 <= 0.8`), which unlocks the gated rule.
                    out.insert(
                        "x-ratelimit-limit-requests",
                        HeaderValue::from_static("100"),
                    );
                    out.insert(
                        "x-ratelimit-remaining-requests",
                        HeaderValue::from_static("90"),
                    );
                    let body = serde_json::to_vec(&json!({
                        "id": "chatcmpl-seed",
                        "object": "chat.completion",
                        "model": "upstream-model",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
                    }))
                    .expect("json");
                    (StatusCode::OK, out, body).into_response()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let upstream = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let sandbox = Sandbox::new();
        // Also verify a legacy padded `targetModel` rule unlocks from trimmed
        // response-header quota observations.
        let seeded_rules = sandbox.file(
            "seeded-rules.json",
            r#"{"schemaVersion":1,"rules":[{"matchModel":"work-*","providerId":"codex-cli","targetModel":" upstream-model ","maxUtilization":0.8,"reasoningBudget":{"kind":"effort","effort":"high"}},{"matchModel":"work-*","providerId":"codex-cli","targetModel":"upstream-model","reasoningBudget":{"kind":"effort","effort":"low"}}]}"#,
        );
        let (_, empty_settings) = sandbox.empty_documents();
        let envs = routed_envs(&format!("http://{upstream}/"));
        let mut relay = start_in_background(
            sandbox,
            vec![
                "--port".into(),
                "0".into(),
                "--route-rules".into(),
                path_str(&seeded_rules).to_owned(),
                "--relay-settings".into(),
                path_str(&empty_settings).to_owned(),
            ],
            envs,
        )
        .await;
        let relay_ref = &mut relay.0;

        let client = loopback_client();
        let payload =
            json!({"model": "work-fast", "messages": [{"role": "user", "content": "hi"}]});

        // First request: cache is empty, so rule 1 (`maxUtilization: 0.8`) is
        // skipped and ungated rule 2 (`low`) executes and seeds the cache.
        let first = client
            .post(relay_ref.url())
            .json(&payload)
            .send()
            .await
            .expect("first request");
        assert_eq!(first.status(), StatusCode::OK);

        // Second request: cached utilization `0.1 <= 0.8` unlocks gated rule 1 (`high`).
        let second = client
            .post(relay_ref.url())
            .json(&payload)
            .send()
            .await
            .expect("second request");
        assert_eq!(second.status(), StatusCode::OK);

        {
            let seen = seen.lock().expect("lock");
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0].0["reasoning_effort"], "low");
            assert_eq!(seen[0].0["model"], "upstream-model");
            assert_eq!(seen[1].0["reasoning_effort"], "high");
            assert_eq!(seen[1].0["model"], "upstream-model");
        }

        let (status, log) = relay_ref.terminate("TERM");
        assert!(status.success(), "{status:?}\n{log}");
        assert!(!log.contains(UPSTREAM_TOKEN));
    }
}

#[test]
fn headless_relay_refuses_desktop_managed_api_key_targets_opt_in() {
    let sandbox = Sandbox::new();
    let rules = sandbox.file("rules.json", r#"{"schemaVersion":1,"rules":[]}"#);
    let settings = sandbox.file(
        "settings.json",
        r#"{"schemaVersion":1,"settings":{"allowManagedApiKeyTargets":true}}"#,
    );
    let output = sandbox.run(
        &[
            "--check-config",
            "--route-rules",
            rules.to_str().expect("utf8"),
            "--relay-settings",
            settings.to_str().expect("utf8"),
        ],
        &[],
    );
    assert_failure(
        &output,
        1,
        "cam-relay: headless cam-relay never reads CredentialStore; disable allowManagedApiKeyTargets in relay-settings.json and supply CODING_AGENT_MANAGER_RELAY_TARGET_* variables\n",
    );
    assert_clean(&output, &sandbox);
}
