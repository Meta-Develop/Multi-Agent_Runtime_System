use super::*;
use crate::execution_backend::Containment;
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU32, Ordering},
};

#[test]
fn version_parsing_handles_release_suffix_and_development_builds() {
    let parse = |text: &str| TmuxVersion::parse(text).unwrap();
    assert_eq!(parse("tmux 3.6\n"), TmuxVersion { major: 3, minor: 6 });
    assert_eq!(parse("tmux 3.2a"), TmuxVersion { major: 3, minor: 2 });
    assert_eq!(parse("tmux next-3.5"), TmuxVersion { major: 3, minor: 5 });
    assert_eq!(parse("tmux 2"), TmuxVersion { major: 2, minor: 0 });
    assert!(
        parse("tmux master")
            > TmuxVersion {
                major: 99,
                minor: 0
            }
    );
    assert!(parse("tmux 3.1c") < MIN_TMUX_VERSION);
    assert!(parse("tmux 3.2") >= MIN_TMUX_VERSION);
    assert!(parse("tmux 10.0") > parse("tmux 9.9"));
    for bad in ["", "screen 4.9", "tmux", "tmux x.y"] {
        assert!(TmuxVersion::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn pane_rows_parse_only_well_formed_tagged_panes() {
    let row = parse_pane_row("%3|agent-1|4242|0|||agent-1|run-9").unwrap();
    assert_eq!(row.pane_id, "%3");
    assert_eq!(row.pid, Some(4242));
    assert!(!row.dead);
    assert_eq!(row.run.as_deref(), Some("run-9"));

    let dead = parse_pane_row("%4|a|7|1|3||a|").unwrap();
    assert!(dead.dead);
    assert_eq!(dead.exit_code, Some(3));
    assert_eq!(dead.run, None);

    let signalled = parse_pane_row("%4|a|7|1||15|a|").unwrap();
    assert_eq!(signalled.exit_code, None);

    for bad in [
        "",
        "%3|w|1|0|||",                // untagged window
        "%3|w|1|0|||agent|run|extra", // too many fields
        "3|w|1|0|||agent|",           // not a pane id
        "%3|w|1|0|||bad agent|",      // invalid agent
        "%x|w|1|0|||agent|",
    ] {
        assert!(parse_pane_row(bad).is_none(), "{bad:?}");
    }
    // PID 0/1 are never accepted as a signalling target.
    assert_eq!(parse_pane_row("%1|a|1|0|||a|").unwrap().pid, None);
    assert_eq!(parse_pane_row("%1|a|0|0|||a|").unwrap().pid, None);
    // A malformed run tag is dropped, not trusted.
    assert_eq!(parse_pane_row("%1|a|5|0|||a|bad run").unwrap().run, None);
}

#[test]
fn tmux_separator_is_escaped_in_caller_controlled_arguments() {
    assert_eq!(escape_arg("plain"), "plain");
    assert_eq!(escape_arg("semi;"), r"semi\;");
    assert_eq!(escape_arg(";"), r"\;");
    assert_eq!(escape_arg(r"back\;"), r"back\\;");
    assert_eq!(escape_arg("mid;dle"), "mid;dle");
}

fn config() -> TmuxConfig {
    TmuxConfig {
        binary: PathBuf::from("/usr/bin/tmux"),
        socket: "mars-unit".to_owned(),
        terminate_grace: Duration::from_millis(200),
    }
}

fn spec_in(directory: &Path, agent: &str, argv: &[&str]) -> SessionSpec {
    SessionSpec {
        project: "proj".to_owned(),
        agent_id: agent.to_owned(),
        run_id: Some("run-1".to_owned()),
        cwd: directory.to_path_buf(),
        argv: argv.iter().map(|argument| (*argument).to_owned()).collect(),
        env: BTreeMap::new(),
        containment: Containment::None,
    }
}

#[test]
fn creation_arguments_execute_argv_directly_and_tag_the_window_atomically() {
    let directory = tempfile::tempdir().unwrap();
    let backend = TmuxBackend::new(config(), "proj").unwrap();
    let mut spec = spec_in(directory.path(), "agent-1", &["codex", "--flag", "a;", "b"]);
    spec.env.insert("MODE".to_owned(), "x;".to_owned());
    let arguments = backend.creation_arguments(&spec, true);

    assert_eq!(&arguments[..2], ["new-session", "-d"]);
    let separator = arguments
        .iter()
        .position(|argument| argument == "--")
        .unwrap();
    assert_eq!(
        &arguments[separator + 1..separator + 5],
        ["/bin/sh", "-c", "exec \"$@\"", "mars-session"]
    );
    assert_eq!(
        &arguments[separator + 5..separator + 9],
        ["codex", "--flag", r"a\;", "b"]
    );
    assert!(arguments.windows(2).any(|pair| pair == ["-e", r"MODE=x\;"]));
    // Every bare `;` is one of the three option-setting separators we chose.
    assert_eq!(
        arguments.iter().filter(|argument| *argument == ";").count(),
        3
    );
    assert!(arguments.windows(5).any(|window| window[0] == "set-option"
        && window[3] == "=mars-proj:=agent-1"
        && window[4] == "remain-on-exit"));
    assert!(arguments.contains(&"@mars_run".to_owned()));

    let window = backend.creation_arguments(&spec, false);
    assert_eq!(&window[..2], ["new-window", "-d"]);
    assert!(window.windows(2).any(|pair| pair == ["-t", "=mars-proj:"]));
}

#[test]
fn binary_resolution_prefers_explicit_path_and_skips_relative_entries() {
    let directory = tempfile::tempdir().unwrap();
    let explicit = directory.path().join("custom-tmux");
    assert_eq!(
        resolve_binary(Some(explicit.as_os_str()), None).unwrap(),
        explicit
    );
    assert!(resolve_binary(Some(OsStr::new("relative/tmux")), None).is_err());

    let error = resolve_binary(None, Some(OsStr::new("relative:/definitely/missing")))
        .unwrap_err()
        .to_string();
    assert!(error.contains("tmux was not found"), "{error}");
    assert!(error.contains("MARS_TMUX_BIN"), "{error}");
}

#[cfg(unix)]
#[test]
fn binary_validation_rejects_writable_and_non_executable_files() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("tmux");
    std::fs::write(&path, "#!/bin/sh\n").unwrap();
    let set =
        |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    set(0o644);
    assert!(validate_binary(&path)
        .unwrap_err()
        .to_string()
        .contains("not executable"));
    set(0o775);
    assert!(validate_binary(&path)
        .unwrap_err()
        .to_string()
        .contains("writable"));
    set(0o755);
    assert!(validate_binary(&path).is_ok());
    assert!(validate_binary(directory.path()).is_err());
    assert!(validate_binary(&directory.path().join("missing")).is_err());
    assert!(resolve_binary(None, Some(directory.path().as_os_str())).is_ok());
}

// ---- Tests against a real tmux server --------------------------------------

static NEXT_SOCKET: AtomicU32 = AtomicU32::new(0);

/// Dedicated tmux server that is always killed when the test ends.
struct Harness {
    backend: TmuxBackend,
    directory: tempfile::TempDir,
}

impl Harness {
    /// `None` (with a printed reason) when tmux >= 3.2 is not installed, so
    /// hosts without tmux skip these tests instead of failing.
    fn start() -> Option<Self> {
        let discovered = match TmuxConfig::discover() {
            Ok(config) => config,
            Err(error) => {
                eprintln!("skipping real-tmux test: {error}");
                return None;
            }
        };
        match discovered.version() {
            Ok(version) if version >= MIN_TMUX_VERSION => {}
            other => {
                eprintln!("skipping real-tmux test: unsupported tmux {other:?}");
                return None;
            }
        }
        let socket = format!(
            "mars-test-{}-{}",
            std::process::id(),
            NEXT_SOCKET.fetch_add(1, Ordering::Relaxed)
        );
        let mut config = TmuxConfig::new(discovered.binary, &socket).unwrap();
        config.terminate_grace = Duration::from_millis(500);
        Some(Self {
            backend: TmuxBackend::new(config, "proj").unwrap(),
            directory: tempfile::tempdir().unwrap(),
        })
    }

    fn spec(&self, agent: &str, argv: &[&str]) -> SessionSpec {
        spec_in(&self.directory.path().canonicalize().unwrap(), agent, argv)
    }

    fn wait_for_capture(&self, agent: &str, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = self.backend.capture(agent, 100).unwrap();
            if text.contains(needle) || Instant::now() > deadline {
                return text;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_for_state(&self, agent: &str, wanted: fn(SessionState) -> bool) -> SessionState {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = self.backend.inspect(agent).unwrap().unwrap().state;
            if wanted(state) || Instant::now() > deadline {
                return state;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.backend.run(&["kill-server".to_owned()]);
    }
}

#[test]
fn real_tmux_spawn_send_capture_and_terminate() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let session = harness
        .backend
        .spawn(&harness.spec("agent-1", &["sh", "-c", "echo ready; cat"]))
        .unwrap();
    assert_eq!(session.state, SessionState::Running);
    assert_eq!(session.run_id.as_deref(), Some("run-1"));
    assert!(session.pid.is_some_and(|pid| pid > 1));

    assert!(harness
        .wait_for_capture("agent-1", "ready")
        .contains("ready"));
    harness
        .backend
        .send("agent-1", &SessionInput::line(r"hello; \; -n $HOME `x`"))
        .unwrap();
    let text = harness.wait_for_capture("agent-1", "`x`");
    assert!(
        text.matches(r"hello; \; -n $HOME `x`").count() >= 2,
        "typed text must be literal and echoed once by the tty and once by cat: {text}"
    );

    assert!(harness
        .backend
        .spawn(&harness.spec("agent-1", &["cat"]))
        .unwrap_err()
        .to_string()
        .contains("already has a tmux session"));

    harness.backend.terminate("agent-1").unwrap();
    assert!(harness.backend.inspect("agent-1").unwrap().is_none());
    harness.backend.terminate("agent-1").unwrap();
    assert!(harness.backend.list().unwrap().is_empty());
}

#[test]
fn real_tmux_runs_arguments_verbatim_without_a_shell() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let spec = harness.spec(
        "verbatim",
        &[
            "printf",
            r"[%s]\n",
            "semi;",
            r"back\;",
            "$HOME `id` *",
            "-n",
            "two words",
        ],
    );
    harness.backend.spawn(&spec).unwrap();
    let text = harness.wait_for_capture("verbatim", "[two words]");
    for expected in [
        "[semi;]",
        r"[back\;]",
        "[$HOME `id` *]",
        "[-n]",
        "[two words]",
    ] {
        assert!(text.contains(expected), "missing {expected} in {text}");
    }
    // A single argv element is a program name, not a shell command line.
    harness
        .backend
        .spawn(&harness.spec("single", &["echo SHELLINTERP"]))
        .unwrap();
    let state = harness.wait_for_state("single", |state| {
        matches!(state, SessionState::Exited { .. })
    });
    assert_eq!(
        state,
        SessionState::Exited {
            exit_code: Some(127)
        }
    );
}

#[test]
fn real_tmux_starts_panes_from_a_minimal_environment() {
    let Some(harness) = Harness::start() else {
        return;
    };
    // Cargo always sets this for test runs; it must not reach the pane.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let mut spec = harness.spec(
        "envcheck",
        &[
            "sh",
            "-c",
            "echo leak=${CARGO_MANIFEST_DIR-unset} mode=$MARS_MODE; sleep 5",
        ],
    );
    spec.env
        .insert("MARS_MODE".to_owned(), "explicit".to_owned());
    harness.backend.spawn(&spec).unwrap();
    let text = harness.wait_for_capture("envcheck", "mode=");
    assert!(text.contains("leak=unset"), "{text}");
    assert!(text.contains("mode=explicit"), "{text}");
}

#[test]
fn real_tmux_reports_exit_status_and_keeps_output_after_exit() {
    let Some(harness) = Harness::start() else {
        return;
    };
    harness
        .backend
        .spawn(&harness.spec("quick", &["sh", "-c", "echo bye; exit 7"]))
        .unwrap();
    let state = harness.wait_for_state("quick", |state| {
        matches!(state, SessionState::Exited { .. })
    });
    assert_eq!(state, SessionState::Exited { exit_code: Some(7) });
    assert!(harness
        .backend
        .capture("quick", 50)
        .unwrap()
        .contains("bye"));
    let error = harness
        .backend
        .send("quick", &SessionInput::line("x"))
        .unwrap_err()
        .to_string();
    assert!(error.contains("has exited"), "{error}");
    harness.backend.terminate("quick").unwrap();
}

#[test]
fn real_tmux_pause_resume_and_forced_termination() {
    let Some(harness) = Harness::start() else {
        return;
    };
    // `trap '' TERM` forces the SIGKILL escalation path.
    harness
        .backend
        .spawn(&harness.spec(
            "stubborn",
            &[
                "sh",
                "-c",
                "trap '' TERM HUP; echo up; while :; do sleep 1; done",
            ],
        ))
        .unwrap();
    harness.wait_for_capture("stubborn", "up");

    harness.backend.pause("stubborn").unwrap();
    assert_eq!(
        harness.wait_for_state("stubborn", |state| state == SessionState::Paused),
        SessionState::Paused
    );
    harness.backend.resume("stubborn").unwrap();
    assert_eq!(
        harness.wait_for_state("stubborn", |state| state == SessionState::Running),
        SessionState::Running
    );

    harness.backend.pause("stubborn").unwrap();
    harness.backend.terminate("stubborn").unwrap();
    assert!(harness.backend.inspect("stubborn").unwrap().is_none());
}

#[test]
fn real_tmux_sessions_survive_a_new_supervisor_instance() {
    let Some(harness) = Harness::start() else {
        return;
    };
    harness
        .backend
        .spawn(&harness.spec("durable", &["sh", "-c", "echo alive; sleep 30"]))
        .unwrap();
    // A fresh backend value models a restarted supervisor with no memory.
    let reattached = TmuxBackend::new(harness.backend.config().clone(), "proj").unwrap();
    let sessions = reattached.list().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].agent_id, "durable");
    assert_eq!(sessions[0].run_id.as_deref(), Some("run-1"));
    assert!(reattached.capture("durable", 20).unwrap().contains("alive"));
    // Another project never sees this project's agents.
    let other = TmuxBackend::new(harness.backend.config().clone(), "other").unwrap();
    assert!(other.list().unwrap().is_empty());
    assert!(other.inspect("durable").unwrap().is_none());
}

#[test]
fn real_tmux_attach_plan_targets_a_grouped_view_and_honors_read_only() {
    let Some(harness) = Harness::start() else {
        return;
    };
    harness
        .backend
        .spawn(&harness.spec("viewed", &["sh", "-c", "sleep 30"]))
        .unwrap();
    let plan = harness.backend.attach_plan("viewed", true).unwrap();
    assert_eq!(plan.remove_env, ["TMUX"]);
    assert_eq!(plan.program, harness.backend.config().binary);
    assert!(plan
        .args
        .windows(2)
        .any(|pair| pair == ["-t", "=mars-proj"]));
    assert!(plan.args.contains(&"destroy-unattached".to_owned()));
    assert_eq!(plan.args[plan.args.len() - 3], "-r");
    assert!(plan
        .args
        .iter()
        .any(|argument| argument.ends_with(":=viewed")));
    assert!(harness.backend.attach_plan("missing", false).is_err());

    // Running the non-attaching prefix proves the targets resolve.
    let view_index = plan
        .args
        .iter()
        .position(|argument| argument == "attach-session")
        .unwrap();
    let prefix: Vec<String> = plan.args[..view_index - 1].to_vec();
    let output = Command::new(&plan.program).args(&prefix).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn real_tmux_rejects_foreign_project_specs_and_bad_ids() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let mut foreign = harness.spec("a1", &["cat"]);
    foreign.project = "other".to_owned();
    assert!(harness.backend.spawn(&foreign).is_err());
    for bad in ["a:b", "=a", "%1", "a b", ""] {
        assert!(harness.backend.inspect(bad).is_err(), "{bad:?}");
        assert!(harness.backend.send(bad, &SessionInput::line("x")).is_err());
        assert!(harness.backend.capture(bad, 10).is_err());
    }
    assert!(harness.backend.capture("nobody", 10).is_err());
    assert!(harness.backend.capture("nobody", 0).is_err());
}
