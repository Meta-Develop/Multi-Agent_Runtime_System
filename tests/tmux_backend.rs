//! Real-tmux tests of the tmux execution backend. They need the `mars` binary
//! as the session shim and skip (with a printed reason) on hosts without
//! tmux >= 3.2.

#![cfg(unix)]

use multi_agent_runtime_system::execution_backend::{
    Containment, ExecutionBackend, SessionInput, SessionSpec, SessionState, TmuxBackend,
    TmuxConfig, MIN_TMUX_VERSION,
};
use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant},
};

/// Dedicated tmux server whose workloads are always reaped when the test ends,
/// even when an assertion failed halfway.
struct Harness {
    backend: TmuxBackend,
    directory: tempfile::TempDir,
    _runtime: tempfile::TempDir,
}

impl Harness {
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
        let runtime = tempfile::Builder::new()
            .prefix("mt-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let mut config = TmuxConfig::new(discovered.binary, "mars-backend-test")
            .unwrap()
            .with_runtime_dir(runtime.path())
            .unwrap();
        config.shim = PathBuf::from(env!("CARGO_BIN_EXE_mars"));
        config.terminate_grace = Duration::from_millis(500);
        Some(Self {
            backend: TmuxBackend::new(config, "proj").unwrap(),
            directory: tempfile::tempdir().unwrap(),
            _runtime: runtime,
        })
    }

    fn backend_for(&self, project: &str) -> TmuxBackend {
        TmuxBackend::new(self.backend.config().clone(), project).unwrap()
    }

    fn cwd(&self) -> PathBuf {
        self.directory.path().canonicalize().unwrap()
    }

    fn spec_for(&self, project: &str, agent: &str, argv: &[&str]) -> SessionSpec {
        SessionSpec {
            project: project.to_owned(),
            agent_id: agent.to_owned(),
            run_id: Some("run-1".to_owned()),
            cwd: self.cwd(),
            argv: argv.iter().map(|argument| (*argument).to_owned()).collect(),
            env: BTreeMap::new(),
            containment: Containment::None,
        }
    }

    fn spec(&self, agent: &str, argv: &[&str]) -> SessionSpec {
        self.spec_for("proj", agent, argv)
    }

    fn spawn(
        &self,
        agent: &str,
        argv: &[&str],
    ) -> multi_agent_runtime_system::execution_backend::Session {
        self.spawn_in(&self.backend, "proj", agent, argv)
    }

    fn spawn_in(
        &self,
        backend: &TmuxBackend,
        project: &str,
        agent: &str,
        argv: &[&str],
    ) -> multi_agent_runtime_system::execution_backend::Session {
        backend.spawn(&self.spec_for(project, agent, argv)).unwrap()
    }

    fn tmux(&self, arguments: &[&str]) -> std::process::Output {
        let config = self.backend.config();
        Command::new(&config.binary)
            .args(["-N", "-f", "/dev/null", "-S"])
            .arg(config.socket_path().unwrap())
            .args(arguments)
            .env_clear()
            .env("HOME", std::env::var_os("HOME").unwrap_or_default())
            .output()
            .unwrap()
    }

    fn tmux_stdout(&self, arguments: &[&str]) -> String {
        String::from_utf8_lossy(&self.tmux(arguments).stdout).into_owned()
    }

    fn wait_for_capture_in(&self, backend: &TmuxBackend, agent: &str, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let text = backend.capture(agent, 100).unwrap();
            if text.contains(needle) || Instant::now() > deadline {
                return text;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_for_capture(&self, agent: &str, needle: &str) -> String {
        self.wait_for_capture_in(&self.backend, agent, needle)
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
        // Ask politely first, then make sure no recorded workload outlives the test.
        for project in ["proj", "other"] {
            let backend = self.backend_for(project);
            if let Ok(sessions) = backend.list() {
                for session in sessions {
                    let _ = backend.terminate(&session.agent_id);
                }
            }
        }
        let _ = self.tmux(&["kill-server"]);
    }
}

fn process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if stat
            .rsplit_once(") ")
            .is_some_and(|(_, status)| status.starts_with('Z'))
        {
            return false;
        }
    }
    // SAFETY: signal 0 only probes existence.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

fn line_count(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

#[test]
fn spawn_send_capture_and_terminate() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let session = harness.spawn("agent-1", &["sh", "-c", "echo ready; cat"]);
    assert_eq!(session.state, SessionState::Running);
    assert_eq!(session.run_id.as_deref(), Some("run-1"));
    assert!(session.generation.is_some());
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

    let pid = session.pid.unwrap();
    harness.backend.terminate("agent-1").unwrap();
    assert!(harness.backend.inspect("agent-1").unwrap().is_none());
    wait_until("workload exit", || !process_alive(pid));
    harness.backend.terminate("agent-1").unwrap();
    assert!(harness.backend.list().unwrap().is_empty());

    // A restarted agent is a new incarnation.
    let again = harness.spawn("agent-1", &["cat"]);
    assert_ne!(again.generation, session.generation);
}

#[test]
fn arguments_directory_and_environment_reach_the_workload_verbatim() {
    let Some(harness) = Harness::start() else {
        return;
    };
    harness.spawn(
        "verbatim",
        &[
            "printf",
            r"[%s]\n",
            "semi;",
            r"back\;",
            "$HOME `id` *",
            "-n",
            "two words",
            "#{pane_id}",
            "#{session_name}",
        ],
    );
    let text = harness.wait_for_capture("verbatim", "[#{session_name}]");
    for expected in [
        "[semi;]",
        r"[back\;]",
        "[$HOME `id` *]",
        "[-n]",
        "[two words]",
        "[#{pane_id}]",
        "[#{session_name}]",
    ] {
        assert!(text.contains(expected), "missing {expected} in {text}");
    }

    // A single argv element is a program name, not a shell command line.
    harness.spawn("single", &["echo SHELLINTERP"]);
    let state = harness.wait_for_state("single", |state| {
        matches!(state, SessionState::Exited { .. })
    });
    assert_eq!(
        state,
        SessionState::Exited {
            exit_code: Some(127)
        }
    );
    // Shell builtins are not reachable by name: argv[0] is exec'd, not evaluated.
    harness.spawn("builtin", &["eval", "echo", "EVALRAN"]);
    harness.wait_for_state("builtin", |state| {
        matches!(state, SessionState::Exited { .. })
    });
    assert!(!harness
        .backend
        .capture("builtin", 20)
        .unwrap()
        .contains("EVALRAN\n"));

    // The validated working directory is not format-expanded by tmux.
    let hostile = harness.cwd().join("#{session_name};x");
    std::fs::create_dir(&hostile).unwrap();
    let mut spec = harness.spec("cwd", &["sh", "-c", "echo cwd=$(pwd -P); sleep 5"]);
    spec.cwd = hostile.canonicalize().unwrap();
    harness.backend.spawn(&spec).unwrap();
    let text = harness.wait_for_capture("cwd", "cwd=");
    assert!(text.contains("#{session_name};x"), "{text}");

    // Minimal environment, and `-e` values stay literal.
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
        .insert("MARS_MODE".to_owned(), "#{pane_id}".to_owned());
    harness.backend.spawn(&spec).unwrap();
    let text = harness.wait_for_capture("envcheck", "mode=");
    assert!(text.contains("leak=unset"), "{text}");
    assert!(text.contains("mode=#{pane_id}"), "{text}");
}

#[test]
fn exit_status_and_output_survive_until_stop() {
    let Some(harness) = Harness::start() else {
        return;
    };
    harness.spawn("quick", &["sh", "-c", "echo bye; exit 7"]);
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

    // Death by signal is reported as 128 + signal.
    harness.spawn("killed", &["sh", "-c", "kill -9 $$"]);
    let state = harness.wait_for_state("killed", |state| {
        matches!(state, SessionState::Exited { .. })
    });
    assert_eq!(
        state,
        SessionState::Exited {
            exit_code: Some(137)
        }
    );
}

#[test]
fn pause_stops_all_progress_and_holds_until_resume() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let progress = harness.cwd().join("progress");
    let script = format!(
        "while :; do echo tick >> {}; sleep 0.05; done",
        progress.display()
    );
    harness.spawn("ticker", &["sh", "-c", &script]);
    wait_until("first ticks", || line_count(&progress) >= 3);

    harness.backend.pause("ticker").unwrap();
    assert_eq!(
        harness.backend.inspect("ticker").unwrap().unwrap().state,
        SessionState::Paused
    );
    let frozen = line_count(&progress);
    // tmux must not undo the stop, and the workload must make no progress.
    for _ in 0..8 {
        thread::sleep(Duration::from_millis(150));
        assert_eq!(
            line_count(&progress),
            frozen,
            "workload kept running while paused"
        );
        assert_eq!(
            harness.backend.inspect("ticker").unwrap().unwrap().state,
            SessionState::Paused
        );
    }
    // Input is still accepted by the terminal while the workload is stopped.
    harness
        .backend
        .send("ticker", &SessionInput::line("x"))
        .unwrap();

    harness.backend.resume("ticker").unwrap();
    assert_eq!(
        harness.wait_for_state("ticker", |state| state == SessionState::Running),
        SessionState::Running
    );
    wait_until("progress after resume", || line_count(&progress) > frozen);
}

#[test]
fn termination_escalates_to_sigkill_for_the_whole_workload_group() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let child_pid_file = harness.cwd().join("child.pid");
    let script = format!(
        "trap '' TERM HUP; sleep 300 & echo $! > {}; echo up; while :; do sleep 1; done",
        child_pid_file.display()
    );
    let session = harness.spawn("stubborn", &["sh", "-c", &script]);
    harness.wait_for_capture("stubborn", "up");
    wait_until("child pid", || line_count(&child_pid_file) == 1);
    let child: u32 = std::fs::read_to_string(&child_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let workload = session.pid.unwrap();

    // Terminating a paused, TERM-ignoring workload still works.
    harness.backend.pause("stubborn").unwrap();
    harness.backend.terminate("stubborn").unwrap();
    assert!(harness.backend.inspect("stubborn").unwrap().is_none());
    wait_until("workload gone", || !process_alive(workload));
    wait_until("descendant gone", || !process_alive(child));
}

#[test]
fn termination_escalates_after_the_workload_leader_exits() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let session = harness.spawn(
        "leader-exits",
        &["sh", "-c", "trap 'exit 0' TERM; (trap '' TERM HUP; exec sleep 300) & echo $! > child.pid; echo armed; while :; do sleep 1; done"],
    );
    let child_pid_file = harness.cwd().join("child.pid");
    assert!(harness
        .wait_for_capture("leader-exits", "armed")
        .contains("armed"));
    let child = std::fs::read_to_string(child_pid_file)
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    assert!(process_alive(child));
    harness.backend.terminate_session(&session).unwrap();
    assert!(harness.backend.inspect("leader-exits").unwrap().is_none());
    wait_until("descendant gone after leader exits", || {
        !process_alive(child)
    });
}

#[test]
fn a_previous_generation_cannot_terminate_its_replacement() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let first = harness.spawn("same", &["cat"]);
    harness.backend.terminate_session(&first).unwrap();
    let replacement = harness.spawn("same", &["cat"]);
    assert_ne!(first.generation, replacement.generation);
    harness.backend.terminate_session(&first).unwrap();
    let live = harness.backend.inspect("same").unwrap().unwrap();
    assert_eq!(live.generation, replacement.generation);
    assert_eq!(live.state, SessionState::Running);
}

#[test]
fn sessions_survive_a_new_supervisor_and_projects_share_one_server() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let first = harness.spawn("durable", &["sh", "-c", "echo alive; sleep 60"]);
    // A fresh backend value models a restarted supervisor with no memory.
    let reattached = harness.backend_for("proj");
    let sessions = reattached.list().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].agent_id, "durable");
    assert_eq!(sessions[0].run_id.as_deref(), Some("run-1"));
    assert_eq!(sessions[0].generation, first.generation);
    assert_eq!(sessions[0].pid, first.pid);
    assert!(reattached.capture("durable", 20).unwrap().contains("alive"));

    // The server is live but the other project does not exist yet: that is an
    // empty project, not an error, and its first launch must succeed.
    let other = harness.backend_for("other");
    assert!(other.list().unwrap().is_empty());
    assert!(other.inspect("durable").unwrap().is_none());
    assert!(other.terminate("durable").is_ok());
    harness.spawn_in(
        &other,
        "other",
        "durable",
        &["sh", "-c", "echo other-side; cat"],
    );
    harness.wait_for_capture_in(&other, "durable", "other-side");

    // Same agent id, two projects, one socket: each operates on its own.
    assert!(reattached.capture("durable", 50).unwrap().contains("alive"));
    assert!(!reattached
        .capture("durable", 50)
        .unwrap()
        .contains("other-side"));
    other
        .send("durable", &SessionInput::line("only-other"))
        .unwrap();
    harness.wait_for_capture_in(&other, "durable", "only-other");
    assert!(!reattached
        .capture("durable", 50)
        .unwrap()
        .contains("only-other"));
    assert_eq!(reattached.list().unwrap().len(), 1);
    assert_eq!(other.list().unwrap().len(), 1);

    other.terminate("durable").unwrap();
    assert!(other.inspect("durable").unwrap().is_none());
    assert_eq!(
        reattached.inspect("durable").unwrap().unwrap().state,
        SessionState::Running
    );
}

#[test]
fn numeric_and_renamed_windows_never_redirect_an_operation() {
    let Some(harness) = Harness::start() else {
        return;
    };
    // Agent ids that tmux would otherwise read as window indexes.
    for id in ["0", "1", "10"] {
        let script = format!("echo id-{id}; cat");
        harness.spawn(id, &["sh", "-c", &script]);
    }
    for id in ["0", "1", "10"] {
        let text = harness.wait_for_capture(id, &format!("id-{id}"));
        for other in ["0", "1", "10"].into_iter().filter(|other| *other != id) {
            assert!(
                !text.contains(&format!("id-{other}\n")),
                "capture of {id} saw {other}: {text}"
            );
        }
    }
    harness
        .backend
        .send("0", &SessionInput::line("only-zero"))
        .unwrap();
    harness.wait_for_capture("0", "only-zero");
    assert!(!harness
        .backend
        .capture("1", 50)
        .unwrap()
        .contains("only-zero"));

    // The attach plan selects the verified window id of the right agent.
    let windows = harness.tmux_stdout(&[
        "list-windows",
        "-t",
        "=mars-proj",
        "-F",
        "#{window_id} #{@mars_agent}",
    ]);
    let window_of = |agent: &str| {
        windows
            .lines()
            .find_map(|line| line.strip_suffix(&format!(" {agent}")))
            .unwrap()
            .to_owned()
    };
    for id in ["0", "1", "10"] {
        let plan = harness.backend.attach_plan(id, false).unwrap();
        let body = plan
            .args
            .iter()
            .find(|argument| argument.contains("'select-window'"))
            .unwrap();
        let target = format!(":{}'", window_of(id));
        assert!(body.contains(&target), "{id}: {body}");
    }

    // Renaming windows (even onto another agent's window name) changes nothing:
    // identity comes from the tag and the window id, not the name.
    let (zero, one) = (window_of("0"), window_of("1"));
    harness.tmux(&["rename-window", "-t", &zero, "mars-1"]);
    harness.tmux(&["rename-window", "-t", &one, "renamed-by-hand"]);
    assert!(harness
        .backend
        .capture("0", 50)
        .unwrap()
        .contains("only-zero"));
    assert!(!harness
        .backend
        .capture("1", 50)
        .unwrap()
        .contains("only-zero"));
    harness
        .backend
        .send("1", &SessionInput::line("only-one"))
        .unwrap();
    harness.wait_for_capture("1", "only-one");
    assert!(!harness
        .backend
        .capture("0", 50)
        .unwrap()
        .contains("only-one"));
    let pid_one = harness.backend.inspect("1").unwrap().unwrap().pid.unwrap();
    harness.backend.terminate("0").unwrap();
    assert!(harness.backend.inspect("0").unwrap().is_none());
    assert!(
        process_alive(pid_one),
        "terminating 0 must not touch agent 1"
    );
    assert_eq!(
        harness.backend.inspect("1").unwrap().unwrap().state,
        SessionState::Running
    );
}

#[test]
fn a_foreign_window_with_the_same_name_blocks_the_start_cleanly() {
    let Some(harness) = Harness::start() else {
        return;
    };
    harness.spawn("keeper", &["cat"]);
    // An untagged window MARS did not create, carrying the name the next agent needs.
    harness.tmux(&[
        "new-window",
        "-d",
        "-t",
        "=mars-proj:",
        "-n",
        "mars-newcomer",
        "sleep 120",
    ]);
    let panes_before = harness
        .tmux_stdout(&["list-panes", "-a", "-F", "#{pane_id}"])
        .lines()
        .count();
    let error = harness
        .backend
        .spawn(&harness.spec("newcomer", &["sleep", "121"]))
        .unwrap_err()
        .to_string();
    assert!(error.contains("not manage"), "{error}");
    let panes_after = harness
        .tmux_stdout(&["list-panes", "-a", "-F", "#{pane_id}"])
        .lines()
        .count();
    assert_eq!(
        panes_before, panes_after,
        "a failed start must not leak a pane"
    );
    assert!(harness.backend.inspect("newcomer").unwrap().is_none());
}

#[test]
fn a_tagging_failure_rolls_back_the_new_pane_before_user_code_runs() {
    use std::fs;

    let Some(harness) = Harness::start() else {
        return;
    };
    harness.spawn("keeper", &["cat"]);
    let mut config = harness.backend.config().clone();
    let binary = config.binary.to_string_lossy().replace('\'', "'\\''");
    let wrapper = harness.cwd().join("tmux-with-tagging-fault");
    fs::write(
        &wrapper,
        format!(
            r#"#!/bin/sh
fault=0
for arg do
    if [ "$arg" = new-window ]; then fault=1; fi
done
for arg do
    shift
    case "$fault:$arg" in
        1:*@mars_agent*) arg=invalid-mars-tagging-command ;;
    esac
    set -- "$@" "$arg"
done
exec '{binary}' "$@"
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
    config.binary = wrapper;
    let fail_tagging = TmuxBackend::new(config, "proj").unwrap();
    let error = fail_tagging
        .spawn(&harness.spec(
            "rollback",
            &["sh", "-c", "touch workload-started; exec cat"],
        ))
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("pane was removed"),
        "{error:#}"
    );
    assert!(!harness.cwd().join("workload-started").exists());
    let panes = harness.tmux_stdout(&["list-panes", "-a", "-F", "#{@mars_agent}"]);
    assert_eq!(panes.lines().collect::<Vec<_>>(), vec!["keeper"]);
}

#[test]
fn an_unreceipted_socket_is_rejected_before_connecting() {
    use std::{io::ErrorKind, os::unix::net::UnixListener};

    let Ok(discovered) = TmuxConfig::discover() else {
        eprintln!("skipping socket ownership test: tmux is not available");
        return;
    };
    let runtime = tempfile::Builder::new()
        .prefix("mt-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let config = TmuxConfig::new(discovered.binary, "mars-ordinary-looking")
        .unwrap()
        .with_runtime_dir(runtime.path())
        .unwrap();
    let candidate = config.socket_path().unwrap();
    let listener = UnixListener::bind(candidate).unwrap();
    std::fs::set_permissions(
        config.socket_path().unwrap(),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    listener.set_nonblocking(true).unwrap();
    let backend = TmuxBackend::new(config, "proj").unwrap();
    let error = backend.list().unwrap_err().to_string();
    assert!(error.contains("unverified"), "{error}");
    assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}

#[test]
fn bad_ids_and_foreign_specs_are_rejected_before_tmux() {
    let Some(harness) = Harness::start() else {
        return;
    };
    let mut foreign = harness.spec("a1", &["cat"]);
    foreign.project = "other".to_owned();
    assert!(harness.backend.spawn(&foreign).is_err());
    for bad in ["a:b", "=a", "%1", "@1", "a b", ""] {
        assert!(harness.backend.inspect(bad).is_err(), "{bad:?}");
        assert!(harness.backend.send(bad, &SessionInput::line("x")).is_err());
        assert!(harness.backend.capture(bad, 10).is_err());
        assert!(harness.backend.attach_plan(bad, false).is_err());
    }
    assert!(harness.backend.capture("nobody", 10).is_err());
    assert!(harness.backend.capture("nobody", 0).is_err());
}
