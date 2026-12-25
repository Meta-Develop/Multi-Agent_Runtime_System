use super::*;
#[cfg(unix)]
use crate::execution_backend::Containment;
#[cfg(unix)]
use std::collections::BTreeMap;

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
fn pane_rows_parse_only_well_formed_tagged_panes_of_the_project_session() {
    let parse = |line: &str| parse_pane_row(line, "mars-proj");
    let row = parse("mars-proj|@2|%3|4242|0|||agent-1|run-9|g1-2-3").unwrap();
    assert_eq!((row.window_id.as_str(), row.pane_id.as_str()), ("@2", "%3"));
    assert_eq!(row.pid, Some(4242));
    assert!(!row.dead);
    assert_eq!(row.run.as_deref(), Some("run-9"));
    assert_eq!(row.generation.as_deref(), Some("g1-2-3"));

    let dead = parse("mars-proj|@1|%4|7|1|3||a||").unwrap();
    assert!(dead.dead);
    assert_eq!(dead.exit_code, Some(3));
    assert_eq!(dead.run, None);
    assert_eq!(dead.generation, None);

    for bad in [
        "",
        "mars-proj|@1|%3|1|0|||||",               // untagged window
        "mars-proj|@1|%3|1|0|||agent|run||extra", // too many fields
        "mars-other|@1|%3|1|0|||agent|run|g",     // another project's session
        "mars-proj|1|%3|1|0|||agent|run|g",       // not a window id
        "mars-proj|@1|3|1|0|||agent|run|g",       // not a pane id
        "mars-proj|@1|%3|1|0|||bad agent|run|g",  // invalid agent
        "mars-proj|@1|%x|1|0|||agent|run|g",
        "mars-proj|@1|%3|1|0|||agent|run|g|mars-proj|@1", // `|` inside a session name
    ] {
        assert!(parse(bad).is_none(), "{bad:?}");
    }
    // PID 0/1 are never accepted as a signalling target.
    assert_eq!(parse("mars-proj|@1|%1|1|0|||a||").unwrap().pid, None);
    assert_eq!(parse("mars-proj|@1|%1|0|0|||a||").unwrap().pid, None);
    // A malformed run or generation tag is dropped, not trusted.
    let row = parse("mars-proj|@1|%1|5|0|||a|bad run|bad gen").unwrap();
    assert_eq!((row.run, row.generation), (None, None));
}

#[test]
fn absent_server_is_distinguished_from_transport_and_permission_failures() {
    for absent in [
        "no server running on /tmp/tmux-501/mars",
        "error connecting to /tmp/tmux-501/mars (No such file or directory)",
        "no sessions",
    ] {
        assert!(server_absent(absent), "{absent}");
    }
    for failure in [
        "error connecting to /tmp/tmux-501/mars (Permission denied)",
        "couldn't create directory /tmp/tmux-501 (Permission denied)",
        "can't find window: mars-other",
        "protocol version mismatch (client 8, server 7)",
    ] {
        assert!(!server_absent(failure), "{failure}");
    }
    assert!(session_absent("can't find session: mars-other"));
    assert!(!session_absent("error connecting to x (Permission denied)"));
    assert!(pane_absent("can't find pane: %9"));
}

#[test]
fn transient_server_teardown_is_distinguished_from_absent_and_real_failures() {
    for transient in [
        "server exited unexpectedly",
        "error connecting to /tmp/tmux-501/mars (Connection refused)",
    ] {
        assert!(server_teardown_transient(transient), "{transient}");
        // Teardown transients must stay fail-closed for ordinary listing.
        assert!(!server_absent(transient), "{transient}");
    }
    for failure in [
        "error connecting to /tmp/tmux-501/mars (Permission denied)",
        "error connecting to /tmp/tmux-501/mars (No such file or directory)",
        "no server running on /tmp/tmux-501/mars",
        "no sessions",
        "can't find pane: %9",
        "protocol version mismatch (client 8, server 7)",
        "some arbitrary error",
    ] {
        assert!(!server_teardown_transient(failure), "{failure}");
    }
}

#[test]
fn only_mars_owned_sockets_are_accepted() {
    for good in ["mars", "mars-test-1", "mars-cli-x"] {
        assert!(validate_socket(good).is_ok(), "{good}");
    }
    for bad in ["default", "marsx", "other", "", "mars:x", "-mars", "mars/x"] {
        assert!(validate_socket(bad).is_err(), "{bad}");
    }
    let error = validate_socket("default").unwrap_err().to_string();
    assert!(error.contains("not MARS-owned"), "{error}");
}

#[test]
fn tmux_separator_is_escaped_in_caller_controlled_arguments() {
    assert_eq!(escape_arg("plain"), "plain");
    assert_eq!(escape_arg("semi;"), r"semi\;");
    assert_eq!(escape_arg(";"), r"\;");
    assert_eq!(escape_arg(r"back\;"), r"back\\;");
    assert_eq!(escape_arg("mid;dle"), "mid;dle");
}

#[test]
fn tmux_format_expansion_is_neutralised() {
    assert_eq!(escape_format("/work/#{pane_id}"), "/work/##{pane_id}");
    assert_eq!(escape_format("/plain"), "/plain");
}

#[cfg(unix)]
fn backend_fixture() -> (tempfile::TempDir, TmuxBackend) {
    use std::os::unix::fs::PermissionsExt;
    let runtime = tempfile::Builder::new()
        .prefix("mt-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let config = TmuxConfig::new(std::env::current_exe().unwrap(), "mars-unit")
        .unwrap()
        .with_runtime_dir(runtime.path())
        .unwrap();
    (runtime, TmuxBackend::new(config, "proj").unwrap())
}

#[cfg(unix)]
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

#[cfg(unix)]
#[test]
fn creation_stages_a_placeholder_and_fences_every_tag_on_its_unique_name() {
    let directory = tempfile::tempdir().unwrap();
    let (_runtime, backend) = backend_fixture();
    let mut spec = spec_in(
        directory.path(),
        "agent-1",
        &["program", "--flag", "a;", "b"],
    );
    spec.env.insert("MODE".to_owned(), "x;".to_owned());
    let arguments = backend.creation_arguments(&spec, "g1-2-3", true);
    assert_eq!(&arguments[..2], ["new-session", "-d"]);
    assert!(arguments
        .windows(2)
        .any(|pair| pair == ["-n", "mars-agent-1-g1-2-3"]));
    let start = arguments
        .iter()
        .position(|argument| argument == "--")
        .unwrap();
    assert_eq!(
        &arguments[start + 1..start + 3],
        [backend.startup_sleep, STARTUP_SLEEP_SECONDS]
    );
    assert!(!arguments.iter().any(|argument| argument == "program"));
    assert!(!arguments.iter().any(|argument| argument == "-e"));
    assert_eq!(
        arguments
            .iter()
            .filter(|argument| *argument == "if-shell")
            .count(),
        4
    );
    assert!(arguments
        .iter()
        .any(|argument| argument.contains("'@mars_gen' 'g1-2-3'")));
    let window = backend.creation_arguments(&spec, "g1-2-3", false);
    assert_eq!(&window[..2], ["new-window", "-d"]);
    assert!(window.windows(2).any(|pair| pair == ["-t", "=mars-proj:"]));
}

#[cfg(unix)]
#[test]
fn mutation_fences_include_every_expected_identity_field() {
    let (_runtime, backend) = backend_fixture();
    let row = parse_pane_row("mars-proj|@2|%3|4242|0|||agent-1|run-9|g1-2-3", "mars-proj").unwrap();
    let args = backend
        .fenced_arguments(
            &row,
            &["kill-pane".to_owned(), "-t".to_owned(), "%3".to_owned()],
        )
        .unwrap();
    assert_eq!(&args[..4], ["if-shell", "-F", "-t", "=mars-proj:@2.%3"]);
    for field in [
        "session_name",
        "window_id",
        "pane_id",
        "pane_pid",
        "@mars_agent",
        "@mars_run",
        "@mars_gen",
    ] {
        assert!(args[4].contains(field), "{field}");
    }
    assert!(args[4].contains("g1-2-3"));
    assert_eq!(args[5], "'kill-pane' '-t' '%3'");
    let mut untagged = row;
    untagged.generation = None;
    assert!(backend.fence(&untagged).is_err());
}

#[cfg(unix)]
#[test]
fn the_working_directory_reaches_tmux_literally() {
    let directory = tempfile::tempdir().unwrap();
    let hostile = directory.path().join("#{session_name};");
    std::fs::create_dir(&hostile).unwrap();
    let (_runtime, backend) = backend_fixture();
    let spec = spec_in(&hostile, "agent-1", &["true"]);
    let arguments = backend.creation_arguments(&spec, "g1", false);
    let position = arguments
        .iter()
        .position(|argument| argument == "-c")
        .unwrap();
    assert!(arguments[position + 1].ends_with(r"/##{session_name}\;"));
}

#[test]
fn the_attach_plan_never_imports_the_callers_environment() {
    let plan = AttachPlan {
        program: PathBuf::from("/usr/bin/tmux"),
        args: vec!["attach-session".to_owned(), "-E".to_owned()],
        remove_env: vec!["TMUX".to_owned()],
        clear_env: true,
        env: Vec::new(),
    };
    assert_eq!(
        plan.display_command(),
        "env -u TMUX /usr/bin/tmux attach-session -E"
    );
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

#[test]
fn default_and_foreign_sockets_are_refused_by_the_constructor() {
    let binary = PathBuf::from("/definitely/not/there");
    for socket in ["default", "other"] {
        let error = TmuxConfig::new(binary.clone(), socket)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not MARS-owned"), "{error}");
    }
    #[cfg(unix)]
    {
        let (_runtime, backend) = backend_fixture();
        let mut bad = backend.config().clone();
        bad.socket = "default".to_owned();
        assert!(TmuxBackend::new(bad, "proj").is_err());
    }
}

#[cfg(unix)]
#[test]
fn a_missing_creation_pid_is_rejected_and_rolled_back_with_a_name_fence() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::Builder::new()
        .prefix("mt-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let binary = directory.path().join("fake-tmux");
    let calls = directory.path().join("calls");
    std::fs::write(
        &binary,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> '{}'
for arg do
    case "$arg" in
        new-window|new-session) printf '@1|%%1|\n'; exit 0 ;;
        if-shell) exit 0 ;;
    esac
done
printf 'no server running\n' >&2
exit 1
"#,
            calls.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = TmuxConfig::new(binary, "mars-missing-pid")
        .unwrap()
        .with_runtime_dir(directory.path())
        .unwrap();
    let backend = TmuxBackend::new(config, "proj").unwrap();
    let spec = spec_in(directory.path(), "missingpid", &["cat"]);
    let error = backend.create_pane(&spec, "g-missing").unwrap_err();
    assert!(error.to_string().contains("missing PID"), "{error:#}");
    let calls = std::fs::read_to_string(calls).unwrap();
    let rollback = calls
        .lines()
        .find(|line| line.contains("kill-pane"))
        .unwrap();
    assert!(rollback.contains("if-shell -F -t =mars-proj:@1.%1"));
    assert!(rollback.contains("window_name"));
    assert!(rollback.contains("mars-missingpid-g-missing"));
}

#[cfg(unix)]
fn fake_tmux_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .prefix("mt-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap()
}

#[cfg(unix)]
fn fake_tmux_backend(directory: &Path, script: &str) -> TmuxBackend {
    use std::os::unix::fs::PermissionsExt;
    let binary = directory.join("fake-tmux");
    std::fs::write(&binary, script).unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config = TmuxConfig::new(binary, "mars-fake")
        .unwrap()
        .with_runtime_dir(directory)
        .unwrap();
    TmuxBackend::new(config, "proj").unwrap()
}

#[cfg(unix)]
fn solo_row() -> PaneRow {
    parse_pane_row("mars-proj|@1|%1|4242|0|||agent-1|run-1|g1", "mars-proj").unwrap()
}

#[cfg(unix)]
#[test]
fn kill_pane_retries_post_kill_listing_through_the_server_teardown_window() {
    let directory = fake_tmux_dir();
    // The kill-pane client itself, then the first post-kill list-panes, both
    // observe the server shutting down; the next listing confirms it is gone.
    let script = format!(
        r#"#!/bin/sh
dir='{}'
case "$*" in
  *list-panes*)
    if [ -f "$dir/killed" ]; then
      if [ -f "$dir/teardown" ]; then
        rm -f "$dir/teardown"
        printf 'server exited unexpectedly\n' >&2
        exit 1
      fi
      printf 'no server running on $dir/mars\n' >&2
      exit 1
    fi
    printf 'mars-proj|@1|%%1|4242|0|||agent-1|run-1|g1\n'
    exit 0
    ;;
  *kill-pane*)
    : > "$dir/killed"
    : > "$dir/teardown"
    printf 'server exited unexpectedly\n' >&2
    exit 1
    ;;
esac
exit 0
"#,
        directory.path().display()
    );
    let backend = fake_tmux_backend(directory.path(), &script);
    backend.kill_pane(&solo_row()).unwrap();
}

#[cfg(unix)]
#[test]
fn kill_pane_fails_closed_when_teardown_never_settles_or_error_is_not_transient() {
    // Persistent teardown transient: the retry budget expires with a real error.
    let directory = fake_tmux_dir();
    let script = r#"#!/bin/sh
case "$*" in
  *list-panes*)
    printf 'server exited unexpectedly\n' >&2
    exit 1
    ;;
esac
exit 0
"#;
    let backend = fake_tmux_backend(directory.path(), script);
    let error = backend.kill_pane(&solo_row()).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("tearing down"), "{message}");

    // A non-transient listing failure fails immediately, not after retries.
    let directory = fake_tmux_dir();
    let script = r#"#!/bin/sh
case "$*" in
  *list-panes*)
    printf 'error connecting to /tmp/x/mars (Permission denied)\n' >&2
    exit 1
    ;;
esac
exit 0
"#;
    let backend = fake_tmux_backend(directory.path(), script);
    let error = backend.kill_pane(&solo_row()).unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("tmux list-panes failed"), "{message}");
    assert!(message.contains("Permission denied"), "{message}");
}

// ---- Real tmux, private-API tests ------------------------------------------

#[cfg(unix)]
mod real_tmux {
    use super::*;

    /// Backend over a throwaway tmux server whose shim is a trivial script, so
    /// private operations can be exercised without the `mars` binary.
    struct ScriptShimHarness {
        backend: TmuxBackend,
        directory: tempfile::TempDir,
        _runtime: tempfile::TempDir,
    }

    impl ScriptShimHarness {
        fn start() -> Option<Self> {
            use std::os::unix::fs::PermissionsExt;
            let discovered = TmuxConfig::discover().ok()?;
            if discovered.version().ok()? < MIN_TMUX_VERSION {
                return None;
            }
            let directory = tempfile::tempdir().unwrap();
            let shim = directory.path().canonicalize().unwrap().join("shim");
            std::fs::write(&shim, "#!/bin/sh\nshift\nexec \"$@\"\n").unwrap();
            std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let socket = format!(
                "mars-unit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            // Keep the explicit -S path short on Darwin without process-wide env.
            let runtime = tempfile::Builder::new()
                .prefix("mt-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")
                .unwrap();
            let mut config = TmuxConfig::new(discovered.binary, &socket)
                .unwrap()
                .with_runtime_dir(runtime.path())
                .unwrap();
            config.shim = shim;
            config.terminate_grace = Duration::from_millis(300);
            Some(Self {
                backend: TmuxBackend::new(config, "proj").unwrap(),
                directory,
                _runtime: runtime,
            })
        }

        fn spec(&self, agent: &str, argv: &[&str]) -> SessionSpec {
            spec_in(&self.directory.path().canonicalize().unwrap(), agent, argv)
        }
    }

    impl Drop for ScriptShimHarness {
        fn drop(&mut self) {
            let _ = self.backend.run(&["kill-server".to_owned()]);
        }
    }

    #[test]
    fn a_stale_stop_never_signals_the_replacement_incarnation() {
        // `with_keeper`: another pane keeps the server alive, so the replacement
        // gets a fresh pane id. Without it the server exits with its last pane and
        // the next server reuses `%0`, so only pid/generation tell them apart.
        for with_keeper in [true, false] {
            let Some(harness) = ScriptShimHarness::start() else {
                eprintln!("skipping real-tmux test: tmux >= 3.2 is not available");
                return;
            };
            let backend = &harness.backend;
            if with_keeper {
                backend
                    .spawn(&harness.spec("keeper", &["sleep", "123"]))
                    .unwrap();
            }
            backend
                .spawn(&harness.spec("swap", &["sleep", "120"]))
                .unwrap();
            let stale = backend.find_row("swap").unwrap().unwrap();

            // The first incarnation goes away and the id is reused by a new one.
            backend.kill_pane(&stale).unwrap();
            backend
                .spawn(&harness.spec("swap", &["sleep", "121"]))
                .unwrap();
            let current = backend.find_row("swap").unwrap().unwrap();
            assert_eq!(stale.pane_id != current.pane_id, with_keeper);
            assert_ne!(stale.generation, current.generation);

            // A stop that resolved the old row must be a no-op for the new session.
            backend.terminate_row(&stale).unwrap();
            let after = backend.find_row("swap").unwrap().unwrap();
            assert_eq!(after.pane_id, current.pane_id);
            assert!(!after.dead);
            assert!(backend.target(&after).unwrap().is_some());

            // And a target captured for the old pane is reported dead, never signalled.
            let target = backend.target(&current).unwrap().unwrap();
            backend.terminate_row(&current).unwrap();
            assert!(!backend.target_alive(&target).unwrap());
            assert!(!backend.signal_target(&target, Signal::Kill).unwrap());
        }
    }

    #[test]
    fn a_failed_activation_automatically_rolls_back_the_created_pane() {
        let Some(mut harness) = ScriptShimHarness::start() else {
            eprintln!("skipping real-tmux test: tmux >= 3.2 is not available");
            return;
        };
        // An executable path passes spawn's structural check, but cannot run.
        let unavailable = harness.directory.path().join("not-executable");
        std::fs::write(&unavailable, "not executable").unwrap();
        harness.backend.config.shim = unavailable;
        let backend = &harness.backend;
        let spec = harness.spec("activationfail", &["sleep", "122"]);
        // tmux itself may report a dead pane rather than failing respawn. Either
        // outcome must leave no running workload; explicit stop handles dead panes.
        match backend.spawn(&spec) {
            Ok(session) => {
                let deadline = Instant::now() + WORKLOAD_WAIT;
                while backend
                    .inspect(&session.agent_id)
                    .unwrap()
                    .is_some_and(|session| session.state.is_live())
                    && Instant::now() < deadline
                {
                    thread::sleep(POLL_INTERVAL);
                }
                assert!(!backend
                    .inspect(&session.agent_id)
                    .unwrap()
                    .unwrap()
                    .state
                    .is_live());
                backend.terminate_session(&session).unwrap();
            }
            Err(_) => assert!(backend.list().unwrap().is_empty()),
        }
        assert!(backend.list().unwrap().is_empty());
    }

    #[test]
    fn killing_the_last_pane_confirms_removal_despite_server_teardown() {
        let Some(harness) = ScriptShimHarness::start() else {
            eprintln!("skipping real-tmux test: tmux >= 3.2 is not available");
            return;
        };
        let backend = &harness.backend;
        backend
            .spawn(&harness.spec("solo", &["sleep", "118"]))
            .unwrap();
        // No keeper pane: killing this pane makes the whole server exit, so
        // the post-kill confirmation must tolerate the teardown window instead
        // of failing with `server exited unexpectedly`.
        backend.terminate("solo").unwrap();
        assert!(backend.list().unwrap().is_empty());
    }

    #[test]
    fn partial_tagging_rolls_back_using_the_creation_receipt() {
        let Some(harness) = ScriptShimHarness::start() else {
            return;
        };
        let backend = &harness.backend;
        let spec = harness.spec("tagfail", &["sleep", "122"]);
        // Invalid option fails after creation and the first ownership tag. The
        // public spawn path has the same automatic create_pane rollback handling.
        let mut arguments = backend.creation_arguments(&spec, "g1", true);
        let branch = arguments
            .iter_mut()
            .find(|argument| argument.contains("'remain-on-exit'"))
            .unwrap();
        *branch = branch.replace("'remain-on-exit'", "'invalid-mars-option'");
        let output = backend.run(&arguments).unwrap();
        assert!(!output.status.success());
        let fields: Vec<_> = std::str::from_utf8(&output.stdout)
            .unwrap()
            .trim()
            .split('|')
            .collect();
        let receipt = PaneRow {
            window_id: fields[0].to_owned(),
            pane_id: fields[1].to_owned(),
            pid: fields[2].parse().ok(),
            dead: false,
            exit_code: None,
            agent: spec.agent_id.clone(),
            run: spec.run_id.clone(),
            generation: Some("g1".to_owned()),
        };
        backend.discard_created(&receipt).unwrap();
        assert!(backend.list().unwrap().is_empty());
        let output = backend
            .run(&[
                "list-panes".to_owned(),
                "-a".to_owned(),
                "-F".to_owned(),
                "#{pane_id}".to_owned(),
            ])
            .unwrap();
        assert!(!output.status.success() || output.stdout.is_empty());
    }
}
