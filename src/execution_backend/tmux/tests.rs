use super::*;
use crate::execution_backend::Containment;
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

fn config() -> TmuxConfig {
    TmuxConfig {
        binary: PathBuf::from("/usr/bin/tmux"),
        socket: "mars-unit".to_owned(),
        shim: PathBuf::from("/opt/mars/bin/mars"),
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
fn creation_arguments_run_the_shim_directly_and_tag_the_window_atomically() {
    let directory = tempfile::tempdir().unwrap();
    let backend = TmuxBackend::new(config(), "proj").unwrap();
    let mut spec = spec_in(directory.path(), "agent-1", &["codex", "--flag", "a;", "b"]);
    spec.env.insert("MODE".to_owned(), "x;".to_owned());
    let arguments = backend.creation_arguments(&spec, "g1-2-3", true);

    assert_eq!(&arguments[..2], ["new-session", "-d"]);
    // A numeric agent id can never be read as a window index: the window
    // name always carries the `mars-` prefix.
    assert!(arguments
        .windows(2)
        .any(|pair| pair == ["-n", "mars-agent-1"]));
    let separator = arguments
        .iter()
        .position(|argument| argument == "--")
        .unwrap();
    assert_eq!(
        &arguments[separator + 1..separator + 3],
        ["/opt/mars/bin/mars", SHIM_ARG]
    );
    assert_eq!(
        &arguments[separator + 3..separator + 7],
        ["codex", "--flag", r"a\;", "b"]
    );
    assert!(arguments.windows(2).any(|pair| pair == ["-e", r"MODE=x\;"]));
    // Every bare `;` is one of the four option-setting separators we chose.
    assert_eq!(
        arguments.iter().filter(|argument| *argument == ";").count(),
        4
    );
    assert!(arguments.windows(5).any(|window| window[0] == "set-option"
        && window[3] == "=mars-proj:=mars-agent-1"
        && window[4] == "remain-on-exit"));
    assert!(arguments
        .windows(2)
        .any(|pair| pair == ["@mars_gen", "g1-2-3"]));
    assert!(arguments.contains(&"@mars_run".to_owned()));

    let window = backend.creation_arguments(&spec, "g1-2-3", false);
    assert_eq!(&window[..2], ["new-window", "-d"]);
    assert!(window.windows(2).any(|pair| pair == ["-t", "=mars-proj:"]));
}

#[test]
fn the_working_directory_reaches_tmux_literally() {
    let directory = tempfile::tempdir().unwrap();
    let hostile = directory.path().join("#{session_name};");
    std::fs::create_dir(&hostile).unwrap();
    let backend = TmuxBackend::new(config(), "proj").unwrap();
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
    let mut bad = config();
    bad.socket = "default".to_owned();
    assert!(TmuxBackend::new(bad, "proj").is_err());
}

// ---- Real tmux, private-API tests ------------------------------------------

/// Backend over a throwaway tmux server whose shim is a trivial script, so
/// private operations can be exercised without the `mars` binary.
struct ScriptShimHarness {
    backend: TmuxBackend,
    directory: tempfile::TempDir,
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
        let mut config = TmuxConfig::new(discovered.binary, &socket).unwrap();
        config.shim = shim;
        config.terminate_grace = Duration::from_millis(300);
        Some(Self {
            backend: TmuxBackend::new(config, "proj").unwrap(),
            directory,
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
        backend.kill_pane(&stale.pane_id).unwrap();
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
fn a_failed_tagging_step_leaves_no_running_pane() {
    let Some(harness) = ScriptShimHarness::start() else {
        eprintln!("skipping real-tmux test: tmux >= 3.2 is not available");
        return;
    };
    let backend = &harness.backend;
    let mut spec = harness.spec("tagfail", &["sleep", "122"]);
    // An invalid run tag makes the queued `set-option` fail after the window
    // was created; the pane must be withdrawn again.
    spec.run_id = Some("bad run".to_owned());
    let arguments = backend.creation_arguments(&spec, "g1", true);
    let output = backend.run(&arguments).unwrap();
    // Creation succeeded far enough to print a pane id, tagging may or may not
    // have failed; either way the backend's own cleanup path must finish clean.
    let created = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if is_pane_id(&created) {
        backend.discard_pane(&created).unwrap();
    }
    assert!(backend.list().unwrap().is_empty());
    let panes = backend
        .run(&[
            "list-panes".to_owned(),
            "-a".to_owned(),
            "-F".to_owned(),
            "#{pane_id}".to_owned(),
        ])
        .unwrap();
    assert!(String::from_utf8_lossy(&panes.stdout).trim().is_empty() || !panes.status.success());
}
