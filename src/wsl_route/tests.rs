use super::*;
use std::cell::RefCell;

const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";
const GUEST: &str = "/opt/mars tools/bin/mars";

fn version(package: &str, revision: &str, state: &str) -> String {
    format!(
        "mars {package}\npackage_version={package}\nsource_revision={revision}\nsource_state={state}"
    )
}

fn native() -> String {
    version("0.4.0", REVISION, "clean")
}

fn help(commands: &[&str]) -> String {
    let rows: String = commands
        .iter()
        .map(|name| format!("  {name:<10}  Command description\n"))
        .collect();
    format!("Usage: mars [OPTIONS] <COMMAND>\n\nCommands:\n{rows}\nOptions:\n  -h, --help  Print help\n")
}

const DISTROS: &str =
    "  NAME            STATE           VERSION\n* ExampleLinux    Running         2\n";

struct FakeHost {
    distros: String,
    top_level: std::result::Result<String, String>,
    translated: String,
    lookup: std::result::Result<String, String>,
    guest_version: String,
    help: String,
    outcome: LaunchOutcome,
    probes: RefCell<Vec<Vec<String>>>,
    launches: RefCell<Vec<Vec<String>>>,
    outputs: RefCell<Vec<LaunchOutput>>,
    specs: RefCell<Vec<LaunchSpec>>,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            distros: DISTROS.into(),
            top_level: Ok("/mnt/c/projects/example\n".into()),
            translated: "/mnt/c/projects/example\n".into(),
            lookup: Ok("/usr/local/bin/mars\n".into()),
            guest_version: native() + "\n",
            help: help(FLAT_COMMANDS),
            outcome: LaunchOutcome::Exited(0),
            probes: RefCell::default(),
            launches: RefCell::default(),
            outputs: RefCell::default(),
            specs: RefCell::default(),
        }
    }
}

impl WslHost for FakeHost {
    fn probe(&self, argv: &[String]) -> std::result::Result<String, String> {
        self.probes.borrow_mut().push(argv.to_vec());
        assert_eq!(argv[0], "wsl.exe");
        if argv[1..] == ["--list", "--verbose"] {
            return Ok(self.distros.clone());
        }
        assert_eq!(argv[1..3], ["--distribution", "ExampleLinux"]);
        let tail: Vec<&str> = argv.iter().map(String::as_str).collect();
        match tail.as_slice() {
            [.., "/usr/bin/git", "rev-parse", "--show-toplevel"] => self.top_level.clone(),
            [.., "/usr/bin/wslpath", "-a", "-u", _] => Ok(self.translated.clone()),
            [.., "/usr/bin/python3", "-I", "-c", script, _] => {
                assert_eq!(*script, GUEST_MARS_LOOKUP);
                self.lookup.clone()
            }
            [.., "--version"] => Ok(self.guest_version.clone()),
            [.., "--help"] => Ok(self.help.clone()),
            other => panic!("unexpected probe {other:?}"),
        }
    }

    fn launch(&self, spec: &LaunchSpec) -> std::result::Result<LaunchOutcome, String> {
        self.outputs.borrow_mut().push(spec.output);
        self.launches.borrow_mut().push(spec.argv.clone());
        self.specs.borrow_mut().push(spec.clone());
        Ok(self.outcome)
    }
}

/// Splits a launch into (mode, repo, unit, guest command) after checking the
/// fixed `wsl.exe` prefix and the bound guest wrapper.
fn guest(argv: &[String]) -> (&str, &str, &str, &[String]) {
    assert_eq!(argv[0], "wsl.exe");
    assert_eq!(argv[1..3], ["--distribution", "ExampleLinux"]);
    assert_eq!(argv[3], "--cd");
    assert_eq!(argv[5..8], ["--exec", "/bin/sh", "-c"]);
    assert_eq!(argv[8], ROUTE_SCRIPT);
    assert_eq!(argv[9], "mars-wsl-route");
    assert_eq!(
        argv[11], argv[4],
        "scope working directory is the --cd path"
    );
    (&argv[10], &argv[11], &argv[12], &argv[13..])
}

fn request(repo: &str, arguments: &[&str]) -> RouteRequest {
    RouteRequest {
        distro: "ExampleLinux".into(),
        repo: repo.into(),
        wsl_mars: Some(GUEST.into()),
        arguments: arguments.iter().map(|value| value.to_string()).collect(),
        ..RouteRequest::default()
    }
}

fn run(request: &RouteRequest, host: &FakeHost) -> (Result<LaunchOutcome>, Vec<RouteWarning>) {
    let mut warnings = Vec::new();
    let result = execute(request, host, &native(), &mut |warning| {
        warnings.push(warning.clone())
    });
    (result, warnings)
}

fn refusal(result: Result<impl std::fmt::Debug>) -> String {
    match result {
        Err(Refusal(message)) => message,
        Ok(value) => panic!("expected refusal, got {value:?}"),
    }
}

#[test]
fn windows_plan_maps_drive_and_warns_without_probes() {
    let plan = plan(&request(
        r"C:\projects\example\",
        &["doctor", "--repo", ".", "--json"],
    ))
    .expect("plan");
    assert_eq!(plan.repo, "/mnt/c/projects/example");
    assert_eq!(plan.translation, "unverified_standard_drive_mapping");
    let (mode, repo, unit, command) = guest(&plan.argv);
    // Doctor runs in the delegated scope it checks, as supervised runs do.
    assert_eq!(
        (mode, repo, unit),
        ("scope", "/mnt/c/projects/example", PLANNED_UNIT)
    );
    assert_eq!(command, [GUEST, "doctor", "--repo", ".", "--json"]);
    assert_eq!(plan.warnings.len(), 1);
    assert_eq!(plan.warnings[0].code, "drvfs_9p_repository");
    let json = serde_json::to_value(&plan).expect("json");
    assert_eq!(
        json.as_object().expect("object").keys().collect::<Vec<_>>(),
        [
            "argv",
            "distro",
            "mode",
            "repo",
            "schema",
            "state_dir",
            "translation",
            "version_parity"
        ]
    );
}

#[test]
fn run_plan_uses_fixed_scope_script_and_global_state_selector() {
    let mut routed = request(
        "/srv/projects/example",
        &[
            "run",
            "plan.json",
            "--machine-global-config",
            "/var/lib/mars/global.json",
            "--machine-global-runtime-root-id",
            "main",
            "--",
            "--state-dir",
            "$(id)",
        ],
    );
    routed.state_dir = Some("/var/lib/mars/state".into());
    let plan = plan(&routed).expect("plan");
    assert!(plan.warnings.is_empty());
    assert_eq!(plan.translation, "declared_linux_path");
    let (mode, repo, _, command) = guest(&plan.argv);
    assert_eq!((mode, repo), ("scope", "/srv/projects/example"));
    assert!(ROUTE_SCRIPT
        .contains("systemd-run --user --scope --quiet --collect -p Delegate=yes --unit=\"$unit\""));
    assert_eq!(command[..3], [GUEST, "--state-dir", "/var/lib/mars/state"]);
    assert_eq!(plan.argv.last().map(String::as_str), Some("$(id)"));
}

#[test]
fn dry_runs_skip_the_runtime_scope() {
    for arguments in [
        &["plan", "goal.json"][..],
        &["run", "--dry-run", "plan.json"],
        &["run", "plan.json", "--dry-run"],
        &["supervise", "plan", "goal.json"],
    ] {
        let plan = plan(&request("/srv/example", arguments)).expect("plan");
        let (mode, _, _, command) = guest(&plan.argv);
        assert_eq!(
            (mode, command[0].as_str()),
            ("direct", GUEST),
            "{arguments:?}"
        );
    }
    let live = plan(&request("/srv/example", &["run", "-x", "--dry-run"])).expect("plan");
    assert_eq!(guest(&live.argv).0, "scope");
}

#[test]
fn bare_goals_and_controls_are_refused() {
    for arguments in [&[][..], &["fix", "the", "parser"], &["wsl", "plan"]] {
        assert!(
            refusal(plan(&request("/srv/example", arguments))).contains("explicit MARS command")
        );
    }
    assert!(refusal(plan(&request("/srv/example", &["doctor", "a\u{7}"]))).contains("controls"));
}

#[test]
fn windows_drive_supervision_requires_external_state_and_binding() {
    let message = refusal(plan(&request(r"D:\repos\example", &["run", "plan.json"])));
    assert!(
        message.contains("Windows-drive supervision requires --state-dir"),
        "{message}"
    );
    let mut routed = request(
        "/mnt/d/repos/example",
        &[
            "run",
            "plan.json",
            "--machine-global-config=/var/lib/mars/global.json",
            "--machine-global-runtime-root-id=main",
            "--worktree-root",
            "/var/lib/mars/worktrees",
        ],
    );
    routed.state_dir = Some("/var/lib/mars/state".into());
    assert!(plan(&routed).is_ok());
    for (option, value, expected) in [
        (
            "--worktree-root",
            "/mnt/d/worktrees",
            "outside Windows drive mounts",
        ),
        (
            "--worktree-root",
            "/var/lib/mars/state/w",
            "separate from --state-dir",
        ),
        ("--worktree-root", "/mnt/d/repos/example/w", "Windows drive"),
    ] {
        let mut bad = routed.clone();
        bad.arguments[4] = option.into();
        bad.arguments[5] = value.into();
        assert!(refusal(plan(&bad)).contains(expected), "{value}");
    }
    let mut unpaired = routed.clone();
    unpaired.arguments.remove(3);
    assert!(refusal(plan(&unpaired)).contains("together"));
}

#[test]
fn state_and_forwarded_authority_are_validated() {
    let mut routed = request("/srv/example", &["doctor"]);
    for (state, expected) in [
        ("/run/user/1000/state", "persistent Linux storage"),
        ("/mnt/c/state", "outside Windows drive mounts"),
        (r"C:\state", "never a Windows path"),
        ("/var/lib//state", "noncanonical"),
        ("/srv/example/.state", "separate from the repository"),
    ] {
        routed.state_dir = Some(state.into());
        assert!(refusal(plan(&routed)).contains(expected), "{state}");
    }
    routed.state_dir = None;
    for (arguments, expected) in [
        (
            &["doctor", "--state-dir", "/x"][..],
            "before the route command",
        ),
        (&["doctor", "--repo", "/other"], "Forwarded --repo"),
        (&["doctor", "--repo", ".", "--repo=."], "Duplicate"),
        (&["doctor", "--repo"], "Missing value"),
        (&["doctor", "--repo="], "Missing value"),
        (
            &[
                "status",
                "--machine-global-config",
                "/g.json",
                "--machine-global-runtime-root-id",
                "..",
            ],
            "runtime-root-id is invalid",
        ),
    ] {
        routed.arguments = arguments.iter().map(|value| value.to_string()).collect();
        assert!(refusal(plan(&routed)).contains(expected), "{arguments:?}");
    }
    routed.arguments = ["doctor", "--", "--repo", "/other"]
        .map(String::from)
        .to_vec();
    assert!(
        plan(&routed).is_ok(),
        "literal operands after -- stay literal"
    );
}

#[test]
fn unsafe_repositories_and_distros_are_refused() {
    for repo in [
        "",
        "relative/path",
        r"\\server\share\repo",
        "//server/share",
        r"C:\projects\..\secret",
        r"C:\projects\trailing.",
        r"C:\projects\con.txt",
        r"C:\projects\a:b",
        "/srv/../etc",
        "/srv/a\\b",
    ] {
        assert!(plan(&request(repo, &["doctor"])).is_err(), "{repo:?}");
    }
    let long = "x".repeat(129);
    for distro in ["", "-leading", "has space", "a/b", long.as_str()] {
        let mut routed = request("/srv/example", &["doctor"]);
        routed.distro = distro.into();
        assert!(refusal(plan(&routed)).contains("distro"), "{distro:?}");
    }
    let mut routed = request("/srv/example", &["doctor"]);
    routed.wsl_mars = Some(r"C:\tools\mars.exe".into());
    assert!(refusal(plan(&routed)).contains("own platform"));
}

#[test]
fn execute_translates_resolves_checks_parity_and_preserves_exit_code() {
    let host = FakeHost {
        outcome: LaunchOutcome::Exited(7),
        ..FakeHost::default()
    };
    let mut routed = request(r"C:\projects\example", &["status", "--run", "r1"]);
    routed.wsl_mars = None;
    routed.timeout = Some(Duration::from_secs(30));
    let (result, warnings) = run(&routed, &host);
    assert_eq!(result, Ok(LaunchOutcome::Exited(7)));
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].repo.as_deref(), Some("/mnt/c/projects/example"));
    let probes = host.probes.borrow();
    assert_eq!(probes.len(), 5);
    // The WSL2 check precedes every guest command.
    assert_eq!(probes[0], ["wsl.exe", "--list", "--verbose"]);
    assert_eq!(
        probes[1].last().map(String::as_str),
        Some(r"C:\projects\example")
    );
    assert_eq!(
        probes[2].last().map(String::as_str),
        Some("/mnt/c/projects/example")
    );
    assert_eq!(probes[3][4], "/usr/local/bin/mars");
    assert_eq!(probes[4].last().map(String::as_str), Some("--help"));
    let specs = host.specs.borrow();
    let (mode, repo, unit, command) = guest(&specs[0].argv);
    assert_eq!((mode, repo), ("direct", "/mnt/c/projects/example"));
    assert!(unit.starts_with("mars-wsl-route-") && unit != PLANNED_UNIT);
    assert_eq!(command, ["/usr/local/bin/mars", "status", "--run", "r1"]);
    assert_eq!(specs[0].timeout, Some(Duration::from_secs(30)));
    assert_eq!(specs[0].stop_argv, None, "direct launches own no scope");
}

#[test]
fn doctor_and_runs_launch_in_a_named_scope_with_an_explicit_stop() {
    let host = FakeHost::default();
    for arguments in [
        &["doctor", "--repo", ".", "--json"][..],
        &["run", "plan.json"],
    ] {
        assert_eq!(
            run(&request("/srv/example", arguments), &host).0,
            Ok(LaunchOutcome::Exited(0))
        );
    }
    let specs = host.specs.borrow();
    let mut units = Vec::new();
    for spec in specs.iter() {
        let (mode, _, unit, _) = guest(&spec.argv);
        assert_eq!(mode, "scope");
        let suffix = unit.strip_prefix("mars-wsl-route-").expect("unit prefix");
        assert_eq!(suffix.len(), 24);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let stop = spec.stop_argv.as_ref().expect("scope stop");
        assert_eq!(stop[..3], ["wsl.exe", "--distribution", "ExampleLinux"]);
        assert_eq!(stop[stop.len() - 3..], [STOP_SCRIPT, "mars-wsl-stop", unit]);
        units.push(unit.to_string());
    }
    assert_ne!(units[0], units[1], "every launch owns a fresh scope");
}

#[test]
fn missing_ambiguous_and_wsl1_distributions_are_refused_before_guest_code() {
    for (table, expected) in [
        ("  NAME STATE VERSION\n* Other Running 2\n", "unavailable"),
        (
            "  NAME STATE VERSION\n  ExampleLinux Running 2\n  ExampleLinux Stopped 2\n",
            "ambiguous",
        ),
        ("  NAME STATE VERSION\n  ExampleLinux Stopped 1\n", "WSL1"),
        ("garbage\n* broken\n", "unrecognized"),
    ] {
        let host = FakeHost {
            distros: table.into(),
            ..FakeHost::default()
        };
        let message = refusal(run(&request(r"C:\repo", &["doctor"]), &host).0);
        assert!(message.contains(expected), "{message}");
        assert_eq!(host.probes.borrow().len(), 1, "only the list probe ran");
        assert!(host.launches.borrow().is_empty());
        assert!(verify_checkout(&host, "ExampleLinux", "/srv/example").is_err());
    }
}

#[test]
fn checkout_verification_requires_the_guest_git_top_level() {
    let host = FakeHost::default();
    assert_eq!(
        verify_checkout(&host, "ExampleLinux", r"C:\projects\example"),
        Ok("/mnt/c/projects/example".into())
    );
    let probes = host.probes.borrow();
    assert_eq!(probes[0], ["wsl.exe", "--list", "--verbose"]);
    assert_eq!(probes[2][3..5], ["--cd", "/mnt/c/projects/example"]);
    for top_level in [
        Ok("/mnt/c/projects\n".to_string()),
        Err("fatal: not a git repository".to_string()),
    ] {
        let host = FakeHost {
            top_level,
            ..FakeHost::default()
        };
        assert!(verify_checkout(&host, "ExampleLinux", r"C:\projects\example").is_err());
    }
    let host = FakeHost::default();
    for (distro, repo) in [("-d", "/srv/x"), ("ExampleLinux", "relative")] {
        assert!(verify_checkout(&host, distro, repo).is_err());
    }
    assert!(
        host.probes.borrow().is_empty(),
        "invalid input is never probed"
    );
}

#[test]
fn reserved_route_exits_name_their_remedy() {
    assert!(route_exit_reason(EXIT_ROOT_USER).is_some_and(|text| text.contains("non-root")));
    assert!(route_exit_reason(EXIT_NO_USER_MANAGER)
        .is_some_and(|text| text.contains("systemd user manager")));
    assert_eq!(route_exit_reason(0), None);
    assert_eq!(route_exit_reason(1), None);
}

/// A scripted launch for [`supervise`].
struct FakeLaunch {
    /// Polls until the child exits by itself; None never exits.
    exits_after: Option<usize>,
    /// Polls after release until the guest watcher ends the launch.
    exits_after_release: Option<usize>,
    polls: usize,
    released_at: Option<usize>,
    terminated: bool,
}

impl FakeLaunch {
    fn new(exits_after: Option<usize>, exits_after_release: Option<usize>) -> Self {
        Self {
            exits_after,
            exits_after_release,
            polls: 0,
            released_at: None,
            terminated: false,
        }
    }
}

impl RunningLaunch for FakeLaunch {
    fn try_wait(&mut self) -> std::result::Result<Option<i32>, String> {
        self.polls += 1;
        let natural = self.exits_after.is_some_and(|after| self.polls > after);
        let released = matches!(
            (self.released_at, self.exits_after_release),
            (Some(at), Some(after)) if self.polls > at + after
        );
        Ok((natural || released).then_some(if natural { 3 } else { 143 }))
    }

    fn release(&mut self) {
        self.released_at = Some(self.polls);
    }

    fn terminate(&mut self) -> std::result::Result<(), String> {
        self.terminated = true;
        Ok(())
    }
}

#[test]
fn supervision_releases_then_stops_the_guest_and_terminates_on_timeout_or_cancel() {
    let grace = Duration::from_millis(200);
    let mut stops = 0;
    let mut child = FakeLaunch::new(Some(2), None);
    let outcome = supervise(&mut child, None, grace, &|| false, &mut || stops += 1);
    assert_eq!(outcome, Ok(LaunchOutcome::Exited(3)));
    assert_eq!(
        (child.released_at, child.terminated, stops),
        (None, false, 0)
    );

    // Timeout: the closed lifetime pipe lets the guest watcher end the launch.
    let mut child = FakeLaunch::new(None, Some(1));
    let outcome = supervise(
        &mut child,
        Some(Duration::from_millis(50)),
        grace,
        &|| false,
        &mut || stops += 1,
    );
    assert_eq!(outcome, Ok(LaunchOutcome::TimedOut));
    assert!(child.released_at.is_some());
    assert_eq!((child.terminated, stops), (false, 0));

    // Cancellation with an unresponsive guest: explicit stop, then terminate.
    let mut child = FakeLaunch::new(None, None);
    let outcome = supervise(&mut child, None, grace, &|| true, &mut || stops += 1);
    assert_eq!(outcome, Ok(LaunchOutcome::Cancelled));
    assert!(child.released_at.is_some());
    assert_eq!((child.terminated, stops), (true, 1));
}

/// Runs the guest wrapper in `direct` mode with a held lifetime pipe.
#[cfg(unix)]
fn guest_wrapper(command: &[&str]) -> std::process::Child {
    std::process::Command::new("/bin/sh")
        .args(["-c", ROUTE_SCRIPT, "mars-wsl-route", "direct", "/", "unit"])
        .args(command)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sh")
}

#[cfg(unix)]
fn wait_bounded(child: &mut std::process::Child) -> Option<std::process::ExitStatus> {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if let Some(status) = child.try_wait().expect("wait") {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    None
}

#[cfg(unix)]
#[test]
fn guest_wrapper_preserves_exit_status_and_stops_when_the_launcher_goes_away() {
    let mut finished = guest_wrapper(&["/bin/sh", "-c", "exit 7"]);
    let status = wait_bounded(&mut finished).expect("exits");
    assert_eq!(status.code(), Some(7));

    let mut held = guest_wrapper(&["sleep", "60"]);
    std::thread::sleep(Duration::from_millis(300));
    assert!(held.try_wait().expect("wait").is_none(), "pipe still held");
    // Closing the pipe models launcher exit, timeout or cancellation.
    drop(held.stdin.take());
    let status = wait_bounded(&mut held).expect("watcher stopped the workload");
    assert!(!status.success());

    if !std::path::Path::new("/usr/bin/systemctl").exists() {
        let mut scoped = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                ROUTE_SCRIPT,
                "mars-wsl-route",
                "scope",
                "/",
                "unit",
                "true",
            ])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sh");
        let status = wait_bounded(&mut scoped).expect("exits");
        // SAFETY: geteuid has no preconditions.
        let expected = if unsafe { libc::geteuid() } == 0 {
            EXIT_ROOT_USER
        } else {
            EXIT_NO_USER_MANAGER
        };
        assert_eq!(status.code(), Some(expected));
    }
}

#[test]
fn linux_repository_needs_no_translation_and_hidden_supervise_needs_no_advertisement() {
    let host = FakeHost {
        help: help(&[]),
        ..FakeHost::default()
    };
    let (result, warnings) = run(
        &request("/srv/example", &["supervise", "status", "--run", "r1"]),
        &host,
    );
    assert_eq!(result, Ok(LaunchOutcome::Exited(0)));
    assert!(warnings.is_empty());
    assert_eq!(host.probes.borrow().len(), 2, "WSL2 check and version only");
    assert_eq!(*host.outputs.borrow(), [LaunchOutput::Inherit]);
    let mut diverted = request("/srv/example", &["doctor", "--json"]);
    diverted.output = LaunchOutput::Stderr;
    assert_eq!(run(&diverted, &host).0, Ok(LaunchOutcome::Exited(0)));
    assert_eq!(host.outputs.borrow()[1], LaunchOutput::Stderr);
}

#[test]
fn version_mismatch_fails_closed_unless_read_only_diagnostic() {
    for guest in [
        version("0.4.1", REVISION, "clean"),
        version("0.4.0", &"a".repeat(40), "clean"),
    ] {
        let host = FakeHost {
            guest_version: guest.clone(),
            ..FakeHost::default()
        };
        let message = refusal(run(&request("/srv/example", &["status"]), &host).0);
        assert!(message.contains("versions differ"), "{message}");
        assert!(host.launches.borrow().is_empty());

        let mut diagnostic = request("/srv/example", &["doctor", "--repo", ".", "--json"]);
        diagnostic.allow_version_mismatch = true;
        let (result, warnings) = run(&diagnostic, &host);
        assert_eq!(result, Ok(LaunchOutcome::Exited(0)));
        assert_eq!(warnings[0].code, "version_mismatch_allowed");
        assert_eq!(warnings[0].wsl.as_deref(), Some(guest.as_str()));
    }
    for arguments in [&["run", "plan.json"][..], &["doctor", "--fix"], &["status"]] {
        let mut routed = request("/srv/example", arguments);
        routed.allow_version_mismatch = true;
        assert!(refusal(plan(&routed)).contains("read-only diagnostics"));
    }
}

#[test]
fn unknown_or_dirty_identities_are_never_bypassed() {
    for guest in [
        version("0.4.0", REVISION, "dirty"),
        version("0.4.0", "", "unknown"),
        "mars 0.4.0".to_string(),
        version("0.4.0", REVISION, "clean") + "\nextra",
        version("0.4.0", REVISION, "clean") + "\n\n",
        version("0.4.0", REVISION, "clean").replace("mars 0.4.0", "mars 0.4"),
        version("0.4.0", &REVISION.to_uppercase(), "clean"),
    ] {
        let host = FakeHost {
            guest_version: guest.clone(),
            ..FakeHost::default()
        };
        let mut diagnostic = request("/srv/example", &["doctor"]);
        diagnostic.allow_version_mismatch = true;
        assert!(run(&diagnostic, &host).0.is_err(), "{guest:?}");
        assert!(host.launches.borrow().is_empty());
    }
    assert!(version_identity(&(native() + "\r\n")).is_ok());
    assert!(version_identity(&native().replace('\n', "\r\n")).is_ok());
    assert!(version_identity("mars 1.2.3-rc.1+b.5\npackage_version=1.2.3-rc.1+b.5\nsource_revision=0123456789abcdef0123456789abcdef01234567\nsource_state=clean").is_ok());
    assert!(
        version_identity(&version("0.4.0", REVISION, "clean").replacen("0.4.0", "0.4.1", 1))
            .is_err()
    );
}

#[test]
fn unadvertised_flat_commands_and_bad_probes_refuse_launch() {
    let host = FakeHost {
        help: help(&["status", "collect"]),
        ..FakeHost::default()
    };
    let message = refusal(run(&request("/srv/example", &["plan", "goal.json"]), &host).0);
    assert!(message.contains("does not advertise plan"), "{message}");
    assert!(host.launches.borrow().is_empty());

    for translated in ["relative\n", "/mnt/c/a\n/b\n", r"C:\x", "/srv/../x\n"] {
        let host = FakeHost {
            translated: translated.into(),
            ..FakeHost::default()
        };
        assert!(
            run(&request(r"C:\repo", &["doctor"]), &host).0.is_err(),
            "{translated:?}"
        );
        assert!(host.launches.borrow().is_empty());
    }

    let host = FakeHost {
        lookup: Err("exit 1".into()),
        ..FakeHost::default()
    };
    let mut routed = request("/srv/example", &["doctor"]);
    routed.wsl_mars = None;
    assert!(refusal(run(&routed, &host).0).contains("No trusted default WSL MARS"));
}

#[test]
fn translated_repository_is_rechecked_for_state_overlap() {
    let host = FakeHost {
        translated: "/var/lib/mars/state/repo\n".into(),
        ..FakeHost::default()
    };
    let mut routed = request(r"C:\repo", &["doctor"]);
    routed.state_dir = Some("/var/lib/mars/state".into());
    assert!(refusal(run(&routed, &host).0).contains("separate from the repository"));
}

#[test]
fn help_rows_match_only_exact_command_names() {
    let output = help(&["run", "status"]);
    assert!(help_advertises(&output, "run"));
    assert!(help_advertises(&output.replace('\n', "\r\n"), "status"));
    assert!(!help_advertises(&output, "ru"));
    assert!(!help_advertises(&output, "plan"));
    assert!(!help_advertises("Commands:\n  run\n", "plan"));
    assert!(help_advertises("Commands:\n  run\n", "run"));
    assert!(!help_advertises("Commands:\n  run Command\n", "run"));
}

#[test]
fn drvfs_boundary_matches_single_letter_mounts_only() {
    assert!(is_drvfs_mount_path("/mnt/c"));
    assert!(is_drvfs_mount_path("/mnt/D/x"));
    assert!(!is_drvfs_mount_path("/mnt/cd"));
    assert!(!is_drvfs_mount_path("/mnt/"));
    assert!(!is_drvfs_mount_path("/srv/mnt/c"));
}

/// The Python launcher remains supported. It shares the lookup script and
/// command sets; the native route's wrapper additionally binds the guest
/// workload to the launcher lifetime, so it keeps the Python scope guards.
#[test]
fn python_launcher_shares_lookup_script_scope_guards_and_command_sets() {
    let python = include_str!("../../scripts/wsl/mars-wsl-run.py");
    assert!(python.contains(&format!("GUEST_MARS_LOOKUP = r'''\n{GUEST_MARS_LOOKUP}'''")));
    let scope = python
        .split_once("SCOPE_SCRIPT = '''")
        .and_then(|(_, rest)| rest.split_once("'''"))
        .map(|(script, _)| script.replace("\\\\", "\\"))
        .expect("python scope script");
    for guard in [
        "umask 077",
        "uid=$(/usr/bin/id -u)",
        "if [ \"$uid\" -eq 0 ]; then",
        "export XDG_RUNTIME_DIR=\"/run/user/$uid\"",
        "export DBUS_SESSION_BUS_ADDRESS=\"unix:path=$XDG_RUNTIME_DIR/bus\"",
        "--working-directory=\"$repo\"",
    ] {
        assert!(scope.contains(guard), "python scope lacks {guard}");
        assert!(ROUTE_SCRIPT.contains(guard), "native wrapper lacks {guard}");
    }
    let quoted =
        |names: &[&str]| -> Vec<String> { names.iter().map(|name| format!("'{name}'")).collect() };
    for name in quoted(FLAT_COMMANDS)
        .iter()
        .chain(&quoted(EXPLICIT_COMMANDS))
    {
        assert!(
            python.contains(name.as_str()),
            "python launcher lacks {name}"
        );
    }
}
