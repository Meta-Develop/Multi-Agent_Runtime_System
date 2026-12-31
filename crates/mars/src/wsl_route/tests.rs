use super::*;
use std::cell::RefCell;

const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";
const GUEST: &str = "/opt/mars tools/bin/mars";
const CHECKOUT_ID: &str =
    "inode-v2:101:202:303:404:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

const GUARDED_ROOT: &str = "/mnt/i/mars-worktrees";

/// A guest observation of `root` on a guarded DrvFs mount, adjusted by `edit`.
fn worktree_observation(root: &str, edit: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut value = serde_json::json!({
        "path": root,
        "symlink_free": true,
        "directory": true,
        "owner_matches": true,
        "mode": 0o700,
        "mount": {
            "mount_point": "/mnt/i",
            "root": "/",
            "filesystem": "9p",
            "mount_options": "rw,noatime",
            "superblock_options": "rw,aname=drvfs;path=I:\\;metadata;uid=1000;gid=1000;umask=077",
        },
        "error": null,
    });
    edit(&mut value);
    value.to_string()
}

const DISTROS: &str =
    "  NAME            STATE           VERSION\n* ExampleLinux    Running         2\n";

struct FakeHost {
    distros: String,
    top_level: std::result::Result<String, String>,
    translated: String,
    lookup: std::result::Result<String, String>,
    /// The guest observation of a Windows-drive --worktree-root.
    worktree_root: std::result::Result<String, String>,
    guest_version: String,
    help: String,
    outcome: LaunchOutcome,
    probes: RefCell<Vec<Vec<String>>>,
    /// The time limit each probe received.
    untils: RefCell<Vec<Instant>>,
    /// The zero-based probe that ends this way instead of answering.
    interrupt: Option<(usize, ProbeFailure)>,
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
            worktree_root: Ok(worktree_observation(GUARDED_ROOT, |_| {}) + "\n"),
            guest_version: native() + "\n",
            help: help(FLAT_COMMANDS),
            outcome: LaunchOutcome::Exited(0),
            probes: RefCell::default(),
            untils: RefCell::default(),
            interrupt: None,
            launches: RefCell::default(),
            outputs: RefCell::default(),
            specs: RefCell::default(),
        }
    }
}

impl WslHost for FakeHost {
    fn probe(&self, argv: &[String], until: Instant) -> std::result::Result<String, ProbeFailure> {
        let index = self.probes.borrow().len();
        self.probes.borrow_mut().push(argv.to_vec());
        self.untils.borrow_mut().push(until);
        if let Some((_, failure)) = self.interrupt.as_ref().filter(|(at, _)| *at == index) {
            return Err(failure.clone());
        }
        self.answer(argv).map_err(ProbeFailure::Failed)
    }

    fn launch(&self, spec: &LaunchSpec) -> std::result::Result<LaunchOutcome, String> {
        self.outputs.borrow_mut().push(spec.output);
        self.launches.borrow_mut().push(spec.argv.clone());
        self.specs.borrow_mut().push(spec.clone());
        Ok(self.outcome)
    }
}

impl FakeHost {
    fn answer(&self, argv: &[String]) -> std::result::Result<String, String> {
        assert_eq!(argv[0], "wsl.exe");
        if argv[1..] == ["--list", "--verbose"] {
            return Ok(self.distros.clone());
        }
        assert_eq!(argv[1..3], ["--distribution", "ExampleLinux"]);
        let tail: Vec<&str> = argv.iter().map(String::as_str).collect();
        match tail.as_slice() {
            [.., "/usr/bin/python3", "-I", "-c", GUEST_CHECKOUT, path] => {
                let top = self.top_level.as_ref().map_err(Clone::clone)?;
                if strip_line_ending(top) == *path {
                    Ok(format!("{CHECKOUT_ID}\r\n"))
                } else {
                    Err("not the top level".into())
                }
            }
            [.., "/usr/bin/wslpath", "-a", "-u", _] => Ok(self.translated.clone()),
            [.., "/usr/bin/python3", "-I", "-c", script, _] if *script == GUEST_WORKTREE_ROOT => {
                self.worktree_root.clone()
            }
            [.., "/usr/bin/python3", "-I", "-c", script, _] => {
                assert_eq!(*script, GUEST_MARS_LOOKUP);
                self.lookup.clone()
            }
            [.., "--version"] => Ok(self.guest_version.clone()),
            [.., "--help"] => Ok(self.help.clone()),
            other => panic!("unexpected probe {other:?}"),
        }
    }
}

/// Splits a launch into (repo, unit, guest command) after checking the fixed
/// `wsl.exe` prefix and the bound guest wrapper.
fn guest(argv: &[String]) -> (&str, &str, &[String]) {
    assert_eq!(argv[0], "wsl.exe");
    assert_eq!(argv[1..3], ["--distribution", "ExampleLinux"]);
    assert_eq!(argv[3], "--cd");
    assert_eq!(argv[5..8], ["--exec", "/bin/sh", "-c"]);
    assert_eq!(argv[8], ROUTE_SCRIPT);
    assert_eq!(argv[9], "mars-wsl-route");
    assert_eq!(
        argv[10], argv[4],
        "scope working directory is the --cd path"
    );
    (&argv[10], &argv[11], &argv[12..])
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
    let (repo, unit, command) = guest(&plan.argv);
    // Doctor runs in the delegated scope it checks, as supervised runs do.
    assert_eq!((repo, unit), ("/mnt/c/projects/example", PLANNED_UNIT));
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
    let (repo, _, command) = guest(&plan.argv);
    assert_eq!(repo, "/srv/projects/example");
    assert!(ROUTE_SCRIPT.contains(
        "\"$systemd_run\" --user --scope --quiet --collect -p Delegate=yes ${expand:+\"$expand\"} --unit=\"$unit\""
    ));
    assert_eq!(command[..3], [GUEST, "--state-dir", "/var/lib/mars/state"]);
    assert_eq!(plan.argv.last().map(String::as_str), Some("$(id)"));
}

#[test]
fn every_command_runs_in_the_owned_scope_with_a_confirming_stop() {
    for arguments in [
        &["plan", "goal.json"][..],
        &["run", "--dry-run", "plan.json"],
        &["supervise", "plan", "goal.json"],
        &["status", "--run", "r1"],
        &["--version"],
    ] {
        let plan = plan(&request("/srv/example", arguments)).expect("plan");
        let (_, unit, command) = guest(&plan.argv);
        assert_eq!((unit, command[0].as_str()), (PLANNED_UNIT, GUEST));
    }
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
    // A guarded Windows-drive worktree root is admitted beside Linux state.
    let mut windows_root = routed.clone();
    windows_root.arguments[5] = "/mnt/d/worktrees".into();
    assert!(plan(&windows_root).is_ok());
    for (option, value, expected) in [
        (
            "--worktree-root",
            "/var/lib/mars/state/w",
            "separate from --state-dir",
        ),
        (
            "--worktree-root",
            "/mnt/d/repos/example/w",
            "separate from the repository",
        ),
        (
            "--worktree-root",
            "/mnt/d/repos",
            "separate from the repository",
        ),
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
    let started = Instant::now();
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
    let (repo, unit, command) = guest(&specs[0].argv);
    assert_eq!(repo, "/mnt/c/projects/example");
    assert!(unit.starts_with("mars-wsl-route-") && unit != PLANNED_UNIT);
    assert_eq!(command, ["/usr/local/bin/mars", "status", "--run", "r1"]);
    // One route deadline, fixed before the first probe, bounds every probe
    // and the launch.
    let deadline = specs[0].deadline.expect("route deadline");
    assert!(deadline >= started + Duration::from_secs(30));
    assert!(deadline <= Instant::now() + Duration::from_secs(30));
    assert!(host.untils.borrow().iter().all(|until| *until == deadline));
    assert_eq!(specs[0].authorization, format!("{unit}\n"));
    let stop = &specs[0].stop_argv;
    assert_eq!(stop[stop.len() - 3..], [STOP_SCRIPT, "mars-wsl-stop", unit]);
}

#[test]
fn launches_use_fresh_named_scopes_with_an_explicit_stop() {
    let host = FakeHost::default();
    for arguments in [
        &["doctor", "--repo", ".", "--json"][..],
        &["run", "plan.json"],
        &["status"],
    ] {
        assert_eq!(
            run(&request("/srv/example", arguments), &host).0,
            Ok(LaunchOutcome::Exited(0))
        );
    }
    let specs = host.specs.borrow();
    let mut units = Vec::new();
    for spec in specs.iter() {
        let (_, unit, _) = guest(&spec.argv);
        let suffix = unit.strip_prefix("mars-wsl-route-").expect("unit prefix");
        assert_eq!(suffix.len(), 24);
        assert!(suffix.bytes().all(|byte| byte.is_ascii_hexdigit()));
        let stop = &spec.stop_argv;
        assert_eq!(stop[..3], ["wsl.exe", "--distribution", "ExampleLinux"]);
        assert_eq!(stop[stop.len() - 3..], [STOP_SCRIPT, "mars-wsl-stop", unit]);
        units.push(unit.to_string());
    }
    units.sort();
    units.dedup();
    assert_eq!(units.len(), 3, "every launch owns a fresh scope");
}

#[test]
fn the_route_deadline_and_cancellation_cover_preflight() {
    // A cold boot that outlasts the route timeout during translation ends as
    // a timeout, not a probe error, and launches nothing.
    for at in 0..5 {
        let host = FakeHost {
            interrupt: Some((at, ProbeFailure::TimedOut)),
            ..FakeHost::default()
        };
        let mut routed = request(r"C:\projects\example", &["status"]);
        routed.wsl_mars = None;
        routed.timeout = Some(Duration::from_secs(1));
        assert_eq!(run(&routed, &host).0, Ok(LaunchOutcome::TimedOut), "{at}");
        assert_eq!(host.probes.borrow().len(), at + 1);
        assert!(host.launches.borrow().is_empty());

        let host = FakeHost {
            interrupt: Some((at, ProbeFailure::Cancelled)),
            ..FakeHost::default()
        };
        assert_eq!(run(&routed, &host).0, Ok(LaunchOutcome::Cancelled), "{at}");
        assert!(host.launches.borrow().is_empty());
    }
    // Without a route timeout each probe gets the cold-start allowance, and
    // reaching it is a refusal.
    let host = FakeHost {
        interrupt: Some((1, ProbeFailure::TimedOut)),
        ..FakeHost::default()
    };
    let before = Instant::now();
    let message = refusal(run(&request(r"C:\projects\example", &["status"]), &host).0);
    assert!(message.contains("exceeded 120 seconds"), "{message}");
    assert!(host.untils.borrow()[0] >= before + STARTUP_PROBE_LIMIT);
    assert!(host.launches.borrow().is_empty());
    // Checkout verification is never bounded below the cold-start allowance.
    let host = FakeHost::default();
    let before = Instant::now();
    verify_checkout(&host, "ExampleLinux", r"C:\projects\example").expect("verified");
    assert!(host
        .untils
        .borrow()
        .iter()
        .all(|until| *until >= before + STARTUP_PROBE_LIMIT));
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
        Ok(VerifiedCheckout {
            path: "/mnt/c/projects/example".into(),
            identity: CHECKOUT_ID.into(),
        })
    );
    let probes = host.probes.borrow();
    assert_eq!(probes[0], ["wsl.exe", "--list", "--verbose"]);
    assert_eq!(probes[2][3..5], ["--cd", "/mnt/c/projects/example"]);
    assert_eq!(
        probes.len(),
        3,
        "one guest discovery binds all Git metadata"
    );
    for invalid in [
        "",
        "inode:7:8",
        "inode-v2:1:2:3:4",
        "inode-v2:1:2:3:4:000000000000000000000000000000000000000000000000000000000000000g",
    ] {
        assert!(
            !crate::first_run::current_checkout_identity(invalid),
            "{invalid:?}"
        );
    }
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

#[cfg(unix)]
#[test]
fn guest_git_probe_binds_gitdir_and_common_dir_like_doctor() {
    use std::{fs, os::unix::fs::MetadataExt, process::Command};

    let root = tempfile::tempdir().expect("fixture");
    let checkout = root.path().join("worktree");
    fs::create_dir(&checkout).expect("worktree");
    let checkout = checkout.canonicalize().expect("canonical worktree");
    let gitfile = checkout.join(".git");
    let first = root.path().join("first.git");
    let second = root.path().join("second.git");
    for gitdir in [&first, &second] {
        let repository = git2::Repository::init_bare(gitdir).expect("metadata");
        let mut config = repository.config().expect("config");
        config
            .set_bool("core.bare", false)
            .expect("worktree config");
        config
            .set_str("core.worktree", checkout.to_str().expect("UTF-8"))
            .expect("worktree config");
    }
    let redirect = |gitdir: &std::path::Path| {
        fs::write(&gitfile, format!("gitdir: {}\n", gitdir.display())).expect("write gitfile");
    };
    let verify = || {
        let probe = Command::new("/usr/bin/python3")
            .args(["-I", "-c", GUEST_CHECKOUT])
            .arg(&checkout)
            .current_dir(&checkout)
            .output()
            .expect("run guest checkout probe");
        assert!(
            probe.status.success(),
            "{}",
            String::from_utf8_lossy(&probe.stderr)
        );
        let guest = String::from_utf8(probe.stdout).expect("guest identity");
        let repository =
            crate::first_run::checkout::open_exact(&checkout).expect("doctor checkout");
        let doctor = crate::first_run::checkout::identity(&repository).expect("doctor identity");
        assert_eq!(guest.trim_end(), doctor);
        doctor
    };

    redirect(&first);
    let selected = verify();
    let inode = fs::metadata(&gitfile).expect("gitfile").ino();
    redirect(&second);
    assert_eq!(fs::metadata(&gitfile).expect("gitfile").ino(), inode);
    let redirected = verify();
    assert_ne!(selected, redirected);

    // Retarget only the common directory while the top level, .git entry,
    // and resolved Git directory all keep the same inode.
    fs::write(second.join("commondir"), format!("{}\n", first.display())).expect("redirect common");
    let changed_common = verify();
    assert_ne!(redirected, changed_common);
    assert_eq!(
        redirected.split(':').take(4).collect::<Vec<_>>(),
        changed_common.split(':').take(4).collect::<Vec<_>>()
    );
}

#[test]
fn overflowing_route_timeout_is_refused_without_starting_a_probe() {
    let host = FakeHost::default();
    let mut routed = request("/srv/example", &["doctor"]);
    routed.timeout = Some(Duration::MAX);
    assert!(run(&routed, &host).0.is_err());
    assert!(plan(&routed).is_err());
    assert!(host.probes.borrow().is_empty());
}

#[test]
fn native_probe_boundaries_prioritize_interruptions() {
    let until = Instant::now() + Duration::from_secs(60);
    let never_spawn = || -> std::result::Result<i32, ProbeFailure> {
        panic!("a pre-interrupted probe must not spawn")
    };
    assert_eq!(
        checked_probe_step(until, &|| true, never_spawn),
        Err(ProbeFailure::Cancelled)
    );
    assert_eq!(
        checked_probe_step(Instant::now(), &|| false, never_spawn),
        Err(ProbeFailure::TimedOut)
    );

    let cancelled = std::cell::Cell::new(false);
    assert_eq!(
        checked_probe_step(until, &|| cancelled.get(), || {
            cancelled.set(true);
            Ok(Some(0))
        }),
        Err(ProbeFailure::Cancelled)
    );
    let until = Instant::now() + Duration::from_millis(30);
    assert_eq!(
        checked_probe_step(until, &|| false, || {
            std::thread::sleep(until.saturating_duration_since(Instant::now()));
            Ok(Some(0))
        }),
        Err(ProbeFailure::TimedOut)
    );
}

#[test]
fn cancellation_at_child_exit_still_confirms_the_guest_stop() {
    let mut child = FakeLaunch::new(Some(0), None);
    let mut stops = 0;
    let outcome = supervise(
        &mut child,
        AUTHORIZATION,
        None,
        Duration::from_millis(100),
        &cancel_after(1),
        &mut || {
            stops += 1;
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(LaunchOutcome::Cancelled));
    assert_eq!(stops, 1);
    assert!(child.released_at.is_some());
}

#[test]
fn reserved_route_exits_name_their_remedy() {
    assert!(route_exit_reason(EXIT_ROOT_USER).is_some_and(|text| text.contains("non-root")));
    assert!(route_exit_reason(EXIT_NO_USER_MANAGER)
        .is_some_and(|text| text.contains("systemd user manager")));
    assert!(
        route_exit_reason(EXIT_CLEANUP_UNCONFIRMED).is_some_and(|text| text.contains("list-units"))
    );
    assert_eq!(route_exit_reason(0), None);
    assert_eq!(route_exit_reason(1), None);
}

/// A scripted launch for [`supervise`].
struct FakeLaunch {
    /// Polls until the child exits by itself; None never exits.
    exits_after: Option<usize>,
    /// Polls after release until the guest wrapper ends the launch, and the
    /// status it reports.
    exits_after_release: Option<(usize, i32)>,
    polls: usize,
    released_at: Option<usize>,
    terminated: bool,
    /// Lines written to the lifetime pipe; `None` fails the write.
    authorized: Option<Vec<String>>,
}

impl FakeLaunch {
    fn new(exits_after: Option<usize>, exits_after_release: Option<(usize, i32)>) -> Self {
        Self {
            exits_after,
            exits_after_release,
            polls: 0,
            released_at: None,
            terminated: false,
            authorized: Some(Vec::new()),
        }
    }
}

impl RunningLaunch for FakeLaunch {
    fn authorize(&mut self, line: &str) -> std::result::Result<(), String> {
        match &mut self.authorized {
            Some(lines) => {
                lines.push(line.to_string());
                Ok(())
            }
            None => Err("broken pipe".into()),
        }
    }

    fn try_wait(&mut self) -> std::result::Result<Option<i32>, String> {
        self.polls += 1;
        if self.exits_after.is_some_and(|after| self.polls > after) {
            return Ok(Some(3));
        }
        Ok(match (self.released_at, self.exits_after_release) {
            (Some(at), Some((after, code))) if self.polls > at + after => Some(code),
            _ => None,
        })
    }

    fn release(&mut self) {
        self.released_at = Some(self.polls);
    }

    fn terminate(&mut self) -> std::result::Result<(), String> {
        self.terminated = true;
        Ok(())
    }
}

/// Reports cancellation from the `after`-th check on.
fn cancel_after(after: usize) -> impl Fn() -> bool {
    let checks = std::cell::Cell::new(0);
    move || {
        checks.set(checks.get() + 1);
        checks.get() > after
    }
}

const AUTHORIZATION: &str = "mars-wsl-route-test\n";

#[test]
fn supervision_always_confirms_the_guest_stop_after_release() {
    let grace = Duration::from_millis(200);
    let soon = |millis| Some(Instant::now() + Duration::from_millis(millis));
    let mut stops = 0;
    let mut child = FakeLaunch::new(Some(2), None);
    let outcome = supervise(
        &mut child,
        AUTHORIZATION,
        None,
        grace,
        &|| false,
        &mut || {
            stops += 1;
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(LaunchOutcome::Exited(3)));
    assert_eq!(
        (child.released_at, child.terminated, stops),
        (None, false, 0)
    );
    assert_eq!(child.authorized, Some(vec![AUTHORIZATION.to_string()]));

    // Timeout: the wrapper confirms its own cleanup; the explicit stop still
    // confirms independently, and nothing remains to terminate.
    let mut child = FakeLaunch::new(None, Some((1, 143)));
    let outcome = supervise(
        &mut child,
        AUTHORIZATION,
        soon(50),
        grace,
        &|| false,
        &mut || {
            stops += 1;
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(LaunchOutcome::TimedOut));
    assert!(child.released_at.is_some());
    assert_eq!((child.terminated, stops), (false, 1));

    // Cancellation with an unresponsive wrapper: explicit stop, then terminate.
    let mut child = FakeLaunch::new(None, None);
    let outcome = supervise(
        &mut child,
        AUTHORIZATION,
        None,
        grace,
        &cancel_after(3),
        &mut || {
            stops += 1;
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(LaunchOutcome::Cancelled));
    assert_eq!((child.terminated, stops), (true, 2));
    assert_eq!(child.authorized, Some(vec![AUTHORIZATION.to_string()]));

    // The wrapper reports an unconfirmed cleanup but the explicit stop
    // confirms it: the outcome stands.
    let mut child = FakeLaunch::new(None, Some((1, EXIT_CLEANUP_UNCONFIRMED)));
    let outcome = supervise(
        &mut child,
        AUTHORIZATION,
        None,
        grace,
        &cancel_after(2),
        &mut || Ok(()),
    );
    assert_eq!(outcome, Ok(LaunchOutcome::Cancelled));

    // Neither the wrapper nor the explicit stop confirms: report failure.
    let mut child = FakeLaunch::new(None, Some((1, EXIT_CLEANUP_UNCONFIRMED)));
    let error = supervise(
        &mut child,
        AUTHORIZATION,
        None,
        grace,
        &cancel_after(2),
        &mut || Err("scope still active".into()),
    )
    .expect_err("unconfirmed cleanup is reported");
    assert!(error.contains("after cancellation"), "{error}");
    assert!(error.contains("could not be confirmed stopped"), "{error}");
    assert!(error.contains("scope still active"), "{error}");
    assert!(error.contains("wrapper also"), "{error}");
    assert!(!child.terminated, "the wrapper already exited");

    // A hung wrapper and a failed stop: the Windows side is still terminated.
    let mut child = FakeLaunch::new(None, None);
    let error = supervise(
        &mut child,
        AUTHORIZATION,
        soon(20),
        grace,
        &|| false,
        &mut || Err("user manager unreachable".into()),
    )
    .expect_err("unconfirmed cleanup is reported");
    assert!(error.contains("after timeout"), "{error}");
    assert!(child.terminated);
}

#[test]
fn supervision_withholds_authorization_after_an_early_release() {
    let grace = Duration::from_millis(100);
    // Cancelled, or past the deadline, before the guest was authorized: the
    // guest is never authorized, yet the explicit stop still confirms.
    for (deadline, cancelled, expected) in [
        (None, true, LaunchOutcome::Cancelled),
        (Some(Instant::now()), false, LaunchOutcome::TimedOut),
    ] {
        let mut stops = 0;
        let mut child = FakeLaunch::new(None, Some((0, EXIT_NOT_AUTHORIZED)));
        let outcome = supervise(
            &mut child,
            AUTHORIZATION,
            deadline,
            grace,
            &|| cancelled,
            &mut || {
                stops += 1;
                Ok(())
            },
        );
        assert_eq!(outcome, Ok(expected));
        assert_eq!(child.authorized, Some(Vec::new()), "never authorized");
        assert!(child.released_at.is_some());
        assert_eq!(stops, 1);
    }
    // A failed authorization write is a failure, after a confirmed stop.
    let mut child = FakeLaunch::new(None, None);
    child.authorized = None;
    let error = supervise(
        &mut child,
        AUTHORIZATION,
        None,
        grace,
        &|| false,
        &mut || Ok(()),
    )
    .expect_err("authorization failure is reported");
    assert!(error.contains("failed launch authorization"), "{error}");
    assert!(error.contains("broken pipe"), "{error}");
    assert!(error.contains("confirmed stopped"), "{error}");
    assert!(child.terminated);
}

#[test]
fn only_an_attached_console_window_is_shared() {
    assert_eq!(console_creation_flags(true), 0);
    assert_eq!(console_creation_flags(false), CREATE_NO_WINDOW);
}

#[test]
fn guest_scripts_disable_expansion_and_confirm_the_stop() {
    for script in [ROUTE_SCRIPT, STOP_SCRIPT] {
        assert!(script.contains("--user show -p ActiveState --value -- \"$unit.scope\""));
        assert!(script.contains("--user kill --signal=SIGKILL -- \"$unit.scope\""));
        assert!(
            !script.contains("|| :\n}\n"),
            "the stop result is never discarded"
        );
    }
    assert!(ROUTE_SCRIPT.contains("expand=--expand-environment=no"));
    assert!(ROUTE_SCRIPT.contains("[ \"$version\" -lt 254 ]"));
    // The watcher starts before the workload, which starts only if no release
    // was observed.
    let watcher = ROUTE_SCRIPT.find("watcher=$!").expect("watcher");
    let start = ROUTE_SCRIPT
        .find("\"$systemd_run\" --user --scope")
        .expect("start");
    assert!(watcher < start);
    assert!(ROUTE_SCRIPT[watcher..start].contains("if [ \"$cancelled\" -eq 0 ]; then"));
}

/// Guest wrapper runs against recorded stand-ins for `systemctl` and
/// `systemd-run`, which model scope registration, `$` expansion on systemd
/// 254 and later, the scope's members and active state, and the kernel's
/// recursive `populated` flag under a stand-in cgroup root. Members are the
/// scope leader plus any PID a test workload appends to `scope.pids`.
/// `stuck` makes members unkillable; `failed` reports `ActiveState=failed`
/// regardless of members, as systemd does after a `SIGKILL` timeout.
#[cfg(unix)]
struct GuestStubs {
    dir: tempfile::TempDir,
}

/// Standard input given to the guest wrapper.
#[cfg(unix)]
#[derive(Clone, Copy)]
enum Input<'a> {
    /// The launcher writes the authorization line and keeps the pipe open.
    Authorized,
    /// The pipe is already closed before the wrapper starts.
    Closed,
    /// The launcher writes exactly these bytes, then closes the pipe.
    Then(&'a str),
}

#[cfg(unix)]
const TEST_UNIT: &str = "mars-wsl-route-test";

#[cfg(unix)]
impl GuestStubs {
    fn new(version: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().display().to_string();
        let systemd_run = format!(
            r#"#!/bin/sh
d='{root}'
if [ "$1" = --version ]; then
    printf 'systemd %s (stub)\n' "$(cat "$d/version")"
    exit 0
fi
printf '%s\n' "$@" > "$d/run.args"
expand=yes
while [ $# -gt 0 ]; do
    case $1 in
        --expand-environment=no) expand=no ;;
        --) shift; break ;;
    esac
    shift
done
if [ -e "$d/delay" ]; then sleep "$(cat "$d/delay")"; fi
printf '%s\n' $$ >> "$d/scope.pids"
release=$(cat "$d/version")
case $release in *[!0-9]* | '') release=999 ;; esac
if [ "$release" -ge 254 ] && [ "$expand" = yes ]; then
    for value; do
        shift
        case $value in
            *'$'*) set -- "$@" EXPANDED ;;
            *) set -- "$@" "$value" ;;
        esac
    done
fi
exec "$@"
"#
        );
        let systemctl = format!(
            r#"#!/bin/sh
d='{root}'
cg=/user.slice/{TEST_UNIT}.scope
printf '%s\n' "$*" >> "$d/systemctl.log"
alive() {{
    [ -e "$d/stuck" ] && return 0
    [ -f "$d/scope.pids" ] || return 1
    for pid in $(cat "$d/scope.pids"); do
        state=$(ps -o stat= -p "$pid" 2>/dev/null) || continue
        case $state in Z* | '') ;; *) return 0 ;; esac
    done
    return 1
}}
signal() {{
    [ -e "$d/stuck" ] && return 0
    [ -f "$d/scope.pids" ] || return 0
    for pid in $(cat "$d/scope.pids"); do kill "-$1" "$pid" 2>/dev/null || :; done
}}
case "$2 $4" in
    'show-environment '*) exit 0 ;;
    'show ControlGroup')
        if [ -f "$d/scope.pids" ]; then
            mkdir -p "$d/cgroup$cg"
            if alive; then echo 'populated 1'; else echo 'populated 0'; fi > "$d/cgroup$cg/cgroup.events"
            echo "$cg"
        fi ;;
    'show ActiveState')
        if [ -e "$d/failed" ]; then echo failed; elif alive; then echo active; else echo inactive; fi ;;
    'stop '*) signal TERM ;;
    'kill '*) signal KILL ;;
esac
exit 0
"#
        );
        for (name, body) in [("systemd-run", systemd_run), ("systemctl", systemctl)] {
            let path = dir.path().join(name);
            std::fs::write(&path, body).expect("write stub");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod stub");
        }
        std::fs::write(dir.path().join("version"), version).expect("version");
        std::fs::create_dir(dir.path().join("cgroup")).expect("cgroup root");
        std::fs::write(dir.path().join("cgroup").join("cgroup.controllers"), "")
            .expect("cgroup controllers");
        Self { dir }
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap_or_default()
    }

    fn script(&self, script: &str) -> String {
        let root = self.dir.path().display();
        let mut stubbed = script.to_string();
        for (original, replacement) in [
            (
                "systemctl=/usr/bin/systemctl\n",
                format!("systemctl='{root}/systemctl'\n"),
            ),
            (
                "systemd_run=/usr/bin/systemd-run\n",
                format!("systemd_run='{root}/systemd-run'\n"),
            ),
            (
                "cgroup_root=/sys/fs/cgroup\n",
                format!("cgroup_root='{root}/cgroup'\n"),
            ),
        ] {
            stubbed = stubbed.replacen(original, &replacement, 1);
        }
        assert!(
            !stubbed.contains("=/usr/bin/systemctl") && !stubbed.contains("=/sys/fs/cgroup"),
            "stubbed systemctl and cgroup root"
        );
        stubbed
    }

    /// Starts the wrapper with the given standard input.
    fn route(&self, input: Input<'_>, command: &[&str]) -> std::process::Child {
        use std::io::Write;
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(self.script(ROUTE_SCRIPT))
            .args(["mars-wsl-route", "/", TEST_UNIT])
            .args(command)
            .stdin(match input {
                Input::Closed => std::process::Stdio::null(),
                _ => std::process::Stdio::piped(),
            })
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sh");
        match input {
            Input::Authorized => {
                let stdin = child.stdin.as_mut().expect("stdin");
                stdin
                    .write_all(format!("{TEST_UNIT}\n").as_bytes())
                    .expect("authorize");
                stdin.flush().expect("flush");
            }
            Input::Then(bytes) => {
                let mut stdin = child.stdin.take().expect("stdin");
                stdin.write_all(bytes.as_bytes()).expect("write");
            }
            Input::Closed => {}
        }
        child
    }
}

#[cfg(unix)]
fn stderr_of(child: &mut std::process::Child) -> String {
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("stderr"), &mut stderr)
        .expect("read stderr");
    stderr
}

#[cfg(unix)]
fn process_alive(pid: &str) -> bool {
    std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .map(|output| {
            let state = String::from_utf8_lossy(&output.stdout);
            let state = state.trim();
            output.status.success() && !state.is_empty() && !state.starts_with('Z')
        })
        .unwrap_or(false)
}

#[cfg(unix)]
fn ordinary_user() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() != 0 }
}

#[cfg(unix)]
fn wait_bounded(child: &mut std::process::Child) -> Option<std::process::ExitStatus> {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) {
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
fn guest_wrapper_preserves_literal_dollars_through_the_scope() {
    if !ordinary_user() {
        return;
    }
    for (version, flag) in [("255", true), ("253", false), ("unknown", true)] {
        let stubs = GuestStubs::new(version);
        let tools = stubs.path("bin$HOME ${PATH}");
        std::fs::create_dir(&tools).expect("mkdir");
        let output = stubs.path("argv.out");
        let record = tools.join("record");
        std::fs::write(
            &record,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n",
                output.display()
            ),
        )
        .expect("write record");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
        let executable = record.to_str().expect("UTF-8");
        let mut child = stubs.route(
            Input::Authorized,
            &[executable, "$HOME", "${PATH}", "a$(id)b", "$"],
        );
        let status = wait_bounded(&mut child).expect("exits");
        assert_eq!(status.code(), Some(0), "{version}");
        assert_eq!(
            stubs.read("argv.out"),
            "$HOME\n${PATH}\na$(id)b\n$\n",
            "{version}"
        );
        let arguments = stubs.read("run.args");
        assert_eq!(
            arguments
                .lines()
                .any(|line| line == "--expand-environment=no"),
            flag,
            "{version}: {arguments}"
        );
        assert!(arguments
            .lines()
            .any(|line| line == "--unit=mars-wsl-route-test"));
    }
}

#[cfg(unix)]
#[test]
fn guest_wrapper_preserves_exit_status_and_confirms_the_stop_on_release() {
    if !ordinary_user() {
        return;
    }
    let stubs = GuestStubs::new("255");
    let mut finished = stubs.route(Input::Authorized, &["/bin/sh", "-c", "exit 7"]);
    assert_eq!(wait_bounded(&mut finished).expect("exits").code(), Some(7));
    assert!(
        !stubs.read("systemctl.log").contains(" stop "),
        "no stop after a natural exit"
    );

    let stubs = GuestStubs::new("255");
    let mut held = stubs.route(Input::Authorized, &["sleep", "60"]);
    std::thread::sleep(Duration::from_millis(500));
    assert!(held.try_wait().expect("wait").is_none(), "pipe still held");
    // Closing the pipe models launcher exit, timeout or cancellation.
    drop(held.stdin.take());
    let status = wait_bounded(&mut held).expect("the wrapper stopped the workload");
    assert_eq!(status.code(), Some(143));
    let log = stubs.read("systemctl.log");
    assert!(
        log.contains("--user stop --no-block -- mars-wsl-route-test.scope"),
        "{log}"
    );
    assert!(log.contains("--user show -p ControlGroup --value -- mars-wsl-route-test.scope"));
}

#[cfg(unix)]
#[test]
fn guest_wrapper_never_starts_without_a_positive_authorization() {
    if !ordinary_user() {
        return;
    }
    let wrong = format!("{TEST_UNIT}-other\n");
    let partial = TEST_UNIT.to_string();
    for input in [
        Input::Closed,
        Input::Then(""),
        Input::Then(&wrong),
        Input::Then(&partial),
    ] {
        let stubs = GuestStubs::new("255");
        let marker = stubs.path("started");
        let touch = format!("touch '{}'", marker.display());
        let mut released = stubs.route(input, &["/bin/sh", "-c", &touch]);
        let status = wait_bounded(&mut released).expect("exits");
        assert_eq!(status.code(), Some(EXIT_NOT_AUTHORIZED));
        assert!(stderr_of(&mut released).contains("nothing was started"));
        assert!(!stubs.path("run.args").exists(), "systemd-run never ran");
        assert!(!marker.exists(), "an unauthorized launch never starts");
    }
}

#[cfg(unix)]
#[test]
fn guest_wrapper_never_starts_a_launch_released_before_its_scope_exists() {
    if !ordinary_user() {
        return;
    }
    let stubs = GuestStubs::new("255");
    // Release after systemd-run begins a delayed scope registration.
    std::fs::write(stubs.path("delay"), "1").expect("delay");
    let marker = stubs.path("started");
    let touch = format!("touch '{}'", marker.display());
    let mut released = stubs.route(Input::Authorized, &["/bin/sh", "-c", &touch]);
    let until = Instant::now() + Duration::from_secs(5);
    while !stubs.path("run.args").exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(stubs.path("run.args").exists(), "registration started");
    drop(released.stdin.take());
    let status = wait_bounded(&mut released).expect("exits");
    assert_eq!(status.code(), Some(143));
    std::thread::sleep(Duration::from_millis(1500));
    assert!(!marker.exists(), "a released launch never starts late");
}

#[cfg(unix)]
#[test]
fn guest_wrapper_rejects_buffered_authorization_on_a_preclosed_pipe() {
    if !ordinary_user() {
        return;
    }
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut launches = 0;
    let mut statuses = Vec::new();
    for _ in 0..30 {
        let stubs = GuestStubs::new("255");
        let (reader, mut writer) = std::io::pipe().expect("lifetime pipe");
        writeln!(writer, "{TEST_UNIT}").expect("authorize");
        drop(writer);
        let mut wrapper = Command::new("/bin/sh")
            .arg("-c")
            .arg(stubs.script(ROUTE_SCRIPT))
            .args(["mars-wsl-route", "/", TEST_UNIT, "/usr/bin/touch"])
            .arg(stubs.path("started"))
            .stdin(Stdio::from(reader))
            .stderr(Stdio::null())
            .spawn()
            .expect("wrapper");
        statuses.push(wait_bounded(&mut wrapper).expect("exits").code());
        launches += usize::from(stubs.path("started").exists());
    }
    assert_eq!(launches, 0, "the immediately runnable command started");
    assert_eq!(statuses, vec![Some(EXIT_NOT_AUTHORIZED); 30]);
}

#[cfg(unix)]
#[test]
fn an_inaccessible_populated_cgroup_is_not_confirmed_stopped() {
    if !ordinary_user() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let stubs = GuestStubs::new("255");
    let ancestor = stubs.path("cgroup/user.slice");
    let scope = ancestor.join(format!("{TEST_UNIT}.scope"));
    std::fs::create_dir_all(&scope).expect("scope");
    std::fs::write(scope.join("cgroup.events"), "populated 1\n").expect("cgroup.events");
    std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o600))
        .expect("hide scope");
    let mut script = stubs.script(STOP_SCRIPT);
    let start = script
        .rfind("if stop_scope; then")
        .expect("stop invocation");
    script.truncate(start);
    script.push_str(
        r#"systemctl() { printf '%s\n' "/user.slice/$unit.scope"; }
systemctl=systemctl
scope_stopped
"#,
    );
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .args(["mars-wsl-stop", TEST_UNIT])
        .status();
    std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o700))
        .expect("restore scope access");
    assert!(!status.expect("scope check").success());
}

#[cfg(unix)]
#[test]
fn guest_wrapper_stops_descendants_that_outlive_the_scope_leader() {
    if !ordinary_user() {
        return;
    }
    let stubs = GuestStubs::new("255");
    let pids = stubs.path("scope.pids");
    let orphan = format!(
        "sleep 60 >/dev/null 2>&1 & printf '%s\\n' \"$!\" >> '{}'; exit 5",
        pids.display()
    );
    let mut leader = stubs.route(Input::Authorized, &["/bin/sh", "-c", &orphan]);
    let status = wait_bounded(&mut leader).expect("exits");
    assert_eq!(status.code(), Some(5), "the leader's status is preserved");
    assert!(stderr_of(&mut leader).contains("stopped processes left"));
    let log = stubs.read("systemctl.log");
    assert!(
        log.contains(&format!("--user stop --no-block -- {TEST_UNIT}.scope")),
        "{log}"
    );
    let members = stubs.read("scope.pids");
    let survivor = members.lines().last().expect("descendant pid");
    let started = Instant::now();
    while process_alive(survivor) && started.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!process_alive(survivor), "no scope member survives");

    // A surviving descendant that cannot be stopped is reported.
    let stubs = GuestStubs::new("255");
    let stuck = stubs.path("stuck");
    let exit = format!("touch '{}'; exit 0", stuck.display());
    let mut leader = stubs.route(Input::Authorized, &["/bin/sh", "-c", &exit]);
    let status = wait_bounded(&mut leader).expect("exits after bounded retries");
    assert_eq!(status.code(), Some(EXIT_CLEANUP_UNCONFIRMED));
    assert!(stderr_of(&mut leader).contains("cannot confirm"));
}

#[cfg(unix)]
#[test]
fn a_failed_scope_that_still_holds_processes_is_not_stopped() {
    if !ordinary_user() {
        return;
    }
    // systemd reports `failed` after a SIGKILL timeout although processes
    // remain; only an empty cgroup confirms the stop.
    let stubs = GuestStubs::new("255");
    let mut held = stubs.route(Input::Authorized, &["sleep", "60"]);
    std::thread::sleep(Duration::from_millis(300));
    std::fs::write(stubs.path("failed"), "").expect("failed");
    std::fs::write(stubs.path("stuck"), "").expect("stuck");
    drop(held.stdin.take());
    let status = wait_bounded(&mut held).expect("exits after bounded retries");
    assert_eq!(status.code(), Some(EXIT_CLEANUP_UNCONFIRMED));
    let stop = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(stubs.script(STOP_SCRIPT))
        .args(["mars-wsl-stop", TEST_UNIT])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("run stop");
    assert_eq!(stop.code(), Some(1), "the explicit stop also refuses");
    std::fs::remove_file(stubs.path("stuck")).expect("unstick");
    std::fs::remove_file(stubs.path("failed")).expect("unfail");
    let stopped = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(stubs.script(STOP_SCRIPT))
        .args(["mars-wsl-stop", TEST_UNIT])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("run stop");
    assert!(stopped.success(), "an empty cgroup confirms the stop");
    // Both scripts judge a stop by the cgroup, not by ActiveState alone.
    for script in [ROUTE_SCRIPT, STOP_SCRIPT] {
        assert!(script.contains("--user show -p ControlGroup --value"));
        assert!(script.contains("cgroup.events"));
    }
}

#[cfg(unix)]
#[test]
fn guest_cleanup_failure_is_reported_not_ignored() {
    if !ordinary_user() {
        return;
    }
    let stubs = GuestStubs::new("255");
    std::fs::write(stubs.path("stuck"), "").expect("stuck");
    let mut held = stubs.route(Input::Authorized, &["sleep", "60"]);
    std::thread::sleep(Duration::from_millis(300));
    drop(held.stdin.take());
    let status = wait_bounded(&mut held).expect("exits after bounded retries");
    assert_eq!(status.code(), Some(EXIT_CLEANUP_UNCONFIRMED));
    let stderr = stderr_of(&mut held);
    assert!(stderr.contains("cannot confirm"), "{stderr}");
    assert!(stubs
        .read("systemctl.log")
        .contains("kill --signal=SIGKILL"));

    let stop = |stubs: &GuestStubs| {
        std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(stubs.script(STOP_SCRIPT))
            .args(["mars-wsl-stop", TEST_UNIT])
            .stderr(std::process::Stdio::null())
            .status()
            .expect("run stop")
    };
    assert_eq!(stop(&stubs).code(), Some(1), "a stuck scope fails the stop");
    std::fs::remove_file(stubs.path("stuck")).expect("unstick");
    assert!(
        stop(&stubs).success(),
        "an absent scope is confirmed stopped"
    );
}

#[cfg(unix)]
#[test]
fn guest_wrapper_requires_an_ordinary_user_and_a_user_manager() {
    if std::path::Path::new("/usr/bin/systemctl").exists() {
        return;
    }
    let mut scoped = std::process::Command::new("/bin/sh")
        .args(["-c", ROUTE_SCRIPT, "mars-wsl-route", "/", "unit", "true"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sh");
    let status = wait_bounded(&mut scoped).expect("exits");
    let expected = if ordinary_user() {
        EXIT_NO_USER_MANAGER
    } else {
        EXIT_ROOT_USER
    };
    assert_eq!(status.code(), Some(expected));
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
    let valid_tree = "0123456789abcdef".repeat(4);
    assert_eq!(
        version_identity(&format!("{}\ncli_tree_sha256={valid_tree}", native())),
        version_identity(&native())
    );
    assert_eq!(
        version_identity(&format!("{}\ncli_tree_sha256=unknown", native())),
        version_identity(&native())
    );
    for bad_tree in [
        format!("{}\ncli_tree_sha256=invalid", native()),
        format!(
            "{}\ncli_tree_sha256={}",
            native(),
            valid_tree.to_ascii_uppercase()
        ),
        format!("{}\ncli_tree_sha256={valid_tree}\nextra", native()),
    ] {
        assert!(version_identity(&bad_tree).is_err(), "{bad_tree:?}");
    }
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
    let python = include_str!("../../../../scripts/wsl/mars-wsl-run.py").replace("\r\n", "\n");
    let guest_lookup = GUEST_MARS_LOOKUP.replace("\r\n", "\n");
    assert!(python.contains(&format!("GUEST_MARS_LOOKUP = r'''\n{guest_lookup}'''")));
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

/// A supervised Windows-drive run whose managed worktrees live on a guarded
/// Windows drive while state stays on Linux.
fn guarded_run(worktree_root: &str) -> RouteRequest {
    let mut routed = request(
        r"I:\repos\example",
        &[
            "supervise",
            "run",
            "plan.json",
            "--machine-global-config",
            "/var/lib/mars/global.json",
            "--machine-global-runtime-root-id",
            "main",
            "--worktree-root",
            worktree_root,
        ],
    );
    routed.state_dir = Some("/var/lib/mars/state".into());
    routed
}

fn guarded_host() -> FakeHost {
    FakeHost {
        translated: "/mnt/i/repos/example\n".into(),
        ..FakeHost::default()
    }
}

#[test]
fn guarded_windows_drive_worktree_root_is_planned_and_probed_before_launch() {
    let routed = guarded_run(GUARDED_ROOT);
    let planned = plan(&routed).expect("guarded Windows-drive worktree root plan");
    assert!(planned
        .warnings
        .iter()
        .any(|warning| warning.code == "drvfs_worktree_root"));
    assert_eq!(planned.state_dir.as_deref(), Some("/var/lib/mars/state"));

    let host = guarded_host();
    let (result, warnings) = run(&routed, &host);
    assert_eq!(result.expect("launch"), LaunchOutcome::Exited(0));
    assert!(warnings
        .iter()
        .any(|warning| warning.code == "drvfs_worktree_root"));
    let probes = host.probes.borrow();
    let probe = probes
        .iter()
        .find(|argv| argv.iter().any(|value| value == GUEST_WORKTREE_ROOT))
        .expect("worktree root probe");
    assert_eq!(probe.last().map(String::as_str), Some(GUARDED_ROOT));
    assert_eq!(probe[3..5], ["--cd", "/"]);
    let launches = host.launches.borrow();
    let (repo, _, command) = guest(&launches[0]);
    assert_eq!(repo, "/mnt/i/repos/example");
    // The Linux state root is forwarded; the worktree root stays literal.
    assert_eq!(command[1..3], ["--state-dir", "/var/lib/mars/state"]);
    assert!(command.ends_with(&["--worktree-root".to_string(), GUARDED_ROOT.to_string()]));

    // Explicit Linux ext4 worktree roots keep working without a probe.
    let host = guarded_host();
    let (result, warnings) = run(&guarded_run("/var/lib/mars/worktrees"), &host);
    assert_eq!(result.expect("launch"), LaunchOutcome::Exited(0));
    assert!(!warnings
        .iter()
        .any(|warning| warning.code == "drvfs_worktree_root"));
    assert!(!host
        .probes
        .borrow()
        .iter()
        .any(|argv| argv.iter().any(|value| value == GUEST_WORKTREE_ROOT)));
}

#[test]
fn windows_drive_worktree_root_requires_linux_state_and_separation() {
    // Repository state and the runtime root never move to a Windows drive.
    let mut on_drvfs = guarded_run(GUARDED_ROOT);
    on_drvfs.state_dir = Some("/mnt/i/mars-state".into());
    assert!(refusal(plan(&on_drvfs)).contains("outside Windows drive mounts"));
    let mut missing_state = guarded_run(GUARDED_ROOT);
    missing_state.state_dir = None;
    assert!(refusal(plan(&missing_state)).contains("--state-dir"));
    // A Linux repository may not bypass the guard by omitting --state-dir.
    let linux_repo = request(
        "/srv/example",
        &["run", "plan.json", "--worktree-root", GUARDED_ROOT],
    );
    assert!(refusal(plan(&linux_repo)).contains("requires --state-dir on a Linux filesystem"));
    let mut no_binding = request(
        "/srv/example",
        &["run", "plan.json", "--worktree-root", GUARDED_ROOT],
    );
    no_binding.state_dir = Some("/var/lib/mars/state".into());
    assert!(refusal(plan(&no_binding)).contains("machine-global config"));
    // A plan needs no runtime binding.
    let mut planned = request(
        "/srv/example",
        &["plan", "plan.json", "--worktree-root", GUARDED_ROOT],
    );
    planned.state_dir = Some("/var/lib/mars/state".into());
    assert!(plan(&planned).is_ok());
    for (root, expected) in [
        (
            "/mnt/i/repos/example/.worktrees",
            "separate from the repository",
        ),
        ("/mnt/i/repos", "separate from the repository"),
        ("/mnt/i", "below the drive root"),
        ("/mnt/i/", "noncanonical"),
        ("/mnt/I/mars-worktrees", "lowercase"),
        ("/mnt/i//mars-worktrees", "noncanonical"),
        ("/mnt/i/a/../mars-worktrees", "noncanonical"),
        ("/mnt/i/mars-worktrees.", "noncanonical"),
        ("/mnt/i/con/mars-worktrees", "Windows-reserved"),
        ("/mnt/i/mars:worktrees", "Windows-reserved"),
        (r"I:\mars-worktrees", "never a Windows path"),
    ] {
        let message = refusal(plan(&guarded_run(root)));
        assert!(message.contains(expected), "{root}: {message}");
    }
    // Operands after `--` stay literal and are not admitted as authority.
    let literal = request(
        "/srv/example",
        &["plan", "plan.json", "--", "--worktree-root", "/mnt/i"],
    );
    assert!(plan(&literal).is_ok());
}

#[test]
fn guest_worktree_observation_fails_closed_before_launch() {
    type Edit = fn(&mut serde_json::Value);
    let cases: [(Edit, &str); 13] = [
        (
            |value| {
                value["mount"]["superblock_options"] =
                    "rw,aname=drvfs;path=I:;uid=1000;gid=1000;umask=077".into()
            },
            "metadata option",
        ),
        (
            |value| {
                value["mount"]["superblock_options"] =
                    "rw,aname=drvfs;path=I:;metadata;uid=1000;gid=1000;umask=022".into()
            },
            "group or other",
        ),
        (
            |value| {
                value["mount"]["superblock_options"] =
                    "rw,aname=drvfs;path=I:;metadata;umask=077;fmask=000".into()
            },
            "group or other",
        ),
        (|value| value["mode"] = 0o770.into(), "mode 0700"),
        (|value| value["mode"] = 0o755.into(), "mode 0700"),
        (
            |value| value["owner_matches"] = false.into(),
            "owned by the WSL user",
        ),
        (
            |value| {
                value["symlink_free"] = false.into();
                value["directory"] = false.into();
                value["mode"] = serde_json::Value::Null;
            },
            "without symlinks",
        ),
        (
            |value| {
                value["mount"]["filesystem"] = "ext4".into();
                value["mount"]["superblock_options"] = "rw".into();
            },
            "not on a Windows-drive DrvFs mount",
        ),
        (
            |value| value["mount"]["root"] = "/sub".into(),
            "bind-mount alias",
        ),
        (
            |value| value["mount"] = serde_json::Value::Null,
            "no mount holds it",
        ),
        (
            |value| value["error"] = "[Errno 2] No such file or directory".into(),
            "could not inspect",
        ),
        (
            |value| value["path"] = "/mnt/i/other".into(),
            "different path",
        ),
        (
            |value| value["unexpected"] = true.into(),
            "invalid guest observation",
        ),
    ];
    for (edit, expected) in cases {
        let host = FakeHost {
            worktree_root: Ok(worktree_observation(GUARDED_ROOT, edit)),
            ..guarded_host()
        };
        let message = refusal(run(&guarded_run(GUARDED_ROOT), &host).0);
        assert!(message.contains(expected), "{expected}: {message}");
        assert!(host.launches.borrow().is_empty(), "{expected}: launched");
    }
    let host = FakeHost {
        worktree_root: Err("python3 missing".into()),
        ..guarded_host()
    };
    let message = refusal(run(&guarded_run(GUARDED_ROOT), &host).0);
    assert!(message.contains("cannot inspect the Windows-drive --worktree-root"));
    assert!(host.launches.borrow().is_empty());
}

/// Runs the guest probe on this host with a virtual mountinfo.
#[cfg(unix)]
const PYTHON_PROBE_FIXTURE: &str = r#"
import builtins, io, sys
source, target, fixture = sys.argv[1], sys.argv[2], sys.argv[3].encode()
real_open = builtins.open
def fake_open(path, mode='r', *args, **kwargs):
    if path == '/proc/self/mountinfo':
        assert mode == 'rb', mode
        return io.BytesIO(fixture)
    return real_open(path, mode, *args, **kwargs)
builtins.open = fake_open
sys.argv = ['guest_worktree_root', target]
exec(compile(source, 'guest_worktree_root', 'exec'), {'__name__': '__main__'})
"#;

/// The guest probe only reads: its JSON matches the evaluator's closed
/// schema, the innermost stacked mount wins, and a symlinked component is
/// never reported as a directory.
#[cfg(unix)]
#[test]
fn guest_worktree_probe_reports_the_evaluated_schema_without_following_links() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().expect("tempdir");
    let base = root.path().canonicalize().expect("canonical tempdir");
    let real = base.join("real");
    std::fs::create_dir(&real).expect("real directory");
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let link = base.join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");
    let base_text = base.to_str().expect("UTF-8 path").replace(' ', "\\040");
    let mountinfo = format!(
        "1 0 8:1 / / rw - ext4 disk rw\n2 1 0:2 / {base_text} rw - ext4 old rw\n3 1 0:3 / {base_text} rw,noatime - 9p I: rw,aname=drvfs;metadata;umask=077\n"
    );
    let observe = |path: &std::path::Path| -> GuestWorktreeRoot {
        let output = std::process::Command::new("python3")
            .args(["-I", "-B", "-c", PYTHON_PROBE_FIXTURE, GUEST_WORKTREE_ROOT])
            .arg(path)
            .arg(&mountinfo)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("Python 3 is required for offline guest probe fixtures");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("closed probe schema")
    };
    let direct = observe(&real);
    assert_eq!(direct.error, None);
    assert!(direct.symlink_free && direct.directory && direct.owner_matches);
    assert_eq!(direct.mode, Some(0o700));
    let mount = direct.mount.expect("mount");
    assert_eq!(mount.mount_point, base.to_str().expect("UTF-8 path"));
    assert_eq!(mount.filesystem, "9p");
    assert_eq!(mount.root, "/");
    assert_eq!(mount.mount_options, "rw,noatime");
    assert_eq!(
        mount.superblock_options,
        "rw,aname=drvfs;metadata;umask=077"
    );
    let linked = observe(&link);
    assert!(!linked.symlink_free && !linked.directory);
    assert_eq!(linked.mode, None);
    let below_link = observe(&link.join("child"));
    assert!(!below_link.symlink_free && !below_link.directory);
    let missing = observe(&base.join("missing"));
    assert!(missing.error.is_some());
    // Outside a /mnt/<drive> mount the evaluator refuses even guarded options.
    let path = real.to_str().expect("UTF-8 path");
    let output = std::process::Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            PYTHON_PROBE_FIXTURE,
            GUEST_WORKTREE_ROOT,
            path,
        ])
        .arg(&mountinfo)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run guest probe");
    let message = refusal(guarded_worktree_root(
        strip_line_ending(&String::from_utf8_lossy(&output.stdout)),
        path,
    ));
    assert!(
        message.contains("not on a Windows-drive DrvFs mount"),
        "{message}"
    );
}

/// A failed probe's detail prefers stderr (where wsl.exe writes its error
/// codes), falls back to stdout, decodes UTF-8 and legacy UTF-16LE, strips
/// control characters, and stays bounded.
#[test]
fn probe_failure_detail_prefers_decoded_stderr_and_falls_back_to_stdout() {
    let detail = distributions::format_probe_failure_detail;
    // wsl.exe writes failure diagnostics to stderr, with CRLF endings.
    let stderr = b"Windows Subsystem for Linux has no installed distributions.\r\nError code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND\r\n";
    let text = detail(1, b"", stderr);
    assert!(
        text.starts_with("WSL probe exited with status 1: "),
        "{text}"
    );
    assert!(
        text.contains("Windows Subsystem for Linux has no installed distributions."),
        "{text}"
    );
    assert!(
        text.contains("Error code: Wsl/WSL_E_DEFAULT_DISTRO_NOT_FOUND"),
        "{text}"
    );
    assert!(
        !text.chars().any(char::is_control),
        "control characters are stripped: {text:?}"
    );
    // stderr is preferred but a non-empty stdout is kept alongside it.
    assert_eq!(
        detail(2, b"partial stdout", b"diagnostic"),
        "WSL probe exited with status 2: diagnostic partial stdout"
    );
    // stdout alone still produces a detail.
    assert_eq!(
        detail(3, b"only stdout\n", b""),
        "WSL probe exited with status 3: only stdout"
    );
    // Legacy UTF-16LE streams decode with or without a BOM.
    let message = "Error code: Wsl/WSL_E_WSL_OPTIONAL_COMPONENT_REQUIRED";
    for bom in [true, false] {
        let mut bytes = Vec::new();
        if bom {
            bytes.extend([0xff, 0xfe]);
        }
        bytes.extend(message.encode_utf16().flat_map(u16::to_le_bytes));
        let text = detail(4, b"", &bytes);
        assert!(text.contains(message), "bom={bom}: {text}");
    }
    let stdout: Vec<u8> = "out".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(
        detail(5, &stdout, b""),
        "WSL probe exited with status 5: out"
    );
    // Empty or undecodable streams fall back to the bare status.
    assert_eq!(detail(6, b"", b""), "WSL probe exited with status 6");
    assert_eq!(
        detail(7, &[0xff], &[0xff, 0xfe, 0]),
        "WSL probe exited with status 7"
    );
    // A whitespace-only stream counts as empty.
    assert_eq!(detail(8, b" \r\n\t", b""), "WSL probe exited with status 8");
}

#[test]
fn probe_failure_detail_is_bounded_at_256_chars() {
    let long = "x".repeat(1000);
    let prefix = "WSL probe exited with status 1: ";
    let text = distributions::format_probe_failure_detail(1, b"", long.as_bytes());
    let detail = text.strip_prefix(prefix).expect("prefix");
    assert_eq!(detail.chars().count(), 256, "{text}");
    // Both streams combined are bounded together, not per stream.
    let text = distributions::format_probe_failure_detail(1, long.as_bytes(), long.as_bytes());
    let detail = text.strip_prefix(prefix).expect("prefix");
    assert_eq!(detail.chars().count(), 256, "{text}");
    // A multibyte-char stream is cut on a char boundary.
    let wide = "あ".repeat(500);
    let text = distributions::format_probe_failure_detail(1, b"", wide.as_bytes());
    let detail = text.strip_prefix(prefix).expect("prefix");
    assert_eq!(detail.chars().count(), 256, "{text}");
}
