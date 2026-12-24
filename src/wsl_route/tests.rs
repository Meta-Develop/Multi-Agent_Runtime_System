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

struct FakeHost {
    translated: String,
    lookup: std::result::Result<String, String>,
    guest_version: String,
    help: String,
    exit: i32,
    probes: RefCell<Vec<Vec<String>>>,
    launches: RefCell<Vec<Vec<String>>>,
    outputs: RefCell<Vec<LaunchOutput>>,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            translated: "/mnt/c/projects/example\n".into(),
            lookup: Ok("/usr/local/bin/mars\n".into()),
            guest_version: native() + "\n",
            help: help(FLAT_COMMANDS),
            exit: 0,
            probes: RefCell::default(),
            launches: RefCell::default(),
            outputs: RefCell::default(),
        }
    }
}

impl WslHost for FakeHost {
    fn probe(&self, argv: &[String]) -> std::result::Result<String, String> {
        self.probes.borrow_mut().push(argv.to_vec());
        assert_eq!(argv[0], "wsl.exe");
        assert_eq!(argv[1..3], ["--distribution", "ExampleLinux"]);
        let tail: Vec<&str> = argv.iter().map(String::as_str).collect();
        match tail.as_slice() {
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

    fn launch(&self, argv: &[String], output: LaunchOutput) -> std::result::Result<i32, String> {
        self.outputs.borrow_mut().push(output);
        self.launches.borrow_mut().push(argv.to_vec());
        Ok(self.exit)
    }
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

fn run(request: &RouteRequest, host: &FakeHost) -> (Result<i32>, Vec<RouteWarning>) {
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
    assert_eq!(
        plan.argv,
        [
            "wsl.exe",
            "--distribution",
            "ExampleLinux",
            "--cd",
            "/mnt/c/projects/example",
            "--exec",
            GUEST,
            "doctor",
            "--repo",
            ".",
            "--json"
        ]
    );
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
    assert_eq!(plan.argv[6..8], ["/bin/sh", "-c"]);
    assert_eq!(plan.argv[8], SCOPE_SCRIPT);
    assert!(SCOPE_SCRIPT.contains("systemd-run --user --scope --quiet -p Delegate=yes"));
    assert_eq!(
        plan.argv[9..14],
        [
            "mars-wsl-run",
            "/srv/projects/example",
            GUEST,
            "--state-dir",
            "/var/lib/mars/state"
        ]
    );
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
        assert_eq!(plan.argv[6], GUEST, "{arguments:?}");
    }
    let live = plan(&request("/srv/example", &["run", "-x", "--dry-run"])).expect("plan");
    assert_eq!(live.argv[6], "/bin/sh");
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
        exit: 7,
        ..FakeHost::default()
    };
    let mut routed = request(r"C:\projects\example", &["status", "--run", "r1"]);
    routed.wsl_mars = None;
    let (result, warnings) = run(&routed, &host);
    assert_eq!(result, Ok(7));
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].repo.as_deref(), Some("/mnt/c/projects/example"));
    let probes = host.probes.borrow();
    assert_eq!(probes.len(), 4);
    assert_eq!(
        probes[0].last().map(String::as_str),
        Some(r"C:\projects\example")
    );
    assert_eq!(
        probes[1].last().map(String::as_str),
        Some("/mnt/c/projects/example")
    );
    assert_eq!(probes[2][4], "/usr/local/bin/mars");
    assert_eq!(probes[3].last().map(String::as_str), Some("--help"));
    let launches = host.launches.borrow();
    assert_eq!(
        launches[0],
        [
            "wsl.exe",
            "--distribution",
            "ExampleLinux",
            "--cd",
            "/mnt/c/projects/example",
            "--exec",
            "/usr/local/bin/mars",
            "status",
            "--run",
            "r1"
        ]
    );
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
    assert_eq!(result, Ok(0));
    assert!(warnings.is_empty());
    assert_eq!(host.probes.borrow().len(), 1, "version probe only");
    assert_eq!(*host.outputs.borrow(), [LaunchOutput::Inherit]);
    let mut diverted = request("/srv/example", &["doctor", "--json"]);
    diverted.output = LaunchOutput::Stderr;
    assert_eq!(run(&diverted, &host).0, Ok(0));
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
        assert_eq!(result, Ok(0));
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

/// The Python launcher remains supported; both routes must stay in lockstep.
#[test]
fn python_launcher_shares_lookup_script_scope_script_and_command_sets() {
    let python = include_str!("../../scripts/wsl/mars-wsl-run.py");
    assert!(python.contains(&format!("GUEST_MARS_LOOKUP = r'''\n{GUEST_MARS_LOOKUP}'''")));
    let scope = python
        .split_once("SCOPE_SCRIPT = '''")
        .and_then(|(_, rest)| rest.split_once("'''"))
        .map(|(script, _)| script.replace("\\\\", "\\"))
        .expect("python scope script");
    assert_eq!(scope, SCOPE_SCRIPT);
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
