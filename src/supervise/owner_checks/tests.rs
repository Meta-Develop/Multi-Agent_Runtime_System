use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    repo: PathBuf,
    /// An owner-private directory outside the repository.
    private: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = fs::canonicalize(temp.path()).expect("canonical directory");
        let repo = root.join("repo");
        let repository = Repository::init(&repo).expect("initialize repository");
        fs::write(repo.join("README.md"), "fixture\n").expect("write file");
        let mut index = repository.index().expect("open index");
        index.add_path(Path::new("README.md")).expect("stage file");
        let tree = repository
            .find_tree(index.write_tree().expect("write tree"))
            .expect("find tree");
        let signature =
            git2::Signature::now("mars test", "mars-test@example.invalid").expect("signature");
        repository
            .commit(Some("HEAD"), &signature, &signature, "baseline", &tree, &[])
            .expect("commit baseline");
        let private = root.join("private");
        create_directory(&private, 0o700);
        Self {
            _temp: temp,
            root,
            repo,
            private,
        }
    }

    fn policy(&self, policy: &Value) -> PathBuf {
        let path = self.private.join("owner-checks.json");
        write_file(&path, &policy.to_string(), 0o600);
        path
    }

    fn bind(&self, path: &Path) -> Result<Option<OwnerChecksGuard>> {
        bind_with_environment(&self.repo, Some(path), &|_| None)
    }

    fn refusal(&self, path: &Path) -> String {
        match self.bind(path) {
            Ok(_) => panic!("{} must be refused", path.display()),
            Err(error) => {
                assert!(captured_binding().is_none());
                format!("{error:#}")
            }
        }
    }
}

fn create_directory(path: &Path, mode: u32) {
    fs::create_dir_all(path).expect("create directory");
    set_mode(path, mode);
}

fn write_file(path: &Path, contents: &str, mode: u32) {
    fs::write(path, contents).expect("write file");
    set_mode(path, mode);
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set mode");
}

fn command(id: &str, argv: &[&str]) -> Value {
    json!({"id": id, "argv": argv})
}

fn shell_policy() -> Value {
    json!({"version": 1, "commands": [command("shell", &["/bin/sh", "-eu", "check.sh"])]})
}

fn repository_entry(root: &Path, id: &str) -> Value {
    json!({"repo_root": root, "commands": [command(id, &["/bin/sh", "check.sh"])]})
}

fn bound_ids() -> Vec<String> {
    captured_binding().map_or_else(Vec::new, |bound| {
        bound
            .identity
            .commands
            .iter()
            .map(|command| command.id.clone())
            .collect()
    })
}

#[test]
fn an_owner_private_file_binds_pinned_checks_for_the_guard_lifetime() {
    let fixture = Fixture::new();
    let path = fixture.policy(&shell_policy());
    {
        let _guard = fixture.bind(&path).expect("bind").expect("checks");
        let bound = captured_binding().expect("binding");
        assert_eq!(bound.repo, fixture.repo);
        assert_eq!(
            bound.identity.policy_sha256,
            digest(&fs::read(&path).expect("policy"))
        );
        let [command] = bound.identity.commands.as_slice() else {
            panic!("one command expected: {:?}", bound.identity);
        };
        let shell = fs::canonicalize("/bin/sh").expect("shell");
        assert_eq!(Path::new(&command.argv[0]), shell);
        assert_eq!(command.argv[1..], ["-eu", "check.sh"]);
        assert_eq!(
            command.executable_sha256,
            digest(&fs::read(&shell).expect("shell bytes"))
        );
        assert!(bound.is_unchanged());
    }
    assert!(captured_binding().is_none());
}

#[test]
fn a_repository_supplied_list_is_never_used() {
    let fixture = Fixture::new();
    for directory in ["", ".mars", ".agents", ".config/mars", ".git", ".git/mars"] {
        let directory = fixture.repo.join(directory);
        create_directory(&directory, 0o700);
        write_file(
            &directory.join("owner-checks.json"),
            &shell_policy().to_string(),
            0o600,
        );
    }
    let empty = fixture.root.join("home");
    create_directory(&empty, 0o700);
    let environment = |name: &str| (name == "HOME").then(|| empty.clone().into_os_string());
    assert!(bind_with_environment(&fixture.repo, None, &environment)
        .expect("no owner file")
        .is_none());

    // Naming such a file, or an environment that points into the repository, fails.
    for file in ["owner-checks.json", ".git/owner-checks.json"] {
        let error = fixture.refusal(&fixture.repo.join(file));
        assert!(error.contains("outside the repository"), "{error}");
    }
    for (name, value) in [
        (CONFIG_ENVIRONMENT, fixture.repo.join("owner-checks.json")),
        ("XDG_CONFIG_HOME", fixture.repo.join(".config")),
        ("HOME", fixture.repo.clone()),
    ] {
        let environment = |asked: &str| (asked == name).then(|| value.clone().into_os_string());
        let error = bind_with_environment(&fixture.repo, None, &environment)
            .err()
            .unwrap_or_else(|| panic!("{name} must be refused"));
        assert!(
            format!("{error:#}").contains("outside the repository"),
            "{error:#}"
        );
    }
}

#[test]
fn links_and_open_permissions_are_refused() {
    let fixture = Fixture::new();
    let path = fixture.policy(&shell_policy());

    let inside = fixture.repo.join("inside.json");
    write_file(&inside, &shell_policy().to_string(), 0o600);
    let into_repository = fixture.private.join("into-repository.json");
    symlink(&inside, &into_repository).expect("link");
    let error = fixture.refusal(&into_repository);
    assert!(error.contains("outside the repository"), "{error}");

    let linked_file = fixture.private.join("linked.json");
    symlink(&path, &linked_file).expect("link");
    let linked_directory = fixture.root.join("linked");
    symlink(&fixture.private, &linked_directory).expect("link");
    for path in [linked_file, linked_directory.join("owner-checks.json")] {
        let error = fixture.refusal(&path);
        assert!(error.contains("without symbolic links"), "{error}");
    }

    for mode in [0o644, 0o640, 0o620, 0o604] {
        set_mode(&path, mode);
        let error = fixture.refusal(&path);
        assert!(error.contains("private to the owner"), "{mode:o}: {error}");
    }
    set_mode(&path, 0o600);
    for mode in [0o755, 0o750, 0o701] {
        set_mode(&fixture.private, mode);
        let error = fixture.refusal(&path);
        assert!(error.contains("private to the owner"), "{mode:o}: {error}");
    }
    set_mode(&fixture.private, 0o700);
    assert!(fixture.bind(&path).expect("private again").is_some());

    for path in [
        fixture.private.join("missing.json"),
        fixture.private.clone(),
        PathBuf::from("owner-checks.json"),
        fixture.private.join("../private/owner-checks.json"),
    ] {
        fixture.refusal(&path);
    }
}

#[test]
fn a_file_in_another_worktree_of_the_repository_is_refused() {
    let fixture = Fixture::new();
    let linked = fixture.root.join("linked-worktree");
    Repository::open(&fixture.repo)
        .expect("repository")
        .worktree("linked", &linked, None)
        .expect("add worktree");
    let in_main = fixture.repo.join("owner-checks.json");
    write_file(&in_main, &shell_policy().to_string(), 0o600);
    set_mode(&fixture.repo, 0o700);
    let in_linked = linked.join("owner-checks.json");
    write_file(&in_linked, &shell_policy().to_string(), 0o600);
    set_mode(&linked, 0o700);
    for repo in [&fixture.repo, &linked] {
        for path in [&in_main, &in_linked] {
            let error = bind_with_environment(repo, Some(path), &|_| None)
                .err()
                .expect("a file in any worktree must be refused");
            assert!(
                format!("{error:#}").contains("outside the repository"),
                "{error:#}"
            );
        }
    }
}

#[test]
fn malformed_policies_are_refused() {
    let fixture = Fixture::new();
    let sh = ["/bin/sh", "check.sh"];
    let good = command("a", &sh);
    let entry = repository_entry(&fixture.repo, "a");
    let many = (0..9)
        .map(|index| command(&format!("c{index}"), &sh))
        .collect::<Vec<_>>();
    let long_id = "x".repeat(129);
    let long_argument = "x".repeat(4096);
    let mut many_arguments = vec!["/bin/sh"];
    many_arguments.resize(33, "x");
    for (policy, expected) in [
        (json!({"commands": [good]}), "version"),
        (json!({"version": 2, "commands": [good]}), "version 2"),
        (json!({"version": 1}), "either commands or repositories"),
        (
            json!({"version": 1, "commands": [good], "repositories": [entry]}),
            "either commands or repositories",
        ),
        (
            json!({"version": 1, "commands": [good], "extra": 1}),
            "extra",
        ),
        (json!({"version": 1, "commands": []}), "1 to 8 commands"),
        (json!({"version": 1, "commands": many}), "1 to 8 commands"),
        (
            json!({"version": 1, "commands": [good, good]}),
            "used twice",
        ),
        (
            json!({"version": 1, "commands": [command("", &sh)]}),
            "id must",
        ),
        (
            json!({"version": 1, "commands": [command("a b", &sh)]}),
            "id must",
        ),
        (
            json!({"version": 1, "commands": [command(&long_id, &sh)]}),
            "id must",
        ),
        (
            json!({"version": 1, "commands": [command("a", &[])]}),
            "argv is empty",
        ),
        (
            json!({"version": 1, "commands": [command("a", &many_arguments)]}),
            "at most 32 arguments",
        ),
        (
            json!({"version": 1, "commands": [command("a", &["/bin/sh", &long_argument])]}),
            "4096 bytes",
        ),
        (
            json!({"version": 1, "commands": [command("a", &["/bin/sh", "a\0b"])]}),
            "without NUL",
        ),
        (
            json!({"version": 1, "commands": [command("a", &["sh", "check.sh"])]}),
            "absolute path",
        ),
        (
            json!({"version": 1, "commands": [
                {"id": "a", "argv": sh, "require_libtest_result": true}
            ]}),
            "libtest check must be",
        ),
        (
            json!({"version": 1, "commands": [{
                "id": "a",
                "argv": ["/bin/sh", "test", "--offline", "--locked", "--lib", "filter"],
                "require_libtest_result": true,
            }]}),
            "needs pinned cargo_dependencies",
        ),
        (
            json!({"version": 1, "repositories": [entry, entry]}),
            "listed twice",
        ),
        (
            json!({"version": 1, "repositories": [repository_entry(&fixture.root, "a")]}),
            "no entry for",
        ),
        (
            json!({"version": 1, "repositories": [
                entry, {"repo_root": fixture.root.join("other"), "commands": []}
            ]}),
            "1 to 8 commands",
        ),
        (
            json!({"version": 1, "repositories": [repository_entry(Path::new("repo"), "a")]}),
            "absolute canonical path",
        ),
    ] {
        let error = fixture.refusal(&fixture.policy(&policy));
        assert!(error.contains(expected), "{policy}: {error}");
    }
    let oversized = fixture.private.join("large.json");
    write_file(&oversized, &" ".repeat(65_537), 0o600);
    fixture.refusal(&oversized);
}

#[test]
fn a_check_must_name_one_direct_program() {
    for (argv, allowed) in [
        (&["/bin/sh", "check.sh"][..], true),
        (&["/bin/sh", "-eu", "check.sh", "-c"], true),
        (&["/usr/bin/python3", "-I", "check.py"], true),
        (&["/bin/sh"], false),
        (&["/bin/sh", "-c", "exit 0"], false),
        (&["/bin/bash", "-ec", "exit 0"], false),
        (&["/bin/bash", "-e", "-c", "exit 0"], false),
        (&["/bin/bash", "+c", "exit 0"], false),
        (&["/bin/bash", "--rcfile", "x", "-c", "exit 0"], false),
        (&["/bin/bash", "-s", "check.sh"], false),
        (&["/bin/bash", "-", "check.sh"], false),
        (&["/bin/zsh", "-c", "exit 0"], false),
        (&["/usr/bin/env", "python3", "check.py"], false),
        (&["/bin/csh", "-e", "check.csh"], true),
        (&["/bin/csh", "-c", "exit 0"], false),
        (&["/bin/tcsh", "-c", "exit 0"], false),
        (&["/bin/mksh", "-c", "exit 0"], false),
        (&["/bin/ksh93", "-c", "exit 0"], false),
        (&["/usr/bin/pwsh", "check.ps1"], true),
        (&["/usr/bin/pwsh", "-Command", "exit 0"], false),
        (&["/usr/bin/pwsh", "-c", "exit 0"], false),
        (&["/usr/bin/pwsh", "-e", "ZQB4AGkAdAA="], false),
        (&["/usr/bin/timeout", "10", "sh", "-c", "exit 0"], false),
        (&["/usr/bin/nice", "/bin/true"], false),
        (&["/usr/bin/xargs", "/bin/true"], false),
        (&["/usr/bin/stdbuf", "-o0", "/bin/true"], false),
        (&["/usr/bin/setsid", "/bin/true"], false),
        (&["/usr/bin/nice-check"], true),
        (&["/usr/bin/python3", "-I", "-B", "check.py", "-c"], true),
        (&["/usr/bin/python3", "-W", "error", "check.py"], true),
        (&["/usr/bin/python3.12", "-m", "pytest", "-c", "x"], true),
        (&["/usr/bin/python3"], false),
        (&["/usr/bin/python3", "-"], false),
        (&["/usr/bin/python3", "-m"], false),
        (&["/usr/bin/python3", "-c", "pass"], false),
        (&["/usr/bin/python3.12", "-Ic", "pass"], false),
        (&["/usr/bin/python3", "-W", "error", "-c", "pass"], false),
        (&["/usr/bin/python3", "-Xdev", "-cpass"], false),
        (&["/usr/bin/perl", "-w", "-I", "lib", "check.pl"], true),
        (&["/usr/bin/perl", "-e", "exit 0"], false),
        (&["/usr/bin/perl5.36", "-we", "exit 0"], false),
        (&["/usr/bin/perl", "-MPOSIX;exit", "check.pl"], false),
        (&["/usr/bin/ruby", "-Ilib", "check.rb"], true),
        (&["/usr/bin/ruby", "-e", "exit"], false),
        (&["/usr/bin/node", "--test", "check.js"], true),
        (&["/usr/bin/node", "-e", "0"], false),
        (&["/usr/bin/node", "-pe", "0"], false),
        (&["/usr/bin/node", "--eval", "0"], false),
        (&["/usr/bin/node", "--eval=0"], false),
        (&["/usr/bin/nodejs", "--print", "0"], false),
        (&["/bin/busybox", "sh", "-c", "exit 0"], false),
    ] {
        let argv = argv.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(validate_argv(&argv).is_ok(), allowed, "{argv:?}");
    }
}

#[test]
fn a_wrapper_behind_another_name_is_refused() {
    let fixture = Fixture::new();
    let tools = fixture.root.join("tools");
    create_directory(&tools, 0o755);
    let renamed = tools.join("check");
    symlink("/bin/sh", &renamed).expect("link");
    let renamed = renamed.to_str().expect("UTF-8");
    let policy = json!({"version": 1, "commands": [command("a", &[renamed, "-c", "exit 0"])]});
    let error = fixture.refusal(&fixture.policy(&policy));
    assert!(error.contains("may only run a script file"), "{error}");
}

#[test]
fn an_executable_that_an_agent_can_replace_is_refused() {
    let fixture = Fixture::new();
    let tools = fixture.root.join("tools");
    create_directory(&tools, 0o755);
    let trusted = tools.join("check");
    write_file(&trusted, "#!/bin/sh\nexit 0\n", 0o755);
    let bind = |program: &Path| {
        let program = program.to_str().expect("UTF-8");
        fixture
            .bind(&fixture.policy(&json!({"version": 1, "commands": [command("a", &[program])]})))
    };
    assert!(bind(&trusted).expect("trusted executable").is_some());

    let inside = fixture.repo.join("check");
    write_file(&inside, "#!/bin/sh\nexit 0\n", 0o755);
    let link = tools.join("into-repository");
    symlink(&inside, &link).expect("link");
    for program in [&inside, &link] {
        let error = bind(program).err().expect("refused");
        assert!(
            format!("{error:#}").contains("outside the repository and the home"),
            "{error:#}"
        );
    }

    for mode in [0o775, 0o757, 0o644] {
        set_mode(&trusted, mode);
        let error = bind(&trusted).err().expect("refused");
        assert!(
            format!("{error:#}").contains("not writable by group or others"),
            "{mode:o}: {error:#}"
        );
    }
    set_mode(&trusted, 0o755);
    bind(&tools).err().expect("a directory is refused");
    bind(&tools.join("missing"))
        .err()
        .expect("a missing program is refused");

    // The home directory counts through its links as well.
    let home = fixture.root.join("home-link");
    symlink(&tools, &home).expect("link");
    let approved = ApprovedCommand {
        id: "a".to_string(),
        argv: vec![trusted.to_str().expect("UTF-8").to_string()],
        require_libtest_result: false,
    };
    let roots = untrusted_executable_roots(Vec::new(), Some(home.into_os_string()));
    let error = pin(&fixture.repo, &roots, &approved, None).expect_err("refused");
    assert!(error.to_string().contains("home directory"), "{error:#}");
    let roots = untrusted_executable_roots(Vec::new(), None);
    pin(&fixture.repo, &roots, &approved, None).expect("outside the home directory");
}

#[test]
fn owner_files_are_found_in_order_and_only_cover_listed_repositories() {
    let fixture = Fixture::new();
    let xdg = fixture.root.join("xdg");
    let home = fixture.root.join("home");
    let write = |directory: &Path, policy: &Value| {
        create_directory(&directory.join("mars"), 0o700);
        write_file(&directory.join(DEFAULT_CONFIG), &policy.to_string(), 0o600);
    };
    let listed =
        |id: &str| json!({"version": 1, "repositories": [repository_entry(&fixture.repo, id)]});
    let named = fixture.private.join("named.json");
    write_file(&named, &listed("named").to_string(), 0o600);
    let environment = |with_named: bool| {
        let values = [
            (CONFIG_ENVIRONMENT, with_named.then(|| named.clone())),
            ("XDG_CONFIG_HOME", Some(xdg.clone())),
            ("HOME", Some(home.clone())),
        ];
        move |name: &str| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .and_then(|(_, value)| value.clone())
                .map(PathBuf::into_os_string)
        }
    };
    let bind = |flag: Option<&Path>, with_named| {
        bind_with_environment(&fixture.repo, flag, &environment(with_named))
    };

    assert!(bind(None, false).expect("nothing configured").is_none());
    let no_home = |name: &str| (name == "HOME").then(|| OsString::from("/dev/null"));
    assert!(bind_with_environment(&fixture.repo, None, &no_home)
        .expect("no user directory")
        .is_none());

    write(&home.join(".config"), &listed("home"));
    let guard = bind(None, false).expect("bind");
    assert_eq!(bound_ids(), ["home"]);
    drop(guard);

    write(&xdg, &listed("xdg"));
    let guard = bind(None, false).expect("bind");
    assert_eq!(bound_ids(), ["xdg"]);
    drop(guard);

    let guard = bind(None, true).expect("bind");
    assert_eq!(bound_ids(), ["named"]);
    drop(guard);

    let flag = fixture.policy(&listed("flag"));
    let guard = bind(Some(&flag), true).expect("bind");
    assert_eq!(bound_ids(), ["flag"]);
    drop(guard);

    // Another repository keeps today's behavior, except for an explicit flag.
    let other = json!({"version": 1, "repositories": [repository_entry(&fixture.root, "x")]});
    write(&xdg, &other);
    write_file(&named, &other.to_string(), 0o600);
    assert!(bind(None, false).expect("not listed").is_none());
    assert!(bind(None, true).expect("not listed").is_none());
    assert!(bind(Some(&named), false).is_err());

    // A list for every repository must be asked for explicitly.
    write(&xdg, &shell_policy());
    assert!(bind(None, false).is_err());

    // A broken owner file never falls back to running without checks.
    write_file(&xdg.join(DEFAULT_CONFIG), "{", 0o600);
    assert!(bind(None, false).is_err());
    fs::remove_file(&named).expect("remove file");
    assert!(bind(None, true).is_err());
}

#[test]
fn a_changed_policy_or_executable_is_noticed() {
    let fixture = Fixture::new();
    let tools = fixture.root.join("tools");
    create_directory(&tools, 0o755);
    let program = tools.join("check");
    write_file(&program, "#!/bin/sh\nexit 0\n", 0o755);
    let path = fixture.policy(&json!({
        "version": 1,
        "commands": [command("a", &[program.to_str().expect("UTF-8")])],
    }));
    let original = fs::read_to_string(&path).expect("policy");
    let _guard = fixture.bind(&path).expect("bind").expect("checks");
    let bound = captured_binding().expect("binding");
    assert!(bound.is_unchanged());

    write_file(&program, "#!/bin/sh\nexit 1\n", 0o755);
    assert!(!bound.is_unchanged());
    write_file(&program, "#!/bin/sh\nexit 0\n", 0o755);
    assert!(bound.is_unchanged());

    write_file(&path, &format!("{original} "), 0o600);
    assert!(!bound.is_unchanged());
    write_file(&path, &original, 0o644);
    assert!(!bound.is_unchanged());
    set_mode(&path, 0o600);
    assert!(bound.is_unchanged());
    fs::remove_file(&path).expect("remove file");
    assert!(!bound.is_unchanged());
}

#[test]
fn only_runs_that_the_checks_can_authorize_may_start() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    let supported = |repo: &Path, runtime, primary| {
        require_supported_run(repo, runtime, primary, false).is_ok()
    };
    assert!(supported(&fixture.repo, SupervisorRuntime::Fake, true));
    require_supported_run(&fixture.repo, SupervisorRuntime::Codex, false, true)
        .expect("a run without checks may allow a dirty primary worktree");
    let _guard = fixture
        .bind(&fixture.policy(&shell_policy()))
        .expect("bind")
        .expect("checks");
    assert!(supported(&fixture.repo, SupervisorRuntime::Codex, false));
    assert!(!supported(&fixture.repo, SupervisorRuntime::Fake, false));
    assert!(!supported(&fixture.repo, SupervisorRuntime::Codex, true));
    assert!(!supported(&other.repo, SupervisorRuntime::Codex, false));
    let error = require_supported_run(&fixture.repo, SupervisorRuntime::Codex, false, true)
        .expect_err("the checks need a clean primary worktree");
    assert!(
        error.to_string().contains("--allow-dirty-primary"),
        "{error}"
    );
}

#[test]
fn continued_work_needs_the_checks_that_the_run_started_with() {
    let fixture = Fixture::new();
    let path = fixture.policy(&shell_policy());
    let run_id = RunId::new("source").expect("run id");
    require_archived(&fixture.repo, &run_id, None).expect("a run without checks can continue");
    let archived = {
        let _guard = fixture.bind(&path).expect("bind").expect("checks");
        let archived = captured_binding().expect("binding").identity.clone();
        require_same_checks(&archived).expect("the same checks");
        archived
    };
    assert!(require_same_checks(&archived).is_err(), "checks removed");
    fixture
        .policy(&json!({"version": 1, "commands": [command("other", &["/bin/sh", "check.sh"])]}));
    let _guard = fixture.bind(&path).expect("bind").expect("checks");
    assert!(require_same_checks(&archived).is_err(), "checks changed");
}

/// Only Linux can create the repository key, as for every supervise run.
#[cfg(target_os = "linux")]
#[test]
fn the_archived_checks_are_authentic_and_belong_to_the_run() {
    let fixture = Fixture::new();
    crate::artifacts::repository_auth_writer(&fixture.repo).expect("repository key");
    let run_id = RunId::new("source").expect("run id");
    let _guard = fixture
        .bind(&fixture.policy(&shell_policy()))
        .expect("bind")
        .expect("checks");
    let identity = captured_binding().expect("binding").identity.clone();
    let mut signed = signed_binding(&fixture.repo, &run_id, &identity).expect("sign");
    let encode = |record: &SignedBinding| serde_json::to_vec(record).expect("serialize");
    let archived = encode(&signed);
    require_archived(&fixture.repo, &run_id, Some(&archived)).expect("the same checks");

    signed.payload = signed.payload.replace("check.sh", "other.sh");
    let unsigned = serde_json::to_vec(&identity).expect("serialize");
    let other = RunId::new("other").expect("run id");
    for (run_id, record, expected) in [
        (&run_id, &encode(&signed), "not authentic"),
        (&run_id, &unsigned, "invalid"),
        (&run_id, &b"{}".to_vec(), "invalid"),
        (&other, &archived, "another run"),
    ] {
        let error = require_archived(&fixture.repo, run_id, Some(record)).expect_err("refused");
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
}

#[test]
fn a_failed_worker_report_keeps_its_own_failure() {
    let fixture = Fixture::new();
    let _guard = fixture
        .bind(&fixture.policy(&shell_policy()))
        .expect("bind")
        .expect("checks");
    let assignment: OrchestratorAssignment = serde_json::from_value(json!({
        "id": "worker",
        "phase": "execution",
        "role": "worker",
        "assigned_paths": ["README.md"],
    }))
    .expect("assignment");
    let run_id = RunId::new("failed-worker").expect("run id");
    // Without a candidate, a check that ran would reject the report.
    let gate = |report: &mut OrchestratorReviewReport, checked: &mut bool| {
        gate(&assignment, report, |bound| {
            *checked = true;
            Receipt::unknown(&run_id, "worker", &bound.identity, None)
        })
    };
    let succeeded: OrchestratorReviewReport = serde_json::from_value(json!({
        "id": "worker",
        "role": "worker",
        "accepted": true,
        "rejected": false,
        "status": "succeeded",
        "remaining_risk": "The Worker ran out of time.",
        "next_safe_action": "Raise the time limit.",
    }))
    .expect("report");
    for (accepted, rejected, status) in [
        (false, true, ReviewStatus::Failed),
        (false, false, ReviewStatus::Succeeded),
        (true, false, ReviewStatus::Failed),
    ] {
        let mut failed = succeeded.clone();
        (failed.accepted, failed.rejected, failed.status) = (accepted, rejected, status);
        let mut report = failed.clone();
        let mut checked = false;
        assert!(gate(&mut report, &mut checked), "not an owner check result");
        assert!(!checked);
        assert_eq!(report, failed);
    }
    let mut report = succeeded;
    let mut checked = false;
    assert!(!gate(&mut report, &mut checked));
    assert!(checked && report_failed(&report));
    assert!(report.findings[0]
        .message
        .starts_with("owner checks rejected"));
}

#[test]
fn host_owner_checks_never_get_lost_at_the_macos_vm_bridge() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = fs::canonicalize(temp.path()).expect("canonical directory");
    let [empty, xdg, home] = ["empty", "xdg", "home"].map(|name| root.join(name));
    let dangling = home.join(".config").join(DEFAULT_CONFIG);
    for file in [&xdg.join(DEFAULT_CONFIG), &dangling] {
        fs::create_dir_all(file.parent().expect("directory")).expect("create directory");
    }
    fs::create_dir(&empty).expect("create directory");
    // The content does not matter: an unusable file is also a configured one.
    fs::write(xdg.join(DEFAULT_CONFIG), "").expect("write file");
    symlink(root.join("missing"), &dangling).expect("link");

    let refused = |arguments: &[&str], variables: &[(&str, &Path)]| {
        let arguments = ["mars"]
            .iter()
            .chain(arguments)
            .map(OsString::from)
            .collect::<Vec<_>>();
        let arguments = crate::cli::route_literal_instruction_args(arguments);
        let result = require_bridgeable_source(&arguments, &|name| {
            variables
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_os_str().to_owned())
        });
        result.err().map(|error| format!("{error:#}"))
    };
    let sources = [
        (CONFIG_ENVIRONMENT, Path::new("/missing.json")),
        (CONFIG_ENVIRONMENT, Path::new("")),
        ("XDG_CONFIG_HOME", xdg.as_path()),
        ("HOME", home.as_path()),
    ];
    let bound: [&[&str]; 9] = [
        &["run", "plan.json"],
        &["run", "--repo", "/repo", "--from-goal", "goal.md", "--json"],
        &["Update the README."],
        // These only look like the option.
        &["run", "--literal-goal", "--owner-checks"],
        &["run", "--literal-goal", "--owner-checks=/guest.json"],
        &["run", "--", "--owner-checks=/guest.json"],
        &["re-audit", "source-run", "child-a"],
        &["resume", "paused-run", "--continue-approved"],
        &["resume", "--continue-approved", "--", "paused-run"],
    ];
    for arguments in bound {
        assert_eq!(
            refused(arguments, &[("HOME", &empty)]),
            None,
            "{arguments:?}"
        );
        for source in sources {
            let error = refused(arguments, &[source])
                .unwrap_or_else(|| panic!("{arguments:?} with {source:?} must be refused"));
            assert!(error.contains("pass --owner-checks <FILE>"), "{error}");
            assert_eq!(
                refused(
                    arguments,
                    &[source, ("MARS_MACOS_NO_VM_BRIDGE", Path::new("1"))]
                ),
                None,
                "{arguments:?} runs natively"
            );
        }
    }
    let allowed: [&[&str]; 14] = [
        &["run", "plan.json", "--owner-checks", "/guest.json"],
        &["run", "--owner-checks=/guest.json", "plan.json"],
        &["run", "--owner-checks", "/guest.json", "--", "plan.json"],
        &[
            "re-audit",
            "source",
            "child",
            "--owner-checks",
            "/guest.json",
        ],
        &[
            "resume",
            "paused",
            "--continue-approved",
            "--owner-checks=/guest.json",
        ],
        // These commands bind no checks.
        &["resume", "paused-run"],
        &["resume", "--", "--continue-approved"],
        &["status", "some-run"],
        &["collect", "some-run"],
        &["plan", "task.md"],
        &["run", "--dry-run", "plan.json"],
        &["run", "--help"],
        &["doctor"],
        // The bridge does not take this one, so the host sources still apply.
        &["supervise", "run", "plan.json"],
    ];
    for arguments in allowed {
        for source in sources {
            assert_eq!(refused(arguments, &[source]), None, "{arguments:?}");
        }
    }
}

#[test]
fn help_subcommands_pass_the_bridge_precheck_with_or_without_host_checks() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = fs::canonicalize(temp.path()).expect("canonical directory");
    let empty = root.join("empty");
    let xdg = root.join("xdg");
    fs::create_dir(&empty).expect("create directory");
    let config = xdg.join(DEFAULT_CONFIG);
    fs::create_dir_all(config.parent().expect("directory")).expect("create directory");
    // The content does not matter: an unusable file is also a configured one.
    fs::write(&config, "").expect("write file");

    let check = |arguments: &[&str], variables: &[(&str, &Path)]| {
        let arguments = ["mars"]
            .iter()
            .chain(arguments)
            .map(OsString::from)
            .collect::<Vec<_>>();
        let arguments = crate::cli::route_literal_instruction_args(arguments);
        require_bridgeable_source(&arguments, &|name| {
            variables
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_os_str().to_owned())
        })
    };
    let sources: [(&str, &Path); 3] = [
        ("XDG_CONFIG_HOME", xdg.as_path()),
        (CONFIG_ENVIRONMENT, Path::new("/missing.json")),
        (CONFIG_ENVIRONMENT, Path::new("")),
    ];
    for subcommand in ["inbox", "agents", "steer"] {
        let arguments = [subcommand, "help"];
        // No owner checks configured on the host.
        assert!(
            check(&arguments, &[("HOME", &empty)]).is_ok(),
            "{arguments:?} without host checks"
        );
        // A configured host source must not turn a help request into an error:
        // clap reports `help` subcommands as errors even with `ignore_errors`.
        for source in sources {
            assert!(
                check(&arguments, &[source]).is_ok(),
                "{arguments:?} with {source:?}"
            );
        }
    }
}

#[test]
fn a_receipt_passes_only_when_every_part_is_proven() {
    let identity = Identity {
        policy_sha256: "0".repeat(64),
        commands: ["first", "second"]
            .map(|id| PinnedCommand {
                id: id.to_string(),
                argv: vec!["/bin/sh".to_string(), "check.sh".to_string()],
                require_libtest_result: false,
                executable_sha256: "1".repeat(64),
                command_sha256: "2".repeat(64),
            })
            .to_vec(),
        cargo_dependencies: None,
    };
    let run_id = RunId::new("receipt").expect("run id");
    let mut receipt = Receipt::unknown(&run_id, "worker", &identity, None);
    assert!(!receipt.passed());
    assert!(receipt.refusal().contains("'first' has no result"));
    for check in &mut receipt.commands {
        check.observation.status = CommandObservationStatus::Passed;
    }
    receipt.candidate_revalidated = true;
    assert!(!receipt.passed(), "no candidate evidence");

    receipt.commands[1].observation.status = CommandObservationStatus::Failed;
    receipt.commands[1].observation.exit_code = Some(3);
    assert_eq!(receipt.refusal(), "'second' failed with exit code 3");
}
