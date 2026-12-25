//! End-to-end `mars setup` resume and `mars wsl plan` behavior through the binary.

use serde_json::Value;
use std::{path::Path, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_mars");

fn mars(arguments: &[&str]) -> (bool, String, String) {
    mars_in(None, arguments)
}

/// Runs mars with an isolated per-user `LOCALAPPDATA` boundary when given.
fn mars_in(local_app_data: Option<&Path>, arguments: &[&str]) -> (bool, String, String) {
    let mut command = Command::new(BIN);
    command.args(arguments).env_remove("MARS_WSL_DISTRO");
    if let Some(base) = local_app_data {
        command.env("LOCALAPPDATA", base);
    }
    let output = command.output().expect("run mars");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Checkpoints live at `<root>/state/first-run.json`; `<root>` stands in for
/// the per-user `%LOCALAPPDATA%` boundary on Windows.
fn boundary(checkpoint: &Path) -> &Path {
    checkpoint
        .parent()
        .and_then(Path::parent)
        .expect("checkpoint under <root>/state")
}

fn setup(checkpoint: &Path, arguments: &[&str]) -> (bool, Value, String) {
    let base = boundary(checkpoint);
    let checkpoint = checkpoint.to_str().expect("UTF-8 path");
    let mut argv = vec!["setup", "--checkpoint", checkpoint, "--json"];
    argv.extend_from_slice(arguments);
    let (success, stdout, stderr) = mars_in(Some(base), &argv);
    let json = serde_json::from_str(&stdout).unwrap_or(Value::Null);
    (success, json, stderr)
}

fn next_step(value: &Value) -> &str {
    value["next_step"]["step"].as_str().unwrap_or("complete")
}

#[test]
fn setup_resumes_paused_and_blocked_steps_across_processes() {
    let root = tempfile::tempdir().expect("tempdir");
    let checkpoint = root.path().join("state").join("first-run.json");

    let (success, status, _) = setup(&checkpoint, &["status"]);
    assert!(success);
    assert_eq!(status["started"], false);

    // The host platform: selection and doctor verify in the local backend.
    let (success, started, stderr) = setup(&checkpoint, &["start"]);
    assert!(success, "{stderr}");
    assert_eq!(next_step(&started), "DetectPrerequisites");
    // Starting again resumes unchanged and refuses a different platform.
    assert!(setup(&checkpoint, &["start"]).0);
    let other = if cfg!(target_os = "linux") {
        "windows-wsl2"
    } else {
        "linux"
    };
    let (success, _, stderr) = setup(&checkpoint, &["start", "--platform", other]);
    assert!(!success);
    assert!(stderr.contains("resume it"), "{stderr}");

    let (success, paused, stderr) = setup(
        &checkpoint,
        &[
            "record",
            "detect-prerequisites",
            "--needs-user-action",
            "os-approval",
            "--instructions",
            "enable delegated cgroup v2 controllers with administrator approval",
        ],
    );
    assert!(success, "{stderr}");
    assert_eq!(next_step(&paused), "DetectPrerequisites");
    assert_eq!(paused["next_step"]["outcome"]["status"], "NeedsUserAction");

    // Later steps cannot bypass the pause; a fresh process sees the same state.
    let (success, _, _) = setup(
        &checkpoint,
        &["record", "connect-provider", "--completed", "skipped"],
    );
    assert!(!success);
    let (success, _, _) = setup(
        &checkpoint,
        &[
            "confirm",
            "detect-prerequisites",
            "--action",
            "system-restart",
            "--summary",
            "wrong action",
        ],
    );
    assert!(!success);
    assert!(
        setup(
            &checkpoint,
            &[
                "confirm",
                "detect-prerequisites",
                "--action",
                "os-approval",
                "--summary",
                "observed delegated controllers",
            ],
        )
        .0
    );

    let (success, blocked, _) = setup(
        &checkpoint,
        &[
            "record",
            "prepare-execution-backend",
            "--blocked",
            "systemd user manager unavailable",
        ],
    );
    assert!(success);
    assert_eq!(next_step(&blocked), "PrepareExecutionBackend");
    let (success, _, stderr) = setup(
        &checkpoint,
        &[
            "record",
            "prepare-execution-backend",
            "--completed",
            "retry",
        ],
    );
    assert!(!success);
    assert!(stderr.contains("blocked"), "{stderr}");
    assert!(setup(&checkpoint, &["clear", "prepare-execution-backend"]).0);
    for (step, summary) in [
        ("prepare-execution-backend", "user manager active"),
        ("connect-provider", "provider CLI signed in"),
    ] {
        assert!(setup(&checkpoint, &["record", step, "--completed", summary]).0);
    }
    assert!(!setup(&checkpoint, &["select-repository", "relative/repo"]).0);
    let repository = root.path().join("app");
    let other_repository = root.path().join("other");
    for path in [&repository, &other_repository] {
        git2::Repository::init(path).expect("init fixture checkout");
    }
    let text = |path: &Path| path.to_str().expect("UTF-8").to_string();
    if cfg!(target_os = "windows") {
        // Windows verifies the checkout inside the selected WSL2 guest.
        let (success, _, stderr) = setup(&checkpoint, &["select-repository", &text(&repository)]);
        assert!(!success);
        assert!(stderr.contains("WSL2 distribution"), "{stderr}");
        let (_, status, _) = setup(&checkpoint, &["status"]);
        assert_eq!(next_step(&status), "SelectRepository");
        return;
    }
    // Only the top level of an existing checkout is accepted.
    let nested = repository.join("src");
    std::fs::create_dir(&nested).expect("mkdir");
    for path in [root.path().join("missing"), nested] {
        let (success, _, stderr) = setup(&checkpoint, &["select-repository", &text(&path)]);
        assert!(!success, "{}", path.display());
        assert!(stderr.contains("Git checkout"), "{stderr}");
    }
    let (success, selected, stderr) =
        setup(&checkpoint, &["select-repository", &text(&repository)]);
    assert!(success, "{stderr}");
    assert_eq!(next_step(&selected), "RunDoctorCheck");
    assert_eq!(
        selected["checkpoint"]["selected_repository"],
        text(&repository)
    );
    // A completed selection is replaced only explicitly.
    let (success, _, stderr) = setup(
        &checkpoint,
        &["select-repository", &text(&other_repository)],
    );
    assert!(!success);
    assert!(stderr.contains("--replace"), "{stderr}");
    let (success, replaced, stderr) = setup(
        &checkpoint,
        &["select-repository", "--replace", &text(&other_repository)],
    );
    assert!(success, "{stderr}");
    assert_eq!(next_step(&replaced), "RunDoctorCheck");
    assert_eq!(
        replaced["checkpoint"]["selected_repository"],
        text(&other_repository)
    );

    // Text status names the resumable step for a human.
    let (success, text, _) = mars_in(
        Some(boundary(&checkpoint)),
        &[
            "setup",
            "--checkpoint",
            checkpoint.to_str().expect("UTF-8"),
            "status",
        ],
    );
    assert!(success);
    assert!(text.contains("next: RunDoctorCheck"), "{text}");
    assert!(text.contains("[x] ConnectProvider (completed): provider CLI signed in"));
}

#[test]
fn corrupt_checkpoints_fail_closed_instead_of_restarting() {
    let root = tempfile::tempdir().expect("tempdir");
    let checkpoint = root.path().join("state").join("first-run.json");
    assert!(setup(&checkpoint, &["start", "--platform", "macos-interim"]).0);
    let text = std::fs::read_to_string(&checkpoint).expect("read");
    std::fs::write(&checkpoint, text.replace("\"Pending\"", "\"Skipped\"")).expect("write");
    let (success, _, stderr) = setup(&checkpoint, &["start", "--platform", "macos-interim"]);
    assert!(!success);
    assert!(stderr.contains("rather than recreating"), "{stderr}");
}

#[test]
fn uninstall_plans_never_target_user_assets() {
    let root = tempfile::tempdir().expect("tempdir");
    let plan = root.path().join("plan.json");
    let write = |managed: &str| {
        let value = serde_json::json!({
            "managed_paths": [{"kind": "Runtime", "path": managed}],
            "preserved_user_assets": [
                {"kind": "Repository", "path": "C:\\src\\app"},
                {"kind": "WslDistribution", "path": "D:\\wsl\\user-distro"}
            ]
        });
        std::fs::write(&plan, value.to_string()).expect("write plan");
    };
    let plan_text = plan.to_str().expect("UTF-8");
    write("C:\\Users\\me\\AppData\\Local\\MARS\\runtime");
    let (success, stdout, stderr) = mars(&["setup", "--json", "check-uninstall-plan", plan_text]);
    assert!(success, "{stderr}");
    assert!(stdout.contains("\"lexically_safe\":true"), "{stdout}");
    for unsafe_path in ["C:\\SRC", "c:\\src\\app\\target", "D:\\wsl", "/"] {
        write(unsafe_path);
        assert!(
            !mars(&["setup", "check-uninstall-plan", plan_text]).0,
            "{unsafe_path}"
        );
    }
}

#[test]
fn wsl_plan_is_probe_free_and_validates_before_launch() {
    let (success, stdout, stderr) = mars(&[
        "--state-dir",
        "/var/lib/mars/state",
        "wsl",
        "plan",
        "--distro",
        "ExampleLinux",
        "--repo",
        r"C:\projects\example",
        "--",
        "run",
        "plan.json",
        "--machine-global-config",
        "/var/lib/mars/global.json",
        "--machine-global-runtime-root-id",
        "main",
        "--worktree-root",
        "/var/lib/mars/worktrees",
    ]);
    assert!(success, "{stderr}");
    let plan: Value = serde_json::from_str(&stdout).expect("plan JSON");
    assert_eq!(plan["repo"], "/mnt/c/projects/example");
    assert_eq!(plan["state_dir"], "/var/lib/mars/state");
    assert_eq!(plan["argv"][6], "/bin/sh");
    let warning: Value = serde_json::from_str(stderr.trim()).expect("warning JSON");
    assert_eq!(warning["code"], "drvfs_9p_repository");

    let (success, _, stderr) = mars(&[
        "wsl",
        "plan",
        "--distro",
        "ExampleLinux",
        "--repo",
        r"C:\projects\example",
        "--",
        "fix the parser",
    ]);
    assert!(!success);
    assert!(stderr.contains("explicit MARS command"), "{stderr}");

    if !cfg!(target_os = "windows") {
        let (success, _, stderr) = mars(&[
            "wsl",
            "exec",
            "--distro",
            "ExampleLinux",
            "--repo",
            "/srv/example",
            "--",
            "doctor",
        ]);
        assert!(!success);
        assert!(stderr.contains("requires Windows"), "{stderr}");
    }
}

#[cfg(not(target_os = "windows"))]
#[test]
fn setup_doctor_records_the_local_doctor_outcome() {
    let root = tempfile::tempdir().expect("tempdir");
    let checkpoint = root.path().join("state").join("first-run.json");
    let repository = root.path().join("fixture repository");
    git2::Repository::init(&repository).expect("init fixture checkout");
    let repository = repository.to_str().expect("UTF-8");
    assert!(setup(&checkpoint, &["start"]).0);
    // Doctor refuses to run before its step and before a selection.
    assert!(!setup(&checkpoint, &["doctor"]).0);
    for step in [
        "detect-prerequisites",
        "prepare-execution-backend",
        "connect-provider",
    ] {
        assert!(setup(&checkpoint, &["record", step, "--completed", "observed"]).0);
    }
    let (success, _, stderr) = setup(&checkpoint, &["select-repository", repository]);
    assert!(success, "{stderr}");
    let (success, status, stderr) = setup(&checkpoint, &["doctor"]);
    assert!(success, "{stderr}");
    // stdout stays one JSON document; the doctor report goes to stderr.
    assert!(
        stderr.contains("PASS") || stderr.contains("FAIL"),
        "{stderr}"
    );
    let outcome = &status["checkpoint"]["steps"][4]["outcome"];
    let (success, _, stderr) = setup(&checkpoint, &["doctor"]);
    assert!(!success, "doctor never records over an observed outcome");
    match outcome["status"].as_str() {
        Some("Blocked") => {
            let reason = outcome["reason"].as_str().expect("reason");
            assert!(reason.starts_with("mars doctor FAIL rows: "), "{reason}");
            assert!(stderr.contains("setup clear run-doctor-check"), "{stderr}");
        }
        Some("Completed") => assert!(stderr.contains("not RunDoctorCheck"), "{stderr}"),
        other => panic!("unexpected doctor outcome {other:?}"),
    }
    // Replacing the selection invalidates the observed doctor result.
    let (success, replaced, stderr) =
        setup(&checkpoint, &["select-repository", "--replace", repository]);
    assert!(success, "{stderr}");
    assert_eq!(replaced["next_step"]["step"], "RunDoctorCheck");
    assert_eq!(replaced["next_step"]["outcome"]["status"], "Pending");
}

#[cfg(unix)]
#[test]
fn setup_doctor_refuses_gitfile_redirection_that_preserves_inodes() {
    use std::os::unix::fs::MetadataExt;

    let root = tempfile::tempdir().expect("tempdir");
    let checkpoint = root.path().join("state/first-run.json");
    let checkout = root.path().join("checkout");
    std::fs::create_dir(&checkout).expect("checkout");
    let gitfile = checkout.join(".git");
    let first = root.path().join("first.git");
    let second = root.path().join("second.git");
    // Two valid, separate metadata directories for the same worktree.
    for metadata in [&first, &second] {
        let repo = git2::Repository::init_bare(metadata).expect("metadata");
        let mut config = repo.config().expect("config");
        config.set_bool("core.bare", false).expect("non-bare");
        config
            .set_str("core.worktree", checkout.to_str().expect("UTF-8"))
            .expect("worktree");
    }
    let redirect = |metadata: &Path| {
        std::fs::write(&gitfile, format!("gitdir: {}\n", metadata.display())).expect("gitfile");
    };
    redirect(&first);
    let inodes = || {
        [&checkout, &gitfile].map(|path| std::fs::symlink_metadata(path).expect("identity").ino())
    };
    let before = inodes();

    assert!(setup(&checkpoint, &["start"]).0);
    for step in [
        "detect-prerequisites",
        "prepare-execution-backend",
        "connect-provider",
    ] {
        assert!(setup(&checkpoint, &["record", step, "--completed", "observed"]).0);
    }
    let path = checkout.to_str().expect("UTF-8");
    let (success, selected, stderr) = setup(&checkpoint, &["select-repository", path]);
    assert!(success, "{stderr}");
    let identity = selected["checkpoint"]["checkout_identity"]
        .as_str()
        .expect("bound identity");
    let snapshot = std::fs::read(&checkpoint).expect("checkpoint");
    redirect(&second);
    assert_eq!(inodes(), before);
    assert_eq!(
        git2::Repository::open(&checkout)
            .expect("valid replacement")
            .path()
            .canonicalize()
            .unwrap(),
        second.canonicalize().unwrap()
    );
    // Simulate a change after host preflight. The in-guest doctor
    // entry point must refuse the checkout it actually opens.
    let output = Command::new(BIN)
        .env("MARS_MACOS_NO_VM_BRIDGE", "1")
        .args([
            "doctor",
            "--repo",
            path,
            "--json",
            "--expect-checkout",
            identity,
        ])
        .output()
        .expect("run bound doctor");
    assert_eq!(
        output.status.code(),
        Some(119),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "the wrong checkout was not diagnosed"
    );
    let (success, _, stderr) = setup(&checkpoint, &["doctor"]);
    assert!(!success, "{stderr}");
    assert!(stderr.contains("not the verified selection"), "{stderr}");
    assert_eq!(std::fs::read(&checkpoint).expect("checkpoint"), snapshot);
}

/// On Windows the checkpoint must stay inside the per-user `%LOCALAPPDATA%`;
/// the boundary is checked before any directory is created.
#[cfg(target_os = "windows")]
#[test]
fn windows_checkpoints_outside_local_app_data_are_refused_before_creation() {
    let root = tempfile::tempdir().expect("tempdir");
    let local = root.path().join("local");
    std::fs::create_dir(&local).expect("mkdir");
    let outside = root.path().join("shared").join("first-run.json");
    let (success, _, stderr) = mars_in(
        Some(&local),
        &[
            "setup",
            "--checkpoint",
            outside.to_str().expect("UTF-8"),
            "start",
        ],
    );
    assert!(!success);
    assert!(stderr.contains("must be inside"), "{stderr}");
    assert!(!root.path().join("shared").exists());
}

/// Native Windows/WSL2 qualification of a successful selection and routed
/// doctor. It needs a real WSL2 distribution with systemd, Git and a guest
/// MARS of the same build, so it runs only when both variables are set:
/// `MARS_QUALIFICATION_WSL_DISTRO` names the distribution and
/// `MARS_QUALIFICATION_WSL_REPO` is a Windows drive path of a fixture
/// checkout. With `MARS_QUALIFICATION_DOCTOR_PASS=1` the guest doctor must
/// also pass. See docs/qualification/windows-wsl2.md.
#[test]
fn windows_wsl2_selection_and_doctor_qualification() {
    let (Some(distro), Some(repository)) = (
        std::env::var("MARS_QUALIFICATION_WSL_DISTRO").ok(),
        std::env::var("MARS_QUALIFICATION_WSL_REPO").ok(),
    ) else {
        return;
    };
    if !cfg!(target_os = "windows") {
        panic!("WSL2 qualification runs on Windows");
    }
    let root = tempfile::tempdir().expect("tempdir");
    let checkpoint = root.path().join("state").join("first-run.json");
    assert!(setup(&checkpoint, &["start"]).0);
    for step in [
        "detect-prerequisites",
        "prepare-execution-backend",
        "connect-provider",
    ] {
        assert!(setup(&checkpoint, &["record", step, "--completed", "observed"]).0);
    }
    let (success, selected, stderr) = setup(
        &checkpoint,
        &["select-repository", "--distro", &distro, &repository],
    );
    assert!(success, "{stderr}");
    let binding = &selected["checkpoint"]["wsl_selection"];
    assert_eq!(binding["distro"], distro.as_str());
    let guest = binding["guest_path"].as_str().expect("verified guest path");
    assert!(guest.starts_with('/'), "{guest}");

    // A different distribution is refused without recording anything.
    let (success, _, stderr) = setup(&checkpoint, &["doctor", "--distro", "NotTheSelection"]);
    assert!(!success);
    assert!(stderr.contains("--replace"), "{stderr}");
    let (_, status, _) = setup(&checkpoint, &["status"]);
    assert_eq!(status["next_step"]["outcome"]["status"], "Pending");

    let (success, doctor, stderr) = setup(&checkpoint, &["doctor"]);
    assert!(success, "{stderr}");
    let outcome = &doctor["checkpoint"]["steps"][4]["outcome"];
    eprintln!("guest doctor outcome: {outcome}");
    if std::env::var("MARS_QUALIFICATION_DOCTOR_PASS").as_deref() == Ok("1") {
        assert_eq!(outcome["status"], "Completed", "{outcome}");
    } else {
        assert!(
            matches!(outcome["status"].as_str(), Some("Completed" | "Blocked")),
            "{outcome}"
        );
    }
}

#[test]
fn setup_detect_is_read_only_and_records_only_the_detect_step() {
    let root = tempfile::tempdir().expect("tempdir");
    let checkpoint = root.path().join("state").join("first-run.json");

    // Without a checkpoint, detection reports and creates nothing.
    let (success, report, stderr) = setup(&checkpoint, &["detect"]);
    assert!(success, "{stderr}");
    assert_eq!(report["recording"], "not_started");
    assert_eq!(report["started"], false);
    assert_eq!(report["detection"]["schema"], 1);
    let checks = report["detection"]["checks"].as_array().expect("checks");
    assert!(!checks.is_empty());
    for check in checks {
        assert!(check["id"].is_string());
        assert!(["required", "advisory"].contains(&check["requirement"].as_str().unwrap_or("")));
        assert!(
            ["satisfied", "missing", "unknown"].contains(&check["status"].as_str().unwrap_or(""))
        );
        // Every unsatisfied check carries a structured remedy.
        assert_eq!(
            check["status"] != "satisfied",
            check["remediation"]["instructions"].is_string(),
            "{check}"
        );
    }
    assert!(
        !checkpoint.exists(),
        "detection must not create a checkpoint"
    );

    assert!(setup(&checkpoint, &["start"]).0);
    let platform = report["detection"]["platform"].clone();
    let (success, before, _) = setup(&checkpoint, &["status"]);
    assert!(success);
    assert_eq!(before["checkpoint"]["platform"], platform);

    // The detection provenance prefix is reserved for `mars setup detect`.
    let (success, _, _) = setup(
        &checkpoint,
        &[
            "record",
            "detect-prerequisites",
            "--completed",
            "read-only prerequisite detection: forged",
        ],
    );
    assert!(!success, "operators cannot forge detection provenance");

    // --no-record leaves the checkpoint byte-for-byte unchanged.
    let bytes = std::fs::read(&checkpoint).expect("checkpoint");
    let (success, report, stderr) = setup(&checkpoint, &["detect", "--no-record"]);
    assert!(success, "{stderr}");
    assert_eq!(report["recording"], "not_requested");
    assert_eq!(std::fs::read(&checkpoint).expect("checkpoint"), bytes);

    // Recording sets only DetectPrerequisites from Pending.
    let (success, recorded, stderr) = setup(&checkpoint, &["detect"]);
    assert!(success, "{stderr}");
    assert_eq!(recorded["recording"], "recorded");
    let steps = recorded["checkpoint"]["steps"].as_array().expect("steps");
    let outcome = &steps[0]["outcome"];
    assert_eq!(steps[0]["step"], "DetectPrerequisites");
    assert_eq!(outcome, &recorded["outcome"]);
    let text = outcome["summary"]
        .as_str()
        .or(outcome["reason"].as_str())
        .or(outcome["instructions"].as_str())
        .expect("recorded text");
    assert!(
        text.starts_with("read-only prerequisite detection: "),
        "{text}"
    );
    assert!(steps[1..]
        .iter()
        .all(|step| step["outcome"]["status"] == "Pending"));

    // A second detection supersedes only its own outcome; a completed step
    // stays unchanged.
    let (success, again, stderr) = setup(&checkpoint, &["detect"]);
    assert!(success, "{stderr}");
    match outcome["status"].as_str() {
        Some("Completed") => {
            assert_eq!(again["recording"], "already_completed");
            assert_eq!(again["checkpoint"], recorded["checkpoint"]);
        }
        Some("Blocked") => assert_eq!(again["recording"], "recorded"),
        Some("NeedsUserAction") => assert_eq!(again["recording"], "awaiting_user_action"),
        other => panic!("unexpected outcome {other:?}"),
    }

    // A checkpoint planning another backend is never written from here.
    let other_root = tempfile::tempdir().expect("tempdir");
    let other = other_root.path().join("state").join("first-run.json");
    let other_platform = if cfg!(target_os = "linux") {
        "windows-wsl2"
    } else {
        "linux"
    };
    assert!(setup(&other, &["start", "--platform", other_platform]).0);
    let bytes = std::fs::read(&other).expect("checkpoint");
    let (success, report, stderr) = setup(&other, &["detect"]);
    assert!(success, "{stderr}");
    assert_eq!(report["recording"], "other_backend");
    assert_eq!(std::fs::read(&other).expect("checkpoint"), bytes);

    // The text form names every check and the recording decision.
    let (success, text, stderr) = mars_in(
        Some(boundary(&checkpoint)),
        &[
            "setup",
            "--checkpoint",
            checkpoint.to_str().expect("UTF-8 path"),
            "detect",
            "--no-record",
        ],
    );
    assert!(success, "{stderr}");
    assert!(
        text.contains("read-only prerequisite detection for"),
        "{text}"
    );
    assert!(
        text.contains("detection: not recorded (--no-record)"),
        "{text}"
    );
}
