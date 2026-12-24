//! End-to-end `mars setup` resume and `mars wsl plan` behavior through the binary.

use serde_json::Value;
use std::{path::Path, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_mars");

fn mars(arguments: &[&str]) -> (bool, String, String) {
    let output = Command::new(BIN)
        .args(arguments)
        .env_remove("MARS_WSL_DISTRO")
        .output()
        .expect("run mars");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn setup(checkpoint: &Path, arguments: &[&str]) -> (bool, Value, String) {
    let checkpoint = checkpoint.to_str().expect("UTF-8 path");
    let mut argv = vec!["setup", "--checkpoint", checkpoint, "--json"];
    argv.extend_from_slice(arguments);
    let (success, stdout, stderr) = mars(&argv);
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

    let (success, started, stderr) = setup(&checkpoint, &["start", "--platform", "linux"]);
    assert!(success, "{stderr}");
    assert_eq!(next_step(&started), "DetectPrerequisites");
    // Starting again resumes unchanged and refuses a different platform.
    assert!(setup(&checkpoint, &["start"]).0);
    let (success, _, stderr) = setup(&checkpoint, &["start", "--platform", "windows-wsl2"]);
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
    assert!(setup(&checkpoint, &["select-repository", "/srv/projects/app"]).0);
    let (success, selected, _) = setup(
        &checkpoint,
        &[
            "record",
            "select-repository",
            "--completed",
            "existing repo",
        ],
    );
    assert!(success);
    assert_eq!(next_step(&selected), "RunDoctorCheck");
    assert_eq!(
        selected["checkpoint"]["selected_repository"],
        "/srv/projects/app"
    );

    // Text status names the resumable step for a human.
    let (success, text, _) = mars(&[
        "setup",
        "--checkpoint",
        checkpoint.to_str().expect("UTF-8"),
        "status",
    ]);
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
    let not_a_repository = root.path().join("not a repository");
    std::fs::create_dir(&not_a_repository).expect("mkdir");
    let repository = not_a_repository.to_str().expect("UTF-8");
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
    assert!(setup(&checkpoint, &["select-repository", repository]).0);
    assert!(
        setup(
            &checkpoint,
            &["record", "select-repository", "--completed", "selected"]
        )
        .0
    );
    let (success, status, stderr) = setup(&checkpoint, &["doctor"]);
    assert!(success, "{stderr}");
    // stdout stays one JSON document; the doctor report goes to stderr.
    assert_eq!(status["next_step"]["step"], "RunDoctorCheck");
    assert_eq!(status["next_step"]["outcome"]["status"], "Blocked");
    let reason = status["next_step"]["outcome"]["reason"]
        .as_str()
        .expect("reason");
    assert!(reason.contains("repository"), "{reason}");
    assert!(stderr.contains("FAIL repository"), "{stderr}");
    // A blocked doctor step must be cleared explicitly before rerunning.
    let (success, _, stderr) = setup(&checkpoint, &["doctor"]);
    assert!(!success);
    assert!(stderr.contains("setup clear run-doctor-check"), "{stderr}");
}
