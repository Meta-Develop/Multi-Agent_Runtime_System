use super::*;

fn healthy_linux() -> LinuxObservations {
    LinuxObservations {
        systemd_booted: true,
        user_runtime: Ok("/run/user/1000".into()),
        user_manager: Presence::Present("/run/user/1000/systemd/private".into()),
        delegated_cgroup: Ok("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service".into()),
        containment_helpers: vec![("systemd-run", true), ("bwrap", true)],
        git: Presence::Present("/usr/bin/git".into()),
        providers: vec![
            ("codex", Presence::Present("/usr/local/bin/codex".into())),
            ("claude", Presence::Absent),
        ],
        wsl_guest: false,
    }
}

fn healthy_macos() -> MacOsObservations {
    MacOsObservations {
        git: Ok("/usr/bin/git".into()),
        limactl: Presence::Present("/opt/homebrew/bin/limactl".into()),
        vm_name: "mars-runtime".into(),
        vm_record: Presence::Present("/Users/example/.lima/mars-runtime/lima.yaml".into()),
        vm_running_hint: Presence::Absent,
        providers: vec![
            ("codex", Presence::Absent),
            ("claude", Presence::Absent),
            (
                "Claude desktop",
                Presence::Present("/Applications/Claude.app".into()),
            ),
        ],
    }
}

const DISTROS: &str =
    "  NAME            STATE           VERSION\n* ExampleLinux    Stopped         2\n  Legacy          Stopped         1\n";

fn healthy_windows() -> WindowsObservations {
    WindowsObservations {
        wsl: Ok(r"C:\Windows\System32\wsl.exe".into()),
        distributions: Some(Ok(DISTROS.into())),
        requested_distro: None,
        git: Presence::Absent,
    }
}

fn status<'a>(report: &'a DetectionReport, id: &str) -> &'a PrerequisiteCheck {
    report
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("missing {id}"))
}

fn blocked(outcome: StepStatus) -> String {
    match outcome {
        StepStatus::Blocked { reason } => reason,
        other => panic!("expected a block, got {other:?}"),
    }
}

fn needs(outcome: StepStatus) -> (UserActionKind, String) {
    match outcome {
        StepStatus::NeedsUserAction {
            action_kind,
            instructions,
        } => (action_kind, instructions),
        other => panic!("expected a user action, got {other:?}"),
    }
}

#[test]
fn linux_detection_completes_only_when_required_prerequisites_hold() {
    let report = evaluate(&Observations::Linux(healthy_linux()));
    assert_eq!(report.platform, HostPlatform::Linux);
    let ids: Vec<&str> = report.checks.iter().map(|check| check.id).collect();
    assert_eq!(
        ids,
        [
            "systemd_user_session",
            "cgroup_v2_delegation",
            "containment_helpers",
            "git",
            "provider_cli",
            "filesystem_readiness"
        ]
    );
    match report.outcome() {
        StepStatus::Completed { summary } => {
            assert!(summary.starts_with(DETECTION_PREFIX), "{summary}");
            assert!(summary.contains("systemd_user_session, cgroup_v2_delegation"));
            assert!(summary.contains("provider_cli satisfied"));
        }
        other => panic!("expected completion, got {other:?}"),
    }
    assert!(report
        .checks
        .iter()
        .all(|check| check.remediation.is_none()));

    // Advisory gaps never block detection.
    let mut advisory = healthy_linux();
    advisory.providers = vec![("codex", Presence::Absent), ("claude", Presence::Absent)];
    advisory.user_runtime = Err(
        "strict systemd containment requires an owner-private /run/user/<uid> runtime root".into(),
    );
    advisory.user_manager = Presence::Present("/run/user/1000/bus".into());
    let report = evaluate(&Observations::Linux(advisory));
    assert_eq!(
        status(&report, "provider_cli").status,
        DetectionStatus::Missing
    );
    // A missing runtime root also fails the required session check.
    assert_eq!(
        status(&report, "systemd_user_session").status,
        DetectionStatus::Missing
    );

    let mut missing = healthy_linux();
    missing.delegated_cgroup = Err("systemd user manager cgroup is not delegated".into());
    missing.git = Presence::Unknown(
        "trusted root-owned, non-writable executable git was not found at a fixed path".into(),
    );
    missing.containment_helpers[1].1 = false;
    missing.wsl_guest = true;
    let report = evaluate(&Observations::Linux(missing));
    let reason = blocked(report.outcome());
    assert!(reason.starts_with(DETECTION_PREFIX), "{reason}");
    assert!(
        reason.contains("1. cgroup_v2_delegation [configure]"),
        "{reason}"
    );
    assert!(
        reason.contains("2. containment_helpers [install]"),
        "{reason}"
    );
    assert!(reason.contains("3. git [install]"), "{reason}");
    assert!(reason.contains("rerun mars setup detect"), "{reason}");
    assert!(status(&report, "containment_helpers")
        .observation
        .contains("bwrap"));
    assert!(status(&report, "filesystem_readiness")
        .observation
        .contains("DrvFs metadata,umask=077"));

    let mut no_systemd = healthy_linux();
    no_systemd.systemd_booted = false;
    no_systemd.wsl_guest = true;
    let report = evaluate(&Observations::Linux(no_systemd));
    let check = status(&report, "systemd_user_session");
    assert_eq!(check.status, DetectionStatus::Missing);
    assert!(check
        .remediation
        .as_ref()
        .is_some_and(|remedy| remedy.instructions.contains("[boot] systemd=true")));
}

#[test]
fn macos_detection_reads_the_vm_record_without_requiring_it() {
    let report = evaluate(&Observations::MacOs(healthy_macos()));
    assert_eq!(report.platform, HostPlatform::MacOsInterim);
    assert!(matches!(report.outcome(), StepStatus::Completed { .. }));
    let record = status(&report, "linux_vm_record");
    assert_eq!(record.requirement, Requirement::Advisory);
    assert!(
        record.observation.contains("never started"),
        "{}",
        record.observation
    );
    assert_eq!(
        status(&report, "provider_cli").status,
        DetectionStatus::Satisfied
    );

    let mut missing = healthy_macos();
    missing.limactl = Presence::Absent;
    missing.vm_record = Presence::Absent;
    missing.git = Err("no trusted git".into());
    let report = evaluate(&Observations::MacOs(missing));
    let reason = blocked(report.outcome());
    assert!(reason.contains("1. git [install]"), "{reason}");
    assert!(reason.contains("2. linux_vm_tool [install]"), "{reason}");
    assert!(!reason.contains("linux_vm_record"), "advisory: {reason}");
    let record = status(&report, "linux_vm_record");
    assert_eq!(record.status, DetectionStatus::Missing);
    assert!(record
        .remediation
        .as_ref()
        .is_some_and(|remedy| remedy.instructions.contains("never creates, starts")));
}

#[test]
fn windows_detection_explains_os_approval_restart_and_install_actions() {
    let report = evaluate(&Observations::Windows(healthy_windows()));
    assert_eq!(report.platform, HostPlatform::WindowsWsl2);
    assert!(matches!(report.outcome(), StepStatus::Completed { .. }));
    assert!(status(&report, "wsl2_distribution")
        .observation
        .contains("ExampleLinux is installed as WSL2"));
    // Windows Git is advisory: checkouts are verified with the guest's Git.
    assert_eq!(status(&report, "git").requirement, Requirement::Advisory);

    let mut disabled = healthy_windows();
    disabled.wsl = Err("system wsl.exe is unavailable; enable WSL2 with OS approval".into());
    disabled.distributions = None;
    let report = evaluate(&Observations::Windows(disabled));
    assert_eq!(
        status(&report, "wsl2_distribution").status,
        DetectionStatus::Unknown
    );
    let (kind, instructions) = needs(report.outcome());
    assert_eq!(kind, UserActionKind::OsApproval);
    assert!(instructions.starts_with(DETECTION_PREFIX), "{instructions}");
    assert!(
        instructions.contains("1. wsl_executable [OS approval]"),
        "{instructions}"
    );
    assert!(instructions.contains("UAC"), "{instructions}");
    assert!(
        instructions.contains("2. wsl2_distribution [install]"),
        "{instructions}"
    );

    // A failed listing is classified, never assumed to be a restart.
    let mut not_enabled = healthy_windows();
    not_enabled.distributions = Some(Err(
        "The Windows Subsystem for Linux optional component is not enabled".into(),
    ));
    let report = evaluate(&Observations::Windows(not_enabled));
    assert_eq!(
        status(&report, "wsl2_distribution").status,
        DetectionStatus::Missing
    );
    let (kind, instructions) = needs(report.outcome());
    assert_eq!(kind, UserActionKind::OsApproval);
    assert!(instructions.contains("1. wsl2_distribution [OS approval]"));

    let mut no_distros = healthy_windows();
    no_distros.distributions = Some(Err(
        "Windows Subsystem for Linux has no installed distributions".into(),
    ));
    let report = evaluate(&Observations::Windows(no_distros));
    let reason = blocked(report.outcome());
    assert!(
        reason.contains("1. wsl2_distribution [install]"),
        "{reason}"
    );
    assert!(reason.contains("mars-wsl-setup.ps1"), "{reason}");

    let mut unknown = healthy_windows();
    unknown.distributions = Some(Err("WSL probe exited with status 1".into()));
    let report = evaluate(&Observations::Windows(unknown));
    assert_eq!(
        status(&report, "wsl2_distribution").status,
        DetectionStatus::Unknown
    );
    let reason = blocked(report.outcome());
    assert!(
        reason.contains("1. wsl2_distribution [configure]"),
        "{reason}"
    );
    assert!(!reason.contains("restart Windows"), "{reason}");

    for (requested, expected) in [
        (Some("Legacy"), "uses WSL1"),
        (Some("Absent"), "unavailable"),
    ] {
        let mut wrong = healthy_windows();
        wrong.requested_distro = requested.map(str::to_string);
        let report = evaluate(&Observations::Windows(wrong));
        let reason = blocked(report.outcome());
        assert!(
            reason.contains("1. wsl2_distribution [install]"),
            "{reason}"
        );
        assert!(reason.contains("mars-wsl-setup.ps1"), "{reason}");
        assert!(
            status(&report, "wsl2_distribution")
                .observation
                .contains(expected),
            "{expected}"
        );
    }
    let mut unparsable = healthy_windows();
    unparsable.distributions = Some(Ok("* broken".into()));
    assert!(matches!(
        evaluate(&Observations::Windows(unparsable)).outcome(),
        StepStatus::Blocked { .. }
    ));
}

#[test]
fn observations_are_bounded_and_control_free() {
    let mut hostile = healthy_linux();
    hostile.git = Presence::Present(format!("/usr/bin/git\n\u{1b}[31m{}", "x".repeat(4096)));
    let report = evaluate(&Observations::Linux(hostile));
    let observation = &status(&report, "git").observation;
    assert!(
        !observation.chars().any(char::is_control),
        "{observation:?}"
    );
    assert!(observation.chars().count() <= MAX_OBSERVATION_CHARS + 16);
    let json = serde_json::to_value(&report).expect("report JSON");
    assert_eq!(json["schema"], 1);
    assert_eq!(json["platform"], "Linux");
    assert_eq!(json["checks"][0]["requirement"], "required");
    assert_eq!(json["checks"][0]["status"], "satisfied");
    assert!(json["checks"][0].get("remediation").is_none());
}

#[test]
fn lima_vm_names_follow_the_bridge_rules() {
    assert_eq!(lima_vm_name(None), "mars-runtime");
    assert_eq!(lima_vm_name(Some("mars-linux")), "mars-linux");
    assert_eq!(lima_vm_name(Some("custom-vm.1")), "custom-vm.1");
    for invalid in ["", "-vm", "../vm", "vm name", &"v".repeat(129)] {
        assert_eq!(lima_vm_name(Some(invalid)), "mars-runtime", "{invalid}");
    }
}

#[test]
fn resolve_macos_lima_instance_prefers_mars_runtime_and_detects_legacy_mars_linux() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lima_home = dir.path();

    // Neither exists -> mars-runtime Absent.
    let (name, record, _) = resolve_macos_lima_instance(None, Some(lima_home));
    assert_eq!(name, "mars-runtime");
    assert_eq!(record, Presence::Absent);

    // Only legacy mars-linux exists -> auto-detects mars-linux.
    let legacy_dir = lima_home.join("mars-linux");
    std::fs::create_dir_all(&legacy_dir).expect("create legacy dir");
    std::fs::write(legacy_dir.join("lima.yaml"), "mounts: []\n").expect("write legacy yaml");
    let (name, record, _) = resolve_macos_lima_instance(None, Some(lima_home));
    assert_eq!(name, "mars-linux");
    assert!(matches!(record, Presence::Present(_)));

    // Explicit MARS_LIMA_VM=mars-runtime does NOT fall back to mars-linux.
    let (name, record, _) = resolve_macos_lima_instance(Some("mars-runtime"), Some(lima_home));
    assert_eq!(name, "mars-runtime");
    assert_eq!(record, Presence::Absent);

    // Invalid explicit MARS_LIMA_VM returns Unknown("invalid MARS_LIMA_VM") and does NOT fall back.
    for invalid in ["-vm", "../vm", "vm name", &"v".repeat(129)] {
        let (name, record, running) = resolve_macos_lima_instance(Some(invalid), Some(lima_home));
        assert_eq!(name, "mars-runtime", "{invalid}");
        assert_eq!(
            record,
            Presence::Unknown("invalid MARS_LIMA_VM".into()),
            "{invalid}"
        );
        assert_eq!(
            running,
            Presence::Unknown("invalid MARS_LIMA_VM".into()),
            "{invalid}"
        );
    }

    // Existing <lima_home>/mars-runtime directory without lima.yaml does NOT fall back to mars-linux.
    let rt_dir = lima_home.join("mars-runtime");
    std::fs::create_dir_all(&rt_dir).expect("create runtime dir");
    let (name, record, _) = resolve_macos_lima_instance(None, Some(lima_home));
    assert_eq!(name, "mars-runtime");
    assert_eq!(record, Presence::Absent);

    // When both mars-runtime and mars-linux exist with lima.yaml, mars-runtime wins when unset.
    std::fs::write(rt_dir.join("lima.yaml"), "mounts: []\n").expect("write runtime yaml");
    let (name, record, _) = resolve_macos_lima_instance(None, Some(lima_home));
    assert_eq!(name, "mars-runtime");
    assert!(matches!(record, Presence::Present(_)));

    // Explicit MARS_LIMA_VM=mars-linux still selects mars-linux when both exist.
    let (name, record, _) = resolve_macos_lima_instance(Some("mars-linux"), Some(lima_home));
    assert_eq!(name, "mars-linux");
    assert!(matches!(record, Presence::Present(_)));
}

fn unmet_linux() -> DetectionReport {
    let mut missing = healthy_linux();
    missing.git = Presence::Absent;
    evaluate(&Observations::Linux(missing))
}

fn disabled_windows() -> DetectionReport {
    let mut disabled = healthy_windows();
    disabled.wsl = Err("system wsl.exe is unavailable".into());
    disabled.distributions = None;
    evaluate(&Observations::Windows(disabled))
}

fn detect_outcome(checkpoint: &FirstRunCheckpoint) -> &StepStatus {
    &checkpoint.steps[0].outcome
}

#[test]
fn detection_records_and_supersedes_only_its_own_outcomes() {
    let healthy = evaluate(&Observations::Linux(healthy_linux()));
    // Pending: the outcome is recorded and the checkpoint stays valid.
    let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
    assert_eq!(
        apply_detection(&mut checkpoint, &unmet_linux()).expect("detection"),
        DetectionRecording::Recorded
    );
    assert!(matches!(
        detect_outcome(&checkpoint),
        StepStatus::Blocked { .. }
    ));
    let restored =
        FirstRunCheckpoint::from_json(&checkpoint.to_json().expect("json")).expect("valid");
    assert_eq!(restored, checkpoint);
    // A later detection supersedes its own block once resolved.
    assert_eq!(
        apply_detection(&mut checkpoint, &healthy).expect("detection"),
        DetectionRecording::Recorded
    );
    assert!(matches!(
        detect_outcome(&checkpoint),
        StepStatus::Completed { .. }
    ));
    assert_eq!(
        checkpoint.next_resumable_step().map(|step| step.step),
        Some(SetupStep::PrepareExecutionBackend)
    );
    // A completed step never changes, even when prerequisites regress.
    let before = checkpoint.clone();
    assert_eq!(
        apply_detection(&mut checkpoint, &unmet_linux()).expect("detection"),
        DetectionRecording::AlreadyCompleted
    );
    assert_eq!(checkpoint, before);

    // An operator-recorded block needs an explicit clear.
    let mut operator = FirstRunCheckpoint::new(HostPlatform::Linux);
    operator
        .record_step_outcome(
            SetupStep::DetectPrerequisites,
            StepStatus::Blocked {
                reason: "awaiting a hardware replacement".into(),
            },
        )
        .expect("operator block");
    let before = operator.clone();
    assert_eq!(
        apply_detection(&mut operator, &healthy).expect("detection"),
        DetectionRecording::OperatorBlocked
    );
    assert_eq!(operator, before);
}

#[test]
fn detection_confirms_its_pending_os_action_only_when_observed() {
    let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
    assert_eq!(
        apply_detection(&mut checkpoint, &disabled_windows()).expect("detection"),
        DetectionRecording::Recorded
    );
    assert!(matches!(
        detect_outcome(&checkpoint),
        StepStatus::NeedsUserAction {
            action_kind: UserActionKind::OsApproval,
            ..
        }
    ));
    // Still unobserved: the pending action and its instructions remain.
    let before = checkpoint.clone();
    assert_eq!(
        apply_detection(&mut checkpoint, &disabled_windows()).expect("detection"),
        DetectionRecording::AwaitingUserAction
    );
    assert_eq!(checkpoint, before);
    // Observed after approval and restart: the action is confirmed.
    let healthy = evaluate(&Observations::Windows(healthy_windows()));
    assert_eq!(
        apply_detection(&mut checkpoint, &healthy).expect("detection"),
        DetectionRecording::Recorded
    );
    match detect_outcome(&checkpoint) {
        StepStatus::Completed { summary } => assert!(summary.starts_with(DETECTION_PREFIX)),
        other => panic!("expected completion, got {other:?}"),
    }

    // An operator-recorded user action is never confirmed by detection.
    let mut operator = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
    operator
        .record_step_outcome(
            SetupStep::DetectPrerequisites,
            StepStatus::NeedsUserAction {
                action_kind: UserActionKind::SystemRestart,
                instructions: "restart after the firmware update".into(),
            },
        )
        .expect("operator action");
    let before = operator.clone();
    assert_eq!(
        apply_detection(&mut operator, &healthy).expect("detection"),
        DetectionRecording::AwaitingUserAction
    );
    assert_eq!(operator, before);
}
