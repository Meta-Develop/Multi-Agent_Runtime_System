//! Read-only prerequisite detection for `mars setup detect`.
//!
//! Native collection only inspects fixed filesystem entries and kernel files.
//! On Windows it also lists WSL distributions through the OS system
//! directory's `wsl.exe` in a hidden, contained probe. It never installs
//! software, starts or boots a VM or distribution, elevates, opens a window,
//! authenticates, executes a provider CLI, or invokes the macOS VM bridge.
//! Evaluation is pure, so every platform's mapping is testable anywhere.

use super::{
    FirstRunCheckpoint, FirstRunError, HostPlatform, SetupStep, StepStatus, UserActionKind,
};
use serde::Serialize;

/// Marks checkpoint outcomes written by detection, so a later detection may
/// supersede its own observation but never an operator-recorded one.
pub const DETECTION_PREFIX: &str = "read-only prerequisite detection: ";
const MAX_OBSERVATION_CHARS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    /// Must be satisfied to complete `DetectPrerequisites`.
    Required,
    /// Reported for later steps; never blocks detection.
    Advisory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionStatus {
    Satisfied,
    Missing,
    /// The read-only observation could not decide.
    Unknown,
}

/// What the operator must do; never performed by detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationKind {
    Install,
    Configure,
    /// An elevated OS approval, such as a UAC prompt to enable WSL.
    OsApproval,
    /// An OS restart before the prerequisite can take effect.
    SystemRestart,
}

impl RemediationKind {
    fn label(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Configure => "configure",
            Self::OsApproval => "OS approval",
            Self::SystemRestart => "restart",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Remediation {
    pub kind: RemediationKind,
    pub instructions: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrerequisiteCheck {
    pub id: &'static str,
    pub requirement: Requirement,
    pub status: DetectionStatus,
    pub observation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectionReport {
    pub schema: u32,
    pub platform: HostPlatform,
    pub checks: Vec<PrerequisiteCheck>,
}

/// A fixed-path presence observation. Detection never executes the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    Present(String),
    Absent,
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxObservations {
    /// `/run/systemd/system` exists: systemd is the init system.
    pub systemd_booted: bool,
    /// The owner-private `/run/user/<uid>` runtime root.
    pub user_runtime: Result<String, String>,
    /// The systemd user manager's private socket or session bus.
    pub user_manager: Presence,
    /// The delegated cgroup v2 directory of the user manager.
    pub delegated_cgroup: Result<String, String>,
    /// Trusted root-owned containment helpers, by name.
    pub containment_helpers: Vec<(&'static str, bool)>,
    pub git: Presence,
    pub providers: Vec<(&'static str, Presence)>,
    pub wsl_guest: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsObservations {
    /// Trusted Git resolution under the macOS executable policy.
    pub git: Result<String, String>,
    pub limactl: Presence,
    pub vm_name: String,
    /// The Lima instance record (`<LIMA_HOME>/<vm>/lima.yaml`).
    pub vm_record: Presence,
    /// The Lima host-agent PID file: a running hint, never a status query.
    pub vm_running_hint: Presence,
    pub providers: Vec<(&'static str, Presence)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsObservations {
    /// The OS system directory's `wsl.exe`.
    pub wsl: Result<String, String>,
    /// `wsl.exe --list --verbose` output; `None` when not probed.
    pub distributions: Option<Result<String, String>>,
    /// `MARS_WSL_DISTRO`, or the WSL default when unset.
    pub requested_distro: Option<String>,
    pub git: Presence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observations {
    Linux(LinuxObservations),
    MacOs(MacOsObservations),
    Windows(WindowsObservations),
}

fn bounded(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_OBSERVATION_CHARS)
        .collect()
}

fn presence_text(presence: &Presence) -> String {
    match presence {
        Presence::Present(path) => format!("present at {}", bounded(path)),
        Presence::Absent => "not found at fixed entries".into(),
        Presence::Unknown(detail) => format!("unknown ({})", bounded(detail)),
    }
}

fn presence_status(presence: &Presence) -> DetectionStatus {
    match presence {
        Presence::Present(_) => DetectionStatus::Satisfied,
        Presence::Absent => DetectionStatus::Missing,
        Presence::Unknown(_) => DetectionStatus::Unknown,
    }
}

fn row(
    id: &'static str,
    requirement: Requirement,
    status: DetectionStatus,
    observation: String,
    remediation: (RemediationKind, &str),
) -> PrerequisiteCheck {
    PrerequisiteCheck {
        id,
        requirement,
        status,
        observation,
        remediation: (status != DetectionStatus::Satisfied).then(|| Remediation {
            kind: remediation.0,
            instructions: remediation.1.to_string(),
        }),
    }
}

fn providers_row(providers: &[(&'static str, Presence)], remedy: &str) -> PrerequisiteCheck {
    let present = providers
        .iter()
        .any(|(_, presence)| matches!(presence, Presence::Present(_)));
    let observation = providers
        .iter()
        .map(|(name, presence)| format!("{name}: {}", presence_text(presence)))
        .collect::<Vec<_>>()
        .join("; ");
    row(
        "provider_cli",
        Requirement::Advisory,
        if present {
            DetectionStatus::Satisfied
        } else {
            DetectionStatus::Missing
        },
        format!("{observation} (presence only; not executed or signed in)"),
        (RemediationKind::Install, remedy),
    )
}

fn result_row(
    id: &'static str,
    requirement: Requirement,
    result: &Result<String, String>,
    remediation: (RemediationKind, &str),
) -> PrerequisiteCheck {
    let (status, observation) = match result {
        Ok(value) => (DetectionStatus::Satisfied, bounded(value)),
        Err(error) => (DetectionStatus::Missing, bounded(error)),
    };
    row(id, requirement, status, observation, remediation)
}

fn linux(observations: &LinuxObservations) -> Vec<PrerequisiteCheck> {
    let session = observations.systemd_booted
        && observations.user_runtime.is_ok()
        && matches!(observations.user_manager, Presence::Present(_));
    let session_remedy = if observations.wsl_guest {
        "enable systemd in the WSL distribution ([boot] systemd=true in /etc/wsl.conf), restart the distribution with wsl.exe --terminate <distro>, and sign in as the ordinary user so the systemd user manager owns /run/user/<uid>"
    } else {
        "boot with systemd as PID 1 and sign in as the ordinary user so the systemd user manager owns /run/user/<uid>; for a headless account enable lingering with loginctl enable-linger <user>"
    };
    let missing_helpers: Vec<&str> = observations
        .containment_helpers
        .iter()
        .filter(|(_, trusted)| !trusted)
        .map(|(name, _)| *name)
        .collect();
    let mut filesystem = match &observations.user_runtime {
        Ok(path) => format!("owner-private runtime root {}", bounded(path)),
        Err(error) => bounded(error),
    };
    if observations.wsl_guest {
        filesystem.push_str("; WSL guest: keep --state-dir and the runtime root on Linux filesystems; Windows-drive repositories and worktrees need DrvFs metadata,umask=077");
    }
    vec![
        row(
            "systemd_user_session",
            Requirement::Required,
            if session {
                DetectionStatus::Satisfied
            } else {
                DetectionStatus::Missing
            },
            format!(
                "systemd init: {}; runtime root: {}; user manager: {}",
                observations.systemd_booted,
                match &observations.user_runtime {
                    Ok(path) => bounded(path),
                    Err(error) => bounded(error),
                },
                presence_text(&observations.user_manager)
            ),
            (RemediationKind::Configure, session_remedy),
        ),
        result_row(
            "cgroup_v2_delegation",
            Requirement::Required,
            &observations.delegated_cgroup,
            (
                RemediationKind::Configure,
                "use the unified cgroup v2 hierarchy with controller delegation to the systemd user manager, then run mars doctor to review its delegated cgroup row",
            ),
        ),
        row(
            "containment_helpers",
            Requirement::Required,
            if missing_helpers.is_empty() {
                DetectionStatus::Satisfied
            } else {
                DetectionStatus::Missing
            },
            if missing_helpers.is_empty() {
                "every strict containment helper resolves to a trusted root-owned fixed path".into()
            } else {
                format!(
                    "untrusted or missing at fixed paths: {}",
                    missing_helpers.join(", ")
                )
            },
            (
                RemediationKind::Install,
                "install the missing helpers from the distribution's root-owned packages (for example systemd and bubblewrap); mars doctor names each one",
            ),
        ),
        row(
            "git",
            Requirement::Required,
            presence_status(&observations.git),
            presence_text(&observations.git),
            (
                RemediationKind::Install,
                "install Git from the distribution packages, for example sudo apt install git",
            ),
        ),
        providers_row(
            &observations.providers,
            "install a supported provider CLI (Codex or Claude Code) at a standard location such as /usr/local/bin; sign in during ConnectProvider",
        ),
        row(
            "filesystem_readiness",
            Requirement::Advisory,
            if observations.user_runtime.is_ok() {
                DetectionStatus::Satisfied
            } else {
                DetectionStatus::Missing
            },
            filesystem,
            (
                RemediationKind::Configure,
                "provide an owner-private /run/user/<uid> runtime root and persistent owner-private Linux state directories; run mars doctor --repo PATH for storage and permission rows",
            ),
        ),
    ]
}

fn macos(observations: &MacOsObservations) -> Vec<PrerequisiteCheck> {
    let record = match &observations.vm_record {
        Presence::Present(path) => format!(
            "{} record present at {}; host agent: {} (status not queried; the VM is never started)",
            bounded(&observations.vm_name),
            bounded(path),
            presence_text(&observations.vm_running_hint)
        ),
        other => format!(
            "{} record {}",
            bounded(&observations.vm_name),
            presence_text(other)
        ),
    };
    vec![
        result_row(
            "git",
            Requirement::Required,
            &observations.git,
            (
                RemediationKind::Install,
                "install Git: Apple Command Line Tools (xcode-select --install shows a macOS approval dialog) or a root-owned Homebrew git",
            ),
        ),
        row(
            "linux_vm_tool",
            Requirement::Required,
            presence_status(&observations.limactl),
            format!(
                "limactl: {} (presence only; not executed)",
                presence_text(&observations.limactl)
            ),
            (
                RemediationKind::Install,
                "install Lima (brew install lima) under /opt/homebrew/bin or /usr/local/bin, or run setup on a Linux host instead (Option B in docs/qualification/macos.md)",
            ),
        ),
        row(
            "linux_vm_record",
            Requirement::Advisory,
            presence_status(&observations.vm_record),
            record,
            (
                RemediationKind::Configure,
                "provision the isolated Lima guest with the scripted setup in docs/qualification/macos.md during PrepareExecutionBackend; detection never creates, starts or modifies it",
            ),
        ),
        providers_row(
            &observations.providers,
            "install a supported provider CLI (Codex or Claude Code) or desktop app; the Linux guest still needs its own provider CLI and sign-in",
        ),
    ]
}

/// Why `wsl.exe --list --verbose` failed, from whatever text the probe kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListFailure {
    /// The WSL feature is off: needs OS approval (and possibly a restart).
    NotEnabled,
    /// WSL answers but no distribution is installed.
    NoDistributions,
    /// Not distinguishable: a block, never an inferred restart.
    Unknown,
}

fn classify_list_failure(text: &str) -> ListFailure {
    let lowered = text.to_ascii_lowercase();
    let any = |needles: &[&str]| needles.iter().any(|needle| lowered.contains(needle));
    if any(&[
        "no installed distributions",
        "has no installed distribution",
        "wsl_e_default_distro_not_found",
    ]) {
        ListFailure::NoDistributions
    } else if any(&[
        "not enabled",
        "optional component",
        "wsl_e_wsl_optional_component_required",
        "0x8007019e",
        "virtual machine platform",
    ]) {
        ListFailure::NotEnabled
    } else {
        ListFailure::Unknown
    }
}

fn windows(observations: &WindowsObservations) -> Vec<PrerequisiteCheck> {
    const ENABLE_WSL: &str = "from an elevated terminal, approve wsl.exe --install --no-distribution (UAC), restart Windows when prompted, then rerun mars setup detect";
    const PREPARE_DISTRO: &str = "prepare a headless WSL2 distribution with scripts/wsl/mars-wsl-setup.ps1 (or convert one with wsl.exe --set-version <distro> 2) and select it with MARS_WSL_DISTRO; existing distributions are preserved";
    let wsl = result_row(
        "wsl_executable",
        Requirement::Required,
        &observations.wsl,
        (RemediationKind::OsApproval, ENABLE_WSL),
    );
    let selected = observations
        .requested_distro
        .as_deref()
        .map_or_else(|| "the WSL default".to_string(), bounded);
    let distribution = match &observations.distributions {
        None => row(
            "wsl2_distribution",
            Requirement::Required,
            DetectionStatus::Unknown,
            "not checked: the system wsl.exe is unavailable".into(),
            (RemediationKind::Install, PREPARE_DISTRO),
        ),
        Some(Err(error)) => match classify_list_failure(error) {
            ListFailure::NotEnabled => row(
                "wsl2_distribution",
                Requirement::Required,
                DetectionStatus::Missing,
                format!("WSL is not enabled: {}", bounded(error)),
                (RemediationKind::OsApproval, ENABLE_WSL),
            ),
            ListFailure::NoDistributions => row(
                "wsl2_distribution",
                Requirement::Required,
                DetectionStatus::Missing,
                format!("no WSL distribution is installed: {}", bounded(error)),
                (RemediationKind::Install, PREPARE_DISTRO),
            ),
            ListFailure::Unknown => row(
                "wsl2_distribution",
                Requirement::Required,
                DetectionStatus::Unknown,
                format!(
                    "wsl.exe --list --verbose failed for an unclassified reason: {}",
                    bounded(error)
                ),
                (
                    RemediationKind::Configure,
                    "run wsl.exe --status and wsl.exe --update from your own terminal to see why listing failed; approve wsl.exe --install --no-distribution if WSL is not enabled, or prepare a distribution if none is installed, then rerun mars setup detect",
                ),
            ),
        },
        Some(Ok(table)) => {
            let selection = crate::wsl_route::distributions::distributions(table).and_then(
                |installed| {
                    crate::wsl_route::distributions::select_wsl2(
                        installed,
                        observations.requested_distro.as_deref(),
                    )
                },
            );
            match selection {
                Ok(distro) => row(
                    "wsl2_distribution",
                    Requirement::Required,
                    DetectionStatus::Satisfied,
                    format!(
                        "{} is installed as WSL2 (selected: {selected}; not started)",
                        bounded(&distro.name)
                    ),
                    (RemediationKind::Install, PREPARE_DISTRO),
                ),
                Err(error) => row(
                    "wsl2_distribution",
                    Requirement::Required,
                    DetectionStatus::Missing,
                    format!("{} (selected: {selected})", bounded(&error)),
                    (RemediationKind::Install, PREPARE_DISTRO),
                ),
            }
        }
    };
    vec![
        wsl,
        distribution,
        row(
            "git",
            Requirement::Advisory,
            presence_status(&observations.git),
            format!(
                "Git for Windows: {}; checkouts are verified with the WSL guest's Git",
                presence_text(&observations.git)
            ),
            (
                RemediationKind::Install,
                "install Git for Windows (for example winget install --id Git.Git -e) to manage Windows-drive repositories",
            ),
        ),
    ]
}

/// Maps observations to report rows; performs no host access.
pub fn evaluate(observations: &Observations) -> DetectionReport {
    let (platform, checks) = match observations {
        Observations::Linux(value) => (HostPlatform::Linux, linux(value)),
        Observations::MacOs(value) => (HostPlatform::MacOsInterim, macos(value)),
        Observations::Windows(value) => (HostPlatform::WindowsWsl2, windows(value)),
    };
    DetectionReport {
        schema: 1,
        platform,
        checks,
    }
}

impl DetectionReport {
    /// Required checks that are not satisfied.
    pub fn unmet(&self) -> impl Iterator<Item = &PrerequisiteCheck> {
        self.checks.iter().filter(|check| {
            check.requirement == Requirement::Required && check.status != DetectionStatus::Satisfied
        })
    }

    /// The `DetectPrerequisites` outcome this report supports. Any required
    /// OS approval or restart pauses for that user action; other unmet
    /// prerequisites block with numbered remediation steps.
    pub fn outcome(&self) -> StepStatus {
        let unmet: Vec<&PrerequisiteCheck> = self.unmet().collect();
        if unmet.is_empty() {
            let required: Vec<&str> = self
                .checks
                .iter()
                .filter(|check| check.requirement == Requirement::Required)
                .map(|check| check.id)
                .collect();
            let advisory: Vec<String> = self
                .checks
                .iter()
                .filter(|check| check.requirement == Requirement::Advisory)
                .map(|check| {
                    format!(
                        "{} {}",
                        check.id,
                        match check.status {
                            DetectionStatus::Satisfied => "satisfied",
                            DetectionStatus::Missing => "missing",
                            DetectionStatus::Unknown => "unknown",
                        }
                    )
                })
                .collect();
            return StepStatus::Completed {
                summary: format!(
                    "{DETECTION_PREFIX}all required prerequisites satisfied ({}); advisory: {}",
                    required.join(", "),
                    if advisory.is_empty() {
                        "none".to_string()
                    } else {
                        advisory.join(", ")
                    }
                ),
            };
        }
        let steps = unmet
            .iter()
            .enumerate()
            .map(|(index, check)| match &check.remediation {
                Some(remediation) => format!(
                    "{}. {} [{}]: {}",
                    index + 1,
                    check.id,
                    remediation.kind.label(),
                    remediation.instructions
                ),
                None => format!("{}. {}: {}", index + 1, check.id, check.observation),
            })
            .collect::<Vec<_>>()
            .join(" ");
        let kinds: Vec<RemediationKind> = unmet
            .iter()
            .filter_map(|check| check.remediation.as_ref().map(|r| r.kind))
            .collect();
        let action = if kinds.contains(&RemediationKind::OsApproval) {
            Some(UserActionKind::OsApproval)
        } else if kinds.contains(&RemediationKind::SystemRestart) {
            Some(UserActionKind::SystemRestart)
        } else {
            None
        };
        match action {
            Some(action_kind) => StepStatus::NeedsUserAction {
                action_kind,
                instructions: format!(
                    "{DETECTION_PREFIX}{steps} Then rerun mars setup detect; it confirms this step once every required prerequisite is observed."
                ),
            },
            None => StepStatus::Blocked {
                reason: format!(
                    "{DETECTION_PREFIX}missing required prerequisites: {steps} Then rerun mars setup detect."
                ),
            },
        }
    }
}

/// How a detection related to the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionRecording {
    /// The outcome was recorded on `DetectPrerequisites`.
    Recorded,
    /// `DetectPrerequisites` is already completed; nothing changed.
    AlreadyCompleted,
    /// A user action is pending and not yet observed; nothing changed.
    AwaitingUserAction,
    /// An operator-recorded block needs `mars setup clear`; nothing changed.
    OperatorBlocked,
    /// `--no-record` was given.
    NotRequested,
    /// No checkpoint exists; run `mars setup start` to record.
    NotStarted,
    /// The checkpoint plans another platform's backend.
    OtherBackend,
}

/// Applies a fresh detection to `DetectPrerequisites` while it is current.
///
/// A pending step records the outcome. A block or user action that an
/// earlier detection recorded is superseded by this fresh observation: a
/// block is replaced, and a pending OS approval or restart is confirmed once
/// every required prerequisite is observed. Operator-recorded outcomes and
/// completed steps never change. Returns whether anything changed.
pub fn apply_detection(
    checkpoint: &mut FirstRunCheckpoint,
    report: &DetectionReport,
) -> Result<DetectionRecording, FirstRunError> {
    checkpoint.validate()?;
    let Some(current) = checkpoint.next_resumable_step() else {
        return Ok(DetectionRecording::AlreadyCompleted);
    };
    if current.step != SetupStep::DetectPrerequisites {
        return Ok(DetectionRecording::AlreadyCompleted);
    }
    let outcome = report.outcome();
    let mut candidate = checkpoint.clone();
    let recording = match current.outcome.clone() {
        StepStatus::Pending => {
            candidate.record_step_outcome(SetupStep::DetectPrerequisites, outcome)?;
            DetectionRecording::Recorded
        }
        StepStatus::Blocked { reason } if reason.starts_with(DETECTION_PREFIX) => {
            candidate.clear_blocked_step(SetupStep::DetectPrerequisites)?;
            candidate.record_step_outcome(SetupStep::DetectPrerequisites, outcome)?;
            DetectionRecording::Recorded
        }
        StepStatus::Blocked { .. } => DetectionRecording::OperatorBlocked,
        StepStatus::NeedsUserAction {
            action_kind,
            instructions,
        } if instructions.starts_with(DETECTION_PREFIX) => match outcome {
            StepStatus::Completed { summary } => {
                candidate.complete_user_action(
                    SetupStep::DetectPrerequisites,
                    action_kind,
                    summary,
                )?;
                DetectionRecording::Recorded
            }
            _ => DetectionRecording::AwaitingUserAction,
        },
        StepStatus::NeedsUserAction { .. } => DetectionRecording::AwaitingUserAction,
        StepStatus::Completed { .. } => DetectionRecording::AlreadyCompleted,
    };
    *checkpoint = candidate;
    Ok(recording)
}

/// Fixed-path presence: the first executable regular file wins; an entry
/// that exists but cannot be classified is reported when nothing is found.
#[cfg(unix)]
fn probe_presence(candidates: &[std::path::PathBuf]) -> Presence {
    use std::os::unix::fs::PermissionsExt;

    let mut unknown = None;
    for candidate in candidates {
        let problem = match std::fs::metadata(candidate) {
            Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 => {
                return Presence::Present(candidate.display().to_string());
            }
            Ok(metadata)
                if metadata.is_dir() && candidate.extension().is_some_and(|e| e == "app") =>
            {
                return Presence::Present(candidate.display().to_string());
            }
            Ok(_) => "not an executable regular file".to_owned(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => error.to_string(),
        };
        unknown.get_or_insert_with(|| format!("{}: {problem}", candidate.display()));
    }
    unknown.map_or(Presence::Absent, Presence::Unknown)
}

#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
fn probe_presence(candidates: &[std::path::PathBuf]) -> Presence {
    let mut unknown = None;
    for candidate in candidates {
        match std::fs::metadata(candidate) {
            Ok(metadata) if metadata.is_file() => {
                return Presence::Present(candidate.display().to_string());
            }
            Ok(_) => {
                unknown.get_or_insert_with(|| format!("{}: not a file", candidate.display()));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                unknown.get_or_insert_with(|| format!("{}: {error}", candidate.display()));
            }
        }
    }
    unknown.map_or(Presence::Absent, Presence::Unknown)
}

/// An absolute directory from the environment, as a presence hint only.
#[cfg(any(unix, windows))]
#[cfg_attr(all(windows, test), allow(dead_code))]
fn env_directory(name: &str) -> Option<std::path::PathBuf> {
    std::env::var_os(name)
        .map(std::path::PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[cfg(unix)]
fn provider_presence(
    directories: &[std::path::PathBuf],
    apps: &[(&'static str, Vec<std::path::PathBuf>)],
) -> Vec<(&'static str, Presence)> {
    let mut providers: Vec<(&'static str, Presence)> = ["codex", "claude"]
        .into_iter()
        .map(|name| {
            let candidates: Vec<_> = directories.iter().map(|dir| dir.join(name)).collect();
            (name, probe_presence(&candidates))
        })
        .collect();
    providers.extend(
        apps.iter()
            .map(|(name, candidates)| (*name, probe_presence(candidates))),
    );
    providers
}

#[cfg(target_os = "linux")]
fn collect_linux() -> LinuxObservations {
    use std::path::{Path, PathBuf};

    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    let uid = unsafe { libc::geteuid() };
    let runtime = PathBuf::from(format!("/run/user/{uid}"));
    let user_manager = probe_any(&[runtime.join("systemd/private"), runtime.join("bus")]);
    let mut directories = vec![
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/run/current-system/sw/bin"),
    ];
    if let Some(home) = env_directory("HOME") {
        directories.push(home.join(".local/bin"));
        directories.push(home.join(".npm-global/bin"));
        directories.push(home.join(".nix-profile/bin"));
    }
    LinuxObservations {
        systemd_booted: Path::new("/run/systemd/system").is_dir(),
        user_runtime: crate::process_runner::trusted_linux_runtime_root()
            .map(|path| path.display().to_string())
            .map_err(|error| error.to_string()),
        user_manager,
        delegated_cgroup: crate::doctor::collect_delegated_cgroup()
            .map(|path| path.display().to_string())
            .map_err(|error| error.to_string()),
        containment_helpers: crate::process_runner::STRICT_CONTAINMENT_HELPERS
            .iter()
            .map(|(name, candidates)| {
                (
                    *name,
                    crate::process_runner::trusted_system_executable(name, candidates).is_ok(),
                )
            })
            .collect(),
        git: match crate::process_runner::trusted_system_executable(
            "git",
            &["/usr/bin/git", "/bin/git", "/run/current-system/sw/bin/git"],
        ) {
            Ok(path) => Presence::Present(path.display().to_string()),
            Err(error) => Presence::Unknown(error.to_string()),
        },
        providers: provider_presence(&directories, &[]),
        wsl_guest: std::env::var_os("WSL_DISTRO_NAME").is_some()
            || Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists(),
    }
}

/// Any existing entry (sockets included), without following a final link.
#[cfg(target_os = "linux")]
fn probe_any(candidates: &[std::path::PathBuf]) -> Presence {
    for candidate in candidates {
        match std::fs::symlink_metadata(candidate) {
            Ok(_) => return Presence::Present(candidate.display().to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Presence::Unknown(format!("{}: {error}", candidate.display())),
        }
    }
    Presence::Absent
}

/// Default MARS-managed Lima instance name (unified with Windows WSL2 `mars-runtime`).
#[cfg(any(target_os = "macos", test))]
const DEFAULT_LIMA_VM_NAME: &str = "mars-runtime";

/// Legacy macOS Lima instance name detected automatically when `mars-runtime` is absent.
#[cfg(any(target_os = "macos", test))]
const LEGACY_LIMA_VM_NAME: &str = "mars-linux";

#[cfg(any(target_os = "macos", test))]
fn is_valid_lima_vm_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

/// The Lima instance named like the macOS bridge's `MARS_LIMA_VM`.
#[cfg(any(target_os = "macos", test))]
fn lima_vm_name(configured: Option<&str>) -> String {
    configured
        .filter(|name| is_valid_lima_vm_name(name))
        .unwrap_or(DEFAULT_LIMA_VM_NAME)
        .to_string()
}

/// Resolve the macOS Lima instance and stat its record without executing `limactl`.
///
/// Honors a valid explicit `MARS_LIMA_VM` without fallback, and reports an
/// invalid explicit `MARS_LIMA_VM` as `Unknown("invalid MARS_LIMA_VM")`. When
/// unset, checks `mars-runtime` first and falls back to an existing
/// `mars-linux` record only when the `<lima_home>/mars-runtime` directory is
/// absent.
#[cfg(any(target_os = "macos", test))]
fn resolve_macos_lima_instance(
    configured: Option<&str>,
    lima_home: Option<&std::path::Path>,
) -> (String, Presence, Presence) {
    let explicit = configured.filter(|name| !name.trim().is_empty());
    if let Some(name) = explicit {
        if !is_valid_lima_vm_name(name) {
            return (
                DEFAULT_LIMA_VM_NAME.to_string(),
                Presence::Unknown("invalid MARS_LIMA_VM".into()),
                Presence::Unknown("invalid MARS_LIMA_VM".into()),
            );
        }
    }
    let Some(lima) = lima_home else {
        return (
            lima_vm_name(configured),
            Presence::Unknown("no absolute HOME or LIMA_HOME".into()),
            Presence::Unknown("no absolute HOME or LIMA_HOME".into()),
        );
    };
    let stat = |path: std::path::PathBuf| match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => Presence::Present(path.display().to_string()),
        Ok(_) => Presence::Unknown(format!("{}: not a regular file", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Presence::Absent,
        Err(error) => Presence::Unknown(format!("{}: {error}", path.display())),
    };
    if let Some(name) = explicit {
        let instance = lima.join(name);
        return (
            name.to_string(),
            stat(instance.join("lima.yaml")),
            stat(instance.join("ha.pid")),
        );
    }
    let default_instance = lima.join(DEFAULT_LIMA_VM_NAME);
    let default_dir_present = match std::fs::symlink_metadata(&default_instance) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    };
    let default_record = stat(default_instance.join("lima.yaml"));
    let default_running = stat(default_instance.join("ha.pid"));
    if !default_dir_present && matches!(default_record, Presence::Absent) {
        let legacy_instance = lima.join(LEGACY_LIMA_VM_NAME);
        let legacy_record = stat(legacy_instance.join("lima.yaml"));
        if matches!(legacy_record, Presence::Present(_)) {
            return (
                LEGACY_LIMA_VM_NAME.to_string(),
                legacy_record,
                stat(legacy_instance.join("ha.pid")),
            );
        }
    }
    (
        DEFAULT_LIMA_VM_NAME.to_string(),
        default_record,
        default_running,
    )
}

#[cfg(target_os = "macos")]
fn collect_macos() -> MacOsObservations {
    use std::path::PathBuf;

    let home = env_directory("HOME");
    let lima_home =
        env_directory("LIMA_HOME").or_else(|| home.as_ref().map(|home| home.join(".lima")));
    // Only stat the instance record; limactl and the VM bridge never run.
    let (vm_name, vm_record, vm_running_hint) = resolve_macos_lima_instance(
        std::env::var("MARS_LIMA_VM").ok().as_deref(),
        lima_home.as_deref(),
    );
    let mut directories = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    let mut claude_apps = vec![PathBuf::from("/Applications/Claude.app")];
    let mut codex_apps = vec![PathBuf::from("/Applications/Codex.app")];
    if let Some(home) = &home {
        directories.push(home.join(".local/bin"));
        claude_apps.push(home.join("Applications/Claude.app"));
        codex_apps.push(home.join("Applications/Codex.app"));
    }
    MacOsObservations {
        git: crate::merge::resolve_macos_trusted_executable("git")
            .map(|(path, _)| path.display().to_string())
            .map_err(|error| format!("{error:#}")),
        limactl: probe_presence(&[
            PathBuf::from("/opt/homebrew/bin/limactl"),
            PathBuf::from("/usr/local/bin/limactl"),
        ]),
        vm_name,
        vm_record,
        vm_running_hint,
        providers: provider_presence(
            &directories,
            &[
                ("Claude desktop", claude_apps),
                ("Codex desktop", codex_apps),
            ],
        ),
    }
}

#[cfg(all(target_os = "windows", not(test)))]
fn collect_windows() -> WindowsObservations {
    use std::time::{Duration, Instant};

    let wsl = crate::wsl_route::system_wsl().map(|path| path.display().to_string());
    // The contained probe resolves the system wsl.exe itself, hidden and
    // noninteractive; listing never starts a distribution.
    let distributions = wsl.is_ok().then(|| {
        crate::wsl_route::probe_contained(
            &["wsl.exe".to_string(), "--list".into(), "--verbose".into()],
            Instant::now() + Duration::from_secs(20),
            false,
        )
        .map_err(|error| error.to_string())
    });
    let mut git = Vec::new();
    for variable in ["ProgramFiles", "ProgramW6432"] {
        if let Some(base) = env_directory(variable) {
            git.push(base.join("Git").join("cmd").join("git.exe"));
        }
    }
    if let Some(base) = env_directory("LOCALAPPDATA") {
        git.push(
            base.join("Programs")
                .join("Git")
                .join("cmd")
                .join("git.exe"),
        );
    }
    WindowsObservations {
        wsl,
        distributions,
        requested_distro: std::env::var("MARS_WSL_DISTRO")
            .ok()
            .filter(|name| !name.is_empty()),
        git: probe_presence(&git),
    }
}

/// Unit tests never probe the host; the native transport is excluded.
#[cfg(all(target_os = "windows", test))]
fn collect_windows() -> WindowsObservations {
    WindowsObservations {
        wsl: Err("not observed in unit tests".into()),
        distributions: None,
        requested_distro: None,
        git: Presence::Absent,
    }
}

/// Collects this host's read-only observations.
pub fn collect_native() -> Option<Observations> {
    #[cfg(target_os = "linux")]
    {
        Some(Observations::Linux(collect_linux()))
    }
    #[cfg(target_os = "macos")]
    {
        Some(Observations::MacOs(collect_macos()))
    }
    #[cfg(target_os = "windows")]
    {
        Some(Observations::Windows(collect_windows()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

#[cfg(test)]
mod tests;
