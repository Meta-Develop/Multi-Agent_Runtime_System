//! `mars setup` (resumable first-run checkpoint) and `mars wsl` (native
//! Windows route into an explicit WSL2 distribution).

use crate::first_run::{
    detect::{self, DetectionRecording, DetectionReport, DetectionStatus},
    store::{self, CheckpointStore},
    FirstRunCheckpoint, HostPlatform, SetupStep, StepStatus, UninstallPlan, UserActionKind,
    WslSelection,
};
use crate::wsl_route::{
    self,
    distributions::Distribution,
    managed_distro::{
        plan_managed_distro_staged_import, valid_inventory_distro_name,
        validate_managed_distro_name, validate_windows_rootfs_path, verify_rootfs_archive_sha256,
        ManagedDistroInventory, ManagedDistroLayout, ManagedDistroRootfsSpec,
        StagedManagedDistroImportPlan, WslOnboardingChecklist, WslOnboardingStatus,
        WslPrerequisiteProbe, MARS_MANAGED_WSL_DISTRO_NAME,
    },
    LaunchOutcome, LaunchOutput, Refusal, RouteRequest, RouteWarning, VerifiedCheckout,
};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_UNINSTALL_PLAN_BYTES: u64 = 256 * 1024;
/// Upper bound for the guest doctor; the owned scope is stopped afterwards.
const SETUP_DOCTOR_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Exit status for a route stopped by `--timeout`, as timeout(1) uses.
const EXIT_TIMED_OUT: i32 = 124;
/// Exit status for an operator-cancelled route (128 + SIGINT).
const EXIT_CANCELLED: i32 = 130;

#[derive(Debug, Args)]
pub(super) struct SetupCommand {
    /// First-run checkpoint file; defaults to owner-private per-user state.
    #[arg(long, value_name = "FILE")]
    checkpoint: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
    #[command(subcommand)]
    command: SetupSubcommand,
}

#[derive(Debug, Subcommand)]
enum SetupSubcommand {
    /// Show saved progress and the next step to resume.
    Status,
    /// Create the checkpoint for this host, or resume an existing one unchanged.
    Start(SetupStartArgs),
    /// Detect host prerequisites read-only and record DetectPrerequisites.
    Detect(SetupDetectArgs),
    /// Record an observed outcome for the current step.
    Record(SetupRecordArgs),
    /// Confirm that a requested approval, restart, sign-in or selection happened.
    Confirm(SetupConfirmArgs),
    /// Permit a retry after resolving the recorded cause of a blocked step.
    Clear(SetupStepArgs),
    /// Verify a Git checkout in the backend and record it as the selection.
    SelectRepository(SetupSelectArgs),
    /// Run doctor against the selected repository and record the result.
    Doctor(SetupDoctorArgs),
    /// Validate an upgrade/uninstall plan without removing anything.
    CheckUninstallPlan(SetupPlanArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PlatformArg {
    WindowsWsl2,
    Linux,
    MacosInterim,
}

impl From<PlatformArg> for HostPlatform {
    fn from(value: PlatformArg) -> Self {
        match value {
            PlatformArg::WindowsWsl2 => Self::WindowsWsl2,
            PlatformArg::Linux => Self::Linux,
            PlatformArg::MacosInterim => Self::MacOsInterim,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum StepArg {
    DetectPrerequisites,
    PrepareExecutionBackend,
    ConnectProvider,
    SelectRepository,
    RunDoctorCheck,
    FirstReviewedTask,
}

impl From<StepArg> for SetupStep {
    fn from(value: StepArg) -> Self {
        match value {
            StepArg::DetectPrerequisites => Self::DetectPrerequisites,
            StepArg::PrepareExecutionBackend => Self::PrepareExecutionBackend,
            StepArg::ConnectProvider => Self::ConnectProvider,
            StepArg::SelectRepository => Self::SelectRepository,
            StepArg::RunDoctorCheck => Self::RunDoctorCheck,
            StepArg::FirstReviewedTask => Self::FirstReviewedTask,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ActionArg {
    OsApproval,
    SystemRestart,
    ProviderSignIn,
    RepositorySelection,
}

impl From<ActionArg> for UserActionKind {
    fn from(value: ActionArg) -> Self {
        match value {
            ActionArg::OsApproval => Self::OsApproval,
            ActionArg::SystemRestart => Self::SystemRestart,
            ActionArg::ProviderSignIn => Self::ProviderSignIn,
            ActionArg::RepositorySelection => Self::RepositorySelection,
        }
    }
}

#[derive(Debug, Args)]
struct SetupStartArgs {
    /// Override host detection, for example to plan a remote backend.
    #[arg(long, value_enum)]
    platform: Option<PlatformArg>,
}

#[derive(Debug, Args)]
struct SetupDetectArgs {
    /// Report only; never write the checkpoint.
    #[arg(long)]
    no_record: bool,
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("outcome").required(true).args(["completed", "needs_user_action", "blocked"])))]
struct SetupRecordArgs {
    #[arg(value_enum)]
    step: StepArg,
    /// Observed completion summary.
    #[arg(long, value_name = "SUMMARY")]
    completed: Option<String>,
    /// Pause for a user action; requires --instructions.
    #[arg(long, value_enum, requires = "instructions")]
    needs_user_action: Option<ActionArg>,
    #[arg(long)]
    instructions: Option<String>,
    /// Observed cause that must be resolved before retrying.
    #[arg(long, value_name = "REASON")]
    blocked: Option<String>,
}

#[derive(Debug, Args)]
struct SetupConfirmArgs {
    #[arg(value_enum)]
    step: StepArg,
    #[arg(long, value_enum)]
    action: ActionArg,
    #[arg(long)]
    summary: String,
}

#[derive(Debug, Args)]
struct SetupStepArgs {
    #[arg(value_enum)]
    step: StepArg,
}

#[derive(Debug, Args)]
struct SetupSelectArgs {
    /// Absolute repository path; on Windows a drive path such as C:\src\app.
    path: String,
    /// Replace a completed selection; invalidates the doctor result for the old one.
    #[arg(long)]
    replace: bool,
    /// WSL2 distribution that verifies the checkout (default: MARS_WSL_DISTRO).
    #[arg(long, env = "MARS_WSL_DISTRO")]
    distro: Option<String>,
}

#[derive(Debug, Args)]
struct SetupDoctorArgs {
    /// Must match the distribution the selection was verified in (default:
    /// MARS_WSL_DISTRO); reselect with --replace to change it.
    #[arg(long, env = "MARS_WSL_DISTRO")]
    distro: Option<String>,
    /// Absolute guest MARS path; otherwise a trusted default is resolved.
    #[arg(long)]
    wsl_mars: Option<String>,
}

#[derive(Debug, Args)]
struct SetupPlanArgs {
    /// JSON UninstallPlan with managed_paths and preserved_user_assets.
    plan: PathBuf,
}

impl SetupCommand {
    pub(super) fn run(self) -> Result<()> {
        let path = match self.checkpoint {
            Some(path) => path,
            None => {
                let platform = HostPlatform::current()
                    .context("first-run setup is unsupported on this operating system")?;
                store::default_checkpoint_path(platform, |name| std::env::var_os(name))
                    .context("cannot locate per-user state; pass --checkpoint FILE")?
            }
        };
        let path = std::path::absolute(&path)
            .with_context(|| format!("cannot resolve checkpoint path {}", path.display()))?;
        let store = CheckpointStore::new(&path)?;
        let json = self.json;
        let checkpoint = match self.command {
            SetupSubcommand::Status => store.load()?,
            SetupSubcommand::Start(args) => {
                let requested = args.platform.map(HostPlatform::from);
                let platform = match requested.or_else(HostPlatform::current) {
                    Some(platform) => platform,
                    None => bail!("pass --platform on this operating system"),
                };
                // Never recreate a checkpoint; that would skip a recorded failure.
                let checkpoint = store.create(&FirstRunCheckpoint::new(platform))?;
                if requested.is_some_and(|platform| platform != checkpoint.platform) {
                    bail!(
                        "existing checkpoint {} is for {:?}; resume it instead of starting {:?}",
                        path.display(),
                        checkpoint.platform,
                        platform
                    );
                }
                Some(checkpoint)
            }
            SetupSubcommand::Record(args) => Some(store.update(None, |checkpoint| {
                let claims_detection = [&args.completed, &args.blocked, &args.instructions]
                    .into_iter()
                    .flatten()
                    .any(|text| text.starts_with(detect::DETECTION_PREFIX));
                if claims_detection {
                    bail!("the detection provenance prefix is reserved for mars setup detect");
                }
                let outcome = match (args.completed, args.needs_user_action, args.blocked) {
                    (Some(summary), None, None) => StepStatus::Completed { summary },
                    (None, Some(action), None) => StepStatus::NeedsUserAction {
                        action_kind: action.into(),
                        instructions: args.instructions.unwrap_or_default(),
                    },
                    (None, None, Some(reason)) => StepStatus::Blocked { reason },
                    _ => bail!("record exactly one outcome"),
                };
                checkpoint.record_step_outcome(args.step.into(), outcome)?;
                Ok(())
            })?),
            SetupSubcommand::Confirm(args) => Some(store.update(None, |checkpoint| {
                if detection_pause_blocks_confirm(checkpoint, args.step.into()) {
                    bail!(
                        "this pause was recorded by prerequisite detection; perform the action and rerun mars setup detect, which confirms it once every required prerequisite is observed"
                    );
                }
                checkpoint.complete_user_action(
                    args.step.into(),
                    args.action.into(),
                    args.summary,
                )?;
                Ok(())
            })?),
            SetupSubcommand::Clear(args) => Some(store.update(None, |checkpoint| {
                checkpoint.clear_blocked_step(args.step.into())?;
                Ok(())
            })?),
            SetupSubcommand::Detect(args) => {
                let observations = detect::collect_native()
                    .context("prerequisite detection is unsupported on this operating system")?;
                let report = detect::evaluate(&observations);
                let (recording, checkpoint) = record_detection(&store, &report, args.no_record)?;
                return print_detection(&path, &report, recording, checkpoint.as_ref(), json);
            }
            SetupSubcommand::SelectRepository(args) => Some(select_repository(&store, args)?),
            SetupSubcommand::Doctor(args) => {
                // Observe without the lock, then record only if nothing
                // changed meanwhile, so a delayed doctor never overwrites a
                // newer recorded transition.
                let snapshot = existing(&store)?;
                let outcome = run_setup_doctor(&snapshot, args)?;
                Some(store.update(Some(&snapshot), |checkpoint| {
                    checkpoint.record_step_outcome(SetupStep::RunDoctorCheck, outcome)?;
                    Ok(())
                })?)
            }
            SetupSubcommand::CheckUninstallPlan(args) => {
                return check_uninstall_plan(&args.plan, json)
            }
        };
        print_status(&path, checkpoint.as_ref(), json)
    }
}

/// Records a fresh detection on `DetectPrerequisites` when the checkpoint
/// exists, plans this host, and the step accepts it. The observation ran
/// without the lock, so it is recorded only if nothing changed meanwhile;
/// an unchanged checkpoint is not rewritten.
fn record_detection(
    store: &CheckpointStore,
    report: &DetectionReport,
    no_record: bool,
) -> Result<(DetectionRecording, Option<FirstRunCheckpoint>)> {
    let snapshot = store.load()?;
    let Some(snapshot) = snapshot else {
        return Ok((DetectionRecording::NotStarted, None));
    };
    if no_record {
        return Ok((DetectionRecording::NotRequested, Some(snapshot)));
    }
    if snapshot.platform != report.platform {
        return Ok((DetectionRecording::OtherBackend, Some(snapshot)));
    }
    let mut candidate = snapshot.clone();
    let recording = detect::apply_detection(&mut candidate, report)?;
    if recording != DetectionRecording::Recorded {
        return Ok((recording, Some(snapshot)));
    }
    let written = store.update(Some(&snapshot), |checkpoint| {
        detect::apply_detection(checkpoint, report)?;
        Ok(())
    })?;
    Ok((recording, Some(written)))
}

/// A pause recorded by prerequisite detection is confirmed only by a fresh
/// `mars setup detect` that observes every required prerequisite; an operator
/// `confirm` must never complete it while prerequisites may still be missing.
fn detection_pause_blocks_confirm(checkpoint: &FirstRunCheckpoint, step: SetupStep) -> bool {
    step == SetupStep::DetectPrerequisites
        && checkpoint.steps.iter().any(|entry| {
            entry.step == SetupStep::DetectPrerequisites
                && matches!(
                    &entry.outcome,
                    StepStatus::NeedsUserAction { instructions, .. }
                        if instructions.starts_with(detect::DETECTION_PREFIX)
                )
        })
}

fn recording_note(recording: DetectionRecording, platform: HostPlatform) -> String {
    match recording {
        DetectionRecording::Recorded => "recorded on DetectPrerequisites".into(),
        DetectionRecording::AlreadyCompleted => {
            "DetectPrerequisites is already completed; report only".into()
        }
        DetectionRecording::AwaitingUserAction => {
            "DetectPrerequisites awaits its recorded user action; perform it, then rerun mars setup detect, which confirms it once every required prerequisite is observed (an operator-recorded action can be confirmed with mars setup confirm)".into()
        }
        DetectionRecording::OperatorBlocked => {
            "DetectPrerequisites has an operator-recorded block; resolve it and run mars setup clear detect-prerequisites before detecting again".into()
        }
        DetectionRecording::NotRequested => "not recorded (--no-record)".into(),
        DetectionRecording::NotStarted => {
            "not recorded: no checkpoint; run mars setup start, then detect again".into()
        }
        DetectionRecording::OtherBackend => format!(
            "not recorded: the checkpoint plans another backend; run mars setup detect on that host ({platform:?} observed here)"
        ),
    }
}

fn detection_status_label(status: DetectionStatus) -> &'static str {
    match status {
        DetectionStatus::Satisfied => "OK",
        DetectionStatus::Missing => "MISSING",
        DetectionStatus::Unknown => "UNKNOWN",
    }
}

fn render_detection(report: &DetectionReport, recording: DetectionRecording) -> String {
    let mut text = format!(
        "read-only prerequisite detection for {:?} (nothing was installed, started or elevated)\n",
        report.platform
    );
    for check in &report.checks {
        let requirement = match check.requirement {
            detect::Requirement::Required => "required",
            detect::Requirement::Advisory => "advisory",
        };
        text.push_str(&format!(
            "{} {} ({requirement}): {}\n",
            detection_status_label(check.status),
            check.id,
            check.observation
        ));
        if let Some(remediation) = &check.remediation {
            text.push_str(&format!(
                "    remedy ({:?}): {}\n",
                remediation.kind, remediation.instructions
            ));
        }
    }
    text.push_str(&format!(
        "detection: {}\n",
        recording_note(recording, report.platform)
    ));
    text
}

fn print_detection(
    path: &Path,
    report: &DetectionReport,
    recording: DetectionRecording,
    checkpoint: Option<&FirstRunCheckpoint>,
    json: bool,
) -> Result<()> {
    if json {
        let value = serde_json::json!({
            "schema": 1,
            "checkpoint_path": path.display().to_string(),
            "detection": report,
            "outcome": report.outcome(),
            "recording": recording,
            "recording_note": recording_note(recording, report.platform),
            "started": checkpoint.is_some(),
            "next_step": checkpoint.and_then(FirstRunCheckpoint::next_resumable_step),
            "checkpoint": checkpoint,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
        Ok(())
    } else {
        print!("{}", render_detection(report, recording));
        print_status(path, checkpoint, false)
    }
}

fn existing(store: &CheckpointStore) -> Result<FirstRunCheckpoint> {
    store.load()?.with_context(|| {
        format!(
            "no first-run checkpoint at {}; run mars setup start",
            store.path().display()
        )
    })
}

fn require_backend_host(checkpoint: &FirstRunCheckpoint, action: &str) -> Result<()> {
    if Some(checkpoint.platform) != HostPlatform::current() {
        bail!(
            "this checkpoint plans a {:?} backend; run mars setup {action} on that host",
            checkpoint.platform
        );
    }
    Ok(())
}

/// Verifies the local checkout and binds the metadata it actually resolves.
fn verify_local_checkout(path: &str) -> Result<String> {
    let repository = crate::first_run::checkout::open_exact(Path::new(path))?;
    crate::first_run::checkout::identity(&repository)
}

/// A checkout verified in the checkpoint's backend.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedSelection {
    summary: String,
    /// Where a Windows/WSL2 selection resolved; doctor is bound to it.
    wsl: Option<WslSelection>,
    /// The checkout's identity in its backend; doctor is bound to it.
    identity: Option<String>,
}

/// Verifies the checkout in the checkpoint's backend before recording it.
fn verify_selection(
    checkpoint: &FirstRunCheckpoint,
    args: &SetupSelectArgs,
) -> Result<VerifiedSelection> {
    require_backend_host(checkpoint, "select-repository")?;
    if checkpoint.platform == HostPlatform::WindowsWsl2 {
        let distro = args
            .distro
            .clone()
            .context("select the WSL2 distribution with --distro or MARS_WSL_DISTRO")?;
        let checkout = verify_wsl_checkout(&distro, &args.path)?;
        return Ok(VerifiedSelection {
            summary: format!(
                "verified Git checkout {} (guest {}) in {distro}",
                args.path, checkout.path
            ),
            wsl: Some(WslSelection {
                distro,
                guest_path: checkout.path,
            }),
            identity: Some(checkout.identity),
        });
    }
    let identity = verify_local_checkout(&args.path)?;
    Ok(VerifiedSelection {
        summary: format!("verified Git checkout at {}", args.path),
        wsl: None,
        identity: Some(identity),
    })
}

fn select_repository(store: &CheckpointStore, args: SetupSelectArgs) -> Result<FirstRunCheckpoint> {
    let snapshot = existing(store)?;
    // Lexical validation and step checks first: no probe for a refused change.
    let mut candidate = snapshot.clone();
    let pending = VerifiedSelection {
        summary: "verification pending".into(),
        wsl: None,
        identity: None,
    };
    apply_selection(&mut candidate, &args, &pending)?;
    let verified = verify_selection(&snapshot, &args)?;
    store.update(Some(&snapshot), |checkpoint| {
        apply_selection(checkpoint, &args, &verified)
    })
}

/// Records a verified selection and its backend binding: completes the
/// current step, or with `--replace` replaces a completed one and
/// invalidates its doctor result.
fn apply_selection(
    checkpoint: &mut FirstRunCheckpoint,
    args: &SetupSelectArgs,
    verified: &VerifiedSelection,
) -> Result<()> {
    let summary = verified.summary.as_str();
    let current = checkpoint.next_resumable_step().map(|step| step.step);
    if current == Some(SetupStep::SelectRepository) {
        let mut candidate = checkpoint.clone();
        candidate.select_repository_at(args.path.clone(), verified.wsl.clone())?;
        if let Some(identity) = &verified.identity {
            candidate.record_checkout_identity(identity.clone())?;
        }
        let summary = summary.to_string();
        match candidate.next_resumable_step().map(|step| &step.outcome) {
            Some(StepStatus::NeedsUserAction { .. }) => candidate.complete_user_action(
                SetupStep::SelectRepository,
                UserActionKind::RepositorySelection,
                summary,
            )?,
            _ => candidate.record_step_outcome(
                SetupStep::SelectRepository,
                StepStatus::Completed { summary },
            )?,
        }
        *checkpoint = candidate;
        return Ok(());
    }
    let selected = checkpoint.steps.iter().any(|entry| {
        entry.step == SetupStep::SelectRepository
            && matches!(entry.outcome, StepStatus::Completed { .. })
    });
    if !selected {
        bail!("complete the earlier setup steps before selecting a repository");
    }
    if !args.replace {
        bail!(
            "a repository is already selected; pass --replace to change it, which invalidates the doctor result for the old selection"
        );
    }
    let mut candidate = checkpoint.clone();
    candidate.reselect_repository_at(
        args.path.clone(),
        verified.wsl.clone(),
        format!("replaced selection; {summary}"),
    )?;
    if let Some(identity) = &verified.identity {
        candidate.record_checkout_identity(identity.clone())?;
    }
    *checkpoint = candidate;
    Ok(())
}

fn require_doctor_step(checkpoint: &FirstRunCheckpoint) -> Result<String> {
    match checkpoint.next_resumable_step() {
        Some(step) if step.step == SetupStep::RunDoctorCheck => {}
        Some(step) => bail!(
            "the current setup step is {:?}, not RunDoctorCheck",
            step.step
        ),
        None => bail!("first-run setup is already complete"),
    }
    if let Some(StepStatus::Blocked { reason }) =
        checkpoint.next_resumable_step().map(|step| &step.outcome)
    {
        bail!("doctor step is blocked: {reason}; resolve it and run mars setup clear run-doctor-check");
    }
    checkpoint
        .selected_repository
        .clone()
        .context("select a repository before running doctor")
}

/// Runs doctor where the checkpoint's backend lives and maps it to an outcome.
/// The selected checkout's identity is verified before doctor and again
/// after it, so doctor never diagnoses another checkout in its place.
fn run_setup_doctor(checkpoint: &FirstRunCheckpoint, args: SetupDoctorArgs) -> Result<StepStatus> {
    let repository = require_doctor_step(checkpoint)?;
    require_backend_host(checkpoint, "doctor")?;
    if checkpoint.platform == HostPlatform::WindowsWsl2 {
        return with_native_wsl_host(|host| {
            run_wsl_doctor(
                checkpoint,
                &repository,
                args,
                host,
                &format!("mars {}", crate::build_identity::LONG_VERSION),
            )
        });
    }
    if let Some(blocked) = prepare_local_doctor(checkpoint, &repository, &verify_local_checkout)? {
        return Ok(blocked);
    }
    // The report goes to stderr so stdout stays the setup status (or its JSON).
    let mut stderr = std::io::stderr();
    let expected = checkpoint
        .checkout_identity
        .as_deref()
        .context("missing checkout identity")?;
    let failures =
        crate::doctor::report_bound_failures(Path::new(&repository), expected, false, &mut stderr)?;
    require_unchanged_after_doctor(checkpoint, &repository, verify_local_checkout(&repository))?;
    Ok(doctor_outcome(&failures))
}

fn run_wsl_doctor(
    checkpoint: &FirstRunCheckpoint,
    repository: &str,
    args: SetupDoctorArgs,
    host: &dyn wsl_route::WslHost,
    native_version: &str,
) -> Result<StepStatus> {
    // One console cancellation guard covers the checkout probes and launch.
    let verify = |distro: &str, path: &str| Ok(wsl_route::verify_checkout(host, distro, path)?);
    let request = match prepare_wsl_doctor(checkpoint, repository, args, &verify)? {
        WslDoctor::Run(request) => request,
        WslDoctor::Record(outcome) => return Ok(outcome),
    };
    let result = wsl_route::execute(&request, host, native_version, &mut emit_warning);
    let outcome = route_doctor_outcome(result.map_err(Into::into))?;
    let after = verify(&request.distro, repository).and_then(|checkout| {
        if checkout.path == request.repo {
            Ok(checkout.identity)
        } else {
            bail!("{repository} now resolves to {}", checkout.path)
        }
    });
    require_unchanged_after_doctor(checkpoint, repository, after)?;
    Ok(outcome)
}

/// How to bind the checkout again after a refused revalidation.
fn reselect_hint(checkpoint: &FirstRunCheckpoint, repository: &str) -> String {
    let distro = if checkpoint.platform == HostPlatform::WindowsWsl2 {
        " --distro DISTRO"
    } else {
        ""
    };
    format!(
        "run mars setup select-repository --replace{distro} {repository} to verify and bind the checkout"
    )
}

/// Requires the checkout now at the selected path to be the verified one.
/// A refusal records nothing and requires an explicit reselection.
fn require_selected_identity(
    checkpoint: &FirstRunCheckpoint,
    repository: &str,
    identity: &str,
) -> Result<()> {
    let reselect = reselect_hint(checkpoint, repository);
    match checkpoint.checkout_identity.as_deref() {
        None => bail!(
            "the selected repository {repository} has no recorded checkout identity (it was selected before identities were recorded); {reselect}"
        ),
        Some(stored) if !crate::first_run::current_checkout_identity(stored) => bail!(
            "the selected repository {repository} has an older checkout identity; {reselect}"
        ),
        Some(stored) if stored != identity => bail!(
            "the checkout now at {repository} is not the verified selection (identity {identity}, selected {stored}); {reselect}"
        ),
        Some(_) => Ok(()),
    }
}

/// Refuses to record a doctor result when the checkout changed while doctor
/// ran.
fn require_unchanged_after_doctor(
    checkpoint: &FirstRunCheckpoint,
    repository: &str,
    after: Result<String>,
) -> Result<()> {
    after
        .and_then(|identity| require_selected_identity(checkpoint, repository, &identity))
        .with_context(|| {
            format!(
                "the selected checkout {repository} changed while doctor ran; nothing was recorded"
            )
        })
}

/// Revalidates a local selection before doctor runs: the path must still be
/// the top level of a checkout, without searching enclosing directories,
/// and that checkout must still be the verified one. A path that no longer
/// verifies is an observation and is returned as a block to record.
fn prepare_local_doctor(
    checkpoint: &FirstRunCheckpoint,
    repository: &str,
    verify: &dyn Fn(&str) -> Result<String>,
) -> Result<Option<StepStatus>> {
    let identity = match verify(repository) {
        Ok(identity) => identity,
        Err(error) => {
            return Ok(Some(StepStatus::Blocked {
                reason: format!(
                    "the selected checkout {repository} no longer verifies: {error:#}; restore it or reselect with --replace"
                ),
            }))
        }
    };
    require_selected_identity(checkpoint, repository, &identity)?;
    Ok(None)
}

/// The Windows route's next action for setup doctor.
#[derive(Debug)]
enum WslDoctor {
    /// Run guest doctor with this request, bound to the verified checkout.
    Run(RouteRequest),
    /// Record this observation without running doctor.
    Record(StepStatus),
}

/// Binds setup doctor to the selection's verified WSL2 checkout. The stored
/// distribution and Windows path are revalidated first; a missing binding, a
/// different distribution, a checkout that now resolves elsewhere or a
/// different checkout at the same path requires an explicit
/// `select-repository --replace` and records nothing. Doctor then runs
/// against the verified guest path, so nothing is translated again.
fn prepare_wsl_doctor(
    checkpoint: &FirstRunCheckpoint,
    repository: &str,
    args: SetupDoctorArgs,
    verify: &dyn Fn(&str, &str) -> Result<VerifiedCheckout>,
) -> Result<WslDoctor> {
    let reselect = reselect_hint(checkpoint, repository);
    let binding = checkpoint.wsl_selection.as_ref().with_context(|| {
        format!(
            "the selected repository {repository} has no verified WSL2 binding (it was selected before bindings were recorded); {reselect}"
        )
    })?;
    if let Some(distro) = args
        .distro
        .as_deref()
        .filter(|distro| *distro != binding.distro)
    {
        bail!(
            "the selected repository was verified in WSL2 distribution {}, not {distro}; {reselect}",
            binding.distro
        );
    }
    let checkout = match verify(&binding.distro, repository) {
        Ok(checkout) => checkout,
        Err(error)
            if error.downcast_ref() == Some(&wsl_route::CheckoutVerificationError::Cancelled) =>
        {
            return Err(error);
        }
        Err(error) => {
            return Ok(WslDoctor::Record(StepStatus::Blocked {
                reason: format!(
                    "the selected checkout {repository} no longer verifies in {}: {error:#}; restore it or reselect with --replace",
                    binding.distro
                ),
            }))
        }
    };
    if checkout.path != binding.guest_path {
        bail!(
            "the selected repository {repository} now resolves to {} in {}, not the verified {}; {reselect}",
            checkout.path,
            binding.distro,
            binding.guest_path
        );
    }
    require_selected_identity(checkpoint, repository, &checkout.identity)?;
    let mut request = setup_doctor_request(
        binding.distro.clone(),
        binding.guest_path.clone(),
        args.wsl_mars,
    );
    request
        .arguments
        .extend(["--expect-checkout".into(), checkout.identity]);
    // Input errors are refused without recording; observations are recorded.
    wsl_route::plan(&request)?;
    Ok(WslDoctor::Run(request))
}

/// Guest doctor runs through the route's delegated systemd scope, the same
/// containment context supervised runs use.
fn setup_doctor_request(distro: String, repo: String, wsl_mars: Option<String>) -> RouteRequest {
    RouteRequest {
        distro,
        repo,
        wsl_mars,
        arguments: ["doctor", "--repo", ".", "--json"]
            .map(String::from)
            .to_vec(),
        // Keep stdout for the setup status, as on the local doctor path.
        output: LaunchOutput::Stderr,
        timeout: Some(SETUP_DOCTOR_TIMEOUT),
        ..RouteRequest::default()
    }
}

fn doctor_outcome(failures: &[&str]) -> StepStatus {
    if failures.is_empty() {
        StepStatus::Completed {
            summary:
                "mars doctor reported no FAIL rows; review its WARN rows before the first task"
                    .into(),
        }
    } else {
        StepStatus::Blocked {
            reason: format!("mars doctor FAIL rows: {}", failures.join(", ")),
        }
    }
}

/// Maps a routed guest doctor to an outcome. Route refusals and precondition
/// failures are observations about the backend, so they are recorded as
/// actionable blocks; only operator cancellation records nothing.
fn route_doctor_outcome(result: Result<LaunchOutcome>) -> Result<StepStatus> {
    let blocked = |reason: String| Ok(StepStatus::Blocked { reason });
    match result {
        Ok(LaunchOutcome::Exited(0)) => Ok(doctor_outcome(&[])),
        Ok(LaunchOutcome::Exited(crate::doctor::EXIT_CHECKOUT_CHANGED)) => {
            bail!("the guest opened a different checkout for doctor; nothing was recorded")
        }
        Ok(LaunchOutcome::Exited(code)) => match wsl_route::route_exit_reason(code) {
            Some(reason) => blocked(format!("WSL route precondition failed: {reason}")),
            None => blocked(format!(
                "guest mars doctor exited with status {code}; inspect its JSON FAIL rows"
            )),
        },
        Ok(LaunchOutcome::TimedOut) => blocked(format!(
            "guest mars doctor exceeded {} seconds; its guest scope was stopped; inspect the guest and rerun",
            SETUP_DOCTOR_TIMEOUT.as_secs()
        )),
        Ok(LaunchOutcome::Cancelled) => {
            bail!("mars setup doctor was cancelled; nothing was recorded")
        }
        Err(error) => match error.downcast::<Refusal>() {
            Ok(Refusal(reason)) => blocked(format!("WSL route refused the guest doctor: {reason}")),
            Err(error) => Err(error),
        },
    }
}

fn check_uninstall_plan(path: &Path, json: bool) -> Result<()> {
    let bytes = crate::safe_state::BoundedRegularReader::read(path, MAX_UNINSTALL_PLAN_BYTES)
        .with_context(|| format!("cannot read uninstall plan {}", path.display()))?;
    let plan: UninstallPlan = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid uninstall plan {}", path.display()))?;
    plan.validate()?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema": 1,
                "lexically_safe": true,
                "managed_paths": plan.managed_paths.len(),
                "preserved_user_assets": plan.preserved_user_assets.len(),
            })
        );
    } else {
        println!(
            "uninstall plan is lexically safe: {} managed paths, {} preserved user assets; verify ownership and aliases before removal",
            plan.managed_paths.len(),
            plan.preserved_user_assets.len()
        );
    }
    Ok(())
}

fn status_label(status: &StepStatus) -> &'static str {
    match status {
        StepStatus::Pending => "pending",
        StepStatus::NeedsUserAction { .. } => "needs user action",
        StepStatus::Completed { .. } => "completed",
        StepStatus::Blocked { .. } => "blocked",
    }
}

fn render_status(path: &Path, checkpoint: Option<&FirstRunCheckpoint>) -> String {
    let Some(checkpoint) = checkpoint else {
        return format!(
            "first-run setup not started (checkpoint: {}); run mars setup start\n",
            path.display()
        );
    };
    let mut text = format!(
        "first-run setup for {:?} (checkpoint: {})\n",
        checkpoint.platform,
        path.display()
    );
    let next = checkpoint.next_resumable_step().map(|step| step.step);
    for entry in &checkpoint.steps {
        let marker = match (&entry.outcome, Some(entry.step) == next) {
            (StepStatus::Completed { .. }, _) => "[x]",
            (_, true) => "[>]",
            _ => "[ ]",
        };
        let detail = match &entry.outcome {
            StepStatus::Completed { summary } => summary.as_str(),
            StepStatus::NeedsUserAction { instructions, .. } => instructions.as_str(),
            StepStatus::Blocked { reason } => reason.as_str(),
            StepStatus::Pending => entry.guidance.as_str(),
        };
        text.push_str(&format!(
            "{marker} {:?} ({}): {detail}\n",
            entry.step,
            status_label(&entry.outcome)
        ));
    }
    if let Some(repository) = &checkpoint.selected_repository {
        text.push_str(&format!("selected repository: {repository}"));
        if let Some(binding) = &checkpoint.wsl_selection {
            text.push_str(&format!(
                " (verified in {} at {})",
                binding.distro, binding.guest_path
            ));
        }
        text.push('\n');
    }
    match checkpoint.next_resumable_step() {
        Some(step) => text.push_str(&format!("next: {:?}\n", step.step)),
        None => text.push_str("first-run setup complete\n"),
    }
    text
}

fn print_status(path: &Path, checkpoint: Option<&FirstRunCheckpoint>, json: bool) -> Result<()> {
    if json {
        let value = serde_json::json!({
            "schema": 1,
            "checkpoint_path": path.display().to_string(),
            "started": checkpoint.is_some(),
            "next_step": checkpoint.and_then(FirstRunCheckpoint::next_resumable_step),
            "checkpoint": checkpoint,
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print!("{}", render_status(path, checkpoint));
    }
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct WslCommand {
    #[command(subcommand)]
    command: WslSubcommand,
}

#[derive(Debug, Subcommand)]
enum WslSubcommand {
    /// Print the validated launch plan without starting WSL.
    Plan(WslRouteArgs),
    /// Translate the repository, check build parity, and launch inside WSL2.
    Exec(WslExecArgs),
    /// Verify a rootfs archive and print the managed distro import plan.
    /// Never starts WSL.
    DistroPlan(WslDistroPlanArgs),
    /// Report WSL2 onboarding readiness. Live checks require Windows.
    Onboard(WslOnboardArgs),
}

#[derive(Debug, Args)]
struct WslDistroPlanArgs {
    /// Absolute path of the rootfs archive to verify.
    #[arg(long, value_name = "PATH")]
    rootfs: PathBuf,
    /// Pinned lowercase SHA-256 of the archive.
    #[arg(long, value_name = "HEX")]
    rootfs_sha256: String,
    /// Exact rootfs version tag.
    #[arg(long, value_name = "TAG")]
    version_tag: String,
    /// The Windows user's LocalAppData directory.
    #[arg(long, value_name = "WINDOWS_DIR")]
    local_appdata: String,
    /// Name of the managed distro.
    #[arg(long, default_value = MARS_MANAGED_WSL_DISTRO_NAME)]
    distro: String,
    /// Already registered distribution; repeat for each one.
    #[arg(long, value_name = "NAME:VERSION", value_parser = parse_existing_distro)]
    existing_distro: Vec<Distribution>,
    /// Non-Windows hosts only: the Windows import path for a staged copy.
    /// Verify the staged copy on Windows before importing it.
    #[arg(long, value_name = "WINDOWS_PATH")]
    rootfs_windows_path: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WslOnboardArgs {
    /// Name of the managed distro.
    #[arg(long, default_value = MARS_MANAGED_WSL_DISTRO_NAME)]
    distro: String,
    /// Offline diagnostic: classify this WSL probe failure text.
    #[arg(long, value_name = "TEXT", conflicts_with = "missing_wsl_exe")]
    probe_error: Option<String>,
    /// Offline diagnostic: report as if wsl.exe were absent.
    #[arg(long)]
    missing_wsl_exe: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn parse_existing_distro(value: &str) -> std::result::Result<Distribution, String> {
    value
        .split_once(':')
        .filter(|(name, version)| !version.contains(':') && valid_inventory_distro_name(name))
        .and_then(|(name, raw_version)| {
            let version = match raw_version {
                "1" => 1,
                "2" => 2,
                _ => return None,
            };
            Some(Distribution {
                name: name.to_owned(),
                version,
                default: false,
            })
        })
        .ok_or_else(|| "use NAME:VERSION, for example Ubuntu:2".to_owned())
}

#[derive(Debug, serde::Serialize)]
struct DistroPlanReport {
    schema: u32,
    distro: String,
    install_dir: String,
    version_tag: String,
    rootfs_sha256: String,
    rootfs_size_bytes: u64,
    program: &'static str,
    staged_copy_verification: Option<&'static str>,
    #[serde(flatten)]
    plan: StagedManagedDistroImportPlan,
}

const STAGED_COPY_VERIFICATION: &str =
    "The staged copy must be re-verified against the pinned SHA-256 before wsl --import.";

impl WslDistroPlanArgs {
    fn report(self) -> Result<DistroPlanReport> {
        #[cfg(windows)]
        {
            if self.rootfs_windows_path.is_some() {
                bail!("--rootfs-windows-path is only for planning on non-Windows hosts");
            }
            let raw_rootfs = self
                .rootfs
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("--rootfs must be a valid local Windows path"))?;
            validate_windows_rootfs_path(raw_rootfs)?;
        }
        #[cfg(not(windows))]
        {
            if let Some(raw_rootfs) = self.rootfs.to_str() {
                if raw_rootfs.starts_with(r"\\") {
                    bail!("--rootfs must not be a UNC or \\\\wsl.localhost path");
                }
            }
            let Some(win_path) = self.rootfs_windows_path.as_deref() else {
                bail!("--rootfs-windows-path is required when planning on a non-Windows host");
            };
            validate_windows_rootfs_path(win_path)?;
        }
        let install_dir = format!(
            "{}\\MARS\\wsl-runtime\\{}",
            self.local_appdata.trim_end_matches(['\\', '/']),
            self.distro
        );
        let layout = ManagedDistroLayout::new(&self.local_appdata, &self.distro, &install_dir)?;
        let inventory = ManagedDistroInventory::from_distributions(self.existing_distro)?;
        let metadata = std::fs::symlink_metadata(&self.rootfs)
            .with_context(|| format!("cannot inspect rootfs {}", self.rootfs.display()))?;
        let spec = ManagedDistroRootfsSpec {
            version_tag: self.version_tag,
            expected_sha256: self.rootfs_sha256,
            expected_size_bytes: metadata.len(),
        };
        let archive = verify_rootfs_archive_sha256(&self.rootfs, &spec)?;
        // No marker store is read here, so any existing use of the name refuses.
        let plan = plan_managed_distro_staged_import(
            &layout,
            &archive,
            self.rootfs_windows_path.as_deref(),
            &inventory,
            None,
            None,
        )?;
        Ok(DistroPlanReport {
            schema: 1,
            distro: layout.distro_name().to_owned(),
            install_dir: layout.install_dir().to_owned(),
            version_tag: spec.version_tag.clone(),
            rootfs_sha256: spec.expected_sha256.clone(),
            rootfs_size_bytes: spec.expected_size_bytes,
            program: "wsl.exe",
            staged_copy_verification: plan
                .staged_copy_requires_verification
                .then_some(STAGED_COPY_VERIFICATION),
            plan,
        })
    }
}

impl DistroPlanReport {
    fn render(&self, json: bool) -> Result<String> {
        if json {
            return Ok(serde_json::to_string_pretty(self)?);
        }
        let mut output = format!(
            "Verified rootfs {} ({} bytes)\nVerified source path: {}\nImport path: {}\nInstall directory: {}\nPlanned command (not run): {} {}",
            self.version_tag,
            self.rootfs_size_bytes,
            self.plan.verified_source_path,
            self.plan.staged_import_path,
            self.install_dir,
            self.program,
            serde_json::to_string(&self.plan.plan.argv)?
        );
        if let Some(message) = self.staged_copy_verification {
            output.push('\n');
            output.push_str(message);
        }
        Ok(output)
    }
}

#[derive(Debug, serde::Serialize)]
struct OnboardReport {
    schema: u32,
    distro: String,
    /// `live` for this host's observation, `offline_diagnostic` for flag input.
    source: &'static str,
    #[serde(flatten)]
    checklist: WslOnboardingChecklist,
}

/// Without a marker store, a registered managed name cannot be shown to be
/// owned, so it is reported as a collision.
#[cfg(any(windows, test))]
fn checklist_from_list(table: &str, distro: &str) -> WslOnboardingChecklist {
    match ManagedDistroInventory::from_wsl_list(table) {
        Ok(installed) => {
            let status = if installed.contains_name(distro) {
                WslOnboardingStatus::UnmanagedDistroCollision
            } else {
                WslOnboardingStatus::ManagedDistroNotProvisioned
            };
            WslOnboardingChecklist::new(WslPrerequisiteProbe::Succeeded, Some(status))
        }
        Err(_) => WslOnboardingChecklist::new(
            WslPrerequisiteProbe::Failed("unreadable WSL distribution inventory"),
            None,
        ),
    }
}

/// `wsl.exe` can skip an unreadable registration, warn on stderr and still
/// exit 0 with a partial table, so any warning leaves the inventory unassessed.
#[cfg(any(windows, test))]
fn checklist_from_list_streams(stdout: &str, stderr: &str, distro: &str) -> WslOnboardingChecklist {
    if !stderr.trim_start_matches('\u{feff}').trim().is_empty() {
        return WslOnboardingChecklist::new(
            WslPrerequisiteProbe::Failed(
                "WSL distribution listing emitted warnings on stderr; inventory may be incomplete",
            ),
            None,
        );
    }
    checklist_from_list(stdout, distro)
}

#[cfg(any(all(target_os = "windows", not(test)), test))]
fn checklist_from_system_wsl_error(error: &str) -> WslOnboardingChecklist {
    let probe = if error.contains("system wsl.exe is unavailable") {
        WslPrerequisiteProbe::MissingExecutable
    } else {
        WslPrerequisiteProbe::Failed(error)
    };
    WslOnboardingChecklist::new(probe, None)
}

#[cfg(all(target_os = "windows", not(test)))]
fn live_checklist(distro: &str) -> Result<Option<WslOnboardingChecklist>> {
    if let Err(error) = wsl_route::system_wsl() {
        return Ok(Some(checklist_from_system_wsl_error(&error)));
    }
    let argv = ["wsl.exe", "--list", "--verbose"].map(String::from);
    // The host keeps console cancellation registered while the probe runs.
    with_native_wsl_host(|_host| {
        let until = std::time::Instant::now() + wsl_route::STARTUP_PROBE_LIMIT;
        match wsl_route::probe_with_stderr(&argv, until) {
            Ok((table, stderr)) => Ok(Some(checklist_from_list_streams(&table, &stderr, distro))),
            // A recognized no-distributions failure confirms an empty list.
            Err(wsl_route::ProbeFailure::Failed(detail)) => Ok(Some(WslOnboardingChecklist::new(
                WslPrerequisiteProbe::Failed(&detail),
                Some(WslOnboardingStatus::ManagedDistroNotProvisioned),
            ))),
            Err(error) => Err(error.into()),
        }
    })
}

/// `None` means this host cannot observe WSL.
#[cfg(not(all(target_os = "windows", not(test))))]
fn live_checklist(_distro: &str) -> Result<Option<WslOnboardingChecklist>> {
    Ok(None)
}

const UNSUPPORTED_ONBOARD: &str = "live WSL onboarding checks require Windows; pass --probe-error or --missing-wsl-exe for an offline diagnostic";

impl WslOnboardArgs {
    /// `None` is the unsupported-platform refusal.
    fn report(&self) -> Result<Option<OnboardReport>> {
        validate_managed_distro_name(&self.distro)?;
        let offline = if self.missing_wsl_exe {
            Some(WslPrerequisiteProbe::MissingExecutable)
        } else {
            self.probe_error
                .as_deref()
                .map(WslPrerequisiteProbe::Failed)
        };
        let (source, checklist) = match offline {
            Some(probe) => (
                "offline_diagnostic",
                Some(WslOnboardingChecklist::new(
                    probe,
                    Some(WslOnboardingStatus::ManagedDistroNotProvisioned),
                )),
            ),
            None => ("live", live_checklist(&self.distro)?),
        };
        Ok(checklist.map(|checklist| OnboardReport {
            schema: 1,
            distro: self.distro.clone(),
            source,
            checklist,
        }))
    }

    /// The text for stdout and whether the command succeeded.
    fn render(&self) -> Result<(String, bool)> {
        let Some(report) = self.report()? else {
            if !self.json {
                bail!("{UNSUPPORTED_ONBOARD}");
            }
            let refusal = serde_json::json!({
                "schema": 1,
                "error": {"code": "unsupported_platform", "message": UNSUPPORTED_ONBOARD},
            });
            return Ok((serde_json::to_string_pretty(&refusal)?, false));
        };
        if self.json {
            return Ok((serde_json::to_string_pretty(&report)?, true));
        }
        let mut lines = Vec::new();
        let rows = [
            ("WSL", Some(&report.checklist.wsl)),
            ("Managed distro", report.checklist.managed_distro.as_ref()),
        ];
        for (label, check) in rows {
            let Some(check) = check else {
                lines.push(format!("{label}: not assessed"));
                continue;
            };
            let status = serde_json::to_value(check.status)?;
            lines.push(format!("{label}: {}", status.as_str().unwrap_or_default()));
            if let Some(remediation) = &check.remediation {
                let remediation = remediation.replace("<distro>", &report.distro);
                lines.push(format!("  {remediation}"));
            }
        }
        Ok((lines.join("\n"), true))
    }
}

#[derive(Debug, Args)]
struct WslRouteArgs {
    /// Explicit WSL2 distribution (default: MARS_WSL_DISTRO).
    #[arg(long, env = "MARS_WSL_DISTRO")]
    distro: String,
    /// Absolute Windows drive path or Linux guest path of the repository.
    #[arg(long)]
    repo: String,
    /// Absolute guest MARS path; otherwise a trusted default is resolved.
    #[arg(long)]
    wsl_mars: Option<String>,
    /// Explicit MARS command and arguments for the guest, after `--`.
    #[arg(last = true, required = true, value_name = "MARS_ARGS")]
    arguments: Vec<String>,
}

#[derive(Debug, Args)]
struct WslExecArgs {
    #[command(flatten)]
    route: WslRouteArgs,
    /// Diagnostic only: allow differing valid clean build identities for doctor.
    #[arg(long)]
    allow_version_mismatch: bool,
    /// Stop the owned Windows and guest workload after this many seconds.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    timeout: Option<u64>,
}

impl WslRouteArgs {
    fn into_request(
        self,
        state_dir: Option<&Path>,
        allow_version_mismatch: bool,
    ) -> Result<RouteRequest> {
        let state_dir = state_dir
            .map(|path| {
                path.to_str()
                    .map(str::to_string)
                    .context("--state-dir must be a UTF-8 Linux path")
            })
            .transpose()?;
        Ok(RouteRequest {
            distro: self.distro,
            repo: self.repo,
            wsl_mars: self.wsl_mars,
            state_dir,
            allow_version_mismatch,
            arguments: self.arguments,
            output: LaunchOutput::Inherit,
            timeout: None,
        })
    }
}

fn emit_warning(warning: &RouteWarning) {
    match serde_json::to_string(warning) {
        Ok(line) => eprintln!("{line}"),
        Err(_) => eprintln!("warning: {}", warning.message),
    }
}

impl WslCommand {
    /// `state_dir` is the global selector, forwarded as the guest state root.
    pub(super) fn run(self, state_dir: Option<&Path>) -> Result<()> {
        match self.command {
            WslSubcommand::Plan(args) => {
                let plan = wsl_route::plan(&args.into_request(state_dir, false)?)?;
                plan.warnings.iter().for_each(emit_warning);
                println!("{}", serde_json::to_string(&plan)?);
                Ok(())
            }
            WslSubcommand::Exec(args) => {
                let mut request = args
                    .route
                    .into_request(state_dir, args.allow_version_mismatch)?;
                request.timeout = args.timeout.map(Duration::from_secs);
                let code = match execute_route(&request)? {
                    LaunchOutcome::Exited(code) => {
                        if let Some(reason) = wsl_route::route_exit_reason(code) {
                            eprintln!("mars wsl exec: {reason}");
                        }
                        code
                    }
                    LaunchOutcome::TimedOut => {
                        eprintln!("mars wsl exec: timed out; the owned workload was stopped");
                        EXIT_TIMED_OUT
                    }
                    LaunchOutcome::Cancelled => {
                        eprintln!("mars wsl exec: cancelled; the owned workload was stopped");
                        EXIT_CANCELLED
                    }
                };
                if code != 0 {
                    std::process::exit(code);
                }
                Ok(())
            }
            WslSubcommand::DistroPlan(args) => {
                let json = args.json;
                println!("{}", args.report()?.render(json)?);
                Ok(())
            }
            WslSubcommand::Onboard(args) => {
                let (output, succeeded) = args.render()?;
                println!("{output}");
                if !succeeded {
                    bail!("{UNSUPPORTED_ONBOARD}");
                }
                Ok(())
            }
        }
    }
}

#[cfg(all(target_os = "windows", not(test)))]
fn with_native_wsl_host<T>(
    operation: impl FnOnce(&dyn wsl_route::WslHost) -> Result<T>,
) -> Result<T> {
    let host = wsl_route::native_host().map_err(anyhow::Error::msg)?;
    operation(&host)
}

#[cfg(not(all(target_os = "windows", not(test))))]
fn with_native_wsl_host<T>(
    _operation: impl FnOnce(&dyn wsl_route::WslHost) -> Result<T>,
) -> Result<T> {
    bail!("verifying a WSL2 repository selection requires Windows")
}

#[cfg(all(target_os = "windows", not(test)))]
fn execute_route(request: &RouteRequest) -> Result<LaunchOutcome> {
    let native = format!("mars {}", crate::build_identity::LONG_VERSION);
    with_native_wsl_host(|host| {
        Ok(wsl_route::execute(
            request,
            host,
            &native,
            &mut emit_warning,
        )?)
    })
}

fn verify_wsl_checkout(distro: &str, repo: &str) -> Result<VerifiedCheckout> {
    with_native_wsl_host(|host| Ok(wsl_route::verify_checkout(host, distro, repo)?))
}

#[cfg(not(all(target_os = "windows", not(test))))]
fn execute_route(request: &RouteRequest) -> Result<LaunchOutcome> {
    // Validate first so operators get the same refusal on any host.
    wsl_route::plan(request)?;
    bail!("mars wsl exec requires Windows; on Linux run the command directly, or use mars wsl plan to inspect the route")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wsl_route::WslHost;
    use clap::Parser;

    #[test]
    fn route_commands_exist_and_are_not_literal_goals() {
        for name in wsl_route::FLAT_COMMANDS
            .iter()
            .chain(wsl_route::EXPLICIT_COMMANDS)
            .filter(|name| !name.starts_with('-'))
        {
            assert!(
                super::super::is_explicit_cli_subcommand(std::ffi::OsStr::new(name)),
                "{name}"
            );
        }
        for name in ["setup", "wsl"] {
            let routed = super::super::route_literal_instruction_args(["mars", name, "status"]);
            assert_eq!(routed[1], name);
        }
    }

    #[test]
    fn wsl_plan_parses_global_state_and_trailing_arguments() {
        let cli = super::super::Cli::try_parse_from([
            "mars",
            "--state-dir",
            "/var/lib/mars/state",
            "wsl",
            "plan",
            "--distro",
            "ExampleLinux",
            "--repo",
            r"C:\src\app",
            "--",
            "doctor",
            "--repo",
            ".",
        ])
        .unwrap();
        assert_eq!(
            cli.state_dir.as_deref(),
            Some(Path::new("/var/lib/mars/state"))
        );
        let super::super::Command::Wsl(WslCommand {
            command: WslSubcommand::Plan(args),
        }) = cli.command
        else {
            panic!("expected wsl plan");
        };
        let request = args
            .into_request(Some(Path::new("/var/lib/mars/state")), false)
            .unwrap();
        assert_eq!(request.arguments, ["doctor", "--repo", "."]);
        let plan = wsl_route::plan(&request).unwrap();
        assert_eq!(plan.repo, "/mnt/c/src/app");
        assert_eq!(plan.argv[13..15], ["--state-dir", "/var/lib/mars/state"]);
        assert!(
            super::super::Cli::try_parse_from([
                "mars", "wsl", "plan", "--distro", "D", "--repo", "/srv/r", "doctor"
            ])
            .is_err(),
            "guest arguments require --"
        );
    }

    fn parse_wsl(argv: &[&str]) -> std::result::Result<WslSubcommand, clap::Error> {
        let cli = super::super::Cli::try_parse_from(["mars", "wsl"].iter().chain(argv))?;
        let super::super::Command::Wsl(WslCommand { command }) = cli.command else {
            panic!("expected wsl command");
        };
        Ok(command)
    }

    const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn distro_plan(sha256: &str, extra: &[&str]) -> (PathBuf, String, Result<DistroPlanReport>) {
        let temp = tempfile::tempdir().unwrap();
        let rootfs = temp.path().join("rootfs.tar");
        std::fs::write(&rootfs, b"abc").unwrap();
        // Windows plans the verified path itself; other hosts name the staged path.
        let (planned, staging): (String, &[&str]) = if cfg!(windows) {
            (rootfs.to_str().unwrap().replace('/', "\\"), &[])
        } else {
            (
                r"C:\staging\rootfs.tar".into(),
                &["--rootfs-windows-path", r"C:\staging\rootfs.tar"],
            )
        };
        let mut argv = vec![
            "distro-plan",
            "--rootfs",
            rootfs.to_str().unwrap(),
            "--rootfs-sha256",
            sha256,
            "--version-tag",
            "v1.0.0",
            "--local-appdata",
            r"C:\Users\Example\AppData\Local",
            "--json",
        ];
        argv.extend_from_slice(staging);
        argv.extend_from_slice(extra);
        let Ok(WslSubcommand::DistroPlan(args)) = parse_wsl(&argv) else {
            panic!("expected distro-plan");
        };
        (rootfs, planned, args.report())
    }

    #[test]
    fn wsl_distro_plan_emits_the_exact_wsl2_import() {
        let (source, import_path, report) =
            distro_plan(ABC_SHA256, &["--existing-distro", "Ubuntu 24.04:2"]);
        let report = report.unwrap();
        let value: serde_json::Value = serde_json::from_str(&report.render(true).unwrap()).unwrap();
        assert_eq!(value["verified_source_path"], source.to_str().unwrap());
        assert_eq!(value["staged_import_path"], import_path);
        assert_eq!(value["staged_copy_requires_verification"], !cfg!(windows));
        assert_eq!(value["program"], "wsl.exe");
        assert_eq!(
            value["argv"],
            serde_json::json!([
                "--import",
                "mars-runtime",
                r"C:\Users\Example\AppData\Local\MARS\wsl-runtime\mars-runtime",
                import_path,
                "--version",
                "2"
            ])
        );
        assert_eq!(value["rootfs_size_bytes"], 3);
        let text = report.render(false).unwrap();
        assert!(text.contains(&format!("Verified source path: {}", source.display())));
        assert!(text.contains(&format!("Import path: {import_path}")));
        if cfg!(windows) {
            assert!(value["staged_copy_verification"].is_null());
            assert!(!text.contains(STAGED_COPY_VERIFICATION));
        } else {
            assert_eq!(value["staged_copy_verification"], STAGED_COPY_VERIFICATION);
            assert!(text.contains(STAGED_COPY_VERIFICATION));
        }
    }

    #[test]
    fn wsl_distro_plan_refuses_bad_digests_and_unmanaged_collisions() {
        let (_, _, output) = distro_plan(&"a".repeat(64), &[]);
        assert!(output.unwrap_err().to_string().contains("SHA-256"));
        for existing in ["mars-runtime:2", "MARS-Runtime:1"] {
            let (_, _, output) = distro_plan(ABC_SHA256, &["--existing-distro", existing]);
            assert!(
                output.unwrap_err().to_string().contains("ownership"),
                "{existing}"
            );
        }
        for existing in [
            "mars-runtime",
            "mars-runtime:2:2",
            ":2",
            "mars-runtime :2",
            " mars-runtime:2",
            "   :2",
            "* mars-runtime:2",
            "*mars-runtime:2",
            "Ubuntu:0",
            "Ubuntu:3",
            "Ubuntu:255",
            "Ubuntu:+2",
            "Ubuntu:02",
            "Ubuntu:two",
            "mars-runtime,Ubuntu:2",
            "foo/bar:2",
            r"foo\bar:2",
        ] {
            assert!(parse_existing_distro(existing).is_err(), "{existing}");
        }
        for name in ["Legacy", "legacy"] {
            let (_, _, output) = distro_plan(ABC_SHA256, &["--distro", name]);
            assert!(
                output.unwrap_err().to_string().contains("distro name"),
                "{name}"
            );
        }
        assert!(validate_windows_rootfs_path(r"\\wsl.localhost\Ubuntu\rootfs.tar").is_err());
        #[cfg(not(windows))]
        {
            let Ok(WslSubcommand::DistroPlan(args)) = parse_wsl(&[
                "distro-plan",
                "--rootfs",
                "/nonexistent/never-hashed.tar",
                "--rootfs-sha256",
                ABC_SHA256,
                "--version-tag",
                "v0.4.0",
                "--local-appdata",
                r"C:\Users\alice\AppData\Local",
            ]) else {
                panic!("expected distro-plan");
            };
            let err = args.report().unwrap_err().to_string();
            assert!(err.contains("--rootfs-windows-path is required"), "{err}");
        }
    }

    #[test]
    fn wsl_distro_plan_refuses_virtual_disks_and_install_dir_overlap() {
        const LOCAL: &str = r"C:\Users\Example\AppData\Local";
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("rootfs.tar");
        std::fs::write(&source, b"abc").unwrap();
        let plan = |file: &str, windows_path: &str| {
            // Windows validates the direct path; other hosts the staged one.
            let direct = temp.path().join(file);
            let mut argv = vec![
                "distro-plan",
                "--rootfs-sha256",
                ABC_SHA256,
                "--version-tag",
                "v1.0.0",
                "--local-appdata",
                LOCAL,
                "--rootfs",
            ];
            if cfg!(windows) {
                std::fs::write(&direct, b"abc").unwrap();
                argv.push(direct.to_str().unwrap());
            } else {
                argv.extend([
                    source.to_str().unwrap(),
                    "--rootfs-windows-path",
                    windows_path,
                ]);
            }
            let Ok(WslSubcommand::DistroPlan(args)) = parse_wsl(&argv) else {
                panic!("expected distro-plan");
            };
            args.report()
        };
        let rejected = "use an absolute local Windows drive path naming a rootfs archive file";
        for file in ["rootfs.vhd", "rootfs.VHDX"] {
            let error = plan(file, &format!(r"C:\staging\{file}")).unwrap_err();
            assert_eq!(error.to_string(), rejected, "{file}");
        }
        // Only a separately named Windows path can overlap without writing
        // into a real profile.
        #[cfg(not(windows))]
        {
            let install_dir = format!(r"{LOCAL}\MARS\wsl-runtime\mars-runtime");
            for path in [
                install_dir.clone(),
                format!(r"{install_dir}\rootfs.tar.gz"),
                r"c:\users\example\appdata\local\mars\wsl-runtime\MARS-RUNTIME\rootfs.tar.gz"
                    .to_owned(),
                format!(r"{LOCAL}\MARS"),
            ] {
                let error = plan("rootfs.tar", &path).unwrap_err();
                assert_eq!(error.to_string(), rejected, "{path}");
            }
            for path in [
                format!(r"{install_dir}-staging\rootfs.tar.gz"),
                format!("{install_dir}.tar.gz"),
            ] {
                assert!(plan("rootfs.tar", &path).is_ok(), "{path}");
            }
        }
    }

    fn onboard(extra: &[&str]) -> WslOnboardArgs {
        let mut argv = vec!["onboard"];
        argv.extend_from_slice(extra);
        let Ok(WslSubcommand::Onboard(args)) = parse_wsl(&argv) else {
            panic!("expected onboard");
        };
        args
    }

    fn onboard_json(extra: &[&str]) -> (serde_json::Value, bool) {
        let (output, succeeded) = onboard(extra).render().unwrap();
        (serde_json::from_str(&output).unwrap(), succeeded)
    }

    #[test]
    fn wsl_onboard_renders_offline_diagnostics() {
        let (value, succeeded) = onboard_json(&["--missing-wsl-exe", "--json"]);
        assert!(succeeded);
        assert_eq!(value["source"], "offline_diagnostic");
        assert_eq!(value["wsl"]["status"], "wsl_missing");
        assert!(value["managed_distro"].is_null());

        let (value, _) = onboard_json(&["--probe-error", "no installed distributions", "--json"]);
        assert_eq!(value["wsl"]["status"], "wsl_installed");
        assert_eq!(
            value["managed_distro"]["status"],
            "managed_distro_not_provisioned"
        );
        let (value, _) = onboard_json(&[
            "--probe-error",
            "Linux 用 Windows サブシステムにインストールされているディストリビューションはありません。",
            "--json",
        ]);
        assert_eq!(value["wsl"]["status"], "wsl_installed");
        assert_eq!(
            value["managed_distro"]["status"],
            "managed_distro_not_provisioned"
        );

        let (text, _) = onboard(&["--probe-error", "0x80370102"]).render().unwrap();
        assert!(text.starts_with("WSL: virtualization_blocked\n"), "{text}");
        assert!(text.ends_with("Managed distro: not assessed"), "{text}");

        assert!(parse_wsl(&["onboard", "--missing-wsl-exe", "--probe-error", "x"]).is_err());
        assert!(onboard(&["--distro=--x=y", "--missing-wsl-exe"])
            .render()
            .is_err());
    }

    #[test]
    fn wsl_onboard_refuses_live_checks_without_windows() {
        let (value, succeeded) = onboard_json(&["--json"]);
        assert!(!succeeded);
        assert_eq!(value["error"]["code"], "unsupported_platform");
        assert!(value.get("wsl").is_none());
        assert!(onboard(&[]).render().is_err());

        let missing = checklist_from_system_wsl_error(
            "system wsl.exe is unavailable; enable WSL2 with OS approval",
        );
        assert_eq!(missing.wsl.status, WslOnboardingStatus::WslMissing);
        let lookup = checklist_from_system_wsl_error("Windows system directory is unavailable");
        assert_eq!(lookup.wsl.status, WslOnboardingStatus::WslProbeFailed);
    }

    #[test]
    fn wsl_list_observation_never_claims_ownership() {
        for (header, row, expected) in [
            (
                "  NAME  STATE  VERSION\n",
                "  Ubuntu  Running  2\n",
                WslOnboardingStatus::ManagedDistroNotProvisioned,
            ),
            (
                "  NAME  STATE  VERSION\n",
                "  MARS-runtime  Stopped  2\n",
                WslOnboardingStatus::UnmanagedDistroCollision,
            ),
            (
                "  名前  状態  バージョン\n",
                "  Ubuntu  実行中  2\n",
                WslOnboardingStatus::ManagedDistroNotProvisioned,
            ),
            (
                "  名前  状態  バージョン\n",
                "  MARS-runtime  停止  2\n",
                WslOnboardingStatus::UnmanagedDistroCollision,
            ),
        ] {
            let table = format!("{header}{row}");
            let checklist = checklist_from_list(&table, "mars-runtime");
            assert_eq!(checklist.managed_distro.unwrap().status, expected);
            let headerless = checklist_from_list(row, "mars-runtime");
            assert_eq!(headerless.wsl.status, WslOnboardingStatus::WslProbeFailed);
        }
    }

    #[test]
    fn wsl_list_observation_rejects_unreadable_inventory() {
        for table in [
            "",
            " \t\r\n",
            "unexpected output\n",
            "Windows Subsystem for Linux has no installed distributions.\n",
            "NAME STATE VERSION\n",
            "unexpected output\n  Ubuntu  Running  2\n",
            "NAME STATE VERSION\nunknown row\n  Ubuntu  Running  2\n",
            "NAME STATE VERSION\n  Ubuntu  Running  2\nunknown row\n",
            "Error code 2\n",
        ] {
            let checklist = checklist_from_list(table, "mars-runtime");
            assert_eq!(
                checklist.wsl.status,
                WslOnboardingStatus::WslProbeFailed,
                "{table:?}"
            );
            assert!(checklist.managed_distro.is_none(), "{table:?}");
        }
    }

    #[test]
    fn wsl_list_warnings_on_stderr_leave_the_inventory_unassessed() {
        let table = "  NAME      STATE           VERSION\n  Ubuntu    Running         2\n";
        for stderr in ["", "\r\n  \t"] {
            let checklist = checklist_from_list_streams(table, stderr, "mars-runtime");
            assert_eq!(checklist.wsl.status, WslOnboardingStatus::WslInstalled);
            assert_eq!(
                checklist.managed_distro.unwrap().status,
                WslOnboardingStatus::ManagedDistroNotProvisioned
            );
        }
        let checklist = checklist_from_list_streams(
            table,
            "Warning: failed to enumerate one distribution\r\n",
            "mars-runtime",
        );
        assert_eq!(checklist.wsl.status, WslOnboardingStatus::WslProbeFailed);
        assert!(checklist.managed_distro.is_none());
    }

    #[test]
    fn setup_record_requires_exactly_one_outcome() {
        let parse = |extra: &[&str]| {
            let mut argv = vec!["mars", "setup", "record", "connect-provider"];
            argv.extend_from_slice(extra);
            super::super::Cli::try_parse_from(argv)
        };
        assert!(parse(&["--completed", "signed in"]).is_ok());
        assert!(parse(&[]).is_err());
        assert!(parse(&["--completed", "a", "--blocked", "b"]).is_err());
        assert!(parse(&["--needs-user-action", "provider-sign-in"]).is_err());
        assert!(parse(&[
            "--needs-user-action",
            "provider-sign-in",
            "--instructions",
            "run the provider login"
        ])
        .is_ok());
    }

    #[test]
    fn doctor_outcomes_record_completion_or_block() {
        assert!(matches!(doctor_outcome(&[]), StepStatus::Completed { .. }));
        match doctor_outcome(&["platform", "repository"]) {
            StepStatus::Blocked { reason } => {
                assert_eq!(reason, "mars doctor FAIL rows: platform, repository")
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";

    fn identity() -> String {
        format!("mars 0.4.0\npackage_version=0.4.0\nsource_revision={REVISION}\nsource_state=clean")
    }

    /// The identity [`Guest`] reports for the selected checkout.
    const IDENTITY: &str =
        "inode-v2:101:202:303:404:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REPLACED_IDENTITY: &str =
        "inode-v2:101:202:405:406:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A healthy WSL2 host whose final launch reports `outcome`.
    struct Guest {
        distros: &'static str,
        checkout_identity: &'static str,
        outcome: std::result::Result<LaunchOutcome, String>,
        launches: std::cell::RefCell<Vec<wsl_route::LaunchSpec>>,
    }

    impl Guest {
        fn new(outcome: std::result::Result<LaunchOutcome, String>) -> Self {
            Self {
                distros: "  NAME STATE VERSION\n* ExampleLinux Running 2\n",
                checkout_identity: IDENTITY,
                outcome,
                launches: Default::default(),
            }
        }
    }

    impl WslHost for Guest {
        fn probe(
            &self,
            argv: &[String],
            _until: std::time::Instant,
        ) -> std::result::Result<String, wsl_route::ProbeFailure> {
            let words: Vec<&str> = argv.iter().map(String::as_str).collect();
            match words.as_slice() {
                [_, "--list", "--verbose"] => Ok(self.distros.into()),
                [.., "/usr/bin/wslpath", "-a", "-u", _] => Ok("/mnt/c/src/app\n".into()),
                [.., "/usr/bin/python3", "-I", "-c", wsl_route::GUEST_CHECKOUT, "/mnt/c/src/app"] => {
                    Ok(self.checkout_identity.into())
                }
                [.., "--version"] => Ok(identity()),
                other => panic!("unexpected probe {other:?}"),
            }
        }

        fn launch(
            &self,
            spec: &wsl_route::LaunchSpec,
        ) -> std::result::Result<LaunchOutcome, String> {
            self.launches.borrow_mut().push(spec.clone());
            self.outcome.clone()
        }
    }

    /// A Windows/WSL2 checkpoint at RunDoctorCheck whose selection was
    /// verified in ExampleLinux.
    fn bound_checkpoint() -> FirstRunCheckpoint {
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
        complete_prefix(&mut checkpoint);
        let verified = VerifiedSelection {
            summary: "verified".into(),
            wsl: Some(WslSelection {
                distro: "ExampleLinux".into(),
                guest_path: "/mnt/c/src/app".into(),
            }),
            identity: Some(IDENTITY.into()),
        };
        apply_selection(
            &mut checkpoint,
            &select_args(r"C:\src\app", false),
            &verified,
        )
        .unwrap();
        checkpoint
    }

    fn doctor_args(distro: Option<&str>) -> SetupDoctorArgs {
        SetupDoctorArgs {
            distro: distro.map(String::from),
            wsl_mars: Some("/usr/local/bin/mars".into()),
        }
    }

    /// Revalidates through `host` exactly as Windows does, then runs doctor.
    fn windows_doctor(host: &Guest) -> Result<StepStatus> {
        let checkpoint = bound_checkpoint();
        let repository = require_doctor_step(&checkpoint)?;
        run_wsl_doctor(
            &checkpoint,
            &repository,
            doctor_args(None),
            host,
            &identity(),
        )
    }

    fn reason(status: StepStatus) -> String {
        match status {
            StepStatus::Blocked { reason } => reason,
            other => panic!("expected a block, got {other:?}"),
        }
    }

    #[test]
    fn windows_setup_doctor_runs_in_the_delegated_scope_and_records_route_failures() {
        let healthy = Guest::new(Ok(LaunchOutcome::Exited(0)));
        assert!(matches!(
            windows_doctor(&healthy).unwrap(),
            StepStatus::Completed { .. }
        ));
        let launches = healthy.launches.borrow();
        let spec = &launches[0];
        assert_eq!(
            spec.argv[8],
            wsl_route::ROUTE_SCRIPT,
            "doctor sees the delegated scope"
        );
        assert_eq!(
            spec.argv[4], "/mnt/c/src/app",
            "doctor runs in the verified checkout"
        );
        assert_eq!(
            spec.argv[12..],
            [
                "/usr/local/bin/mars",
                "doctor",
                "--repo",
                ".",
                "--json",
                "--expect-checkout",
                IDENTITY
            ]
        );
        assert_eq!(spec.output, LaunchOutput::Stderr);
        let deadline = spec.deadline.expect("doctor deadline");
        assert!(deadline <= std::time::Instant::now() + SETUP_DOCTOR_TIMEOUT);
        assert!(
            deadline + Duration::from_secs(60) > std::time::Instant::now() + SETUP_DOCTOR_TIMEOUT
        );
        assert!(
            spec.stop_argv.contains(&spec.argv[11]),
            "the stop names the scope"
        );

        let failing = windows_doctor(&Guest::new(Ok(LaunchOutcome::Exited(1)))).unwrap();
        assert!(reason(failing).contains("FAIL rows"));
        let no_manager = windows_doctor(&Guest::new(Ok(LaunchOutcome::Exited(
            wsl_route::EXIT_NO_USER_MANAGER,
        ))))
        .unwrap();
        assert!(reason(no_manager).contains("enable-linger"));
        let timed_out = windows_doctor(&Guest::new(Ok(LaunchOutcome::TimedOut))).unwrap();
        assert!(reason(timed_out).contains("scope was stopped"));
        let mut wsl1 = Guest::new(Ok(LaunchOutcome::Exited(0)));
        wsl1.distros = "  NAME STATE VERSION\n* ExampleLinux Running 1\n";
        let refused = reason(windows_doctor(&wsl1).unwrap());
        assert!(refused.contains("WSL2 is required"), "{refused}");
        assert!(wsl1.launches.borrow().is_empty());
        assert!(refused.contains("no longer verifies"), "{refused}");
        let broken = windows_doctor(&Guest::new(Err("cannot contain WSL".into()))).unwrap();
        assert!(reason(broken).contains("cannot contain WSL"));
        // Cancellation and invalid input are not observations; nothing is recorded.
        assert!(windows_doctor(&Guest::new(Ok(LaunchOutcome::Cancelled))).is_err());
        let changed = windows_doctor(&Guest::new(Ok(LaunchOutcome::Exited(
            crate::doctor::EXIT_CHECKOUT_CHANGED,
        ))))
        .unwrap_err();
        assert!(format!("{changed:#}").contains("nothing was recorded"));
        let invalid = setup_doctor_request("ExampleLinux".into(), "relative".into(), None);
        assert!(wsl_route::plan(&invalid).is_err());
    }

    #[test]
    fn windows_doctor_is_bound_to_the_verified_checkout() {
        let checkpoint = bound_checkpoint();
        let repository = require_doctor_step(&checkpoint).unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let resolves_to_checkout = |guest: &'static str, identity: &'static str| {
            let seen = &seen;
            move |distro: &str, repo: &str| -> Result<VerifiedCheckout> {
                seen.borrow_mut()
                    .push((distro.to_string(), repo.to_string()));
                Ok(VerifiedCheckout {
                    path: guest.to_string(),
                    identity: identity.to_string(),
                })
            }
        };
        let resolves_to = |guest: &'static str| resolves_to_checkout(guest, IDENTITY);
        // Unchanged: doctor runs against the verified guest path and distro.
        let WslDoctor::Run(request) = prepare_wsl_doctor(
            &checkpoint,
            &repository,
            doctor_args(Some("ExampleLinux")),
            &resolves_to("/mnt/c/src/app"),
        )
        .unwrap() else {
            panic!("expected a doctor run");
        };
        assert_eq!(
            (request.distro.as_str(), request.repo.as_str()),
            ("ExampleLinux", "/mnt/c/src/app")
        );
        assert_eq!(
            seen.borrow()[0],
            ("ExampleLinux".to_string(), r"C:\src\app".to_string()),
            "revalidates the stored selection in the stored distribution"
        );

        // A different distribution, or a checkout that now resolves elsewhere,
        // requires explicit reselection and records nothing.
        for (distro, guest, expected) in [
            (Some("OtherLinux"), "/mnt/c/src/app", "not OtherLinux"),
            (None, "/mnt/c/src/other", "now resolves to /mnt/c/src/other"),
        ] {
            let error = prepare_wsl_doctor(
                &checkpoint,
                &repository,
                doctor_args(distro),
                &resolves_to(guest),
            )
            .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains(expected), "{message}");
            assert!(message.contains("--replace"), "{message}");
        }

        // Another checkout placed at the same path, or a binding recorded
        // before identities existed, requires explicit reselection.
        let error = prepare_wsl_doctor(
            &checkpoint,
            &repository,
            doctor_args(None),
            &resolves_to_checkout("/mnt/c/src/app", REPLACED_IDENTITY),
        )
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("not the verified selection"), "{message}");
        assert!(message.contains("--replace --distro DISTRO"), "{message}");
        let mut unidentified = checkpoint.clone();
        unidentified.checkout_identity = None;
        unidentified.validate().unwrap();
        let error = prepare_wsl_doctor(
            &unidentified,
            &repository,
            doctor_args(None),
            &resolves_to("/mnt/c/src/app"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("no recorded checkout identity"));

        // A checkout that no longer verifies is an observation and is recorded.
        let failing =
            |_: &str, _: &str| -> Result<VerifiedCheckout> { bail!("not a Git checkout") };
        match prepare_wsl_doctor(&checkpoint, &repository, doctor_args(None), &failing).unwrap() {
            WslDoctor::Record(StepStatus::Blocked { reason }) => {
                assert!(reason.contains("not a Git checkout"), "{reason}")
            }
            other => panic!("expected a recorded block, got {other:?}"),
        }

        // Checkpoints from before bindings existed must reselect explicitly.
        let mut legacy = checkpoint.clone();
        legacy.checkout_identity = Some("inode:5:6".into());
        legacy.validate().unwrap();
        let error = prepare_wsl_doctor(
            &legacy,
            &repository,
            doctor_args(None),
            &resolves_to("/mnt/c/src/app"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("older checkout identity"));
        legacy.wsl_selection = None;
        legacy.validate().unwrap();
        let error = prepare_wsl_doctor(
            &legacy,
            &repository,
            doctor_args(None),
            &resolves_to("/mnt/c/src/app"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("no verified WSL2 binding"));
        let rebound = VerifiedSelection {
            summary: "verified again".into(),
            wsl: Some(WslSelection {
                distro: "OtherLinux".into(),
                guest_path: "/srv/app".into(),
            }),
            identity: Some("inode:5:6".into()),
        };
        apply_selection(&mut legacy, &select_args(r"C:\src\app", true), &rebound).unwrap();
        assert_eq!(legacy.wsl_selection, rebound.wsl);
        assert_eq!(legacy.checkout_identity.as_deref(), Some("inode:5:6"));
        assert_eq!(
            legacy.next_resumable_step().map(|step| step.step),
            Some(SetupStep::RunDoctorCheck)
        );
    }

    fn select_args(path: &str, replace: bool) -> SetupSelectArgs {
        SetupSelectArgs {
            path: path.into(),
            replace,
            distro: None,
        }
    }

    fn verified(summary: &str) -> VerifiedSelection {
        VerifiedSelection {
            summary: summary.into(),
            wsl: None,
            identity: Some("inode:1:2".into()),
        }
    }

    fn complete_prefix(checkpoint: &mut FirstRunCheckpoint) {
        for step in [
            SetupStep::DetectPrerequisites,
            SetupStep::PrepareExecutionBackend,
            SetupStep::ConnectProvider,
        ] {
            checkpoint
                .record_step_outcome(
                    step,
                    StepStatus::Completed {
                        summary: "ok".into(),
                    },
                )
                .unwrap();
        }
    }

    #[test]
    fn selection_completes_the_step_and_replacement_requires_an_explicit_flag() {
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        assert!(apply_selection(
            &mut checkpoint,
            &select_args("/srv/a", false),
            &verified("ok")
        )
        .is_err());
        complete_prefix(&mut checkpoint);
        apply_selection(
            &mut checkpoint,
            &select_args("/srv/typo", false),
            &verified("verified"),
        )
        .unwrap();
        assert_eq!(
            checkpoint.next_resumable_step().map(|step| step.step),
            Some(SetupStep::RunDoctorCheck)
        );
        checkpoint
            .record_step_outcome(
                SetupStep::RunDoctorCheck,
                StepStatus::Blocked {
                    reason: "repository".into(),
                },
            )
            .unwrap();
        let blocked = checkpoint.clone();
        let error = apply_selection(
            &mut checkpoint,
            &select_args("/srv/app", false),
            &verified("verified"),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("--replace"));
        assert_eq!(checkpoint, blocked);
        apply_selection(
            &mut checkpoint,
            &select_args("/srv/app", true),
            &verified("verified"),
        )
        .unwrap();
        assert_eq!(checkpoint.selected_repository.as_deref(), Some("/srv/app"));
        assert_eq!(
            checkpoint.next_resumable_step().map(|step| &step.outcome),
            Some(&StepStatus::Pending),
            "the old doctor block is invalidated"
        );
    }

    #[test]
    fn cancellation_during_setup_doctor_checkout_verification_records_nothing() {
        struct CancelledHost;
        impl WslHost for CancelledHost {
            fn probe(
                &self,
                _: &[String],
                _: std::time::Instant,
            ) -> std::result::Result<String, wsl_route::ProbeFailure> {
                Err(wsl_route::ProbeFailure::Cancelled)
            }

            fn launch(
                &self,
                _: &wsl_route::LaunchSpec,
            ) -> std::result::Result<LaunchOutcome, String> {
                panic!("cancelled verification must not launch doctor")
            }
        }

        let checkpoint = bound_checkpoint();
        let repository = require_doctor_step(&checkpoint).unwrap();
        let error = prepare_wsl_doctor(
            &checkpoint,
            &repository,
            doctor_args(None),
            &|distro, repo| Ok(wsl_route::verify_checkout(&CancelledHost, distro, repo)?),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("cancelled"));
    }

    #[test]
    fn windows_doctor_refuses_another_checkout_at_the_selected_path() {
        let mut replaced = Guest::new(Ok(LaunchOutcome::Exited(0)));
        replaced.checkout_identity = REPLACED_IDENTITY;
        let error = windows_doctor(&replaced).unwrap_err();
        assert!(
            format!("{error:#}").contains("not the verified selection"),
            "{error:#}"
        );
        assert!(replaced.launches.borrow().is_empty(), "doctor never ran");
    }

    #[cfg(unix)]
    #[test]
    fn local_doctor_is_bound_to_the_selected_checkout_identity() {
        let root = tempfile::tempdir().unwrap();
        let text = |path: &Path| path.to_str().unwrap().to_string();
        git2::Repository::init(root.path()).unwrap();
        let nested = root.path().join("nested");
        git2::Repository::init(&nested).unwrap();
        let repository = text(&nested);
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        complete_prefix(&mut checkpoint);
        let selection = VerifiedSelection {
            summary: "verified".into(),
            wsl: None,
            identity: Some(verify_local_checkout(&repository).unwrap()),
        };
        apply_selection(
            &mut checkpoint,
            &select_args(&repository, false),
            &selection,
        )
        .unwrap();
        assert_eq!(checkpoint.checkout_identity, selection.identity);
        assert_eq!(
            prepare_local_doctor(&checkpoint, &repository, &verify_local_checkout).unwrap(),
            None,
            "the verified checkout proceeds to doctor"
        );
        // Changing nothing while doctor runs is accepted.
        require_unchanged_after_doctor(
            &checkpoint,
            &repository,
            verify_local_checkout(&repository),
        )
        .unwrap();

        // The nested checkout loses its Git metadata: doctor must not fall
        // back to the enclosing repository; the observation is recorded.
        std::fs::rename(nested.join(".git"), root.path().join("moved.git")).unwrap();
        match prepare_local_doctor(&checkpoint, &repository, &verify_local_checkout).unwrap() {
            Some(StepStatus::Blocked { reason }) => {
                assert!(reason.contains("no longer verifies"), "{reason}")
            }
            other => panic!("expected a recorded block, got {other:?}"),
        }
        let error = require_unchanged_after_doctor(
            &checkpoint,
            &repository,
            verify_local_checkout(&repository),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("changed while doctor ran"));

        // A different checkout at the same path is refused without recording.
        git2::Repository::init(&nested).unwrap();
        let error =
            prepare_local_doctor(&checkpoint, &repository, &verify_local_checkout).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("not the verified selection"), "{message}");
        assert!(message.contains("--replace"), "{message}");
        assert!(!message.contains("--distro"), "{message}");
        let mut unidentified = checkpoint.clone();
        unidentified.checkout_identity = None;
        let error =
            prepare_local_doctor(&unidentified, &repository, &verify_local_checkout).unwrap_err();
        assert!(format!("{error:#}").contains("no recorded checkout identity"));
    }

    #[test]
    fn local_selection_requires_a_checkout_top_level() {
        let root = tempfile::tempdir().unwrap();
        let text = |path: &Path| path.to_str().unwrap().to_string();
        assert!(verify_local_checkout(&text(root.path())).is_err());
        git2::Repository::init(root.path()).unwrap();
        #[cfg(unix)]
        assert!(verify_local_checkout(&text(root.path())).is_ok());
        #[cfg(not(unix))]
        {
            assert!(
                crate::first_run::checkout::open_exact(root.path()).is_ok(),
                "open_exact must succeed for a valid repo root on non-Unix"
            );
            let err = verify_local_checkout(&text(root.path()))
                .expect_err("verify_local_checkout must fail on non-Unix");
            assert!(
                format!("{err:#}").contains("Linux or macOS backend"),
                "error must mention backend requirement, got: {err:#}"
            );
        }
        let nested = root.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        assert!(verify_local_checkout(&text(&nested)).is_err());
        #[cfg(not(unix))]
        {
            assert!(crate::first_run::checkout::open_exact(&nested).is_err());
        }
        let bare = root.path().join("bare.git");
        git2::Repository::init_bare(&bare).unwrap();
        assert!(verify_local_checkout(&text(&bare)).is_err());
        #[cfg(not(unix))]
        {
            assert!(crate::first_run::checkout::open_exact(&bare).is_err());
        }
    }

    #[test]
    fn doctor_step_requires_current_unblocked_step_and_selection() {
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::Linux);
        assert!(require_doctor_step(&checkpoint).is_err());
        for step in [
            SetupStep::DetectPrerequisites,
            SetupStep::PrepareExecutionBackend,
            SetupStep::ConnectProvider,
        ] {
            checkpoint
                .record_step_outcome(
                    step,
                    StepStatus::Completed {
                        summary: "ok".into(),
                    },
                )
                .unwrap();
        }
        checkpoint.select_repository("/srv/repo".into()).unwrap();
        checkpoint
            .record_step_outcome(
                SetupStep::SelectRepository,
                StepStatus::Completed {
                    summary: "ok".into(),
                },
            )
            .unwrap();
        assert_eq!(require_doctor_step(&checkpoint).unwrap(), "/srv/repo");
        checkpoint
            .record_step_outcome(
                SetupStep::RunDoctorCheck,
                doctor_outcome(&["delegated_cgroup"]),
            )
            .unwrap();
        let message = format!("{:#}", require_doctor_step(&checkpoint).unwrap_err());
        assert!(message.contains("delegated_cgroup"), "{message}");
    }

    #[test]
    fn status_text_marks_completed_current_and_pending_steps() {
        let mut checkpoint = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
        checkpoint
            .record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::NeedsUserAction {
                    action_kind: UserActionKind::SystemRestart,
                    instructions: "restart Windows after enabling WSL".into(),
                },
            )
            .unwrap();
        let text = render_status(Path::new("/state/first-run.json"), Some(&checkpoint));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 8, "{text}");
        assert!(lines[1].starts_with("[>] DetectPrerequisites (needs user action): restart"));
        assert!(lines[2].starts_with("[ ] PrepareExecutionBackend (pending)"));
        assert_eq!(lines[7], "next: DetectPrerequisites");
        assert!(render_status(Path::new("/x"), None).contains("not started"));
    }

    #[test]
    fn confirm_never_completes_a_detection_recorded_pause() {
        let mut detected = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
        detected
            .record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::NeedsUserAction {
                    action_kind: UserActionKind::OsApproval,
                    instructions: format!("{}approve WSL", detect::DETECTION_PREFIX),
                },
            )
            .unwrap();
        assert!(detection_pause_blocks_confirm(
            &detected,
            SetupStep::DetectPrerequisites
        ));
        // Other steps are unaffected by the guard.
        assert!(!detection_pause_blocks_confirm(
            &detected,
            SetupStep::PrepareExecutionBackend
        ));
        // An operator-recorded pause keeps the ordinary confirm path.
        let mut operator = FirstRunCheckpoint::new(HostPlatform::WindowsWsl2);
        operator
            .record_step_outcome(
                SetupStep::DetectPrerequisites,
                StepStatus::NeedsUserAction {
                    action_kind: UserActionKind::OsApproval,
                    instructions: "approve WSL manually".into(),
                },
            )
            .unwrap();
        assert!(!detection_pause_blocks_confirm(
            &operator,
            SetupStep::DetectPrerequisites
        ));
    }

    #[test]
    fn setup_detect_parses_and_renders_every_check_and_recording_decision() {
        let cli = super::super::Cli::try_parse_from([
            "mars",
            "setup",
            "--checkpoint",
            "/tmp/first-run.json",
            "--json",
            "detect",
            "--no-record",
        ])
        .unwrap();
        let super::super::Command::Setup(SetupCommand {
            json: true,
            command: SetupSubcommand::Detect(SetupDetectArgs { no_record: true }),
            ..
        }) = cli.command
        else {
            panic!("expected setup detect");
        };
        let report = detect::evaluate(&detect::Observations::Windows(
            detect::WindowsObservations {
                wsl: Err("system wsl.exe is unavailable".into()),
                distributions: None,
                requested_distro: None,
                git: detect::Presence::Absent,
            },
        ));
        let text = render_detection(&report, DetectionRecording::Recorded);
        assert!(text.contains("nothing was installed, started or elevated"));
        assert!(text.contains("MISSING wsl_executable (required)"), "{text}");
        assert!(
            text.contains("UNKNOWN wsl2_distribution (required)"),
            "{text}"
        );
        assert!(text.contains("MISSING git (advisory)"), "{text}");
        assert!(text.contains("remedy (OsApproval)"), "{text}");
        assert!(text.ends_with("detection: recorded on DetectPrerequisites\n"));
        for recording in [
            DetectionRecording::AlreadyCompleted,
            DetectionRecording::AwaitingUserAction,
            DetectionRecording::OperatorBlocked,
            DetectionRecording::NotRequested,
            DetectionRecording::NotStarted,
            DetectionRecording::OtherBackend,
        ] {
            let note = recording_note(recording, HostPlatform::WindowsWsl2);
            assert!(!note.is_empty() && !note.contains('\n'), "{recording:?}");
        }
        assert!(
            recording_note(DetectionRecording::OperatorBlocked, HostPlatform::Linux)
                .contains("mars setup clear detect-prerequisites")
        );
    }
}
