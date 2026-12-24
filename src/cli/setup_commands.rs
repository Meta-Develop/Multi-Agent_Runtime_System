//! `mars setup` (resumable first-run checkpoint) and `mars wsl` (native
//! Windows route into an explicit WSL2 distribution).

use crate::first_run::{
    store, FirstRunCheckpoint, HostPlatform, SetupStep, StepStatus, UninstallPlan, UserActionKind,
};
use crate::wsl_route::{self, LaunchOutput, RouteRequest, RouteWarning};
use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};

const MAX_UNINSTALL_PLAN_BYTES: u64 = 256 * 1024;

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
    /// Record an observed outcome for the current step.
    Record(SetupRecordArgs),
    /// Confirm that a requested approval, restart, sign-in or selection happened.
    Confirm(SetupConfirmArgs),
    /// Permit a retry after resolving the recorded cause of a blocked step.
    Clear(SetupStepArgs),
    /// Select an existing repository by absolute path in the backend's namespace.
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
}

#[derive(Debug, Args)]
struct SetupDoctorArgs {
    /// WSL2 distribution for the Windows route (default: MARS_WSL_DISTRO).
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
        let json = self.json;
        match self.command {
            SetupSubcommand::Status => {
                let checkpoint = store::load(&path)?;
                print_status(&path, checkpoint.as_ref(), json)
            }
            SetupSubcommand::Start(args) => {
                let checkpoint = match store::load(&path)? {
                    // Never recreate a checkpoint; that would skip a recorded failure.
                    Some(existing) => {
                        if let Some(platform) = args.platform.map(HostPlatform::from) {
                            if platform != existing.platform {
                                bail!(
                                    "existing checkpoint {} is for {:?}; resume it instead of starting {:?}",
                                    path.display(),
                                    existing.platform,
                                    platform
                                );
                            }
                        }
                        existing
                    }
                    None => {
                        let platform = match args.platform {
                            Some(platform) => platform.into(),
                            None => HostPlatform::current()
                                .context("pass --platform on this operating system")?,
                        };
                        let checkpoint = FirstRunCheckpoint::new(platform);
                        store::save(&path, &checkpoint)?;
                        checkpoint
                    }
                };
                print_status(&path, Some(&checkpoint), json)
            }
            SetupSubcommand::Record(args) => update(&path, json, |checkpoint| {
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
            }),
            SetupSubcommand::Confirm(args) => update(&path, json, |checkpoint| {
                checkpoint.complete_user_action(
                    args.step.into(),
                    args.action.into(),
                    args.summary,
                )?;
                Ok(())
            }),
            SetupSubcommand::Clear(args) => update(&path, json, |checkpoint| {
                checkpoint.clear_blocked_step(args.step.into())?;
                Ok(())
            }),
            SetupSubcommand::SelectRepository(args) => update(&path, json, |checkpoint| {
                checkpoint.select_repository(args.path)?;
                Ok(())
            }),
            SetupSubcommand::Doctor(args) => update(&path, json, |checkpoint| {
                let outcome = run_setup_doctor(checkpoint, args)?;
                checkpoint.record_step_outcome(SetupStep::RunDoctorCheck, outcome)?;
                Ok(())
            }),
            SetupSubcommand::CheckUninstallPlan(args) => check_uninstall_plan(&args.plan, json),
        }
    }
}

fn update(
    path: &Path,
    json: bool,
    change: impl FnOnce(&mut FirstRunCheckpoint) -> Result<()>,
) -> Result<()> {
    let mut checkpoint = store::load(path)?.with_context(|| {
        format!(
            "no first-run checkpoint at {}; run mars setup start",
            path.display()
        )
    })?;
    change(&mut checkpoint)?;
    store::save(path, &checkpoint)?;
    print_status(path, Some(&checkpoint), json)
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
fn run_setup_doctor(checkpoint: &FirstRunCheckpoint, args: SetupDoctorArgs) -> Result<StepStatus> {
    let repository = require_doctor_step(checkpoint)?;
    if Some(checkpoint.platform) != HostPlatform::current() {
        bail!(
            "this checkpoint plans a {:?} backend; run mars setup doctor on that host",
            checkpoint.platform
        );
    }
    if checkpoint.platform == HostPlatform::WindowsWsl2 {
        let distro = args
            .distro
            .context("select the WSL2 distribution with --distro or MARS_WSL_DISTRO")?;
        let request = RouteRequest {
            distro,
            repo: repository,
            wsl_mars: args.wsl_mars,
            arguments: ["doctor", "--repo", ".", "--json"]
                .map(String::from)
                .to_vec(),
            // Keep stdout for the setup status, as on the local doctor path.
            output: LaunchOutput::Stderr,
            ..RouteRequest::default()
        };
        let code = execute_route(&request)?;
        return Ok(doctor_outcome_from_exit(code));
    }
    // The report goes to stderr so stdout stays the setup status (or its JSON).
    let mut stderr = std::io::stderr();
    let failures = crate::doctor::report_failures(Path::new(&repository), false, &mut stderr)?;
    Ok(doctor_outcome(&failures))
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

fn doctor_outcome_from_exit(code: i32) -> StepStatus {
    if code == 0 {
        doctor_outcome(&[])
    } else {
        StepStatus::Blocked {
            reason: format!(
                "guest mars doctor exited with status {code}; inspect its JSON FAIL rows"
            ),
        }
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
        text.push_str(&format!("selected repository: {repository}\n"));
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
                let request = args
                    .route
                    .into_request(state_dir, args.allow_version_mismatch)?;
                let code = execute_route(&request)?;
                if code != 0 {
                    std::process::exit(code);
                }
                Ok(())
            }
        }
    }
}

#[cfg(all(target_os = "windows", not(test)))]
fn execute_route(request: &RouteRequest) -> Result<i32> {
    let native = format!("mars {}", crate::build_identity::LONG_VERSION);
    Ok(wsl_route::execute(
        request,
        &wsl_route::native_host(),
        &native,
        &mut emit_warning,
    )?)
}

#[cfg(not(all(target_os = "windows", not(test))))]
fn execute_route(request: &RouteRequest) -> Result<i32> {
    // Validate first so operators get the same refusal on any host.
    wsl_route::plan(request)?;
    bail!("mars wsl exec requires Windows; on Linux run the command directly, or use mars wsl plan to inspect the route")
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert_eq!(plan.argv[7..9], ["--state-dir", "/var/lib/mars/state"]);
        assert!(
            super::super::Cli::try_parse_from([
                "mars", "wsl", "plan", "--distro", "D", "--repo", "/srv/r", "doctor"
            ])
            .is_err(),
            "guest arguments require --"
        );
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
        assert!(matches!(
            doctor_outcome_from_exit(0),
            StepStatus::Completed { .. }
        ));
        assert!(matches!(
            doctor_outcome_from_exit(1),
            StepStatus::Blocked { .. }
        ));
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
}
