use crate::{
    agent::{
        self, AgentRunOptions, AgentRunReport, AgentValidationCommand, AgentWorktreeReusePolicy,
        ProviderCommandPolicy,
    },
    agent_lifecycle::{AgentListFilter, AgentProcessRecord, AgentRegistry, AgentStopReport},
    artifacts::{
        self, ArtifactRetentionFamily, ArtifactRetentionPolicy, ResolvedRunId, RunArtifactFamily,
    },
    autopilot,
    consult::{self, ConsultAskOptions, ConsultantRuntime, DEFAULT_CONSULT_TIMEOUT_SECONDS},
    decision_claim::DecisionScope,
    decision_ref::{
        parse_decision_ref_cli, verify_source_decision_citations, DecisionRef, DecisionRefError,
        SourceCitationVerificationReport,
    },
    decision_store::{DecisionPropagationReport, DecisionStore},
    hierarchy_ledger::{is_coordinator_role_label, observe_hierarchy, ObservedHierarchyNode},
    inbox::{
        self, InboxMachineGlobalInput, InboxPermissionMode, InboxRunOptions, InboxScanOptions,
        InboxWatchOptions, InboxWorkspaceRunOptions, InboxWorkspaceScanOptions,
        InboxWorkspaceWatchOptions,
    },
    live_claim::{self, LiveClock},
    llm::{FakeProvider, PromptContext, ProviderCapabilities, Redactor, RepoExcerpt, WorkProposal},
    machine_global::{
        machine_global_config_content_binding, DestructiveTargetInput, GateOutcome,
        MachineGlobalClaimSummary, MachineGlobalClaimToken, MachineGlobalConfig,
        MachineGlobalRetentionBinding, MachineGlobalStore, RepositoryStateSelection,
        RetentionOperationId, RetentionOperationToken,
    },
    megafile::{
        MegafileAssessment, MegafileReport, MegafileStore, MegafileThresholdCalibration,
        MegafileThresholds,
    },
    merge::{
        self, ArbitrationSideSpec, CandidateValidationCommand, MegafileMergePolicy,
        MergeApplyOptions, MergeApplyPreview, MergeApplyReport, MergeArbitrationOptions,
        MergeArbitrationReport, MergeCandidate, MergeCollectOptions, MergeForceOptions,
        MergePreviewOptions, ValidationEvidenceBundle, ValidationReport,
    },
    orchestration_event::{
        append_external_orchestration_event, normalize_orchestration_node_id,
        ExternalOrchestrationPayload, OrchestrationEventKind, OrchestrationRole,
    },
    orchestrator::{
        self, AgentRunStatus, OrchestrationResumeOptions, OrchestrationRunControls,
        OrchestrationRunOptions, OrchestrationSummary, RunId, SemanticCoordinationMode,
        WorktreeReusePolicy,
    },
    protected_path::DeclaredPathCoordinate,
    publication::coordination_journal::CoordinationOwnerIdentity,
    publication::{
        self,
        coordination_mode::{
            configure_remote_coordination, disable_remote_coordination,
            remote_coordination_authority_observation, remote_coordination_status,
        },
        ForgeKind, IssuePublicationOptions, PrPublicationOptions, PrPublicationReport,
        PrPublicationStatus,
    },
    repo_map::{self, IncompleteRepoMap, RepoEntryKind, RepoMap},
    repo_semantic::{self, SemanticRepoMap},
    review::{self, ReviewPrOptions, ReviewerConfig, ReviewerMode},
    safe_state::BoundedRegularReader,
    scope::{self, ScopeServeOptions},
    semantic_coord::{
        SemanticCoordinationReport, SemanticIntentRequest, SemanticIntentStore, SemanticIntentToken,
    },
    state_migration,
    supervise::{self, SupervisorRunOptions},
    sync::{normalize_repo_relative_path, ClaimToken},
    sync_store::{
        ClaimLivenessReport, ClaimStatusReport, ClaimTelemetryOutcome, ClaimTiming,
        MegafileClaimWarning, OwnerReport, SyncStore,
    },
    worktree::{
        install_primary_worktree_guard, sweep_workspace_worktrees,
        uninstall_primary_worktree_guard, verify_primary_worktree_guard, worktree_report_path_text,
        RepositoryInfo, WorktreeCreateOptions, WorktreeGcOptions, WorktreeGcReason,
        WorktreeGcReport, WorktreeGcStatus, WorktreeLifecycleOptions, WorktreeLifecycleReport,
        WorktreeManager, WorktreeRecord, WorktreeRetentionPolicy, WorktreeSweepDiscoveryStatus,
        WorktreeSweepFailureKind, WorktreeSweepOptions, WorktreeSweepReport,
        WorktreeSweepRepositoryStatus, WorktreeSweepRootKind, WorktreeTargetLivenessCause,
        WorktreeTargetLivenessEvidence, WorktreeTargetLivenessSource,
    },
};
use anyhow::{bail, Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_CONSULT_QUESTION_FILE_BYTES: u64 = 64 * 1024;
const MAX_ISSUE_BODY_FILE_BYTES: u64 = 512 * 1024;
const MAX_ORCHESTRATION_SUMMARY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ORCHESTRATION_SUMMARY_AGENTS: usize = 256;
const MAX_ORCHESTRATION_AGENT_ID_BYTES: usize = 256;
const MAX_ORCHESTRATION_SUMMARY_PATHS: usize = 16 * 1024;
const MAX_VALIDATION_INPUT_FILES: usize = 1024;
const MAX_VALIDATION_INPUT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VALIDATION_INPUT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_VALIDATION_REPORTS: usize = 1024;
const MAX_VALIDATION_REPORT_NAME_BYTES: usize = 1024;
const MAX_VALIDATION_REPORT_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_VALIDATION_REPORT_PATHS: usize = 8192;
const MAX_AGENT_TASK_BYTES: u64 = 32 * 1024;
const MAX_FAKE_PROPOSAL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FAKE_PROPOSAL_ITEMS: usize = 256;
const MAX_PROMPT_TASK_BYTES: u64 = 32 * 1024;
const MAX_PROMPT_EXCERPT_BYTES: u64 = 32 * 1024;
const MAX_PROMPT_EXCERPT_TOTAL_BYTES: usize = 48 * 1024;
const MAX_PROMPT_PATHS: usize = 64;
const MAX_SUPERVISE_GOAL_FILE_BYTES: u64 = 256 * 1024;
// Match the core supervisor reader while retaining bytes for its parser;
// actual external execution consumes the resulting loaded plan in memory.
const MAX_SUPERVISE_PLAN_PREFLIGHT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MACHINE_GLOBAL_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_EVALUATION_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_EVALUATION_PLAN_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXTERNAL_EVENT_PAYLOAD_CLI_BYTES: usize = 4 * 1024;
const PR_INTAKE_PLACEHOLDER_RUN_ID: &str = "pr-intake-producer-placeholder";
const RETIRED_AUTOPILOT_EXECUTION_MESSAGE: &str =
    "autopilot plan/run is retired; use literal instruction routing: mars <instruction>";

#[derive(Debug, Parser)]
#[command(about = "MARS CLI — Multi-Agent Runtime System")]
#[command(
    after_help = "Start a run with mars <instruction>, or use mars run for a plan or goal file.\nUse mars -- <instruction> when the first word matches a subcommand or starts with '-'.\nExample: mars -- review the parser\nLiteral instructions use the normal account, model, and admission requirements."
)]
#[command(version = crate::build_identity::LONG_VERSION)]
#[command(long_version = crate::build_identity::LONG_VERSION)]
struct CliArgs {
    /// Select the registered Rust repository-state root (not Python workbench state).
    /// Selects registered external control state for isolated supervision.
    #[arg(long, global = true, value_name = "REGISTERED_REPOSITORY_STATE_ROOT")]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

/// Retain Clap's resolved arguments (including env values and nested options)
/// so repository-state admission uses the same config/repository as dispatch.
#[derive(Debug)]
pub struct Cli {
    state_dir: Option<PathBuf>,
    command: Command,
    matches: clap::ArgMatches,
}

impl CommandFactory for Cli {
    fn command() -> clap::Command {
        CliArgs::command()
    }
    fn command_for_update() -> clap::Command {
        CliArgs::command_for_update()
    }
}

impl clap::FromArgMatches for Cli {
    fn from_arg_matches(matches: &clap::ArgMatches) -> std::result::Result<Self, clap::Error> {
        let args = CliArgs::from_arg_matches(matches)?;
        // Clap's generic missing-argument message cannot describe the bootstrap alternative.
        let run = match &args.command {
            Command::Run(run) => Some(run.as_ref()),
            Command::Supervise(command) => match &command.command {
                SuperviseSubcommand::Run(run) => Some(run),
                _ => None,
            },
            _ => None,
        };
        if run.is_some_and(|run| {
            !run.default_machine_global
                && run.literal_goal.is_none()
                && run.machine_global_config.is_none()
                && run.machine_global_runtime_root_id.is_none()
        }) {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::MissingRequiredArgument,
                MISSING_RUN_BINDING,
            ));
        }
        Ok(Self {
            state_dir: args.state_dir,
            command: args.command,
            matches: matches.clone(),
        })
    }

    fn update_from_arg_matches(
        &mut self,
        matches: &clap::ArgMatches,
    ) -> std::result::Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl Parser for Cli {}

/// Routes a bare instruction into the same execution entrypoint as an explicit run.
///
/// Explicit subcommand names and option-shaped first arguments retain Clap's
/// normal behavior. `--` can be used as the first argument to force an
/// instruction whose first word is an explicit subcommand name or looks like
/// an option. Routed words are joined with one ASCII space into one literal
/// goal. A `--runtime <value>` or `--runtime=<value>` pair is removed from
/// that goal and passed through as `--runtime`; every other option-shaped
/// word stays literal goal text. When no runtime pair is present, the
/// rewriter injects `--runtime codex`.
pub fn route_literal_instruction_args<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let mut args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    // Keep the plan parser (and its admission checks) for the explicit dry run.
    // The WSL launcher forwards the global state selector before the command.
    let command_index = match args.get(1).and_then(|arg| arg.to_str()) {
        Some("--state-dir") => 3,
        Some(arg) if arg.starts_with("--state-dir=") => 2,
        _ => 1,
    };
    if let Some(dry_run) = find_run_dry_run_flag(&args, command_index) {
        args[command_index] = OsString::from("plan");
        args.remove(dry_run);
        return args;
    }
    let Some(first) = args.get(1) else {
        return args;
    };

    let instruction_start = if first == OsStr::new("--") {
        if args.len() == 2 {
            return args;
        }
        2
    } else {
        if is_option_shaped(first) || is_explicit_cli_subcommand(first) {
            return args;
        }
        1
    };

    let (instruction, runtime) = split_bare_runtime(&args[instruction_start..]);

    vec![
        args[0].clone(),
        OsString::from("run"),
        OsString::from("--literal-goal"),
        instruction,
        OsString::from("--runtime"),
        runtime,
    ]
}

/// Pulls `--runtime <value>` and `--runtime=<value>` out of a bare instruction.
///
/// The last well-formed pair wins and is omitted from the goal. A trailing
/// `--runtime` with no value, a following option-shaped word, and every other
/// option-shaped word stay in the goal. Goal words are joined with one ASCII
/// space. An absent runtime defaults to `codex`.
fn split_bare_runtime(words: &[OsString]) -> (OsString, OsString) {
    let mut goal_words: Vec<&OsStr> = Vec::new();
    let mut runtime = OsString::from("codex");
    let mut index = 0;
    while index < words.len() {
        let word = &words[index];
        if let Some(value) = bare_runtime_equals_value(word) {
            runtime = value;
            index += 1;
            continue;
        }
        if word == OsStr::new("--runtime") {
            if let Some(value) = words.get(index + 1) {
                if !is_option_shaped(value) {
                    runtime = value.clone();
                    index += 2;
                    continue;
                }
            }
        }
        goal_words.push(word.as_os_str());
        index += 1;
    }

    let mut goal = OsString::new();
    for (word_index, word) in goal_words.iter().enumerate() {
        if word_index != 0 {
            goal.push(" ");
        }
        goal.push(word);
    }
    (goal, runtime)
}

fn bare_runtime_equals_value(word: &OsStr) -> Option<OsString> {
    let text = word.to_str()?;
    let value = text.strip_prefix("--runtime=")?;
    Some(OsString::from(value))
}

fn is_option_shaped(argument: &OsStr) -> bool {
    argument.as_encoded_bytes().starts_with(b"-")
}

fn find_run_dry_run_flag(args: &[OsString], command_index: usize) -> Option<usize> {
    if args.get(command_index).map(OsString::as_os_str) != Some(OsStr::new("run")) {
        return None;
    }
    if !args[command_index + 1..]
        .iter()
        .any(|arg| arg == OsStr::new("--dry-run"))
    {
        return None;
    }
    let root_cmd = Cli::command();
    let run_cmd = root_cmd.find_subcommand("run");
    let plan_cmd = root_cmd.find_subcommand("plan");
    let long_takes_value = |name: &str| {
        [Some(&root_cmd), run_cmd, plan_cmd]
            .into_iter()
            .flatten()
            .any(|cmd| {
                cmd.get_arguments()
                    .any(|arg| arg.get_long() == Some(name) && arg.get_action().takes_values())
            })
    };
    let short_takes_value = |ch: char| {
        [Some(&root_cmd), run_cmd, plan_cmd]
            .into_iter()
            .flatten()
            .any(|cmd| {
                cmd.get_arguments()
                    .any(|arg| arg.get_short() == Some(ch) && arg.get_action().takes_values())
            })
    };

    let mut index = command_index + 1;
    while index < args.len() {
        let arg = args[index].as_os_str();
        if arg == OsStr::new("--") {
            break;
        }
        if arg == OsStr::new("--dry-run") {
            return Some(index);
        }
        if let Some(text) = arg.to_str() {
            if let Some(long_name) = text.strip_prefix("--") {
                if !long_name.contains('=') && long_takes_value(long_name) {
                    index += 2;
                    continue;
                }
            } else if let Some(short) = text.strip_prefix('-') {
                let mut chars = short.chars();
                if let (Some(ch), None) = (chars.next(), chars.next()) {
                    if short_takes_value(ch) {
                        index += 2;
                        continue;
                    }
                }
            }
        }
        index += 1;
    }
    None
}

fn is_explicit_cli_subcommand(argument: &OsStr) -> bool {
    let Some(argument) = argument.to_str() else {
        return false;
    };
    argument == "help"
        || Cli::command().get_subcommands().any(|subcommand| {
            subcommand.get_name() == argument
                || subcommand.get_all_aliases().any(|alias| alias == argument)
        })
}

/// Pins `MARS_CAM_AUTHORITY_SOCKET` on this process when supervise run/resume supplies a
/// non-empty socket path via `--cam-authority-socket` or the same-named environment variable.
fn pin_cam_authority_socket(value: Option<&str>) -> Result<()> {
    let Some(raw) = value else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("--cam-authority-socket must not be empty");
    }
    crate::account_authority::authority_socket_config::set_cam_authority_socket_value(trimmed);
    Ok(())
}

const MISSING_RUN_BINDING: &str = "mars run and supervise run require --machine-global-config and --machine-global-runtime-root-id, or use --default-machine-global after mars machine-global init";

fn resolve_supervise_machine_global_binding(
    routed_literal: bool,
    config: Option<PathBuf>,
    runtime_root_id: Option<String>,
) -> Result<(PathBuf, String)> {
    match (config, runtime_root_id) {
        (Some(config), Some(runtime_root_id)) => Ok((config, runtime_root_id)),
        (None, None) if routed_literal => resolve_literal_machine_global_defaults().context(
            "failed to resolve default machine-global binding for routed literal instruction",
        ),
        (None, None) => bail!(MISSING_RUN_BINDING),
        (None, Some(_)) => bail!(
            "missing --machine-global-config; supply --machine-global-config and \
             --machine-global-runtime-root-id together"
        ),
        (Some(_), None) => bail!(
            "missing --machine-global-runtime-root-id; supply --machine-global-config and \
             --machine-global-runtime-root-id together"
        ),
    }
}

fn resolve_plan_live_planner_machine_global_binding(
    default_machine_global: bool,
    config: Option<PathBuf>,
    runtime_root_id: Option<String>,
) -> Result<(PathBuf, String)> {
    if default_machine_global {
        return resolve_literal_machine_global_defaults().context(
            "cannot resolve --default-machine-global. Run mars machine-global init on Linux to create a missing config",
        );
    }
    match (config, runtime_root_id) {
        (Some(config), Some(runtime_root_id)) => Ok((config, runtime_root_id)),
        (None, None) => bail!(
            "mars plan --from-goal --live-planner requires --machine-global-config and \
             --machine-global-runtime-root-id, or use --default-machine-global after \
             mars machine-global init"
        ),
        (None, Some(_)) => bail!(
            "missing --machine-global-config; supply --machine-global-config and \
             --machine-global-runtime-root-id together, or use --default-machine-global"
        ),
        (Some(_), None) => bail!(
            "missing --machine-global-runtime-root-id; supply --machine-global-config and \
             --machine-global-runtime-root-id together, or use --default-machine-global"
        ),
    }
}

fn resolve_live_planner_runtime_bin<'a>(
    planner_runtime: Option<supervise::SupervisorRuntime>,
    primary_runtime: Option<supervise::SupervisorRuntime>,
    runtime_bin: Option<&'a Path>,
    additional_runtime_bins: &'a [(supervise::SupervisorRuntime, PathBuf)],
) -> Option<&'a Path> {
    let effective = planner_runtime.unwrap_or(supervise::SupervisorRuntime::Codex);
    if effective == supervise::SupervisorRuntime::Codex {
        if primary_runtime.is_none() || primary_runtime == Some(supervise::SupervisorRuntime::Codex)
        {
            runtime_bin
        } else {
            additional_runtime_bins
                .iter()
                .find(|(runtime, _)| *runtime == supervise::SupervisorRuntime::Codex)
                .map(|(_, path)| path.as_path())
        }
    } else if primary_runtime == Some(effective) {
        runtime_bin
    } else {
        additional_runtime_bins
            .iter()
            .find(|(runtime, _)| *runtime == effective)
            .map(|(_, path)| path.as_path())
    }
}

#[cfg(target_os = "linux")]
fn physical_xdg_machine_global_config_path() -> Result<PathBuf> {
    crate::machine_global::repository_state_config_path()
}

#[cfg(any(target_os = "linux", test))]
fn select_literal_machine_global_runtime_root<'a>(
    config: &'a MachineGlobalConfig,
    trusted_runtime_root: &Path,
) -> Result<&'a str> {
    let mut candidates = config
        .roots
        .iter()
        .filter(|root| root.path.starts_with(trusted_runtime_root));
    let Some(selected) = candidates.next() else {
        bail!(
            "default machine-global config must declare exactly one reviewed root canonically inside the current user's runtime root"
        );
    };
    if candidates.next().is_some() {
        bail!(
            "default machine-global config must declare exactly one reviewed root canonically inside the current user's runtime root"
        );
    }
    Ok(selected.id.as_str())
}

#[cfg(target_os = "linux")]
fn resolve_literal_machine_global_defaults() -> Result<(PathBuf, String)> {
    let config_path = physical_xdg_machine_global_config_path()?;
    let binding_before = machine_global_config_content_binding(&config_path)
        .context("default machine-global config is not a safe physical file")?;
    let bytes =
        BoundedRegularReader::read_tree_no_follow(&config_path, MAX_MACHINE_GLOBAL_CONFIG_BYTES)
            .context("failed to read the default machine-global config without following links")?;
    let store = MachineGlobalStore::open_config(&config_path)
        .context("failed to authenticate the default machine-global config")?;
    let binding_after = machine_global_config_content_binding(&config_path)
        .context("default machine-global config changed after authentication")?;
    if binding_before != binding_after
        || binding_before.0 != crate::artifacts::state_auth::sha256_hex(&bytes)
    {
        bail!("default machine-global config changed while resolving runtime defaults");
    }
    let config: MachineGlobalConfig = serde_json::from_slice(&bytes)
        .context("authenticated default machine-global config is invalid JSON")?;
    let runtime_root = crate::process_runner::trusted_linux_runtime_root()
        .context("current user's runtime root is unavailable or unsafe")?;
    let selected = select_literal_machine_global_runtime_root(&config, &runtime_root)?;
    store
        .revalidate_root(selected)
        .context("selected default machine-global runtime root is no longer safe")?;
    let binding_final = machine_global_config_content_binding(&config_path)
        .context("default machine-global config changed after runtime-root selection")?;
    if binding_after != binding_final {
        bail!("default machine-global config changed while selecting the runtime root");
    }
    Ok((config_path, selected.to_string()))
}

#[cfg(not(target_os = "linux"))]
fn resolve_literal_machine_global_defaults() -> Result<(PathBuf, String)> {
    bail!("routed literal machine-global defaults require the strict Linux runtime")
}

impl Cli {
    pub fn run(self) -> Result<()> {
        crate::git_repository::configure_libgit2_repository_extensions()
            .context("failed to configure supported Git repository extensions")?;
        let state_dir = self.state_dir.as_deref();
        let plan_selection = gate_repository_state_selection(&self.matches, state_dir)?;
        let run_supervise =
            |command| run_supervise_command(command, state_dir, plan_selection.as_ref());

        match self.command {
            Command::DarwinVmGuest(args) => args.run(),
            Command::Doctor(args) => {
                #[cfg(target_os = "linux")]
                if args.lima_cam_observation_stdin {
                    return crate::doctor::run_with_lima_cam_observation(
                        &args.repo,
                        args.json,
                        args.expect_checkout.as_deref(),
                    );
                }
                crate::doctor::run(&args.repo, args.json, args.expect_checkout.as_deref())
            }
            Command::RefreshCodexModels(args) => run_codex_model_refresh(args),
            Command::Init(args) => {
                let info = WorktreeManager::init_repository(args.repo, &args.initial_branch)?;
                print_repository_info(&info, args.json)
            }
            Command::Repo(command) => command.run(),
            Command::State(command) => command.run(),
            Command::Worktree(command) => command.run(),
            Command::Merge(command) => command.run(state_dir),
            Command::Live(command) => command.run(),
            Command::Pr(command) => command.run(),
            Command::Issue(command) => command.run(),
            Command::Sync(command) => command.run(),
            Command::MachineGlobal(command) => command.run(),
            Command::Peer(command) => command.run(),
            Command::Coord(command) => command.run(),
            Command::Decision(command) => command.run(),
            Command::Orchestrate(command) => command.run(),
            Command::Run(args) => run_supervise(SuperviseSubcommand::Run(*args)),
            Command::Plan(args) => run_supervise(SuperviseSubcommand::Plan(args)),
            Command::Status(args) => run_supervise(SuperviseSubcommand::Status(args)),
            Command::Collect(args) => run_supervise(SuperviseSubcommand::Collect(args)),
            Command::Resume(args) => run_supervise(SuperviseSubcommand::Resume(args)),
            Command::Feedback(args) => run_supervise(SuperviseSubcommand::Feedback(args)),
            Command::Reaudit(args) => run_supervise(SuperviseSubcommand::Reaudit(args)),
            Command::Supervise(command) => run_supervise(command.command),
            Command::Consult(command) => command.run(),
            Command::Inbox(command) => command.run(),
            Command::Scope(command) => command.run(),
            Command::Autopilot(command) => command.run(),
            Command::Artifacts(command) => command.run(),
            Command::Review(command) => command.run(),
            Command::Agent(command) => command.run(),
            Command::Agents(command) => command.run(),
            Command::Llm(command) => command.run(),
            Command::Evaluation(command) => command.run(state_dir),
            Command::EvalHarness(command) => command.run(),
            Command::Optimizer(command) => command.run(),
            Command::Steer(command) => command.run(),
            Command::Setup(command) => command.run(),
            Command::Wsl(command) => command.run(state_dir),
            Command::Session(command) => command.run(),
            Command::Account(command) => command.run(),
        }
    }
}

// Plan retains the admitted selection for placement preflight.
fn gate_repository_state_selection(
    matches: &clap::ArgMatches,
    requested: Option<&Path>,
) -> Result<Option<RepositoryStateSelection>> {
    let mut command = Vec::new();
    let mut leaf = matches;
    while let Some((name, args)) = leaf.subcommand() {
        command.push(name);
        leaf = args;
    }
    // These commands do not require runtime admission. Doctor validates state
    // through its own existing-only diagnostics. Help/version exit in Clap
    // before admission; retired autopilot commands retain their own diagnostic.
    if matches!(
        command.as_slice(),
        ["darwin-vm-guest"]
            | ["doctor"]
            | ["repo", "map"]
            | ["repo", "query", "symbol" | "path"]
            | ["llm", ..]
            | ["machine-global", ..]
            | ["peer", ..]
            | ["optimizer", ..]
            | ["orchestrate", "validate"]
            | ["eval-harness", ..]
            | ["evaluation", "run" | "rescore"]
            | ["supervise", "selection-preflight"]
            | ["autopilot", "plan" | "run"]
            | ["setup", ..]
            | ["wsl", ..]
    ) {
        return Ok(None);
    }
    // Run, merge-arbitrate, and evaluation experiment run pure operand or
    // preflight validation before opening repository state; each enforces
    // repository-state admission before accessing repository or runner state.
    if matches!(
        command.as_slice(),
        ["run"] | ["supervise", "run"] | ["merge", "arbitrate"] | ["evaluation", "experiment"]
    ) {
        return Ok(None);
    }
    let path_arg = |id| {
        leaf.try_get_one::<PathBuf>(id)
            .ok()
            .flatten()
            .map(PathBuf::as_path)
    };
    let mut common_directories = Vec::new();
    let mut discover_repo = |path: &Path| -> Result<()> {
        if let Ok(repo) = crate::git_repository::discover(path) {
            common_directories.push(std::fs::canonicalize(repo.commondir())?);
        }
        Ok(())
    };
    if matches!(command.as_slice(), ["inbox", "workspace", ..]) {
        let config = path_arg("config").context("inbox workspace configuration is missing")?;
        for repo in inbox::load_workspace_repositories(config)? {
            if repo.enabled {
                discover_repo(&repo.path)?;
            }
        }
    } else if matches!(command.as_slice(), ["scope", "serve"]) {
        if let Some(workspace) = path_arg("workspace") {
            for repo in inbox::load_workspace_repositories(workspace)? {
                if repo.enabled {
                    discover_repo(&repo.path)?;
                }
            }
        }
        let repositories = leaf.try_get_many::<PathBuf>("repositories").ok().flatten();
        if let Some(repositories) = repositories {
            for repo in repositories {
                discover_repo(repo)?;
            }
        } else if path_arg("workspace").is_none() {
            discover_repo(Path::new("."))?;
        }
    } else if let Some(workspace) = path_arg("workspace") {
        for repository in crate::worktree::workspace_sweep_repositories(workspace)? {
            discover_repo(&repository)?;
        }
    } else if !matches!(command.as_slice(), ["init"]) {
        let hinted_repo = if matches!(command.as_slice(), ["orchestrate", "resume"]) {
            path_arg("checkpoint_file").and_then(checkpoint_repository_hint_for_admission)
        } else {
            None
        };
        discover_repo(
            path_arg("repo")
                .or(hinted_repo.as_deref())
                .or_else(|| path_arg("cwd"))
                .unwrap_or(Path::new(".")),
        )?;
        if let Some(source) = path_arg("source_repo") {
            discover_repo(source)?;
        }
    }
    // Only the default and explicit supervise family use migrated admission.
    let admission_command = match command.as_slice() {
        ["artifacts", "prune"]
            if matches!(
                leaf.get_one::<ArtifactRetentionFamilyArg>("family"),
                None | Some(ArtifactRetentionFamilyArg::Supervise)
            ) =>
        {
            &["supervise", "artifacts", "prune"][..]
        }
        path => path,
    };
    admit_repository_state_paths(
        admission_command,
        &common_directories,
        path_arg("machine_global_config"),
        path_arg("workspace"),
        !matches!(command.as_slice(), ["scope", "serve"]),
        requested,
    )
}

fn admit_single_repository_state(
    repo_path: &Path,
    machine_global_config: Option<&Path>,
    requested: Option<&Path>,
) -> Result<()> {
    let repo = crate::git_repository::discover(repo_path)
        .with_context(|| format!("failed to discover repository from {}", repo_path.display()))?;
    let common = std::fs::canonicalize(repo.commondir())?;
    admit_repository_state_paths(
        &["merge", "arbitrate"],
        &[common],
        machine_global_config,
        None,
        false,
        requested,
    )?;
    Ok(())
}

fn admit_evaluation_repository_state(
    repo_path: &Path,
    source_repo: Option<&Path>,
    machine_global_config: Option<&Path>,
    requested: Option<&Path>,
) -> Result<()> {
    let mut common_directories = Vec::new();
    for path in std::iter::once(repo_path).chain(source_repo) {
        if let Ok(repo) = crate::git_repository::discover(path) {
            common_directories.push(std::fs::canonicalize(repo.commondir())?);
        }
    }
    admit_repository_state_paths(
        &["evaluation", "experiment"],
        &common_directories,
        machine_global_config,
        None,
        false,
        requested,
    )?;
    Ok(())
}

fn admit_repository_state_paths(
    command: &[&str],
    common_directories: &[PathBuf],
    machine_global_config: Option<&Path>,
    workspace: Option<&Path>,
    check_workspace: bool,
    requested: Option<&Path>,
) -> Result<Option<RepositoryStateSelection>> {
    if matches!(command, ["run"] | ["supervise", "run"]) {
        // Run owns explicit configuration/runtime binding and parsed-plan
        // admission. Never route it through the legacy generic runtime gate,
        // including callers entering this helper without the outer Clap gate.
        return Ok(None);
    }
    let selection = match machine_global_config {
        Some(path) => crate::machine_global::repository_state_selection_for_config(path)?,
        None => crate::machine_global::default_repository_state_selection()?,
    };
    if matches!(command, ["state", "migrate"]) {
        // Migration owns its authenticated source preflight and pending-domain
        // recovery. Runtime admission would reject the very legacy tree it is
        // explicitly authorized to retire.
        require_repository_state_selection(selection.as_ref(), requested)?;
        return Ok(None);
    }
    if migrated_control_command(command) {
        let retain_plan_selection = matches!(command, ["plan"] | ["supervise", "plan"]);
        if common_directories.is_empty() {
            require_repository_state_selection(selection.as_ref(), requested)?;
            return Ok(selection.filter(|_| retain_plan_selection));
        }
        for common in common_directories {
            let repo = crate::git_repository::open(common)?;
            let effective = if machine_global_config.is_some() {
                selection.clone()
            } else {
                // A recorded explicit authority wins over the current default
                // config, including a default that selects legacy placement.
                crate::repository_state::control_selection(common)?
            };
            require_repository_state_selection(effective.as_ref(), requested)?;
            // Admission inspects only. Store writers establish a new binding;
            // queries must never initialize or recover an absent namespace.
            if effective
                .as_ref()
                .is_some_and(|selection| selection.root().is_some())
            {
                crate::repository_state::RepositoryStateContext::open_existing(
                    &repo,
                    effective.as_ref(),
                )?;
            } else {
                crate::repository_state::ensure_legacy_allowed(common, effective.as_ref())?;
            }
            // Plan has a single repository and uses this exact authority.
            if retain_plan_selection {
                return Ok(effective);
            }
        }
        return Ok(None);
    }
    require_repository_state_runtime(selection.as_ref(), requested)?;
    for common in common_directories {
        crate::repository_state::ensure_legacy_allowed(common, selection.as_ref())?;
    }
    if let Some(workspace) = workspace {
        if check_workspace {
            // Recheck the discovered scope after binding config, before dispatch.
            crate::repository_state::ensure_legacy_workspace_allowed(
                workspace,
                selection.as_ref(),
            )?;
        }
    }
    Ok(None)
}

fn require_repository_state_runtime(
    selection: Option<&RepositoryStateSelection>,
    requested: Option<&Path>,
) -> Result<()> {
    require_repository_state_selection(selection, requested)?;
    if selection.is_some_and(|s| s.root().is_some()) {
        crate::repository_state::ExecutionGate::UnsupportedUntilMigrationComplete
            .require_runtime()?;
    }
    Ok(())
}

fn migrated_control_command(command: &[&str]) -> bool {
    matches!(
        command,
        [
            "sync",
            "claim"
                | "release"
                | "release-agent"
                | "owner"
                | "status"
                | "liveness"
                | "heartbeat"
                | "sweep"
                | "takeover"
                | "history"
        ] | ["sync", "coordination", "status" | "observe"]
            | [
                "coord",
                "preview" | "claim" | "release" | "release-agent" | "status"
            ]
            | [
                "decision",
                "verify" | "status" | "claim" | "resolve" | "supersede"
            ]
            | ["repo", "megafile", "seed" | "query"]
            | ["repo", "query", "risk"]
            | ["agents", "list"]
            | ["worktree", "list" | "pending"]
            // Plan inspects existing state before its read-only worktree preflight.
            | ["plan" | "status" | "collect"]
            | ["artifacts", "list" | "latest"]
            | ["supervise", "plan" | "status" | "collect"]
            | ["supervise", "artifacts", "list" | "latest" | "prune"]
    )
}

fn require_repository_state_selection(
    selection: Option<&RepositoryStateSelection>,
    requested: Option<&Path>,
) -> Result<()> {
    if requested.is_some() && !cfg!(target_os = "linux") {
        bail!("external repository-state binding requires Linux mount and owner validation");
    }
    if let Some(requested) = requested {
        selection.context("--state-dir requires an owner-controlled machine-global config with repository_state_root")?
            .require_registered_root(requested)?;
    }
    Ok(())
}

fn checkpoint_repository_hint_for_admission(path: &Path) -> Option<PathBuf> {
    // An untrusted locator is used only for read-only refusal. Resume retains
    // responsibility for authenticating the complete checkpoint envelope.
    let bytes = BoundedRegularReader::read_tree_no_follow(path, 64 * 1024).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let hint: crate::checkpoint_wire::LosslessPath =
        serde_json::from_value(value.get("repository_hint")?.clone()).ok()?;
    hint.to_path_buf().ok()
}

#[cfg(all(test, target_os = "linux"))]
mod repository_state_admission_tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    #[derive(Debug, PartialEq, Eq)]
    struct AdmissionInventoryEntry {
        path: PathBuf,
        device: u64,
        inode: u64,
        mode: u32,
        uid: u32,
        contents: Option<Vec<u8>>,
    }

    // Small fixture inventory: detect authority, lock, payload or Git mutation
    // without following links or recording access times changed by valid reads.
    fn admission_inventory(root: &Path) -> Result<Vec<AdmissionInventoryEntry>> {
        let mut pending = vec![root.to_path_buf()];
        let mut entries = Vec::new();
        let mut bytes = 0;
        while let Some(path) = pending.pop() {
            assert!(entries.len() < 256, "fixture inventory entry bound");
            let metadata = fs::symlink_metadata(&path)?;
            let contents = if metadata.is_dir() {
                for child in fs::read_dir(&path)? {
                    pending.push(child?.path());
                }
                None
            } else {
                assert!(
                    metadata.is_file(),
                    "fixture must have no links/special files"
                );
                let contents = BoundedRegularReader::read_tree_no_follow(&path, 1024 * 1024)?;
                bytes += contents.len();
                assert!(bytes <= 2 * 1024 * 1024, "fixture inventory byte bound");
                Some(contents)
            };
            entries.push(AdmissionInventoryEntry {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
                mode: metadata.mode(),
                uid: metadata.uid(),
                contents,
            });
        }
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(entries)
    }

    #[test]
    fn actual_read_only_cli_run_reaches_mocked_provider_catalog_after_pure_admission() -> Result<()>
    {
        use crate::machine_global::{
            with_test_repository_state_selection, DeclaredGlobalRootConfig,
            RepositoryStateSelection,
        };
        use crate::safe_state::SafeRoot;
        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return Ok(());
        };
        let Ok(trusted) = crate::process_runner::trusted_linux_runtime_root() else {
            eprintln!("SKIP: trusted /run/user/<uid> runtime is unavailable");
            return Ok(());
        };
        let runtime = tempfile::Builder::new()
            .prefix("mars-cli-state-test-")
            .tempdir_in(trusted)?;
        fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700))?;
        let base = fs::canonicalize(temp.path())?;
        let control = SafeRoot::open_or_create(base.join("control"))?;
        let durable = SafeRoot::open_or_create(base.join("machine-state"))?;
        let repo_path = base.join("repo");
        git2::Repository::init(&repo_path)?;
        fs::write(repo_path.join("source.rs"), "pub fn source() {}\n")?;
        let config = base.join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: durable.path().to_path_buf(),
                repository_state_root: Some(control.path().to_path_buf()),
                supervisor_worktree_root: None,
                roots: vec![DeclaredGlobalRootConfig {
                    id: "runtime".to_string(),
                    path: runtime.path().to_path_buf(),
                    protected_paths: Vec::new(),
                    quarantine_grace_seconds: 60,
                }],
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let registry = base.join("registrations");
        let selection =
            RepositoryStateSelection::load(&config)?.with_test_registry(registry.clone());
        let plan = base.join("readonly-plan.json");
        fs::write(
            &plan,
            serde_json::to_vec(&serde_json::json!({
                "version": 1, "task": "review source.rs", "max_depth": 2,
                "max_child_assignments": 1, "max_child_retries": 0, "child_timeout_seconds": 10,
                "assignments": [{"id": "research", "role": "researcher", "role_category": "read_only_researcher", "phase": "execution", "assigned_paths": ["source.rs"], "worker_assignments": []}]
            }))?,
        )?;
        let plan_operand = [plan.as_os_str().to_owned()];
        let missing_goal_operand = [
            OsString::from("--from-goal"),
            base.join("missing-goal.txt").into_os_string(),
        ];
        let invoke = |runtime_id: &str, operand: &[OsString], run_id: Option<&str>| -> Result<()> {
            let mut argv = vec![OsString::from("mars"), "supervise".into(), "run".into()];
            argv.extend_from_slice(operand);
            argv.extend([
                "--repo".into(),
                repo_path.as_os_str().to_owned(),
                "--machine-global-config".into(),
                config.as_os_str().to_owned(),
                "--machine-global-runtime-root-id".into(),
                runtime_id.into(),
                "--runtime".into(),
                "codex".into(),
                "--max-tokens".into(),
                "20".into(),
            ]);
            if let Some(run_id) = run_id {
                argv.extend([OsString::from("--run-id"), run_id.into()]);
            }
            Cli::try_parse_from(argv)?.run()
        };
        let refuse_without_writes = |runtime_id: &str,
                                     operand: &[OsString],
                                     run_id: Option<&str>|
         -> Result<anyhow::Error> {
            let before = (
                admission_inventory(&base)?,
                admission_inventory(runtime.path())?,
            );
            let (result, catalog_calls) = supervise::with_test_plan_file_catalog_refusal(|| {
                invoke(runtime_id, operand, run_id)
            });
            let error = result.expect_err("invalid input must refuse before authority writes");
            assert_eq!(catalog_calls, 0, "invalid input reached provider catalog");
            assert_eq!(
                before,
                (
                    admission_inventory(&base)?,
                    admission_inventory(runtime.path())?
                ),
                "invalid input changed repository, registry, durable/control or runtime inventory"
            );
            assert!(!registry.exists());
            assert!(control.direct_child_names_bounded(1)?.is_empty());
            assert!(durable.direct_child_names_bounded(1)?.is_empty());
            Ok(error)
        };
        with_test_repository_state_selection(selection.clone(), || -> Result<()> {
            let error = refuse_without_writes("typo", &plan_operand, None)?;
            assert!(format!("{error:#}").contains("not declared"));
            let error = refuse_without_writes("runtime", &missing_goal_operand, None)?;
            assert!(format!("{error:#}").contains("failed to read goal/spec"));
            let goal = base.join("goal.txt");
            let goal_operand = [OsString::from("--from-goal"), goal.as_os_str().to_owned()];
            for text in [
                String::new(),
                " \t\r\n\u{2003}".to_string(),
                "##\n# \n".to_string(),
                "x".repeat(16 * 1024 + 1),
                "- review source.rs\n".repeat(129),
            ] {
                let core_error = crate::planning::validate_task_spec_input("", &text)
                    .expect_err("core fragment validator rejects this exact operand")
                    .to_string();
                fs::write(&goal, &text)?;
                let error = refuse_without_writes("runtime", &goal_operand, None)?;
                assert!(format!("{error:#}").contains(&core_error), "{error:#}");
                let literal_operand = [OsString::from("--literal-goal"), OsString::from(&text)];
                let error = refuse_without_writes("runtime", &literal_operand, None)?;
                assert!(format!("{error:#}").contains(&core_error), "{error:#}");
            }
            fs::write(&goal, [0xff])?;
            let error = refuse_without_writes("runtime", &goal_operand, None)?;
            assert!(format!("{error:#}").contains("failed to read goal/spec"));
            let over_total_limit = "x".repeat(MAX_SUPERVISE_GOAL_FILE_BYTES as usize + 1);
            fs::write(&goal, &over_total_limit)?;
            let error = refuse_without_writes("runtime", &goal_operand, None)?;
            assert!(format!("{error:#}").contains("failed to read goal/spec"));
            let core_error = crate::planning::validate_task_spec_input("", &over_total_limit)
                .expect_err("literal exceeds core total byte bound")
                .to_string();
            let literal_operand = [OsString::from("--literal-goal"), over_total_limit.into()];
            let error = refuse_without_writes("runtime", &literal_operand, None)?;
            assert!(format!("{error:#}").contains(&core_error), "{error:#}");
            let roots = crate::repository_state::inspect_supervisor_runtime_selection(
                &selection, "runtime",
            )?
            .context("positive runtime binding")?;
            roots.revalidate()?;
            let error = refuse_without_writes("runtime", &plan_operand, Some("../invalid"))?;
            assert_eq!(
                error.to_string(),
                RunId::new("../invalid").unwrap_err().to_string()
            );
            let plan_bytes = fs::read(&plan)?;
            fs::write(&plan, b"{malformed plan")?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(error
                .chain()
                .any(|source| source.downcast_ref::<serde_json::Error>().is_some()));
            let mut semantic_invalid: Value = serde_json::from_slice(&plan_bytes)?;
            semantic_invalid["version"] = 99.into();
            fs::write(&plan, serde_json::to_vec(&semantic_invalid)?)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(format!("{error:#}").contains("version"), "{error:#}");
            fs::write(&plan, &plan_bytes)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(
                format!("{error:#}").contains("run_budget.role_token_reservations"),
                "{error:#}"
            );
            assert!(!format!("{error:#}").contains("unsupported until PR-B2"));
            assert!(
                !registry.exists(),
                "invalid composed budget must not permanently bind a repository"
            );
            assert!(!repo_path.join(".git/maco/state").exists());
            let mut writable: Value = serde_json::from_slice(&fs::read(&plan)?)?;
            writable["assignments"][0]["role"] = "child_orchestrator".into();
            writable["assignments"][0]["role_category"] = "delegating_coordinator".into();
            writable["run_budget"] = serde_json::json!({"role_token_reservations": {"child_orchestrator": 1, "auditor": 1}});
            fs::write(&plan, serde_json::to_vec(&writable)?)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(
                format!("{error:#}")
                    .contains("requires an explicit owner-private Linux supervisor_worktree_root"),
                "{error:#}"
            );
            let valid_text = "  Review source.rs without changing its public interface.\n";
            let before_pure = (
                admission_inventory(&base)?,
                admission_inventory(runtime.path())?,
            );
            crate::planning::validate_task_spec_input("", valid_text)?;
            assert_eq!(
                validate_supervise_goal_spec(valid_text.to_string())?,
                valid_text,
                "validation must retain the exact core-accepted input for later lowering"
            );
            assert_eq!(
                before_pure,
                (
                    admission_inventory(&base)?,
                    admission_inventory(runtime.path())?
                )
            );
            assert!(
                !registry.exists(),
                "pure validation cannot need registration"
            );
            fs::write(&goal, valid_text)?;
            let goal_primary_opt_in = [
                OsString::from("--from-goal"),
                goal.as_os_str().to_owned(),
                "--allow-primary-worktree".into(),
            ];
            let error = refuse_without_writes("runtime", &goal_primary_opt_in, None)?;
            assert_eq!(
                error.downcast_ref::<supervise::SupervisorExecutionTargetOptInError>(),
                Some(&supervise::SupervisorExecutionTargetOptInError::MissingPlanDeclaration)
            );
            for operand in [goal_operand, ["--literal-goal".into(), valid_text.into()]] {
                let error = refuse_without_writes("runtime", &operand, None)?;
                assert!(
                    format!("{error:#}").contains(
                        "requires an explicit owner-private Linux supervisor_worktree_root"
                    ),
                    "{error:#}"
                );
            }
            let mut readonly = writable;
            readonly["assignments"][0]["role"] = "researcher".into();
            readonly["assignments"][0]["role_category"] = "read_only_researcher".into();
            readonly["run_budget"] =
                serde_json::json!({"role_token_reservations": {"researcher": 1, "auditor": 1}});
            let mut zero_reservation = readonly.clone();
            zero_reservation["run_budget"]["role_token_reservations"]["researcher"] = 0.into();
            fs::write(&plan, serde_json::to_vec(&zero_reservation)?)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(
                format!("{error:#}").contains("greater than zero"),
                "{error:#}"
            );
            let mut effective_invalid = readonly.clone();
            effective_invalid["assignments"][0]["role"] = "worker".into();
            effective_invalid["assignments"][0]["role_category"] =
                "non_delegating_terminal_worker".into();
            effective_invalid["run_budget"] =
                serde_json::json!({"role_token_reservations": {"worker": 1, "auditor": 1}});
            fs::write(&plan, serde_json::to_vec(&effective_invalid)?)?;
            let invalid_override = [
                plan.as_os_str().to_owned(),
                "--role-category".into(),
                "read_only_researcher".into(),
            ];
            let error = refuse_without_writes("runtime", &invalid_override, None)?;
            assert!(
                format!("{error:#}").contains("direct worker assignment"),
                "{error:#}"
            );
            fs::write(&plan, serde_json::to_vec(&readonly)?)?;
            let mut duplicated_pricing = serde_json::to_vec(&readonly)?;
            assert_eq!(duplicated_pricing.pop(), Some(b'}'));
            duplicated_pricing.extend_from_slice(b",\"model_pricing\":{},\"model_pricing\":{}}");
            fs::write(&plan, duplicated_pricing)?;
            let error = refuse_without_writes("runtime", &plan_operand, None)?;
            assert!(format!("{error:#}").contains("pricing fields"), "{error:#}");
            fs::write(&plan, serde_json::to_vec(&readonly)?)?;
            let primary_opt_in = [
                plan.as_os_str().to_owned(),
                OsString::from("--allow-primary-worktree"),
            ];
            let error = refuse_without_writes("runtime", &primary_opt_in, None)?;
            assert_eq!(
                error.downcast_ref::<supervise::SupervisorExecutionTargetOptInError>(),
                Some(&supervise::SupervisorExecutionTargetOptInError::MissingPlanDeclaration)
            );
            let (result, catalog_calls) = supervise::with_test_plan_file_catalog_refusal(|| {
                invoke(
                    "runtime",
                    &plan_operand,
                    Some("readonly-cli-provider-boundary"),
                )
            });
            let error = result.expect_err("bounded mock stops before catalog/provider processes");
            assert!(
                format!("{error:#}").contains("test mocked provider catalog boundary reached"),
                "{error:#}"
            );
            assert_eq!(catalog_calls, 1);
            assert!(registry.exists());
            let context = crate::repository_state::RepositoryStateContext::open_existing(
                &crate::git_repository::open(&repo_path)?,
                None,
            )?
            .context("valid public CLI pinned external authority")?;
            context.revalidate()?;
            assert!(matches!(
                context,
                crate::repository_state::RepositoryStateContext::External { .. }
            ));
            assert!(!repo_path.join(".git/maco/state").exists());
            let mut retained_a = readonly.clone();
            retained_a["task"] = "retained input A".into();
            retained_a["assignments"][0]["id"] = "retained-a".into();
            let retained_bytes = serde_json::to_vec(&retained_a)?;
            let expected = supervise::prepare_supervisor_plan_input(
                &retained_bytes,
                &repo_path,
                supervise::RunBudgetLimits {
                    hard_tokens: Some(20),
                    ..Default::default()
                },
                Some(supervise::SupervisorRuntime::Codex),
                false,
                None,
                |document| {
                    stamp_operator_role_category_override(
                        document,
                        OperatorRoleCategory::ReadOnlyResearcher,
                    )
                },
            )?
            .plan()
            .clone();
            let mut valid_b = readonly.clone();
            valid_b["task"] = "replacement input B".into();
            valid_b["assignments"][0]["id"] = "replacement-b".into();
            let mut invalid_budget_b = valid_b.clone();
            invalid_budget_b["run_budget"] = serde_json::json!({});
            let overridden_operand = [
                plan.as_os_str().to_owned(),
                "--role-category".into(),
                "read_only_researcher".into(),
            ];
            for (index, replacement) in [
                serde_json::to_vec(&valid_b)?,
                b"{malformed replacement B".to_vec(),
                serde_json::to_vec(&invalid_budget_b)?,
            ]
            .into_iter()
            .enumerate()
            {
                fs::write(&plan, &retained_bytes)?;
                let mutate_path = plan.clone();
                let mutate_bytes = replacement.clone();
                let run_id = format!("retained-input-{index}");
                let (result, inputs) = supervise::with_test_plan_catalog_inputs(|| {
                    with_before_prepared_supervisor_dispatch(
                        move || {
                            fs::write(&mutate_path, &mutate_bytes)
                                .expect("mutate original after final CLI checkpoint")
                        },
                        || invoke("runtime", &overridden_operand, Some(&run_id)),
                    )
                });
                let error = result.expect_err(
                    "bounded mock intercepts retained input at actual core catalog seam",
                );
                assert!(
                    format!("{error:#}").contains("test mocked provider catalog boundary reached"),
                    "{error:#}"
                );
                assert_eq!(
                    fs::read(&plan)?,
                    replacement,
                    "the original path really changed"
                );
                assert_eq!(
                    inputs,
                    vec![expected.clone()],
                    "actual cascade must consume only effective retained A"
                );
            }
            Ok(())
        })
    }

    #[test]
    fn plan_checks_admitted_external_worktree_placement() -> Result<()> {
        check_dry_run_worktree_placement(&["plan"])?;
        check_dry_run_worktree_placement(&["supervise", "plan"])
    }

    #[test]
    fn run_dry_run_checks_admitted_external_worktree_placement() -> Result<()> {
        check_dry_run_worktree_placement(&["run", "--dry-run"])?;
        check_dry_run_worktree_placement(&["run"])
    }

    fn check_dry_run_worktree_placement(command: &[&str]) -> Result<()> {
        use crate::machine_global::{
            with_test_repository_state_selection, DeclaredGlobalRootConfig,
        };
        use crate::safe_state::SafeRoot;

        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return Ok(());
        };
        let base = fs::canonicalize(temp.path())?;
        let repo_path = base.join("repo");
        let repo = git2::Repository::init(&repo_path)?;
        let mut git_config = git2::Config::open(&repo.commondir().join("config"))?;
        git_config.set_str("user.name", "Test User")?;
        git_config.set_str("user.email", "test@example.invalid")?;
        fs::write(repo_path.join("source.rs"), "pub fn source() {}\n")?;
        let control = SafeRoot::open_or_create(base.join("control"))?;
        let durable = SafeRoot::open_or_create(base.join("machine-state"))?;
        let durable_child = SafeRoot::open_or_create(durable.path().join("worktrees"))?;
        let other_runtime = SafeRoot::open_or_create(base.join("other-runtime"))?;
        let future_runtime_parent = SafeRoot::open_or_create(base.join("runtime-parent"))?;
        let unprovisioned_runtime = future_runtime_parent.path().join("unprovisioned-runtime");
        let placed = SafeRoot::open_or_create(base.join("worktrees"))?;
        let non_private = base.join("non-private");
        fs::create_dir(&non_private)?;
        fs::set_permissions(&non_private, fs::Permissions::from_mode(0o755))?;
        let config_dir = SafeRoot::open_or_create(base.join("config"))?;
        let registry = base.join("registrations");
        let write_config = |name,
                            root: Option<&Path>,
                            worktrees: Option<&Path>,
                            runtime_roots: &[(&str, &Path)]|
         -> Result<RepositoryStateSelection> {
            let path = config_dir.path().join(name);
            fs::write(
                &path,
                serde_json::to_vec(&MachineGlobalConfig {
                    version: 1,
                    state_root: durable.path().to_path_buf(),
                    repository_state_root: root.map(Path::to_path_buf),
                    supervisor_worktree_root: worktrees.map(Path::to_path_buf),
                    roots: runtime_roots
                        .iter()
                        .map(|(id, path)| DeclaredGlobalRootConfig {
                            id: id.to_string(),
                            path: path.to_path_buf(),
                            protected_paths: Vec::new(),
                            quarantine_grace_seconds: 60,
                        })
                        .collect(),
                })?,
            )?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            Ok(RepositoryStateSelection::load(&path)?.with_test_registry(registry.clone()))
        };
        let legacy = write_config("default.json", None, None, &[])?;
        let external = write_config(
            "external.json",
            Some(control.path()),
            None,
            &[
                ("other", other_runtime.path()),
                ("unprovisioned", &unprovisioned_runtime),
            ],
        )?;
        let recorded = write_config(
            "recorded.json",
            Some(control.path()),
            Some(control.path()),
            &[],
        )?;

        let mut plan = serde_json::json!({
            "version": 1, "task": "update source.rs", "max_depth": 2,
            "max_child_assignments": 1, "max_child_retries": 0, "child_timeout_seconds": 10,
            "assignments": [{"id": "placement", "role": "child_orchestrator", "role_category": "delegating_coordinator", "phase": "execution", "assigned_paths": ["source.rs"], "worker_assignments": []}]
        });
        let writable = base.join("writable.json");
        fs::write(&writable, serde_json::to_vec(&plan)?)?;
        plan["assignments"][0]["role"] = "researcher".into();
        plan["assignments"][0]["role_category"] = "read_only_researcher".into();
        let read_only = base.join("read-only.json");
        fs::write(&read_only, serde_json::to_vec(&plan)?)?;

        let invoke =
            |plan: &Path, options: &[(&str, &Path)], runtime_id: Option<&str>| -> Result<()> {
                let mut argv = vec![OsString::from("mars")];
                if let Some((flag, path)) = options.iter().find(|(flag, _)| *flag == "--state-dir")
                {
                    argv.extend([OsString::from(*flag), path.as_os_str().to_owned()]);
                }
                argv.extend(command.iter().copied().map(OsString::from));
                argv.push(plan.as_os_str().to_owned());
                if command == ["run"] {
                    argv.push("--dry-run".into());
                }
                argv.extend([
                    "--repo".into(),
                    repo_path.as_os_str().to_owned(),
                    "--json".into(),
                ]);
                for &(flag, path) in options.iter().filter(|(flag, _)| *flag != "--state-dir") {
                    argv.extend([OsString::from(flag), path.as_os_str().to_owned()]);
                }
                if let Some(runtime_id) = runtime_id {
                    argv.extend(["--machine-global-runtime-root-id".into(), runtime_id.into()]);
                }
                Cli::try_parse_from(route_literal_instruction_args(argv))?.run()
            };
        let missing_root = "requires an explicit owner-private Linux supervisor_worktree_root";
        let overlap =
            "external supervisor worktree root overlaps its repository or control authority";
        let durable_overlap =
            "external supervisor worktree root overlaps machine-global durable state";
        let runtime_overlap =
            "external supervisor worktree root overlaps the declared invocation runtime";
        let before = admission_inventory(&base)?;
        with_test_repository_state_selection(legacy.clone(), || invoke(&writable, &[], None))?;
        with_test_repository_state_selection(external.clone(), || -> Result<()> {
            let config = ("--machine-global-config", external.config_path());
            let state = ("--state-dir", control.path());
            invoke(&read_only, &[config, state], None)?;
            for (options, expected) in [
                (vec![config, state], missing_root),
                (
                    vec![config, state, ("--worktree-root", control.path())],
                    overlap,
                ),
                (
                    vec![config, state, ("--worktree-root", non_private.as_path())],
                    "repository-state metadata must be owner-private",
                ),
                (
                    vec![config, state, ("--worktree-root", durable_child.path())],
                    durable_overlap,
                ),
                (
                    vec![config, state, ("--worktree-root", other_runtime.path())],
                    runtime_overlap,
                ),
                (
                    vec![
                        config,
                        state,
                        ("--worktree-root", future_runtime_parent.path()),
                    ],
                    runtime_overlap,
                ),
            ] {
                let error = invoke(&writable, &options, None).expect_err("ineligible placement");
                assert!(format!("{error:#}").contains(expected), "{error:#}");
            }
            invoke(
                &writable,
                &[config, state, ("--worktree-root", placed.path())],
                None,
            )
        })?;
        assert_eq!(before, admission_inventory(&base)?);

        if let Ok(trusted) = crate::process_runner::trusted_linux_runtime_root() {
            let runtime = tempfile::Builder::new()
                .prefix("mars-plan-runtime-test-")
                .tempdir_in(trusted)?;
            fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o700))?;
            let explicit = write_config(
                "selected.json",
                Some(control.path()),
                None,
                &[
                    ("selected", runtime.path()),
                    ("other", other_runtime.path()),
                ],
            )?;
            let config = ("--machine-global-config", explicit.config_path());
            let state = ("--state-dir", control.path());
            let before = (
                admission_inventory(&base)?,
                admission_inventory(runtime.path())?,
            );
            with_test_repository_state_selection(explicit.clone(), || -> Result<()> {
                for (root, expected) in [
                    (runtime.path(), runtime_overlap),
                    (durable.path(), durable_overlap),
                ] {
                    let error = invoke(
                        &writable,
                        &[config, state, ("--worktree-root", root)],
                        Some("selected"),
                    )
                    .expect_err("ineligible placement with selected runtime");
                    assert!(format!("{error:#}").contains(expected), "{error:#}");
                }
                let options = &[config, state, ("--worktree-root", other_runtime.path())];
                invoke(&writable, options, Some("selected"))?;
                let error =
                    invoke(&writable, options, Some("unknown")).expect_err("unknown runtime root");
                assert!(
                    format!("{error:#}").contains("supervisor runtime root is not declared"),
                    "{error:#}"
                );
                Ok(())
            })?;
            assert_eq!(
                before,
                (
                    admission_inventory(&base)?,
                    admission_inventory(runtime.path())?
                )
            );
        }

        crate::repository_state::establish_supervisor_state(&repo, Some(&recorded))?;
        let before = admission_inventory(&base)?;
        with_test_repository_state_selection(legacy, || -> Result<()> {
            // The default still selects in-repo state. The recorded config's
            // worktree root must be checked without an explicit config or state selector.
            let error = invoke(&writable, &[], None)
                .expect_err("recorded worktree root overlaps external control state");
            assert!(format!("{error:#}").contains(overlap), "{error:#}");
            invoke(&writable, &[("--worktree-root", placed.path())], None)
        })?;
        assert_eq!(before, admission_inventory(&base)?);
        Ok(())
    }

    #[test]
    fn public_supervise_commands_preserve_external_state_admission() -> Result<()> {
        use crate::machine_global::{
            with_test_repository_state_selection, RepositoryStateSelection,
        };
        use crate::safe_state::SafeRoot;

        let Some(temp) = crate::repository_state::eligible_control_tempdir() else {
            return Ok(());
        };
        let base = fs::canonicalize(temp.path())?;
        let repo = base.join("repo");
        git2::Repository::init(&repo)?;
        let state = SafeRoot::open_or_create(base.join("control"))?;
        let config = base.join("machine-global.json");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: base.join("machine-state"),
                repository_state_root: Some(state.path().to_path_buf()),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let selection =
            RepositoryStateSelection::load(&config)?.with_test_registry(base.join("registrations"));
        let admit = |args: &[&str], requested: &Path, explicit_config: bool| -> Result<()> {
            let mut argv = vec![
                OsString::from("mars"),
                "--state-dir".into(),
                requested.as_os_str().to_owned(),
            ];
            argv.extend(args.iter().copied().map(OsString::from));
            argv.extend([OsString::from("--repo"), repo.as_os_str().to_owned()]);
            if explicit_config {
                argv.extend([
                    OsString::from("--machine-global-config"),
                    config.as_os_str().to_owned(),
                ]);
            }
            let cli = Cli::try_parse_from(route_literal_instruction_args(argv))?;
            gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref()).map(|_| ())
        };

        let before = admission_inventory(&base)?;
        with_test_repository_state_selection(selection, || -> Result<()> {
            for prefix in [&[][..], &["supervise"][..]] {
                // Execution still defers to Run's own runtime and parsed-plan admission.
                let run = [
                    prefix,
                    &[
                        "run",
                        "plan.json",
                        "--machine-global-runtime-root-id",
                        "runtime",
                    ],
                ]
                .concat();
                admit(&run, state.path(), true)?;

                for args in [
                    &["status", "example"][..],
                    &["collect", "example"],
                    &["artifacts", "list"],
                    &["artifacts", "latest"],
                    &["artifacts", "prune", "--dry-run"],
                ] {
                    admit(&[prefix, args].concat(), state.path(), false)?;
                }

                for (args, explicit_config) in [
                    (&["resume", "example"][..], false),
                    (
                        &["feedback", "--run-id", "example", "--forge", "fake"],
                        false,
                    ),
                    (
                        &[
                            "re-audit",
                            "example",
                            "assignment",
                            "--machine-global-runtime-root-id",
                            "runtime",
                        ],
                        true,
                    ),
                ] {
                    let error = admit(&[prefix, args].concat(), state.path(), explicit_config)
                        .expect_err("unmigrated command admitted external state");
                    assert!(
                        error.to_string().contains("unsupported until PR-B2"),
                        "{error:#}"
                    );
                }
            }

            for (args, explicit_config) in [
                (&["run", "--dry-run", "plan.json"][..], true),
                (&["plan", "plan.json"], true),
                (&["supervise", "plan", "plan.json"], true),
                (
                    &["artifacts", "prune", "--family", "supervise", "--dry-run"],
                    false,
                ),
            ] {
                admit(args, state.path(), explicit_config)
                    .with_context(|| format!("admitting {args:?} with external state"))?;
                let error = admit(args, &base.join("unregistered"), explicit_config)
                    .expect_err("selector outside the configured root was admitted");
                assert!(
                    error.to_string().contains("must exactly match"),
                    "{error:#}"
                );
            }

            for family in ArtifactRetentionFamilyArg::value_variants() {
                if *family == ArtifactRetentionFamilyArg::Supervise {
                    continue;
                }
                let value = family
                    .to_possible_value()
                    .context("retention family value")?;
                let error = admit(
                    &[
                        "artifacts",
                        "prune",
                        "--family",
                        value.get_name(),
                        "--dry-run",
                    ],
                    state.path(),
                    false,
                )
                .expect_err("other retention family admitted external state");
                assert!(
                    error.to_string().contains("unsupported until PR-B2"),
                    "{error:#}"
                );
            }
            Ok(())
        })?;
        assert_eq!(before, admission_inventory(&base)?);
        Ok(())
    }

    #[test]
    fn unmigrated_explicit_machine_config_entrypoints_refuse_external_state_before_dispatch(
    ) -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let config = fs::canonicalize(temp.path())?.join("machine-global.json");
        let state = config.with_file_name("external");
        fs::write(
            &config,
            serde_json::to_vec(&MachineGlobalConfig {
                version: 1,
                state_root: config.with_file_name("global"),
                repository_state_root: Some(state.clone()),
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
        let repository = config.with_file_name("repository");
        git2::Repository::init(&repository)?;
        let workspace_config = config.with_file_name("workspace.json");
        fs::write(
            &workspace_config,
            serde_json::to_vec(&serde_json::json!({
                "repositories": [{ "id": "repository", "path": repository }]
            }))?,
        )?;
        let source_repo = config.with_file_name("source-repository");
        let source_git = git2::Repository::init(&source_repo)?;
        fs::write(source_repo.join("README.md"), "evaluated source tree\n")?;
        let commit_id = {
            let mut index = source_git.index()?;
            index.add_all(["*"], git2::IndexAddOption::DEFAULT, None)?;
            index.write()?;
            let tree_id = index.write_tree()?;
            let tree = source_git.find_tree(tree_id)?;
            let signature = git2::Signature::now("Test", "test@example.com")?;
            source_git.commit(Some("HEAD"), &signature, &signature, "init", &tree, &[])?
        };
        let base_commit = commit_id.to_string();
        let manifest_path = config.with_file_name("manifest.json");
        fs::copy(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/model_mix_evaluation/experiment-manifest-v1.json"),
            &manifest_path,
        )?;
        let plan_path = config.with_file_name("provider-plan.json");
        fs::write(
            &plan_path,
            serde_json::to_vec(&serde_json::json!({
                "version": 1,
                "task": "cli real-provider caller plan",
                "max_depth": 2,
                "max_child_assignments": 1,
                "max_child_retries": 0,
                "child_timeout_seconds": 10,
                "assignments": [{
                    "id": "docs-child",
                    "phase": "execution",
                    "assigned_paths": ["README.md"],
                    "worker_assignments": [{"id": "worker-a", "assigned_paths": ["README.md"]}]
                }]
            }))?,
        )?;
        let runtime_bin = config.with_file_name("runtime-bin");
        fs::write(&runtime_bin, b"#!/bin/sh\nexit 0\n")?;
        fs::set_permissions(&runtime_bin, fs::Permissions::from_mode(0o700))?;
        let cases = [
            vec![
                "supervise",
                "re-audit",
                "source",
                "assignment",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "run",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "watch",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "workspace",
                "run",
                "--config",
                "workspace.json",
                "--run-id",
                "run",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "inbox",
                "workspace",
                "watch",
                "--config",
                "workspace.json",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec!["worktree", "gc"],
            vec!["worktree", "lifecycle"],
            vec![
                "merge",
                "arbitrate",
                "first",
                "second",
                "--arbiter-id",
                "arbiter",
                "--run-id",
                "run",
                "--validation-command",
                "true",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
            vec![
                "evaluation",
                "experiment",
                "manifest.json",
                "--execute-held-out",
                "--execution",
                "real-provider",
                "--allow-real-provider",
                "--source-repo",
                "source-repo",
                "--base-commit",
                "base-commit",
                "--provider-plan",
                "provider-plan",
                "--runtime",
                "codex",
                "--runtime-bin",
                "runtime-bin",
                "--machine-global-runtime-root-id",
                "runtime",
            ],
        ];
        for case in cases {
            let mut argv = vec![OsString::from("mars")];
            argv.extend(case.iter().map(|arg| match *arg {
                "workspace.json" => workspace_config.clone().into_os_string(),
                "manifest.json" => manifest_path.clone().into_os_string(),
                "source-repo" => source_repo.clone().into_os_string(),
                "base-commit" => OsString::from(base_commit.as_str()),
                "provider-plan" => plan_path.clone().into_os_string(),
                "runtime-bin" => runtime_bin.clone().into_os_string(),
                _ => OsString::from(*arg),
            }));
            if !case.starts_with(&["inbox", "workspace"]) {
                argv.push("--repo".into());
                argv.push(repository.clone().into_os_string());
            }
            argv.push("--machine-global-config".into());
            argv.push(config.clone().into_os_string());
            argv.push("--state-dir".into());
            argv.push(state.clone().into_os_string());
            let cli = Cli::try_parse_from(argv)?;
            let admission = gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref());
            let deferred = case.starts_with(&["supervise", "run"])
                || case.starts_with(&["merge", "arbitrate"])
                || case.starts_with(&["evaluation", "experiment"]);
            let result = if deferred {
                admission?;
                cli.run()
            } else {
                admission.map(|_| ())
            };
            let error = result
                .err()
                .context("external CLI entrypoint was admitted")?;
            assert!(
                error.to_string().contains("unsupported until PR-B2"),
                "{case:?}: {error:#}"
            );
            assert!(!state.exists());
            assert!(!repository.join(".mars").exists());
        }
        Ok(())
    }

    #[test]
    fn doctor_admission_does_not_load_configuration_or_open_state() -> Result<()> {
        let cli = Cli::try_parse_from(["mars", "doctor", "--state-dir", "/not-opened"])?;
        gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref()).map(|_| ())
    }

    #[test]
    fn supervise_missing_repository_precedes_explicit_config_errors() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let base = fs::canonicalize(temp.path())?;
        let cli = Cli::try_parse_from([
            OsString::from("mars"),
            OsString::from("supervise"),
            OsString::from("run"),
            OsString::from("--literal-goal"),
            OsString::from("task"),
            OsString::from("--repo"),
            base.join("missing-repository").into_os_string(),
            OsString::from("--machine-global-config"),
            base.join("missing-config.json").into_os_string(),
            OsString::from("--machine-global-runtime-root-id"),
            OsString::from("runtime"),
        ])?;
        let error = cli.run().err().context("missing repository was admitted")?;
        assert!(error.to_string().contains("failed to discover repository"));
        assert!(!base.join("missing-repository").exists());
        assert!(!base.join("missing-config.json").exists());
        Ok(())
    }

    #[test]
    fn sweep_missing_workspace_precedes_state_selection() -> Result<()> {
        let temp = tempfile::TempDir::new()?;
        let base = fs::canonicalize(temp.path())?;
        let cli = Cli::try_parse_from([
            OsString::from("mars"),
            OsString::from("worktree"),
            OsString::from("sweep"),
            OsString::from("--workspace"),
            base.join("missing-workspace").into_os_string(),
            OsString::from("--state-dir"),
            base.join("unregistered-state").into_os_string(),
        ])?;
        let error = gate_repository_state_selection(&cli.matches, cli.state_dir.as_deref())
            .err()
            .context("missing workspace was admitted")?;
        assert!(error.to_string().contains("failed to resolve workspace"));
        assert!(!base.join("missing-workspace").exists());
        Ok(())
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(name = "darwin-vm-guest", hide = true)]
    DarwinVmGuest(DarwinVmGuestArgs),
    /// Report read-only host prerequisites and managed catalog metadata.
    Doctor(DoctorArgs),
    /// Explicit catalog-only refresh for a complete managed account; no model turn.
    RefreshCodexModels(CodexModelRefreshArgs),
    /// Initialize a Git repository for orchestrated agent work.
    Init(InitArgs),
    /// Inspect repository structure.
    Repo(RepoCommand),
    /// Inspect or explicitly migrate repository-local durable state.
    State(StateCommand),
    /// Manage linked Git worktrees for sub-agents.
    Worktree(WorktreeCommand),
    /// Collect and apply merge candidates from agent worktrees.
    Merge(MergeCommand),
    /// Inspect and update human-readable live claim files.
    Live(LiveCommand),
    /// Preview and publish agent pull requests through an explicit forge.
    Pr(PrCommand),
    /// Preview and create issues through an explicit forge.
    Issue(IssueCommand),
    /// Manage repository-local sync path claims.
    Sync(SyncCommand),
    /// Manage claims and recoverable retention under explicitly declared machine-global roots.
    MachineGlobal(MachineGlobalCommand),
    /// Manage explicit peer trust and query read-only host capacity on demand.
    Peer(PeerCapacityCommand),
    /// Manage repository-local semantic coordination intents.
    Coord(CoordCommand),
    /// Manage authenticated design decisions and verify source-code decision citations.
    Decision(DecisionCommand),
    /// Start a run from a plan or goal file.
    #[command(
        after_help = "Pass a plan file or --from-goal <FILE>. Use mars plan <FILE> or mars plan --from-goal <FILE> (alias: mars run --dry-run) to validate without starting a runtime. For a literal instruction, use mars <instruction>."
    )]
    Run(Box<RunSuperviseArgs>),
    /// Build a validated run plan from a task file or goal specification.
    Plan(PlanSuperviseArgs),
    /// Report durable run status.
    Status(StatusSuperviseArgs),
    /// Collect the durable final report for a run.
    Collect(CollectSuperviseArgs),
    /// Resume safe finalization from an authenticated checkpoint.
    Resume(ResumeSuperviseArgs),
    /// File a redacted defect issue for a failed run.
    Feedback(FeedbackSuperviseArgs),
    /// Re-run evidence and audit stages for a preserved assignment diff.
    #[command(name = "re-audit")]
    Reaudit(ReauditSuperviseArgs),
    /// Run local orchestration plans.
    #[command(hide = true)]
    Orchestrate(OrchestrateCommand),
    /// Run opt-in supervisor-of-orchestrators plans for supported runtimes.
    #[command(hide = true)]
    Supervise(Box<SuperviseCommand>),
    /// Ask a read-only cross-runtime consultant for advice.
    Consult(ConsultCommand),
    /// Scan and react to safe GitHub issue and pull request inbox items.
    Inbox(InboxCommand),
    /// Serve read-only real-time orchestration observability APIs.
    Scope(ScopeCommand),
    /// Inspect artifacts from retired autopilot runs.
    Autopilot(AutopilotCommand),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(RepositoryArtifactsCommand),
    /// Run independent review adapters.
    Review(ReviewCommand),
    /// Run a provider-backed agent in an isolated worktree.
    #[command(hide = true)]
    Agent(AgentCommand),
    /// Inspect and stop live MARS-launched agent processes.
    Agents(AgentsCommand),
    /// Inspect local LLM adapter boundaries without network calls.
    Llm(LlmCommand),
    /// Generate deterministic model-mix fixture results from a versioned manifest.
    Evaluation(EvaluationCommand),
    /// Run a local fake-provider-backed model-mix harness and record mix plus outcomes.
    EvalHarness(EvalHarnessCommand),
    /// Inspect the optimizer policy library, replay snapshots, and preference profiles.
    Optimizer(OptimizerCommand),
    /// Submit authenticated in-flight steering against registered assignments.
    Steer(SteerCommand),
    /// Resume first-run setup from its owner-private checkpoint.
    Setup(SetupCommand),
    /// Launch Linux-only commands from Windows through an explicit WSL2 distribution.
    Wsl(WslCommand),
    /// Run and operate interactive agent sessions through an execution backend (default: tmux).
    Session(SessionCommand),
    /// Register, pin, auto-select and inspect usage of multiple provider accounts.
    Account(AccountCommand),
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Git checkout to inspect.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
    /// Internal guard used by routed first-run setup.
    #[arg(long, hide = true)]
    expect_checkout: Option<String>,
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true)]
    lima_cam_observation_stdin: bool,
}

#[derive(Debug, Args)]
struct CodexModelRefreshArgs {
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long)]
    account_id: String,
    #[arg(long)]
    data_dir: Option<PathBuf>,
}

fn run_codex_model_refresh(args: CodexModelRefreshArgs) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        AgentRegistry::open(&args.repo)?.refuse_live_supervise_catalog_refresh()?;
        let mut setup_args = vec![
            "--repo".to_string(),
            args.repo
                .into_os_string()
                .into_string()
                .map_err(|_| anyhow::anyhow!("repository must be UTF-8"))?,
        ];
        if let Some(data_dir) = args.data_dir {
            setup_args.push("--data-dir".to_string());
            setup_args.push(
                data_dir
                    .into_os_string()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("data directory must be UTF-8"))?,
            );
        }
        setup_args.extend(["refresh-models".to_string(), args.account_id]);
        let output =
            coding_agent_manager_lib::providers::codex_cli::device_setup::run_trusted(&setup_args)
                .map_err(|message| anyhow::anyhow!(message))?;
        print!("{output}");
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        bail!("managed catalog refresh requires Linux")
    }
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Repository path to initialize.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Initial branch name for a new repository.
    #[arg(long, default_value = "main")]
    initial_branch: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StateCommand {
    #[command(subcommand)]
    command: StateSubcommand,
}

impl StateCommand {
    fn run(self) -> Result<()> {
        match self.command {
            StateSubcommand::Migrate(args) => {
                let use_default_options = !args.acknowledge_unauthenticated_claims_v1
                    && args.expected_claims_v1_sha256.is_none()
                    && args.worker_inbox_bindings.is_empty();
                let options = state_migration::StateMigrationOptions {
                    acknowledge_unauthenticated_claims_v1: args
                        .acknowledge_unauthenticated_claims_v1,
                    expected_claims_v1_sha256: args.expected_claims_v1_sha256,
                    worker_inbox_bindings: args.worker_inbox_bindings,
                };
                let report = if use_default_options {
                    state_migration::migrate_repository_state(args.repo, args.apply)?
                } else {
                    state_migration::migrate_repository_state_with_options(
                        args.repo, args.apply, &options,
                    )?
                };
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum StateSubcommand {
    /// Validate legacy state, or apply its offline authenticated migration.
    Migrate(MigrateStateArgs),
}

#[derive(Debug, Args)]
struct MigrateStateArgs {
    /// Repository path. Dry-run is the default and never changes state.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Apply the validated migration; requires every known state lock to be idle.
    #[arg(long)]
    apply: bool,
    /// Attest that checksum-less claims-v1 provenance and exact bytes were independently verified.
    #[arg(long)]
    acknowledge_unauthenticated_claims_v1: bool,
    /// Independently computed lowercase SHA-256 of the exact checksum-less claims-v1 bytes.
    #[arg(long, value_name = "SHA256")]
    expected_claims_v1_sha256: Option<String>,
    /// Original binding JSON for a pre-locator worker inbox; repeat for multiple inboxes.
    /// The journal and tail anchor must authenticate with this exact binding.
    #[arg(long = "worker-inbox-binding", value_name = "PATH")]
    worker_inbox_bindings: Vec<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RepoCommand {
    #[command(subcommand)]
    command: RepoSubcommand,
}

impl RepoCommand {
    fn run(self) -> Result<()> {
        match self.command {
            RepoSubcommand::Map(args) => {
                if args.semantic {
                    let map = repo_semantic::scan_repository(args.repo)?;
                    print_semantic_repo_map(&map, args.json)
                } else if args.allow_incomplete {
                    let map = repo_map::scan_repository_allowing_incomplete(args.repo)?;
                    print_incomplete_repo_map(&map, args.json)
                } else {
                    let map = repo_map::scan_repository(args.repo)?;
                    print_repo_map(&map, args.json)
                }
            }
            RepoSubcommand::Query(command) => command.run(),
            RepoSubcommand::Megafile(command) => command.run(),
        }
    }
}

#[derive(Debug, Args)]
struct RepoMegafileCommand {
    #[command(subcommand)]
    command: RepoMegafileSubcommand,
}

impl RepoMegafileCommand {
    fn run(self) -> Result<()> {
        match self.command {
            RepoMegafileSubcommand::Seed(args) => {
                let samples = repo_map::scan_repository_file_samples(&args.repo)?;
                let seeded_samples = samples.len();
                let sampled_bytes = samples
                    .iter()
                    .try_fold(0_u64, |total, sample| total.checked_add(sample.bytes))
                    .context("sampled repository byte count overflowed")?;
                let store = args.thresholds.open_store(&args.repo)?;
                let assessments = store.record_file_samples(samples)?;
                let telemetry = store.report()?;
                let report = MegafileSeedReport {
                    seeded_samples,
                    sampled_bytes,
                    assessments,
                    telemetry,
                };
                print_query_report(&report, args.json)
            }
            RepoMegafileSubcommand::Query(args) => {
                let store = args.thresholds.open_existing_store(&args.repo)?;
                let initialized = store.is_some();
                if let Some(path) = args.path {
                    let assessment = store
                        .as_ref()
                        .map(|store| store.assess_path(&path))
                        .transpose()?
                        .flatten();
                    let report = MegafilePathQueryReport {
                        initialized,
                        path,
                        assessment,
                    };
                    print_query_report(&report, args.json)
                } else {
                    let telemetry = store.as_ref().map(MegafileStore::report).transpose()?;
                    let report = MegafileQueryReport {
                        initialized,
                        telemetry,
                    };
                    print_query_report(&report, args.json)
                }
            }
        }
    }
}

#[derive(Debug, Args)]
struct RepoQueryCommand {
    #[command(subcommand)]
    command: RepoQuerySubcommand,
}

impl RepoQueryCommand {
    fn run(self) -> Result<()> {
        match self.command {
            RepoQuerySubcommand::Symbol(args) => {
                let map = repo_semantic::scan_repository(args.repo)?;
                let report = SemanticSymbolQueryReport::from_map(&map, &args.name);
                print_query_report(&report, args.json)
            }
            RepoQuerySubcommand::Path(args) => {
                let map = repo_semantic::scan_repository(args.repo)?;
                let report = SemanticPathQueryReport::from_map(&map, &args.path);
                print_query_report(&report, args.json)
            }
            RepoQuerySubcommand::Risk(args) => {
                let map = repo_semantic::scan_repository(&args.repo)?;
                let semantic = repo_semantic::risk_report_for_paths(&map, args.paths);
                let store = args
                    .megafile_thresholds
                    .open_existing_store(&args.repo)
                    .context(
                        "authenticated megafile telemetry could not be opened for risk query",
                    )?;
                let megafile_hotspots = match store {
                    Some(store) => store
                        .report()
                        .context(
                            "authenticated megafile telemetry could not be read for risk query",
                        )?
                        .assessments
                        .into_iter()
                        .filter(|assessment| {
                            assessment.is_megafile
                                && semantic
                                    .changed_paths
                                    .binary_search(&assessment.path)
                                    .is_ok()
                        })
                        .collect(),
                    None => Vec::new(),
                };
                let report = SemanticRiskQueryReport {
                    semantic,
                    megafile_hotspots,
                };
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum RepoSubcommand {
    /// Print a read-only repository map.
    Map(MapRepoArgs),
    /// Query the semantic repository map.
    Query(RepoQueryCommand),
    /// Explicitly seed and query durable megafile telemetry.
    Megafile(RepoMegafileCommand),
}

#[derive(Debug, Subcommand)]
enum RepoMegafileSubcommand {
    /// Explicitly sample regular repository files and persist their byte/line telemetry.
    Seed(SeedMegafileArgs),
    /// Query the complete telemetry report or one repository-relative path.
    Query(QueryMegafileArgs),
}

#[derive(Debug, Args)]
struct SeedMegafileArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[command(flatten)]
    thresholds: MegafileThresholdArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct QueryMegafileArgs {
    /// Optional repository-relative path. Omit it for the complete bounded report.
    path: Option<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[command(flatten)]
    thresholds: MegafileThresholdArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args, Default)]
struct MegafileThresholdArgs {
    /// Configure the file-size warning threshold in bytes.
    #[arg(long)]
    file_bytes: Option<u64>,
    /// Configure the physical-line warning threshold.
    #[arg(long)]
    file_lines: Option<u64>,
    /// Configure the cross-sample byte-growth warning threshold.
    #[arg(long)]
    growth_bytes: Option<u64>,
    /// Configure the cross-sample line-growth warning threshold.
    #[arg(long)]
    growth_lines: Option<u64>,
    /// Configure the retained-window claim-frequency warning threshold.
    #[arg(long)]
    claim_count: Option<u64>,
    /// Configure the retained-window collision-frequency warning threshold.
    #[arg(long)]
    collision_count: Option<u64>,
    /// Configure how many retained records contribute to activity frequencies.
    #[arg(long)]
    activity_window_records: Option<usize>,
}

impl MegafileThresholdArgs {
    fn open_store(&self, repo: &Path) -> Result<MegafileStore> {
        let Some(thresholds) = self.configured_thresholds() else {
            return MegafileStore::open(repo);
        };
        MegafileStore::open_with_thresholds(repo, thresholds)
    }

    fn open_existing_store(&self, repo: &Path) -> Result<Option<MegafileStore>> {
        let Some(thresholds) = self.configured_thresholds() else {
            return MegafileStore::open_existing(repo);
        };
        MegafileStore::open_existing_with_thresholds(repo, thresholds)
    }

    fn configured_thresholds(&self) -> Option<MegafileThresholds> {
        if self.file_bytes.is_none()
            && self.file_lines.is_none()
            && self.growth_bytes.is_none()
            && self.growth_lines.is_none()
            && self.claim_count.is_none()
            && self.collision_count.is_none()
            && self.activity_window_records.is_none()
        {
            return None;
        }
        let mut thresholds = MegafileThresholds::provisional_bootstrap();
        thresholds.calibration = MegafileThresholdCalibration::Configured;
        if let Some(value) = self.file_bytes {
            thresholds.file_bytes = value;
        }
        if let Some(value) = self.file_lines {
            thresholds.file_lines = value;
        }
        if let Some(value) = self.growth_bytes {
            thresholds.growth_bytes = value;
        }
        if let Some(value) = self.growth_lines {
            thresholds.growth_lines = value;
        }
        if let Some(value) = self.claim_count {
            thresholds.claim_count = value;
        }
        if let Some(value) = self.collision_count {
            thresholds.collision_count = value;
        }
        if let Some(value) = self.activity_window_records {
            thresholds.activity_window_records = value;
        }
        Some(thresholds)
    }
}

#[derive(Debug, Serialize)]
struct MegafileSeedReport {
    seeded_samples: usize,
    sampled_bytes: u64,
    assessments: Vec<MegafileAssessment>,
    telemetry: MegafileReport,
}

#[derive(Debug, Serialize)]
struct MegafileQueryReport {
    initialized: bool,
    telemetry: Option<MegafileReport>,
}

#[derive(Debug, Serialize)]
struct MegafilePathQueryReport {
    initialized: bool,
    path: PathBuf,
    assessment: Option<MegafileAssessment>,
}

#[derive(Debug, Args)]
struct MapRepoArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Build a Rust semantic map instead of the coarse file map.
    #[arg(long)]
    semantic: bool,
    /// Report unreadable directories as warnings instead of failing.
    #[arg(long, conflicts_with = "semantic")]
    allow_incomplete: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum RepoQuerySubcommand {
    /// Find semantic symbols by short or qualified name.
    Symbol(QuerySymbolArgs),
    /// Find semantic map entries connected to a repository path.
    Path(QueryPathArgs),
    /// Report touched symbols and dependency impact for changed paths.
    Risk(QueryRiskArgs),
}

#[derive(Debug, Args)]
struct QuerySymbolArgs {
    /// Symbol short name or qualified path, for example `run` or `crate::api::run`.
    name: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct QueryPathArgs {
    /// Repository-relative path to inspect.
    path: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct QueryRiskArgs {
    /// Changed repository-relative path. Repeat to report multiple changed paths.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[command(flatten)]
    megafile_thresholds: MegafileThresholdArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct OrchestrateCommand {
    #[command(subcommand)]
    command: OrchestrateSubcommand,
}

impl OrchestrateCommand {
    fn run(self) -> Result<()> {
        match self.command {
            OrchestrateSubcommand::Run(args) => {
                let json = args.json;
                let reap_repo = args.repo.clone();
                let outcome = (|| {
                    let summary = orchestrator::run_plan_file_with_controls(
                        OrchestrationRunOptions {
                            repo: args.repo,
                            plan_file: args.plan_file,
                            keep_claims: args.keep_claims,
                            jobs: args.jobs,
                            patch_dir: args.patch_dir,
                        },
                        OrchestrationRunControls {
                            run_id: args.run_id.map(RunId::new).transpose()?,
                            checkpoint_dir: args.checkpoint_dir,
                            worktree_reuse_policy: args.reuse,
                            semantic_coordination: args.semantic_coordination,
                        },
                    )?;
                    print_orchestration_summary(&summary, json)?;
                    if !summary.success {
                        if let Some(agent_id) = summary.first_failed_agent() {
                            bail!("orchestration failed for agent '{agent_id}'");
                        }
                        bail!("orchestration failed");
                    }
                    Ok(())
                })();
                finish_with_merged_worktree_reap(&reap_repo, json, outcome)
            }
            OrchestrateSubcommand::Resume(args) => {
                let json = args.json;
                let mut reap_repo = args.repo.clone();
                let outcome = (|| {
                    let summary = orchestrator::resume_plan_file(OrchestrationResumeOptions {
                        checkpoint_file: args.checkpoint_file,
                        repo: args.repo,
                        plan_file: args.plan_file,
                        jobs: args.jobs,
                        patch_dir: args.patch_dir,
                    })?;
                    reap_repo = Some(summary.repo.clone());
                    print_orchestration_summary(&summary, json)?;
                    if !summary.success {
                        if let Some(agent_id) = summary.first_failed_agent() {
                            bail!("orchestration failed for agent '{agent_id}'");
                        }
                        bail!("orchestration failed");
                    }
                    Ok(())
                })();
                match reap_repo {
                    Some(reap_repo) => finish_with_merged_worktree_reap(&reap_repo, json, outcome),
                    None => outcome,
                }
            }
            OrchestrateSubcommand::Collect(args) => {
                let report = collect_orchestration_results(
                    &args.repo,
                    &args.summary_json,
                    merge::DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
                )?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Orchestration collection: {}", args.summary_json.display());
                    for candidate in &report.candidates {
                        println!(
                            "{}\tchanged={}\tunclaimed={}",
                            candidate.metadata.agent_id,
                            candidate.changed_paths.len(),
                            candidate.unclaimed_changed_paths.len()
                        );
                    }
                }
                Ok(())
            }
            OrchestrateSubcommand::Validate(args) => {
                let plan = orchestrator::load_plan(&args.plan_file)?;
                let report = PlanValidationReport {
                    plan_file: args.plan_file,
                    agent_count: plan.agents.len(),
                    path_claim_count: plan.agents.iter().map(|agent| agent.paths.len()).sum(),
                    dependency_count: plan.agents.iter().map(|agent| agent.depends_on.len()).sum(),
                };
                print_plan_validation_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum OrchestrateSubcommand {
    /// Run a local JSON orchestration plan.
    Run(RunOrchestrateArgs),
    /// Resume a local orchestration checkpoint.
    Resume(ResumeOrchestrateArgs),
    /// Collect merge candidates from a previous orchestration summary JSON.
    Collect(CollectOrchestrateArgs),
    /// Validate a local JSON orchestration plan without running commands.
    Validate(ValidateOrchestrateArgs),
}

#[derive(Debug, Args)]
struct RunOrchestrateArgs {
    /// JSON plan file to run.
    plan_file: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Keep acquired path claims after the run.
    #[arg(long)]
    keep_claims: bool,
    /// Maximum number of agents to run concurrently when dependencies allow it.
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Write per-agent git patches for changed worktrees.
    #[arg(long)]
    patch_dir: Option<PathBuf>,
    /// Worktree reuse policy for this run.
    #[arg(long, value_parser = parse_worktree_reuse_policy)]
    reuse: Option<WorktreeReusePolicy>,
    /// Stable run id used in summaries and checkpoints.
    #[arg(long)]
    run_id: Option<String>,
    /// Directory where run checkpoints should be written.
    #[arg(long)]
    checkpoint_dir: Option<PathBuf>,
    /// Semantic coordination mode for this run.
    #[arg(long, default_value = "off", value_parser = parse_semantic_coordination_mode)]
    semantic_coordination: SemanticCoordinationMode,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ResumeOrchestrateArgs {
    /// Checkpoint JSON file written by `mars orchestrate run --checkpoint-dir`.
    checkpoint_file: PathBuf,
    /// Repository path. Defaults to the repository recorded in the checkpoint.
    #[arg(long)]
    repo: Option<PathBuf>,
    /// Plan file. Defaults to the plan recorded in the checkpoint.
    #[arg(long)]
    plan_file: Option<PathBuf>,
    /// Maximum number of pending agents to run concurrently when dependencies allow it.
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Write per-agent git patches for pending agents that change worktrees.
    #[arg(long)]
    patch_dir: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CollectOrchestrateArgs {
    /// JSON summary emitted by `mars orchestrate run --json`.
    summary_json: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ValidateOrchestrateArgs {
    /// JSON plan file to validate.
    plan_file: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SuperviseCommand {
    #[command(subcommand)]
    command: SuperviseSubcommand,
}

fn emit_supervisor_plan_error<T>(error: anyhow::Error, json: bool) -> Result<T> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&supervise::supervisor_plan_error_envelope(&error))?
        );
    }
    Err(error)
}

fn inspect_supervisor_plan_worktree_separation(
    selection: &RepositoryStateSelection,
    runtime_id: Option<&str>,
    worktree_root: &crate::safe_state::SafeRoot,
) -> Result<()> {
    if let Some(runtime_id) = runtime_id {
        let roots =
            crate::repository_state::inspect_supervisor_runtime_selection(selection, runtime_id)?
                .context("external runtime selection disappeared")?;
        return roots.verify_worktree_separation(worktree_root);
    }

    // An offline plan can omit the runtime ID and run before runtime directories
    // are provisioned. Compare the paths declared by the admitted config.
    let config_path = selection.config_path();
    let binding = machine_global_config_content_binding(config_path)?;
    selection.revalidate()?;
    let bytes =
        BoundedRegularReader::read_tree_no_follow(config_path, MAX_MACHINE_GLOBAL_CONFIG_BYTES)?;
    if binding.0 != crate::artifacts::state_auth::sha256_hex(&bytes)
        || binding != machine_global_config_content_binding(config_path)?
    {
        bail!("repository-state configuration authority changed");
    }
    let config: MachineGlobalConfig = serde_json::from_slice(&bytes)?;
    if config
        .roots
        .iter()
        .any(|root| crate::planning::paths_overlap(worktree_root.path(), &root.path))
    {
        bail!("external supervisor worktree root overlaps the declared invocation runtime");
    }
    if crate::planning::paths_overlap(worktree_root.path(), &config.state_root) {
        bail!("external supervisor worktree root overlaps machine-global durable state");
    }
    Ok(())
}

fn run_supervise_command(
    command: SuperviseSubcommand,
    state_dir: Option<&Path>,
    plan_selection: Option<&RepositoryStateSelection>,
) -> Result<()> {
    match command {
        SuperviseSubcommand::SelectionPreflight(args) => {
            let report = supervise::supervisor_selection_preflight_file(
                &args.plan_file,
                args.runtime,
                args.frozen_inputs.as_deref(),
            )?;
            print_query_report(&report, args.json)?;
            if !report.compatible {
                bail!("selection preflight refused: incompatible or unknown frozen inputs");
            }
            Ok(())
        }
        SuperviseSubcommand::JournalAppend(args) => {
            supervise::run_worker_execution_journal_command_with_clock(
                &args.journal,
                &crate::safe_state::FileIdentity {
                    device: args.device,
                    file: args.inode,
                },
                &supervise::WorkerExecutionJournalEntry {
                    command: args.command,
                    cwd: args.cwd,
                    start_timestamp: args.start_timestamp.unwrap_or_default(),
                    end_timestamp: args.end_timestamp.unwrap_or_default(),
                    changed_paths: args.changed_paths,
                    observation: None,
                },
                args.observe_changes,
                args.auto_timestamps,
            )
        }
        SuperviseSubcommand::Plan(args) => {
            let json = args.json;
            match execute_supervise_plan(args, plan_selection)? {
                SupervisePlanOutput::Rendered(plan) => print_query_report(&*plan, json),
                SupervisePlanOutput::AlreadyPrinted => Ok(()),
            }
        }
        SuperviseSubcommand::Run(args) => {
            #[cfg(target_os = "linux")]
            let _lima_cam_run_binding = args
                .lima_cam_run_stdin
                .then(crate::macos_vm_cam::bind_run_from_stdin)
                .transpose()?;
            #[cfg(not(target_os = "linux"))]
            if args.lima_cam_run_stdin {
                bail!("Lima CAM run attachments require Linux");
            }
            // Bind before selection/execution can create a RunBudgetLedger;
            // keep the guard alive across the entire supervised cascade.
            // An explicit empty binding also prevents embedding-only ambient
            // configuration from changing CLI admission when this flag is absent.
            let _shared_account_binding = match args.shared_account_trust.as_deref() {
                Some(path) => crate::shared_quota_cli::bind_operator_shared_accounts(path)?,
                None => supervise::account_quota::bind_shared_account_routes(Vec::new())?,
            };
            #[cfg(target_os = "linux")]
            let _ssh_binding = args
                .ssh_trust
                .as_deref()
                .map(supervise::remote_cli::bind_operator_ssh)
                .transpose()?;
            #[cfg(not(target_os = "linux"))]
            if args.ssh_trust.is_some() {
                bail!("supervised SSH requires Linux");
            }
            validate_supervise_only_runtime(args.runtime, args.only_runtime)?;
            pin_cam_authority_socket(args.cam_authority_socket.as_deref())?;
            let routed_literal = args.literal_goal.is_some();
            let (machine_global_config, machine_global_runtime_root_id) = if args
                .default_machine_global
            {
                resolve_literal_machine_global_defaults().context(
                        "cannot resolve --default-machine-global. Run mars machine-global init on Linux to create a missing config",
                    )?
            } else {
                resolve_supervise_machine_global_binding(
                    routed_literal,
                    args.machine_global_config.clone(),
                    args.machine_global_runtime_root_id.clone(),
                )?
            };
            // Resolve the repository before loading explicit config contents,
            // preserving the command's original missing-repository error.
            let discovered_repo = artifacts::discover_repo_root(&args.repo)?;
            let selection = crate::machine_global::repository_state_selection_for_config(
                &machine_global_config,
            )?;
            require_repository_state_selection(selection.as_ref(), state_dir)?;
            let repository = crate::git_repository::open(&discovered_repo)?;
            let _worktree_root = supervise::bind_supervisor_worktree_root(
                &repository,
                selection.as_ref(),
                args.worktree_root.as_deref(),
            )?;
            let worktree_root =
                supervise::supervisor_worktree_root(&repository, selection.as_ref())?;
            let validated_run_id = args.run_id.as_deref().map(RunId::new).transpose()?;
            let quota_config = args.quota_config.clone();
            let prior_data = args.prior_data.clone();
            let rolling_quota = args.budget.rolling_quota();
            let budget_overrides = args.budget.limits();
            let budget_max_duration_seconds = args.budget.max_duration_seconds();
            let (plan_file, goal_spec) =
                match (args.supervisor_plan, args.from_goal, args.literal_goal) {
                (Some(plan_file), None, None) => (plan_file, None),
                (None, Some(goal_file), None) => {
                    let goal_spec = validate_supervise_goal_spec(read_supervise_goal_file(&goal_file)?)?;
                    (goal_file, Some(goal_spec))
                }
                (None, None, Some(goal_spec)) => {
                    let goal_spec = validate_supervise_goal_spec(goal_spec)?;
                    (PathBuf::from("<literal-instruction>"), Some(goal_spec))
                }
                _ => bail!(
                    "supervise run requires exactly one positional SUPERVISOR_PLAN, --from-goal <FILE>, or routed literal instruction"
                ),
            };
            // Pure goal validation above precedes even existing-only runtime
            // and durable-store inspection. Hold those bindings through dispatch.
            let runtime_roots = selection
                .as_ref()
                .map(|selection| {
                    crate::repository_state::inspect_supervisor_runtime_selection(
                        selection,
                        &machine_global_runtime_root_id,
                    )
                })
                .transpose()?
                .flatten();
            let role_category_override = args.role_category_override.role_category;
            let existing = if let Some(run_id) = &validated_run_id {
                let repo = artifacts::discover_repo_root(&args.repo)?;
                let run_id = run_id.clone();
                let run_dir = artifacts::run_dir(&repo, RunArtifactFamily::Supervise, &run_id);
                match std::fs::symlink_metadata(&run_dir) {
                    Ok(_) => Some((repo, run_id)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(error) => {
                        return Err(error).with_context(|| {
                            format!("failed to inspect supervise run {}", run_dir.display())
                        })
                    }
                }
            } else {
                None
            };
            if args.lima_cam_run_stdin && (existing.is_some() || goal_spec.is_none()) {
                bail!("Lima CAM host execution requires a fresh normal-intake goal");
            }
            if args.snapshot_dirty_primary && existing.is_some() {
                bail!("--snapshot-dirty-primary requires a fresh supervise run");
            }
            if existing.is_some() && args.objective_profile.is_some() {
                bail!("--objective-profile cannot change an existing supervise run; resume uses its frozen objective profile");
            }
            if existing.is_some() && role_category_override.is_some() {
                bail!("--role-category cannot change an existing supervise run; resume uses its frozen role categories");
            }
            let inspect_storage = |writable| -> Result<()> {
                crate::repository_state::inspect_supervisor_plan_selection(
                    &repository,
                    selection.as_ref(),
                    writable,
                    worktree_root.as_ref(),
                )?;
                if let (Some(runtime), Some(worktree)) =
                    (runtime_roots.as_ref(), worktree_root.as_ref())
                {
                    runtime.verify_worktree_separation(worktree)?;
                }
                Ok(())
            };
            let prepared_plan = if goal_spec.is_none()
                && selection.as_ref().is_some_and(|s| s.root().is_some())
            {
                let contents = BoundedRegularReader::read_tree_no_follow(
                    &plan_file,
                    MAX_SUPERVISE_PLAN_PREFLIGHT_BYTES,
                )?;
                let prepared = supervise::prepare_supervisor_plan_input(
                    &contents,
                    &discovered_repo,
                    budget_overrides,
                    args.runtime,
                    args.allow_primary_worktree,
                    args.objective_profile.as_deref(),
                    |document| {
                        if let Some(category) = role_category_override {
                            stamp_operator_role_category_override(document, category)?;
                        }
                        Ok(())
                    },
                )?;
                if prepared.uses_primary_worktree() {
                    bail!("external repository state requires isolated writable execution; primary worktree execution is unsupported");
                }
                inspect_storage(supervise::supervisor_plan_has_writable_roles(
                    prepared.plan(),
                ))?;
                Some(prepared)
            } else {
                if goal_spec.is_some() {
                    // Core goal lowering creates isolated assignments, without
                    // an authored primary-worktree execution declaration.
                    supervise::validate_goal_execution_target_opt_in(args.allow_primary_worktree)?;
                    // Goal lowering can select writable roles. Check the
                    // isolated placement before registering or acquiring inventory.
                    inspect_storage(true)?;
                }
                None
            };
            if let Some(roots) = &runtime_roots {
                roots.revalidate()?;
            }
            // Pin only after pure operands and selectors are valid. All stores
            // and later status/collect processes recover this exact authority.
            let state_context = crate::repository_state::establish_supervisor_state(
                &repository,
                selection.as_ref(),
            )?;
            if let Some(roots) = &runtime_roots {
                roots.revalidate()?;
            }
            state_context.revalidate()?;
            let (resolved_repo, resolved_run_id, resume_existing) = match existing {
                Some((repo, run_id)) => (repo, run_id, true),
                None => {
                    let resolved = resolve_run_id_for_run(
                        &args.repo,
                        RunArtifactFamily::Supervise,
                        validated_run_id.as_ref().map(RunId::as_str),
                        args.json,
                    )?;
                    (resolved.repo, resolved.run_id, false)
                }
            };
            let admission_overrides = supervise::SupervisorAdmissionConfig {
                max_concurrent_children: args.max_concurrent_children.configured_limit(),
                provider_inflight_limit: args.provider_inflight_limit,
                host_memory_available_mib: args.host_memory_available_mib,
                host_memory_per_child_mib: args.host_memory_per_child_mib,
                host_fd_available: args.host_fd_available,
                host_fds_per_child: args.host_fds_per_child,
                host_disk_available_mib: args.host_disk_available_mib,
                host_disk_per_child_mib: args.host_disk_per_child_mib,
                host_fallback_children: args.host_fallback_children,
            };
            let _owner_checks =
                supervise::owner_checks::bind(&resolved_repo, args.owner_checks.as_deref())?;
            let _quota_config_guard = quota_config
                .as_deref()
                .map(|path| supervise::bind_operator_quota_config(&resolved_repo, path))
                .transpose()?;
            // Freeze and bind fresh-run operator priors before live planning and
            // automatic normal intake so planning and whole-plan feasibility
            // evaluate the same prior dataset that preflight will enforce.
            let fresh_prior_data = if !resume_existing {
                prior_data
                    .as_deref()
                    .map(|path| supervise::FrozenOperatorPriorData::read(&resolved_repo, path))
                    .transpose()?
            } else {
                None
            };
            let _fresh_prior_data_guard = fresh_prior_data
                .as_ref()
                .map(|snapshot| {
                    supervise::FrozenOperatorPriorData::bind_for_repo(
                        Some(snapshot),
                        &resolved_repo,
                    )
                })
                .transpose()?;
            let additional_runtime_bins = args
                .additional_runtime_bin
                .iter()
                .map(|binding| (binding.runtime, binding.executable.clone()))
                .collect::<Vec<_>>();
            // Fresh runs with `--additional-runtime-bin` require an explicit
            // `--runtime-bin` before live normal intake or artifact reservation.
            // Resumes rebind the archived primary executable and validate any
            // supplied `--additional-runtime-bin` entries against the frozen
            // allowlist (covered by `runtime_executables::bind_resume`).
            if !resume_existing && !additional_runtime_bins.is_empty() && args.runtime_bin.is_none()
            {
                bail!("--additional-runtime-bin requires an explicit --runtime-bin");
            }
            let live_planner_max_refinement_rounds = args
                .live_planner_max_refinement_rounds
                .unwrap_or(supervise::live_planner::DEFAULT_MAX_REFINEMENT_ROUNDS);
            if live_planner_max_refinement_rounds > supervise::live_planner::MAX_REFINEMENT_ROUNDS {
                bail!(
                    "--live-planner-max-refinement-rounds {} exceeds maximum {}",
                    live_planner_max_refinement_rounds,
                    supervise::live_planner::MAX_REFINEMENT_ROUNDS
                );
            }
            // Both launch routes below lower the goal to this bound plan.
            use supervise::live_planner::LivePlannerOutcome;
            let planner_runtime = args.live_planner_runtime.or(args.runtime);
            let planner_runtime_bin = resolve_live_planner_runtime_bin(
                planner_runtime,
                args.runtime,
                args.runtime_bin.as_deref(),
                &additional_runtime_bins,
            );
            let live_planner = match goal_spec
                .as_deref()
                .filter(|_| args.live_planner && !resume_existing)
            {
                Some(goal) => supervise::live_planner::plan_and_bind(
                    &supervise::live_planner::LivePlannerLaunch {
                        repo: &resolved_repo,
                        run_id: &resolved_run_id,
                        goal,
                        runtime: planner_runtime,
                        codex_bin: &args.codex_bin,
                        runtime_bin: planner_runtime_bin,
                        budget_overrides,
                        budget_max_duration_seconds,
                        rolling_quota,
                        machine_global_retention: MachineGlobalRetentionBinding {
                            config: machine_global_config.clone(),
                            root_id: machine_global_runtime_root_id.clone(),
                            owner: "mars-supervise".to_string(),
                            correction_correlation_id: resolved_run_id.as_str().to_string(),
                        },
                        max_refinement_rounds: live_planner_max_refinement_rounds,
                    }
                    .with_frozen_prior_data(fresh_prior_data.as_ref()),
                )?,
                None => LivePlannerOutcome::Deterministic,
            };
            let _live_planner = match live_planner {
                LivePlannerOutcome::Deterministic => None,
                LivePlannerOutcome::Planned(guard) => Some(guard),
                LivePlannerOutcome::NeedsOwner(question) => {
                    return report_needs_owner(&resolved_run_id, &question, args.json);
                }
            };
            let mut normal_document = None;
            let runtime = match args.runtime {
                Some(runtime) => runtime,
                None if !resume_existing
                    && goal_spec
                        .as_deref()
                        .is_some_and(crate::sharding::is_sharded_goal) =>
                {
                    supervise::SupervisorRuntime::Codex
                }
                None if goal_spec.is_some() && !resume_existing => {
                    let (plan, document) = supervise::supervisor_plan_and_document_from_goal_spec(
                        &resolved_repo,
                        "",
                        goal_spec
                            .as_deref()
                            .context("normal intake goal disappeared")?,
                    )?;
                    inspect_storage(supervise::supervisor_plan_has_writable_roles(&plan))?;
                    let frozen: crate::selection::routing_policy::FrozenRoutingPolicy =
                        serde_json::from_value(
                            document
                                .get("resolved_routing_policy")
                                .cloned()
                                .context("normal intake has no frozen routing policy")?,
                        )
                        .context("normal intake routing policy receipt is invalid")?;
                    let task_routing_assessment =
                        supervise::task_routing_assessment_from_plan_document(&plan, &document)?;
                    let selection = supervise::select_normal_intake(
                        &resolved_repo,
                        &resolved_run_id,
                        &plan,
                        &frozen,
                        task_routing_assessment.as_ref(),
                        &document,
                        supervise::NormalIntakeConfig {
                            admission_overrides,
                            concurrency_policy: args.max_concurrent_children,
                            objective_profile: args.objective_profile.as_deref(),
                            codex_bin: args.runtime_bin.as_deref().unwrap_or(&args.codex_bin),
                            explicit_additional_runtime_bins: (!additional_runtime_bins.is_empty())
                                .then_some(additional_runtime_bins.as_slice()),
                        },
                    )?;
                    let (runtime, document) =
                        apply_normal_intake_selection_to_document(selection, &frozen, document)?;
                    normal_document = Some(document);
                    runtime
                }
                None if prepared_plan.is_some() => prepared_plan
                    .as_ref()
                    .context("prepared plan disappeared")?
                    .runtime(),
                None => sniff_supervise_runtime_from_plan(&plan_file, &resolved_repo)?,
            };
            #[cfg(target_os = "linux")]
            {
                let catalogs = crate::macos_vm_cam::active_catalogs();
                if !catalogs.is_empty() && crate::macos_vm_cam::active_catalog_is_exclusive() {
                    let mut matches_bound = false;
                    for catalog in &catalogs {
                        let (bound_runtime, _) =
                            supervise::vm_cam_observation_from_catalog(catalog)?;
                        if runtime == bound_runtime {
                            matches_bound = true;
                            break;
                        }
                    }
                    if !matches_bound {
                        bail!("run runtime differs from the attached VM CAM runtime");
                    }
                }
            }
            let json = args.json;
            let objective_profile_override = args.objective_profile.clone();
            if let (Some(document), Some(category)) = (&mut normal_document, role_category_override)
            {
                document.release_lowering_evidence_for_role_override()?;
                stamp_operator_role_category_override(document, category)?;
            }
            if resume_existing && objective_profile_override.is_some() {
                bail!(
                    "--objective-profile cannot change an existing supervise run; resume uses its frozen objective profile"
                );
            }
            if resume_existing && role_category_override.is_some() {
                bail!(
                    "--role-category cannot change an existing supervise run; resume uses its frozen role categories"
                );
            }
            let (plan_file, goal_spec) = if normal_document.is_some() || prepared_plan.is_some() {
                (plan_file, goal_spec)
            } else {
                materialize_launch_plan_for_operator_role_category(
                    plan_file,
                    goal_spec,
                    &resolved_repo,
                    resolved_run_id.as_str(),
                    role_category_override,
                )?
            };
            let reap_repo = resolved_repo.clone();
            let _rolling_guard = rolling_quota
                .map(|quota| {
                    crate::budget_ledger::bind_rolling_budget(
                        &resolved_repo,
                        quota,
                        resolved_run_id.as_str(),
                    )
                })
                .transpose()?;
            let _prior_data_guard = if resume_existing {
                supervise::bind_frozen_operator_prior_data_for_run(
                    &resolved_repo,
                    &resolved_run_id,
                    prior_data.as_deref(),
                )?
            } else {
                None
            };
            let supplied_runtime_bin = effective_primary_runtime_bin_override(
                args.runtime,
                runtime,
                normal_document.is_some(),
                args.runtime_bin.as_deref(),
            )
            .map(Path::to_path_buf);
            let _grok_acp_qualification = if args.qualify_grok_acp {
                if resume_existing || goal_spec.is_some() || normal_document.is_some() {
                    bail!("--qualify-grok-acp requires a fresh explicit supervisor plan");
                }
                if crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(
                    supervise::SupervisorRuntime::Grok,
                )?
                .grok_interaction_protocol()
                    != crate::runtime_adapter::GrokInteractionProtocol::AcpStdio
                {
                    bail!("--qualify-grok-acp requires MARS_GROK_INTERACTION_PROTOCOL=acp_stdio");
                }
                Some(supervise::grok_acp_qualification::bind_operator_run(
                    &resolved_repo,
                    resolved_run_id.as_str(),
                    runtime,
                )?)
            } else {
                None
            };
            let _deepseek_qualification = if args.qualify_deepseek_headless {
                if runtime != supervise::SupervisorRuntime::Codex || args.parent_node.is_some() {
                    bail!("--qualify-deepseek-headless requires a top-level --runtime codex run");
                }
                if resume_existing || goal_spec.is_some() || normal_document.is_some() {
                    bail!("--qualify-deepseek-headless requires a fresh explicit supervisor plan");
                }
                Some(supervise::deepseek_qualification::bind_operator_run(
                    &resolved_repo,
                    resolved_run_id.as_str(),
                )?)
            } else {
                None
            };
            let mut options = SupervisorRunOptions {
                repo: resolved_repo,
                plan_file,
                run_id: resolved_run_id.clone(),
                parent_node: args.parent_node.map(Into::into),
                codex_bin: supplied_runtime_bin.clone().unwrap_or_else(|| {
                    if runtime.is_adapter_subprocess() {
                        PathBuf::from(runtime.default_binary())
                    } else {
                        args.codex_bin
                    }
                }),
                runtime,
                allow_dirty_primary: args.allow_dirty_primary,
                allow_live_run_collision: args.force_live_run,
                development_codex_network: args.development_codex_network,
                admission_overrides,
                budget_overrides,
                budget_max_duration_seconds,
                machine_global_retention: Some(MachineGlobalRetentionBinding {
                    config: machine_global_config,
                    root_id: machine_global_runtime_root_id,
                    owner: "mars-supervise".to_string(),
                    correction_correlation_id: resolved_run_id.as_str().to_string(),
                }),
            };
            let _runtime_executable_guard = if resume_existing {
                let resume_primary_bin = resolve_resume_primary_runtime_bin(
                    &options.repo,
                    options.runtime,
                    supplied_runtime_bin.as_deref(),
                    &options.codex_bin,
                    additional_runtime_bins.is_empty() && args.only_runtime.is_none(),
                )?;
                supervise::bind_frozen_runtime_executables_for_run(
                    &options.repo,
                    &options.run_id,
                    options.runtime,
                    resume_primary_bin.as_deref(),
                    &additional_runtime_bins,
                )?
                .map(|(guard, primary)| {
                    options.codex_bin = primary;
                    guard
                })
            } else if additional_runtime_bins.is_empty() && args.only_runtime.is_none() {
                #[cfg(target_os = "linux")]
                {
                    let explicit_adapter_runtime_bin =
                        options.runtime.is_adapter_subprocess() && supplied_runtime_bin.is_some();
                    if options.runtime != supervise::SupervisorRuntime::Fake {
                        let quota_allowed_runtimes =
                            supervise::live_quota_context_for_run(&options.repo)?.map(|ctx| {
                                ctx.config
                                    .pools
                                    .iter()
                                    .map(|pool| pool.runtime.as_str().to_string())
                                    .collect::<std::collections::BTreeSet<_>>()
                            });
                        let discovered = discover_installed_secondary_runtimes(
                            &options.repo,
                            options.run_id.as_str(),
                            options.runtime,
                        );
                        let qualified_primary = resolve_primary_runtime_executable(
                            &options.repo,
                            options.runtime,
                            supplied_runtime_bin.as_deref(),
                            &options.codex_bin,
                        );
                        if let Some((primary, filtered_discovered)) =
                            plan_discovered_runtime_executable_binding(
                                options.runtime,
                                qualified_primary,
                                discovered,
                                normal_document.is_some(),
                                explicit_adapter_runtime_bin,
                                quota_allowed_runtimes.as_ref(),
                            )?
                        {
                            Some(supervise::bind_explicit_runtime_executables(
                                &options.repo,
                                &options.run_id,
                                options.runtime,
                                &primary,
                                &filtered_discovered,
                            )?)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    None
                }
            } else {
                let (primary, effective_additional) = plan_explicit_runtime_executable_binding(
                    args.runtime,
                    options.runtime,
                    normal_document.is_some(),
                    args.runtime_bin.as_deref(),
                    &additional_runtime_bins,
                    || {
                        #[cfg(target_os = "linux")]
                        {
                            resolve_primary_runtime_executable(
                                &options.repo,
                                options.runtime,
                                None,
                                &options.codex_bin,
                            )
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            Err(anyhow::anyhow!(
                                "primary '{}' executable qualification is unavailable on this platform",
                                options.runtime.as_str()
                            ))
                        }
                    },
                )?;
                if supplied_runtime_bin.is_none() {
                    options.codex_bin = primary.clone();
                }
                Some(supervise::bind_explicit_runtime_executables(
                    &options.repo,
                    &options.run_id,
                    options.runtime,
                    &primary,
                    &effective_additional,
                )?)
            };
            if let Some(runtime) = args.only_runtime {
                supervise::require_only_runtime_binding(runtime)?;
            }
            let launch_and_report = || {
                #[cfg(all(test, target_os = "linux"))]
                if prepared_plan.is_some() {
                    run_before_prepared_supervisor_dispatch_hook();
                }
                let report = if let Some(prepared) = prepared_plan {
                    supervise::run_prepared_supervisor_plan_cascade(
                        options,
                        prepared,
                        args.max_concurrent_children,
                        resume_existing,
                    )?
                } else if let Some(document) = normal_document {
                    supervise::run_supervisor_normal_document_cascade(
                        options,
                        document,
                        args.max_concurrent_children,
                        args.allow_primary_worktree,
                        objective_profile_override,
                    )?
                } else {
                    match (goal_spec, resume_existing) {
                    (Some(goal_spec), true) => {
                        supervise::resume_supervisor_goal_spec_cascade_with_concurrency_policy(
                            options,
                            "",
                            &goal_spec,
                            args.max_concurrent_children,
                        )?
                    }
                    (Some(goal_spec), false) => {
                        supervise::run_supervisor_goal_spec_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
                            options,
                            "",
                            &goal_spec,
                            args.max_concurrent_children,
                            args.allow_primary_worktree,
                            objective_profile_override,
                        )?
                    }
                    (None, true) => {
                        supervise::resume_supervisor_plan_file_cascade_with_concurrency_policy(
                            options,
                            args.max_concurrent_children,
                        )?
                    }
                    (None, false) => {
                        supervise::run_supervisor_plan_file_cascade_with_concurrency_policy_and_primary_worktree_opt_in_and_objective_profile_override(
                            options,
                            args.max_concurrent_children,
                            args.allow_primary_worktree,
                            objective_profile_override,
                        )?
                    }
                }
                };
                print_query_report(&report, json)?;
                if !report.follow_up_cascade_success {
                    if let Some(finding) = report.source_report.findings.iter().find(|finding| {
                        finding.message.starts_with("pre-claim viability parked '")
                            || finding.message.starts_with("primary base snapshot")
                    }) {
                        bail!("supervise run failed: {}", finding.message);
                    }
                    bail!("supervise run failed");
                }
                Ok(())
            };
            let outcome = if args.snapshot_dirty_primary {
                supervise::with_primary_base_snapshot(
                    &reap_repo,
                    &resolved_run_id,
                    args.snapshot_include_untracked,
                    launch_and_report,
                )
            } else {
                launch_and_report()
            };
            finish_with_merged_worktree_reap(&reap_repo, json, outcome)
        }
        SuperviseSubcommand::Reaudit(args) => {
            let runtime = args
                .runtime
                .ok_or_else(|| anyhow::anyhow!(SUPERVISE_REAUDIT_RUNTIME_REQUIRED))?;
            let resolved = resolve_run_id_for_run(
                &args.repo,
                RunArtifactFamily::Supervise,
                args.run_id.as_deref(),
                args.json,
            )?;
            let _owner_checks =
                supervise::owner_checks::bind(&resolved.repo, args.owner_checks.as_deref())?;
            let report = supervise::reaudit_supervisor_assignment(
                supervise::SupervisorEvidenceOnlyReauditOptions {
                    repo: resolved.repo,
                    source_run_id: RunId::new(&args.source_run_id)?,
                    assignment_id: args.assignment_id,
                    run_id: resolved.run_id.clone(),
                    codex_bin: args.runtime_bin.unwrap_or_else(|| {
                        if runtime.is_adapter_subprocess() {
                            PathBuf::from(runtime.default_binary())
                        } else {
                            args.codex_bin
                        }
                    }),
                    runtime,
                    allow_dirty_primary: args.allow_dirty_primary,
                    machine_global_retention: Some(MachineGlobalRetentionBinding {
                        config: args.machine_global_config,
                        root_id: args.machine_global_runtime_root_id,
                        owner: "mars-supervise-reaudit".to_string(),
                        correction_correlation_id: resolved.run_id.as_str().to_string(),
                    }),
                },
            )?;
            print_query_report(&report, args.json)?;
            if !report.success {
                bail!("supervise evidence-only re-audit refused or rejected");
            }
            Ok(())
        }
        SuperviseSubcommand::Status(args) => {
            let report = supervise::supervisor_status(args.repo, RunId::new(&args.run_id)?)?;
            print_query_report(&report, args.json)
        }
        SuperviseSubcommand::Resume(args) => {
            pin_cam_authority_socket(args.cam_authority_socket.as_deref())?;
            let run_id = RunId::new(&args.run_id)?;
            if args.continue_approved {
                let _shared_account_binding = match args.shared_account_trust.as_deref() {
                    Some(path) => crate::shared_quota_cli::bind_operator_shared_accounts(path)?,
                    None => supervise::account_quota::bind_shared_account_routes(Vec::new())?,
                };
                let retention_config = args.machine_global_config.with_context(|| {
                    "supervise resume --continue-approved requires --machine-global-config"
                })?;
                let retention_root_id = args.machine_global_runtime_root_id.with_context(|| {
                    "supervise resume --continue-approved requires --machine-global-runtime-root-id"
                })?;
                let resolved_repo = crate::artifacts::discover_repo_root(&args.repo)?;
                let _owner_checks =
                    supervise::owner_checks::bind(&resolved_repo, args.owner_checks.as_deref())?;
                let _rolling_guard = args
                    .budget
                    .rolling_quota()
                    .map(|quota| {
                        crate::budget_ledger::bind_rolling_budget(
                            &resolved_repo,
                            quota,
                            run_id.as_str(),
                        )
                    })
                    .transpose()?;
                let paused_runtime = supervise::inspect_supervisor_awaiting_human_runtime(
                    &resolved_repo,
                    run_id.clone(),
                )?;
                let runtime = match args.runtime {
                    Some(explicit) if explicit != paused_runtime => {
                        bail!(
                            "supervise resume --continue-approved --runtime '{}' does not match paused run runtime '{}'",
                            explicit.as_str(),
                            paused_runtime.as_str(),
                        );
                    }
                    Some(explicit) => explicit,
                    None => paused_runtime,
                };
                let codex_bin = args.runtime_bin.unwrap_or_else(|| {
                    if runtime.is_adapter_subprocess() {
                        PathBuf::from(runtime.default_binary())
                    } else {
                        args.codex_bin
                    }
                });
                let report = supervise::resume_supervisor_awaiting_human_run(
                    supervise::SupervisorRunOptions {
                        repo: resolved_repo,
                        plan_file: PathBuf::from("<resumed-awaiting-human-run>"),
                        run_id: run_id.clone(),
                        parent_node: None,
                        codex_bin,
                        development_codex_network: args.development_codex_network,
                        runtime,
                        allow_dirty_primary: args.allow_dirty_primary,
                        allow_live_run_collision: args.force_live_run,
                        admission_overrides: supervise::SupervisorAdmissionConfig::default(),
                        budget_overrides: args.budget.limits(),
                        budget_max_duration_seconds: args.budget.max_duration_seconds(),
                        machine_global_retention: Some(MachineGlobalRetentionBinding {
                            config: retention_config,
                            root_id: retention_root_id,
                            owner: "mars-supervise-resume".to_string(),
                            correction_correlation_id: run_id.as_str().to_string(),
                        }),
                    },
                )?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("supervise resume --continue-approved failed");
                }
                return Ok(());
            }
            let report = supervise::resume_supervisor_run(args.repo, run_id)?;
            print_query_report(&report, args.json)?;
            if !report.success {
                bail!("supervise resume refused");
            }
            Ok(())
        }
        SuperviseSubcommand::ResolveEscalation(args) => run_resolve_escalation(args),
        SuperviseSubcommand::Collect(args) => {
            let report = supervise::collect_supervisor_run(args.repo, RunId::new(&args.run_id)?)?;
            print_query_report(&report, args.json)?;
            if !report.success {
                bail!("supervise run failed");
            }
            Ok(())
        }
        SuperviseSubcommand::Feedback(args) => {
            let report = supervise::supervise_feedback(supervise::FeedbackOptions {
                repo: args.repo,
                run_id: args.run_id,
                forge: args.forge,
                dry_run: args.dry_run,
            })?;
            print_feedback_report(&report, args.json)
        }
        SuperviseSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Supervise),
    }
}

/// End a run whose goal needs an owner decision. This always fails, because no
/// work was done; `--json` also prints the question as one JSON object.
enum SupervisePlanOutput {
    Rendered(Box<supervise::SupervisorPlanDocument>),
    AlreadyPrinted,
}

fn execute_supervise_plan(
    args: PlanSuperviseArgs,
    plan_selection: Option<&RepositoryStateSelection>,
) -> Result<SupervisePlanOutput> {
    let PlanSuperviseArgs {
        task_file,
        from_goal,
        shard_preview,
        live_planner,
        live_planner_runtime,
        live_planner_max_refinement_rounds,
        runtime_bin,
        prior_data,
        repo,
        objective_profile,
        default_machine_global,
        machine_global_config,
        machine_global_runtime_root_id,
        worktree_root,
        json,
    } = args;
    if shard_preview && from_goal.is_none() {
        bail!("--shard-preview requires --from-goal");
    }
    let max_refinement_rounds = live_planner_max_refinement_rounds
        .unwrap_or(supervise::live_planner::DEFAULT_MAX_REFINEMENT_ROUNDS);
    if max_refinement_rounds > supervise::live_planner::MAX_REFINEMENT_ROUNDS {
        return emit_supervisor_plan_error(
            anyhow::anyhow!(
                "--live-planner-max-refinement-rounds {} exceeds maximum {}",
                max_refinement_rounds,
                supervise::live_planner::MAX_REFINEMENT_ROUNDS
            ),
            json,
        );
    }
    if let Some(runtime) = live_planner_runtime {
        if !supervise::live_planner::is_supported_live_planner_runtime(runtime) {
            return emit_supervisor_plan_error(
                anyhow::anyhow!(
                    "--live-planner-runtime '{}' is unsupported; use codex, claude-code, gemini-cli, or antigravity",
                    runtime.as_str()
                ),
                json,
            );
        }
    }
    let _prior_data_guard = if !live_planner || from_goal.is_none() || shard_preview {
        match prior_data.as_deref() {
            Some(path) => match supervise::bind_operator_prior_data(&repo, path) {
                Ok(guard) => Some(guard),
                Err(error) => return emit_supervisor_plan_error(error, json),
            },
            None => None,
        }
    } else {
        None
    };
    let mut _live_planner_guard = None;
    let mut resolved_runtime_root_id = machine_global_runtime_root_id.clone();
    let (checked_plan, mut plan) = match (task_file, from_goal) {
        (Some(task_file), None) => {
            match supervise::supervisor_plan_and_document_from_task_file(&repo, task_file) {
                Ok(loaded) => loaded,
                Err(error) => return emit_supervisor_plan_error(error, json),
            }
        }
        (None, Some(goal_file)) => {
            let goal_spec = read_supervise_goal_file(&goal_file)?;
            if shard_preview {
                return match crate::sharding::preview(&repo, &goal_spec) {
                    Ok(preview) => {
                        print_query_report(&preview, json)?;
                        Ok(SupervisePlanOutput::AlreadyPrinted)
                    }
                    Err(error) => emit_supervisor_plan_error(error, json),
                };
            }
            if live_planner {
                let (retention_config, retention_root_id) =
                    match resolve_plan_live_planner_machine_global_binding(
                        default_machine_global,
                        machine_global_config.clone(),
                        machine_global_runtime_root_id.clone(),
                    ) {
                        Ok(binding) => binding,
                        Err(error) => return emit_supervisor_plan_error(error, json),
                    };
                resolved_runtime_root_id = Some(retention_root_id.clone());
                let discovered_repo = match artifacts::discover_repo_root(&repo) {
                    Ok(root) => root,
                    Err(error) => return emit_supervisor_plan_error(error, json),
                };
                let plan_run_id = match supervise::live_planner::generated_plan_run_id() {
                    Ok(id) => id,
                    Err(error) => return emit_supervisor_plan_error(error, json),
                };
                use supervise::live_planner::LivePlannerOutcome;
                match supervise::live_planner::plan_and_bind(
                    &supervise::live_planner::LivePlannerLaunch {
                        repo: &discovered_repo,
                        run_id: &plan_run_id,
                        goal: &goal_spec,
                        runtime: live_planner_runtime,
                        codex_bin: Path::new("codex"),
                        runtime_bin: runtime_bin.as_deref(),
                        budget_overrides: supervise::RunBudgetLimits::default(),
                        budget_max_duration_seconds: None,
                        rolling_quota: None,
                        machine_global_retention: MachineGlobalRetentionBinding {
                            config: retention_config,
                            root_id: retention_root_id,
                            owner: "mars-plan".to_string(),
                            correction_correlation_id: plan_run_id.as_str().to_string(),
                        },
                        max_refinement_rounds,
                    }
                    .with_prior_data(prior_data.as_deref()),
                ) {
                    Ok(LivePlannerOutcome::Deterministic) => {}
                    Ok(LivePlannerOutcome::Planned(guard)) => {
                        _live_planner_guard = Some(guard);
                    }
                    Ok(LivePlannerOutcome::NeedsOwner(question)) => {
                        report_needs_owner(&plan_run_id, &question, json)?;
                        return Ok(SupervisePlanOutput::AlreadyPrinted);
                    }
                    Err(error) => return emit_supervisor_plan_error(error, json),
                }
            }
            match supervise::supervisor_plan_and_document_from_goal_spec(&repo, "", &goal_spec) {
                Ok(loaded) => loaded,
                Err(error) => return emit_supervisor_plan_error(error, json),
            }
        }
        _ => {
            bail!("supervise plan requires exactly one positional TASK_FILE or --from-goal <FILE>")
        }
    };
    // Command entry only. Parse and validate stay independent of these
    // conditions so sniff, queue reopen, and other loaders do not.
    let discovered = match artifacts::discover_repo_root(&repo) {
        Ok(root) => root,
        Err(error) => return emit_supervisor_plan_error(error, json),
    };
    let check_worktree_root = || -> Result<()> {
        let repository = crate::git_repository::open(&discovered)?;
        let worktree_root = WorktreeManager::resolve_supervisor_root(
            &repository,
            plan_selection,
            worktree_root.as_deref(),
        )?;
        if let Some(selection) = plan_selection.filter(|selection| selection.root().is_some()) {
            let writable = supervise::supervisor_plan_has_writable_roles(&checked_plan);
            crate::repository_state::inspect_supervisor_plan_selection(
                &repository,
                Some(selection),
                writable,
                worktree_root.as_ref(),
            )?;
            if let Some(worktree_root) = worktree_root.as_ref().filter(|_| writable) {
                inspect_supervisor_plan_worktree_separation(
                    selection,
                    resolved_runtime_root_id.as_deref(),
                    worktree_root,
                )?;
            }
        }
        Ok(())
    };
    if let Err(error) = check_worktree_root() {
        return emit_supervisor_plan_error(error, json);
    }
    if let Err(error) =
        supervise::refuse_writable_plan_static_repository_conditions(&checked_plan, &discovered)
    {
        return emit_supervisor_plan_error(error, json);
    }
    if let Some(objective_profile) = objective_profile {
        plan.as_object_mut()
            .context("normalized supervisor plan must be a JSON object")?
            .insert(
                "objective_profile".to_string(),
                serde_json::Value::String(objective_profile),
            );
    }
    Ok(SupervisePlanOutput::Rendered(Box::new(plan)))
}

fn report_needs_owner(
    run_id: &RunId,
    question: &crate::planning::OwnerQuestion,
    json: bool,
) -> Result<()> {
    if json {
        let report = supervise::live_planner::NeedsOwnerReport::new(run_id, question);
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    bail!(supervise::live_planner::needs_owner_message(question))
}

fn read_supervise_goal_file(goal_file: &Path) -> Result<String> {
    BoundedRegularReader::read_tree_no_follow_utf8(goal_file, MAX_SUPERVISE_GOAL_FILE_BYTES)
        .with_context(|| format!("failed to read goal/spec file {}", goal_file.display()))
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static BEFORE_PREPARED_SUPERVISOR_DISPATCH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
fn with_before_prepared_supervisor_dispatch<T>(
    hook: impl FnOnce() + 'static,
    f: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<Box<dyn FnOnce()>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            BEFORE_PREPARED_SUPERVISOR_DISPATCH.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let _restore = Restore(
        BEFORE_PREPARED_SUPERVISOR_DISPATCH.with(|slot| slot.replace(Some(Box::new(hook)))),
    );
    f()
}

#[cfg(all(test, target_os = "linux"))]
fn run_before_prepared_supervisor_dispatch_hook() {
    let hook = BEFORE_PREPARED_SUPERVISOR_DISPATCH.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

fn validate_supervise_goal_spec(spec: String) -> Result<String> {
    if crate::planning::parse_sharded_goal(&spec)?.is_some() {
        return Ok(spec);
    }

    // Only the exact core fragment grammar/bounds, with no repository/status,
    // inventory, runtime, store or provider access.
    // Keep the exact validated text for later lowering, without rereading the
    // operand or introducing a different CLI normalization/text policy.
    crate::planning::validate_task_spec_input("", &spec)
        .context("failed to decompose goal/spec into repository workstreams")?;
    Ok(spec)
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum SuperviseSubcommand {
    /// Execute a command or observe a native edit and append to the exact precreated Worker
    /// journal.
    #[command(hide = true)]
    JournalAppend(WorkerJournalAppendArgs),
    /// Build a validated plan from a goal/spec, task file, or JSON supervisor plan.
    Plan(PlanSuperviseArgs),
    /// Evaluate all reachable roles and custom lenses using frozen inputs, without dispatch.
    SelectionPreflight(SelectionPreflightArgs),
    /// Run a supervisor plan with child orchestrators for a selected runtime.
    Run(RunSuperviseArgs),
    /// Re-run only evidence/report and parent audit stages for a preserved assignment diff.
    #[command(name = "re-audit")]
    Reaudit(ReauditSuperviseArgs),
    /// Report durable run artifact status.
    Status(StatusSuperviseArgs),
    /// Resume safe finalization from an authenticated scheduler checkpoint.
    Resume(ResumeSuperviseArgs),
    /// Record an authenticated operator decision (approve or reject) for a paused AwaitingHuman escalation.
    #[command(name = "resolve-escalation")]
    ResolveEscalation(ResolveEscalationArgs),
    /// Collect the durable supervisor final report.
    Collect(CollectSuperviseArgs),
    /// File a redacted defect issue for a finished run that did not succeed.
    Feedback(FeedbackSuperviseArgs),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct WorkerJournalAppendArgs {
    /// Exact delegated journal path.
    #[arg(long)]
    journal: PathBuf,
    /// Device and inode of the parent's precreated journal, not a new path lookup.
    #[arg(long)]
    device: u64,
    #[arg(long)]
    inode: u64,
    #[arg(long)]
    cwd: PathBuf,
    /// Record start/end UTC times inside the wrapper; no separate date command.
    #[arg(long, conflicts_with_all = ["start_timestamp", "end_timestamp"])]
    auto_timestamps: bool,
    #[arg(long, required_unless_present = "auto_timestamps")]
    start_timestamp: Option<String>,
    #[arg(long, required_unless_present = "auto_timestamps")]
    end_timestamp: Option<String>,
    /// Optional assertion of observed paths; a mismatch is journaled and rejected.
    #[arg(long = "changed-path")]
    changed_paths: Vec<PathBuf>,
    /// Observe a native tool edit since the last snapshot without executing argv.
    /// Use immediately after the edit; use `-- true` when no tool argv is recorded.
    #[arg(long)]
    observe_changes: bool,
    /// Command argv to execute, or native tool argv when --observe-changes is set.
    #[arg(last = true, required = true, num_args = 1.., allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Debug, Args)]
struct PlanSuperviseArgs {
    /// Plain-text task/spec, JSON supervisor plan, or typed bounded_code_change request file.
    #[arg(
        value_name = "TASK_FILE",
        required_unless_present = "from_goal",
        conflicts_with = "from_goal"
    )]
    task_file: Option<PathBuf>,
    /// High-level goal/spec file to decompose, even when its contents are valid JSON.
    #[arg(long, value_name = "FILE", conflicts_with = "task_file")]
    from_goal: Option<PathBuf>,
    /// Preview the bounded Git snapshot manifest for a sharded exploration goal.
    #[arg(long, requires = "from_goal", conflicts_with = "task_file")]
    shard_preview: bool,
    /// Allow bounded read-only live planning turns when deterministic goal decomposition cannot scope the goal (including greenfield goals).
    #[arg(long, requires = "from_goal", conflicts_with_all = ["task_file", "shard_preview"])]
    live_planner: bool,
    /// Runtime to use for read-only live planning (codex, claude-code, gemini-cli, antigravity). Defaults to codex.
    #[arg(long = "live-planner-runtime", value_enum, requires = "live_planner")]
    live_planner_runtime: Option<supervise::SupervisorRuntime>,
    /// Maximum bounded recursive subtree refinement rounds for live planning (0..=3, default 2).
    #[arg(
        long = "live-planner-max-refinement-rounds",
        value_name = "ROUNDS",
        requires = "live_planner"
    )]
    live_planner_max_refinement_rounds: Option<usize>,
    /// Optional explicit executable for the live planner runtime.
    #[arg(long = "runtime-bin", value_name = "PATH", requires = "live_planner")]
    runtime_bin: Option<PathBuf>,
    /// Repository-relative strict versioned operator prior/capability snapshot.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Named objective profile requested in the emitted supervisor plan.
    #[arg(long, value_name = "NAME")]
    objective_profile: Option<String>,
    /// Use the default config and its unique trusted runtime root (see mars machine-global init).
    #[arg(long, conflicts_with_all = ["machine_global_config", "machine_global_runtime_root_id"])]
    default_machine_global: bool,
    /// Reviewed machine-global config for worktree placement preflight and live-planner retention.
    #[arg(long, env = "MARS_MACHINE_GLOBAL_CONFIG", value_name = "FILE")]
    machine_global_config: Option<PathBuf>,
    /// Check the selected invocation runtime root. Omit to check all configured roots.
    #[arg(
        long,
        env = "MARS_MACHINE_GLOBAL_RUNTIME_ROOT_ID",
        requires = "machine_global_config"
    )]
    machine_global_runtime_root_id: Option<String>,
    /// Existing canonical directory for managed child worktrees.
    #[arg(long, value_name = "DIR")]
    worktree_root: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SelectionPreflightArgs {
    /// Supervisor plan to evaluate.
    plan_file: PathBuf,
    #[arg(long, value_enum, default_value = "codex")]
    runtime: supervise::SupervisorRuntime,
    /// FrozenSupervisorSelectionInputs JSON from a preflight report's frozen_inputs.
    /// Omission reports unknown live inputs without fetching them.
    #[arg(long, value_name = "FILE")]
    frozen_inputs: Option<PathBuf>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, Default, Args)]
struct RunBudgetArgs {
    /// Hard ceiling for total provider tokens committed by this run.
    ///
    /// Tightens the plan `run_budget` by taking the minimum and is retained on
    /// the run budget ledger as `sources.cli` alongside the original plan values.
    #[arg(
        long = "max-tokens",
        visible_alias = "max-total-tokens",
        value_parser = parse_positive_usize
    )]
    max_tokens: Option<usize>,
    /// Hard ceiling for total provider cost committed by this run, in USD.
    ///
    /// Tightens the plan `run_budget` by taking the minimum and is retained on
    /// the run budget ledger as `sources.cli` alongside the original plan values.
    /// Placeholder catalog rates leave cost unavailable. Admission fails closed
    /// with `MissingCostEstimate` until an explicit versioned operator pricing
    /// contract applies. An explicit zero-price contract remains valid when its
    /// provenance is recorded. Omit this flag for token-only admission.
    #[arg(
        long = "max-cost-usd",
        visible_alias = "max-total-cost-usd",
        value_parser = parse_positive_finite_f64
    )]
    max_cost_usd: Option<f64>,
    /// Maximum elapsed duration for admitting new dispatches.
    ///
    /// Tightens `run_budget.max_duration_seconds` by taking the minimum and is
    /// retained on the run budget ledger as `sources.cli`.
    #[arg(
        long = "max-duration-seconds",
        visible_alias = "max-total-duration-seconds",
        value_parser = parse_positive_seconds
    )]
    max_duration_seconds: Option<u64>,
    /// Hard ceiling for provider tokens consumed across runs
    /// in the workspace rolling window (default 24h).
    #[arg(
        long = "max-rolling-tokens",
        value_parser = parse_positive_usize
    )]
    max_rolling_tokens: Option<usize>,
    /// Hard ceiling for provider cost consumed across runs
    /// in the workspace rolling window, in USD.
    ///
    /// Placeholder catalog rates leave that cost unavailable. Admission fails
    /// closed with `MissingCostEstimate` until an explicit versioned operator
    /// pricing contract applies. An explicit zero-price contract remains valid
    /// when its provenance is recorded. Omit this flag for token-only admission.
    #[arg(
        long = "max-rolling-cost-usd",
        value_parser = parse_positive_finite_f64
    )]
    max_rolling_cost_usd: Option<f64>,
    /// Rolling window used with `--max-rolling-tokens` / `--max-rolling-cost-usd`.
    /// Defaults to 86400 seconds (24 hours) when a rolling ceiling is set.
    #[arg(
        long = "rolling-window-seconds",
        value_parser = parse_positive_seconds
    )]
    rolling_window_seconds: Option<u64>,
}

impl RunBudgetArgs {
    fn limits(self) -> supervise::RunBudgetLimits {
        supervise::RunBudgetLimits {
            soft_tokens: None,
            hard_tokens: self.max_tokens,
            soft_cost_usd: None,
            hard_cost_usd: self.max_cost_usd,
        }
    }

    const fn max_duration_seconds(self) -> Option<u64> {
        self.max_duration_seconds
    }

    fn rolling_quota(self) -> Option<crate::budget_ledger::RollingBudgetQuota> {
        if self.max_rolling_tokens.is_none() && self.max_rolling_cost_usd.is_none() {
            return None;
        }
        Some(crate::budget_ledger::RollingBudgetQuota {
            max_tokens: self.max_rolling_tokens,
            max_cost_usd: self.max_rolling_cost_usd,
            window_seconds: self
                .rolling_window_seconds
                .unwrap_or(crate::budget_ledger::DEFAULT_ROLLING_WINDOW_SECONDS),
        })
    }
}

/// Recorded operator role-category override. Automatic selection stays the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperatorRoleCategory {
    DelegatingCoordinator,
    NonDelegatingTerminalWorker,
    ReadOnlyResearcher,
    ReadOnlyReviewAuditor,
}

impl OperatorRoleCategory {
    const fn as_str(self) -> &'static str {
        match self {
            Self::DelegatingCoordinator => "delegating_coordinator",
            Self::NonDelegatingTerminalWorker => "non_delegating_terminal_worker",
            Self::ReadOnlyResearcher => "read_only_researcher",
            Self::ReadOnlyReviewAuditor => "read_only_review_auditor",
        }
    }
}

fn parse_operator_role_category(value: &str) -> std::result::Result<OperatorRoleCategory, String> {
    match value {
        "delegating_coordinator" | "delegating-coordinator" => {
            Ok(OperatorRoleCategory::DelegatingCoordinator)
        }
        "non_delegating_terminal_worker" | "non-delegating-terminal-worker" => {
            Ok(OperatorRoleCategory::NonDelegatingTerminalWorker)
        }
        "read_only_researcher" | "read-only-researcher" => {
            Ok(OperatorRoleCategory::ReadOnlyResearcher)
        }
        "read_only_review_auditor" | "read-only-review-auditor" => {
            Ok(OperatorRoleCategory::ReadOnlyReviewAuditor)
        }
        other => Err(format!(
            "unknown role category '{other}'; expected delegating_coordinator, non_delegating_terminal_worker, read_only_researcher, or read_only_review_auditor"
        )),
    }
}

#[derive(Debug, Clone, Copy, Default, Args)]
struct OperatorRoleCategoryArgs {
    /// Operator role-category override recorded as `selection_source=operator_override`.
    ///
    /// Omitted keeps automatic selection derived from the plan role. This is the
    /// CLI launch flag; `maco/c26-wiring` `plan_api.rs` consumes the stamped
    /// assignment fields after merge.
    #[arg(
        long = "role-category",
        value_name = "CATEGORY",
        value_parser = parse_operator_role_category
    )]
    role_category: Option<OperatorRoleCategory>,
}

const OPERATOR_OVERRIDE_SELECTION_SOURCE: &str = "operator_override";

fn stamp_operator_role_category_override(
    plan: &mut Value,
    category: OperatorRoleCategory,
) -> Result<()> {
    let assignments = plan
        .get_mut("assignments")
        .and_then(Value::as_array_mut)
        .context("operator --role-category requires a JSON plan with an assignments array")?;
    for assignment in assignments {
        stamp_role_category_on_assignment(assignment, category)?;
    }
    Ok(())
}

fn stamp_role_category_on_assignment(
    assignment: &mut Value,
    category: OperatorRoleCategory,
) -> Result<()> {
    let object = assignment
        .as_object_mut()
        .context("operator --role-category assignment must be a JSON object")?;
    object.insert(
        "role_category".to_string(),
        Value::String(category.as_str().to_string()),
    );
    object.insert(
        "selection_source".to_string(),
        Value::String(OPERATOR_OVERRIDE_SELECTION_SOURCE.to_string()),
    );
    if let Some(workers) = object
        .get_mut("worker_assignments")
        .and_then(Value::as_array_mut)
    {
        for worker in workers {
            let worker_object = worker
                .as_object_mut()
                .context("operator --role-category worker assignment must be a JSON object")?;
            worker_object.insert(
                "role_category".to_string(),
                Value::String(category.as_str().to_string()),
            );
            worker_object.insert(
                "selection_source".to_string(),
                Value::String(OPERATOR_OVERRIDE_SELECTION_SOURCE.to_string()),
            );
        }
    }
    Ok(())
}

fn write_stamped_operator_role_category_plan(run_id: &str, plan: &Value) -> Result<PathBuf> {
    let output = std::env::temp_dir().join(format!("mars-operator-role-category-{run_id}.json"));
    std::fs::write(
        &output,
        serde_json::to_vec_pretty(plan)
            .context("failed to serialize stamped operator-override plan")?,
    )
    .with_context(|| {
        format!(
            "failed to write stamped operator-override plan {}",
            output.display()
        )
    })?;
    Ok(output)
}

fn materialize_operator_role_category_plan(
    source_plan: &Path,
    run_id: &str,
    category: OperatorRoleCategory,
) -> Result<PathBuf> {
    let bytes =
        BoundedRegularReader::read_tree_no_follow(source_plan, MAX_SUPERVISE_GOAL_FILE_BYTES)
            .with_context(|| {
                format!(
                    "failed to read supervisor plan {} for operator --role-category",
                    source_plan.display()
                )
            })?;
    let mut plan: Value = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "operator --role-category requires JSON plan {}",
            source_plan.display()
        )
    })?;
    stamp_operator_role_category_override(&mut plan, category)?;
    write_stamped_operator_role_category_plan(run_id, &plan)
}

fn materialize_launch_plan_for_operator_role_category(
    plan_file: PathBuf,
    goal_spec: Option<String>,
    repo: &Path,
    run_id: &str,
    category: Option<OperatorRoleCategory>,
) -> Result<(PathBuf, Option<String>)> {
    let Some(category) = category else {
        return Ok((plan_file, goal_spec));
    };
    let stamped = match goal_spec {
        Some(spec) => {
            let mut plan = supervise::supervisor_plan_document_from_goal_spec(repo, "", &spec)
                .context("failed to materialize supervisor plan for operator --role-category")?;
            supervise::SupervisorPlanDocument::clear_generated_routing_fields(&mut plan)?;
            stamp_operator_role_category_override(&mut plan, category)?;
            write_stamped_operator_role_category_plan(run_id, &plan)?
        }
        None => materialize_operator_role_category_plan(&plan_file, run_id, category)?,
    };
    Ok((stamped, None))
}

fn validate_supervise_only_runtime(
    runtime: Option<supervise::SupervisorRuntime>,
    only_runtime: Option<supervise::SupervisorRuntime>,
) -> Result<()> {
    if let Some(only) = only_runtime {
        if runtime != Some(only) {
            bail!("--only-runtime must match --runtime");
        }
        if only == supervise::SupervisorRuntime::Fake {
            bail!("--only-runtime requires a real runtime and an absolute --runtime-bin");
        }
    }
    Ok(())
}

#[derive(Debug, Args)]
struct RunSuperviseArgs {
    /// Private host broker attachment, consumed before account admission.
    #[arg(
        long,
        hide = true,
        conflicts_with_all = ["runtime", "only_runtime", "additional_runtime_bin", "cam_authority_socket", "shared_account_trust", "ssh_trust"]
    )]
    lima_cam_run_stdin: bool,
    /// Existing canonical directory for managed child worktrees.
    #[arg(long, value_name = "DIR")]
    worktree_root: Option<PathBuf>,
    /// Explicit owner-private shared allowance authority/routes JSON (Unix).
    /// Dispatch units are allowance units, never tokens; omission keeps local admission.
    #[arg(long, value_name = "FILE")]
    shared_account_trust: Option<PathBuf>,
    /// Explicit operator trust file for candidate-only supervised SSH (Linux).
    #[arg(long)]
    ssh_trust: Option<PathBuf>,
    /// Qualification only: permit one bounded Grok ACP Worker with explicit model and effort under Codex control.
    /// Recorded in run evidence; does not bypass account, prior, containment or publication gates.
    #[arg(long, requires_all = ["runtime", "run_id"], conflicts_with_all = ["from_goal", "literal_goal", "allow_primary_worktree"])]
    qualify_grok_acp: bool,
    /// Enable one bounded DeepSeek terminal Worker qualification candidate.
    /// Requires archived intent, managed confinement, journals and settled usage.
    /// Target release requires composed-profile and invocation-wide usage proof.
    /// This candidate never promotes `production_qualified`.
    #[arg(long, requires_all = ["runtime", "run_id"], conflicts_with_all = ["from_goal", "literal_goal", "allow_primary_worktree", "parent_node", "qualify_grok_acp"])]
    qualify_deepseek_headless: bool,
    /// JSON supervisor plan file to run.
    #[arg(
        value_name = "SUPERVISOR_PLAN",
        required_unless_present_any = ["from_goal", "literal_goal"],
        conflicts_with_all = ["from_goal", "literal_goal"]
    )]
    supervisor_plan: Option<PathBuf>,
    /// High-level goal/spec file to decompose and run through the supervisor gates.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with_all = ["supervisor_plan", "literal_goal"]
    )]
    from_goal: Option<PathBuf>,
    /// Internal argv-routing source for a bare literal instruction.
    #[arg(
        long,
        value_name = "TEXT",
        hide = true,
        allow_hyphen_values = true,
        conflicts_with_all = ["supervisor_plan", "from_goal"]
    )]
    literal_goal: Option<String>,
    /// Allow bounded read-only live planning turns, charged to the run budget, when a goal's files cannot be planned deterministically (Linux).
    #[arg(long, conflicts_with_all = ["supervisor_plan", "lima_cam_run_stdin"])]
    live_planner: bool,
    /// Runtime to use for read-only live planning (codex, claude-code, gemini-cli, antigravity). Defaults to --runtime or codex.
    #[arg(long = "live-planner-runtime", value_enum, requires = "live_planner")]
    live_planner_runtime: Option<supervise::SupervisorRuntime>,
    /// Maximum bounded recursive subtree refinement rounds for live planning (0..=3, default 2).
    #[arg(
        long = "live-planner-max-refinement-rounds",
        value_name = "ROUNDS",
        requires = "live_planner"
    )]
    live_planner_max_refinement_rounds: Option<usize>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for durable `.mars/o2/runs/<run-id>` artifacts. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// External orchestration node that directly spawned this supervisor run.
    #[arg(long, value_parser = parse_boxed_orchestration_node_id)]
    parent_node: Option<Box<str>>,
    /// Codex-compatible executable to invoke. Ignored by the deterministic Fake runtime.
    #[arg(long, default_value = "codex")]
    codex_bin: PathBuf,
    /// Selected runtime executable. Defaults to `--codex-bin` for Codex and the adapter default
    /// otherwise.
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Enable the Codex named profile's network for this development invocation and its children.
    /// Filesystem, approval, model, and delegation controls remain unchanged; omitted on resume
    /// means off.
    #[arg(long)]
    development_codex_network: bool,
    /// Additional canonical executable for a distinct non-Fake runtime on Linux.
    /// Fresh runs require a canonical absolute primary --runtime-bin; resume uses the archived
    /// primary and must match the frozen allowlist.
    #[arg(
        long = "additional-runtime-bin",
        value_name = "RUNTIME=ABSOLUTE_EXECUTABLE",
        value_parser = parse_additional_runtime_bin
    )]
    additional_runtime_bin: Vec<crate::evaluation::HeldOutAdditionalRuntimeBinding>,
    /// Runtime. Fake is deterministic in-process simulation and never executes Codex or publishes.
    #[arg(long, value_enum)]
    runtime: Option<supervise::SupervisorRuntime>,
    /// Restrict selection and dispatch to this runtime; requires matching --runtime and an absolute
    /// --runtime-bin.
    #[arg(
        long,
        value_enum,
        requires_all = ["runtime", "runtime_bin"],
        conflicts_with = "additional_runtime_bin"
    )]
    only_runtime: Option<supervise::SupervisorRuntime>,
    /// Named objective profile. Overrides the authored plan selection.
    #[arg(long, value_name = "NAME")]
    objective_profile: Option<String>,
    /// Allow the top-level supervise preflight check to proceed after operator review of a dirty
    /// primary worktree. Verified managed Worker worktree creation still requires a clean primary
    /// repository, owner checks refuse this flag, and managed worktrees start from committed state
    /// without copying uncommitted changes.
    #[arg(long)]
    allow_dirty_primary: bool,
    /// Capture primary working files as the base for a fresh verified managed run.
    #[arg(long, conflicts_with_all = ["allow_dirty_primary", "allow_primary_worktree"])]
    snapshot_dirty_primary: bool,
    /// Include an exact untracked repo-relative file in the snapshot. Repeat for multiple files.
    #[arg(long, value_name = "PATH", requires = "snapshot_dirty_primary")]
    snapshot_include_untracked: Vec<PathBuf>,
    /// Launch even when another live run still targets this repository.
    /// Launch-only: grants no authority to kill, interrupt, revert, or discard another run.
    #[arg(long)]
    force_live_run: bool,
    /// Acknowledge an exact execution_target.kind=primary_worktree plan declaration.
    #[arg(long)]
    allow_primary_worktree: bool,
    /// Maximum concurrent child assignments: `auto` scales from measured host RAM, FD, and disk
    /// capacity plus Linux containment slots (failing closed to 1 when any host dimension is
    /// unmeasured unless `--host-fallback-children` or explicit host inputs are supplied) and
    /// composes via `min(...)` with explicit provider, quota, and host limits.
    #[arg(long, default_value_t = supervise::SupervisorConcurrencyPolicy::Auto)]
    max_concurrent_children: supervise::SupervisorConcurrencyPolicy,
    /// Configured provider quota for simultaneous in-flight child requests (no live probing).
    #[arg(long, value_parser = parse_positive_usize)]
    provider_inflight_limit: Option<usize>,
    /// Owner-private JSON file with approved check commands that the parent runs on every
    /// candidate before acceptance. An absolute canonical path outside the repository.
    /// Default: `MARS_OWNER_CHECKS_CONFIG`, then `mars/owner-checks.json` in the user
    /// configuration directory. Files inside the repository are never used.
    #[arg(long, value_name = "FILE")]
    owner_checks: Option<PathBuf>,
    /// Repository-relative strict versioned quota entitlement config. No provider is probed.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    quota_config: Option<PathBuf>,
    /// Repository-relative strict versioned operator prior/capability snapshot.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Explicit host memory available to supervised children, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_memory_available_mib: Option<usize>,
    /// Conservative memory reservation per supervised child, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_memory_per_child_mib: Option<usize>,
    /// Explicit file-descriptor capacity available to supervised children.
    #[arg(long, value_parser = parse_positive_usize)]
    host_fd_available: Option<usize>,
    /// Conservative file-descriptor reservation per supervised child.
    #[arg(long, value_parser = parse_positive_usize)]
    host_fds_per_child: Option<usize>,
    /// Explicit disk capacity available to supervised children, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_disk_available_mib: Option<usize>,
    /// Conservative disk reservation per supervised child, in MiB.
    #[arg(long, value_parser = parse_positive_usize)]
    host_disk_per_child_mib: Option<usize>,
    /// Fallback host bound (default 1) if any of memory, file-descriptor, or disk observation is
    /// unavailable.
    #[arg(long, value_parser = parse_positive_usize)]
    host_fallback_children: Option<usize>,
    #[command(flatten)]
    budget: RunBudgetArgs,
    #[command(flatten)]
    role_category_override: OperatorRoleCategoryArgs,
    /// Use the default config and its unique trusted runtime root (see mars machine-global init).
    #[arg(long, conflicts_with_all = ["machine_global_config", "machine_global_runtime_root_id"])]
    default_machine_global: bool,
    /// Exact reviewed config used to gate private runtime output-staging cleanup.
    #[arg(
        long,
        env = "MARS_MACHINE_GLOBAL_CONFIG",
        requires = "machine_global_runtime_root_id"
    )]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must be inside `/run/user/<uid>`.
    #[arg(
        long,
        env = "MARS_MACHINE_GLOBAL_RUNTIME_ROOT_ID",
        requires = "machine_global_config"
    )]
    machine_global_runtime_root_id: Option<String>,
    /// Unix socket path for the headless CAM authority service.
    #[arg(long, env = "MARS_CAM_AUTHORITY_SOCKET")]
    cam_authority_socket: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReauditSuperviseArgs {
    /// Authenticated finalized run containing the evidence-only rejection.
    source_run_id: String,
    /// Assignment whose preserved candidate should be re-audited.
    assignment_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for the new authenticated re-audit run. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// Codex-compatible executable to invoke. Ignored by the deterministic Fake runtime.
    #[arg(long, default_value = "codex")]
    codex_bin: PathBuf,
    /// Selected runtime executable. Defaults to `--codex-bin` for Codex and the adapter default
    /// otherwise.
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Runtime. Fake is deterministic in-process simulation and never publishes.
    #[arg(long, value_enum)]
    runtime: Option<supervise::SupervisorRuntime>,
    /// Allow the top-level supervise preflight check to proceed after operator review of a dirty
    /// primary worktree while preserving its exact captured state. Verified managed Worker worktree
    /// creation still requires a clean primary repository, owner checks refuse this flag, and
    /// managed worktrees start from committed state without copying uncommitted changes.
    #[arg(long)]
    allow_dirty_primary: bool,
    /// The same owner-private approved checks that the source run started with.
    #[arg(long, value_name = "FILE")]
    owner_checks: Option<PathBuf>,
    /// Exact reviewed config used to gate private runtime output-staging cleanup.
    #[arg(long, required = true)]
    machine_global_config: PathBuf,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, required = true)]
    machine_global_runtime_root_id: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusSuperviseArgs {
    /// Run id to inspect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ResumeSuperviseArgs {
    /// Interrupted or paused run id to resume.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Execute newly human-approved dynamic O1 department(s) in the same paused
    /// AwaitingHuman run through the production reviewed runner.
    #[arg(long)]
    continue_approved: bool,
    /// Owner-controlled shared allowance trust file for model-bearing continuation.
    #[arg(long, value_name = "FILE", requires = "continue_approved")]
    shared_account_trust: Option<PathBuf>,
    /// The same owner-private approved checks that the paused run started with.
    #[arg(long, value_name = "FILE", requires = "continue_approved")]
    owner_checks: Option<PathBuf>,
    /// Runtime (must match the paused run's runtime when --continue-approved is set).
    #[arg(long, value_enum)]
    runtime: Option<supervise::SupervisorRuntime>,
    /// Codex-compatible executable to invoke when --continue-approved is set.
    #[arg(long, default_value = "codex")]
    codex_bin: PathBuf,
    /// Selected runtime executable override when --continue-approved is set.
    #[arg(long)]
    runtime_bin: Option<PathBuf>,
    /// Allow the top-level supervise preflight check to proceed after operator review of a dirty
    /// primary worktree while preserving its exact captured state. Verified managed Worker worktree
    /// creation still requires a clean primary repository, owner checks refuse this flag, and
    /// managed worktrees start from committed state without copying uncommitted changes.
    #[arg(long)]
    allow_dirty_primary: bool,
    /// Override a live same-repository run collision check without interfering with other runs.
    #[arg(long)]
    force_live_run: bool,
    /// Explicit per-invocation development opt-in for the Codex named profile's network.
    #[arg(long)]
    development_codex_network: bool,
    #[command(flatten)]
    budget: RunBudgetArgs,
    /// Exact reviewed config used to gate private runtime output-staging cleanup (required with --continue-approved).
    #[arg(long)]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>` (required with --continue-approved).
    #[arg(long)]
    machine_global_runtime_root_id: Option<String>,
    /// Unix socket path for the headless CAM authority service.
    #[arg(long, env = "MARS_CAM_AUTHORITY_SOCKET")]
    cam_authority_socket: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum EscalationDecisionKindArg {
    Approve,
    Reject,
}

#[derive(Debug, Args)]
struct ResolveEscalationArgs {
    /// Paused run identifier containing the AwaitingHuman escalation.
    #[arg(long)]
    run_id: String,
    /// Target escalation proposal_id inside the paused run.
    #[arg(long)]
    proposal_id: String,
    /// Operator decision: approve dynamic O1 replan or reject the escalation.
    #[arg(long, value_enum)]
    decision: EscalationDecisionKindArg,
    /// Operator identity recorded as human-approval provenance.
    #[arg(long)]
    decided_by: String,
    /// Concise approval or disposition note recorded in the authenticated checkpoint.
    #[arg(long)]
    note: String,
    /// Rejection rationale (required when --decision reject).
    #[arg(long)]
    rationale: Option<String>,
    /// Optional repo-relative scope path override (repeatable, allowed only with --decision approve).
    #[arg(long = "override-path")]
    override_paths: Vec<PathBuf>,
    /// Optional bounded operator guidance appended to the synthesized O1 task (approve only).
    #[arg(long)]
    guidance: Option<String>,
    /// Optional expected SHA-256 of the canonical escalation proposal to pin operator review.
    #[arg(long)]
    proposal_sha256: Option<String>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn run_resolve_escalation(args: ResolveEscalationArgs) -> Result<()> {
    let run_id = RunId::new(&args.run_id)?;
    let awaiting = supervise::inspect_supervisor_awaiting_human(&args.repo, run_id.clone())?;
    let record = awaiting
        .iter()
        .find(|entry| entry.proposal.proposal_id == args.proposal_id)
        .with_context(|| {
            format!(
                "no AwaitingHuman escalation proposal '{}' found in run '{}'",
                args.proposal_id,
                run_id.as_str()
            )
        })?;
    let computed_sha = record.proposal.canonical_sha256()?;
    if let Some(expected_sha) = args.proposal_sha256.as_deref() {
        if expected_sha != computed_sha {
            bail!(
                "--proposal-sha256 '{}' does not match authenticated proposal digest '{}'",
                expected_sha,
                computed_sha
            );
        }
    }
    let action = match args.decision {
        EscalationDecisionKindArg::Approve => {
            if args.rationale.is_some() {
                bail!("--rationale is only valid with --decision reject");
            }
            supervise::OperatorEscalationAction::ApproveReplan {
                override_paths: args.override_paths,
                additional_guidance: args.guidance,
            }
        }
        EscalationDecisionKindArg::Reject => {
            if !args.override_paths.is_empty() || args.guidance.is_some() {
                bail!("--override-path and --guidance are only valid with --decision approve");
            }
            let rationale = args.rationale.unwrap_or_else(|| args.note.clone());
            supervise::OperatorEscalationAction::Reject { rationale }
        }
    };
    let decision = supervise::OperatorEscalationDecision {
        schema_version: supervise::OPERATOR_ESCALATION_DECISION_SCHEMA_VERSION,
        run_id: run_id.as_str().to_string(),
        proposal_id: args.proposal_id,
        proposal_sha256: computed_sha,
        decided_by: args.decided_by,
        approval_note: args.note,
        action,
    };
    let receipt = supervise::record_supervisor_escalation_decision(&args.repo, decision)?;
    print_query_report(&receipt, args.json)
}

#[derive(Debug, Args)]
struct CollectSuperviseArgs {
    /// Run id to collect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct FeedbackSuperviseArgs {
    /// Finished run id.
    #[arg(long)]
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Issue forge. `fake` stays local; `github` uses the existing gh boundary.
    #[arg(long, value_parser = parse_feedback_forge)]
    forge: supervise::FeedbackForge,
    /// Print the redacted title, body, and fingerprint without contacting a forge.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ConsultCommand {
    #[command(subcommand)]
    command: ConsultSubcommand,
}

impl ConsultCommand {
    fn run(self) -> Result<()> {
        match self.command {
            ConsultSubcommand::Ask(args) => {
                let question = consult_question(&args)?;
                let resolved = resolve_run_id_for_run(
                    &args.repo,
                    RunArtifactFamily::Consult,
                    args.run_id.as_deref(),
                    args.json,
                )?;
                let gemini = args.gemini_inputs()?;
                let options = ConsultAskOptions {
                    repo: resolved.repo,
                    run_id: resolved.run_id,
                    runtime: args.runtime,
                    consultant_bin: args.consultant_bin,
                    question,
                    context_paths: args.context_path,
                    timeout_seconds: args.timeout_seconds,
                };
                let report = match gemini {
                    Some(inputs) => consult::ask_gemini_consultant(options, inputs)?,
                    None => consult::ask_consultant(options)?,
                };
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("consult ask failed");
                }
                Ok(())
            }
            ConsultSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Consult),
        }
    }
}

#[derive(Debug, Subcommand)]
enum ConsultSubcommand {
    /// Ask a read-only terminal consultant for advice.
    Ask(AskConsultArgs),
    /// List, inspect, or prune durable consult run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct AskConsultArgs {
    /// Question text to send to the consultant after redaction.
    #[arg(long)]
    question: Option<String>,
    /// File containing the question text.
    #[arg(long)]
    question_file: Option<PathBuf>,
    /// Consultant runtime to use. Real runtimes require --consultant-bin.
    #[arg(long, default_value = "fake")]
    runtime: ConsultantRuntime,
    /// Runtime executable for real consultant runtimes.
    #[arg(long)]
    consultant_bin: Option<PathBuf>,
    /// Explicit requested model for Gemini; never an observed model identity.
    #[arg(long)]
    model: Option<String>,
    /// Positive finite token ceiling required for Gemini consultation.
    #[arg(long)]
    token_budget: Option<usize>,
    /// Repo-relative existing path to mention as context. Contents are not inlined.
    #[arg(long = "context-path")]
    context_path: Vec<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for durable `.mars/consult/runs/<run-id>` artifacts. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// Seconds before a real consultant subprocess is terminated.
    #[arg(long, default_value_t = DEFAULT_CONSULT_TIMEOUT_SECONDS)]
    timeout_seconds: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

impl AskConsultArgs {
    fn gemini_inputs(&self) -> Result<Option<consult::GeminiConsultOptions>> {
        if self.runtime == ConsultantRuntime::Gemini {
            let inputs = consult::GeminiConsultOptions {
                model: self.model.clone().context("Gemini requires --model")?,
                token_budget: self
                    .token_budget
                    .context("Gemini requires --token-budget")?,
            };
            inputs.validate()?;
            Ok(Some(inputs))
        } else {
            if self.model.is_some() || self.token_budget.is_some() {
                bail!("--model and --token-budget on consult ask require --runtime gemini");
            }
            Ok(None)
        }
    }
}

/// Apply an automatic normal-intake selection to the lowered plan document.
/// Account-bound intake records its signed account binding and selection
/// provenance directly on the document. Ambient local-auth intake validates
/// its selected decision and frozen policy receipt, then preserves the exact
/// frozen document so downstream `run_supervisor_normal_document_cascade` and
/// `selection_bridge` re-run quota-aware per-role selection on the winning
/// ambient runtime without re-lowering the goal or leaking `--runtime-bin`.
fn apply_normal_intake_selection_to_document(
    selection: supervise::NormalIntakeSelection,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    mut document: supervise::SupervisorPlanDocument,
) -> Result<(
    supervise::SupervisorRuntime,
    supervise::SupervisorPlanDocument,
)> {
    match selection {
        supervise::NormalIntakeSelection::AccountBound {
            runtime,
            selected,
            decision,
        } => {
            let decision_sha256 =
                crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&decision)?);
            let object = document
                .as_object_mut()
                .context("normal intake plan is not an object")?;
            object.insert(
                "normal_intake_selection".to_string(),
                serde_json::to_value(selected)?,
            );
            object.insert(
                "normal_intake_decision".to_string(),
                serde_json::to_value(decision)?,
            );
            object.insert(
                "normal_intake_decision_sha256".to_string(),
                serde_json::Value::String(decision_sha256),
            );
            Ok((runtime, document))
        }
        supervise::NormalIntakeSelection::AmbientLocalAuth { runtime, decision } => {
            if decision.schema_version != 4
                || decision.status != crate::selection::DecisionStatus::Selected
            {
                bail!("ambient normal intake decision must be a supported selected decision");
            }
            let choice = decision
                .choice
                .as_ref()
                .context("ambient normal intake decision has no selected choice")?;
            if choice.candidate.runtime != runtime.as_str()
                || choice.candidate.model.trim().is_empty()
            {
                bail!(
                    "ambient normal intake decision candidate differs from selected runtime '{}'",
                    runtime.as_str()
                );
            }
            let receipt = decision
                .routing_policy
                .as_ref()
                .context("ambient normal intake decision requires its routing policy receipt")?;
            if &receipt.frozen != frozen {
                bail!("ambient normal intake decision routing policy differs from frozen policy");
            }
            Ok((runtime, document))
        }
    }
}

/// Scope `--runtime-bin` consistently with automatic normal intake: when
/// `--runtime` was omitted and normal intake selected a non-Codex runtime,
/// `--runtime-bin` was passed solely as the Codex candidate path and must not
/// be bound as the winning non-Codex runtime's executable.
fn effective_primary_runtime_bin_override(
    explicit_runtime: Option<supervise::SupervisorRuntime>,
    resolved_runtime: supervise::SupervisorRuntime,
    normal_intake_selected: bool,
    supplied_runtime_bin: Option<&Path>,
) -> Option<&Path> {
    if explicit_runtime.is_none()
        && normal_intake_selected
        && resolved_runtime != supervise::SupervisorRuntime::Codex
    {
        return None;
    }
    supplied_runtime_bin
}

/// Normalize and qualify a resume `--runtime-bin` override consistently with
/// fresh qualification when no explicit mixed-runtime allowlist flags were
/// passed, so repeating a resolvable bare override (e.g. `--runtime-bin claude`)
/// on resume matches the archived canonical binding while qualification failures
/// and identity changes fail closed.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolve_resume_primary_runtime_bin_with<F>(
    runtime: supervise::SupervisorRuntime,
    supplied_runtime_bin: Option<&Path>,
    ordinary_resume: bool,
    qualify: F,
) -> Result<Option<PathBuf>>
where
    F: FnOnce(&Path) -> Result<PathBuf>,
{
    let Some(supplied) = supplied_runtime_bin else {
        return Ok(None);
    };
    if ordinary_resume && runtime != supervise::SupervisorRuntime::Fake {
        let qualified = qualify(supplied).with_context(|| {
            format!(
                "failed to qualify primary '{}' executable for runtime binding",
                runtime.as_str()
            )
        })?;
        if supplied.is_absolute() && qualified.as_os_str() != supplied.as_os_str() {
            bail!(
                "runtime executable must be an absolute canonical path without symlinks: {}",
                supplied.display()
            );
        }
        return Ok(Some(qualified));
    }
    Ok(Some(supplied.to_path_buf()))
}

fn resolve_resume_primary_runtime_bin(
    repo: &Path,
    runtime: supervise::SupervisorRuntime,
    supplied_runtime_bin: Option<&Path>,
    default_codex_bin: &Path,
    ordinary_resume: bool,
) -> Result<Option<PathBuf>> {
    #[cfg(target_os = "linux")]
    {
        resolve_resume_primary_runtime_bin_with(
            runtime,
            supplied_runtime_bin,
            ordinary_resume,
            |supplied| {
                resolve_primary_runtime_executable(repo, runtime, Some(supplied), default_codex_bin)
            },
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (repo, runtime, default_codex_bin, ordinary_resume);
        Ok(supplied_runtime_bin.map(Path::to_path_buf))
    }
}

/// Plan the frozen executable allowlist for a fresh Linux run without explicit
/// `--additional-runtime-bin` / `--only-runtime` flags:
/// - When an operator quota config is attached, filter auto-discovered
///   secondaries to runtimes declared in that quota config so unconfigured
///   secondary runtimes (such as ambient DeepSeek/Vibe/Antigravity) cannot
///   break fail-closed quota parity.
/// - Whenever the primary executable qualifies, freeze `[primary] + discovered`
///   even when zero secondaries were discovered so `runtime_executables::runtime_allowed`
///   never falls back to admitting unqualified ambient CAM secondaries.
/// - Fail closed if primary qualification failed when automatic normal intake
///   selected the primary, an explicit adapter `--runtime-bin` override was
///   supplied, or secondary runtimes were discovered.
type DiscoveredRuntimeBindingPlan = (PathBuf, Vec<(supervise::SupervisorRuntime, PathBuf)>);

/// Resolve the primary and secondary executables for explicit `--additional-runtime-bin`
/// / `--only-runtime` runs. When automatic normal intake omits `--runtime`, passes
/// `--runtime-bin` (for Codex) alongside `--additional-runtime-bin`, and selects a
/// non-Codex primary, do not misbind the Codex binary to the winning non-Codex runtime
/// and do not fail closed merely because the Codex override was discarded: promote an
/// explicit matching entry from `--additional-runtime-bin` if supplied, or qualify the
/// winning non-Codex primary's own executable.
fn plan_explicit_runtime_executable_binding(
    explicit_runtime: Option<supervise::SupervisorRuntime>,
    resolved_runtime: supervise::SupervisorRuntime,
    normal_intake_selected: bool,
    raw_runtime_bin: Option<&Path>,
    additional_runtime_bins: &[(supervise::SupervisorRuntime, PathBuf)],
    resolve_non_codex_primary: impl FnOnce() -> Result<PathBuf>,
) -> Result<DiscoveredRuntimeBindingPlan> {
    let mut seen = Vec::with_capacity(additional_runtime_bins.len());
    for (runtime, _) in additional_runtime_bins {
        if seen.contains(runtime) {
            bail!(
                "held-out additional runtime binding for '{}' is duplicated",
                runtime.as_str()
            );
        }
        seen.push(*runtime);
    }
    if let Some(primary) = effective_primary_runtime_bin_override(
        explicit_runtime,
        resolved_runtime,
        normal_intake_selected,
        raw_runtime_bin,
    ) {
        return Ok((primary.to_path_buf(), additional_runtime_bins.to_vec()));
    }
    if explicit_runtime.is_none()
        && normal_intake_selected
        && resolved_runtime != supervise::SupervisorRuntime::Codex
        && raw_runtime_bin.is_some()
    {
        if let Some((_, explicit_primary)) = additional_runtime_bins
            .iter()
            .find(|(runtime, _)| *runtime == resolved_runtime)
        {
            let remaining = additional_runtime_bins
                .iter()
                .filter(|(runtime, _)| *runtime != resolved_runtime)
                .cloned()
                .collect();
            return Ok((explicit_primary.clone(), remaining));
        }
        let primary = resolve_non_codex_primary().with_context(|| {
            format!(
                "failed to qualify primary '{}' executable for runtime binding",
                resolved_runtime.as_str()
            )
        })?;
        return Ok((primary, additional_runtime_bins.to_vec()));
    }
    bail!("--additional-runtime-bin requires an explicit --runtime-bin")
}

#[cfg(any(target_os = "linux", test))]
fn plan_discovered_runtime_executable_binding(
    primary_runtime: supervise::SupervisorRuntime,
    qualified_primary: Result<PathBuf>,
    mut discovered: Vec<(supervise::SupervisorRuntime, PathBuf)>,
    normal_intake_selected: bool,
    explicit_adapter_runtime_bin: bool,
    quota_allowed_runtimes: Option<&std::collections::BTreeSet<String>>,
) -> Result<Option<DiscoveredRuntimeBindingPlan>> {
    if let Some(allowed) = quota_allowed_runtimes {
        discovered.retain(|(runtime, _)| allowed.contains(runtime.as_str()));
    }
    match qualified_primary {
        Ok(primary) => Ok(Some((primary, discovered))),
        Err(error)
            if normal_intake_selected || explicit_adapter_runtime_bin || !discovered.is_empty() =>
        {
            Err(error).with_context(|| {
                format!(
                    "failed to qualify primary '{}' executable for runtime binding",
                    primary_runtime.as_str()
                )
            })
        }
        Err(_) => Ok(None),
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn canonical_executable(path: &Path) -> Option<PathBuf> {
    let canonical = std::fs::canonicalize(path).ok()?;
    (canonical.is_absolute() && is_executable_file(&canonical)).then_some(canonical)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn qualified_external_executable(path: &Path) -> Option<PathBuf> {
    let canonical = canonical_executable(path)?;
    crate::external_agent::validate_external_program_identity(&canonical, false)
        .is_ok()
        .then_some(canonical)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn standard_runtime_search_dirs(
    path_env: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut search_dirs = Vec::new();
    let mut push_unique = |dir: PathBuf| {
        if dir.is_absolute() && !search_dirs.iter().any(|existing| existing == &dir) {
            search_dirs.push(dir);
        }
    };
    if let Some(raw) = path_env {
        for dir in std::env::split_paths(raw) {
            push_unique(dir);
        }
    }
    if let Some(home) = home.filter(|dir| dir.is_absolute()) {
        for rel in [
            ".local/bin",
            ".nix-profile/bin",
            ".npm-global/bin",
            ".cargo/bin",
        ] {
            push_unique(home.join(rel));
        }
    }
    for system_dir in [
        "/run/current-system/sw/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ] {
        push_unique(PathBuf::from(system_dir));
    }
    search_dirs
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolve_executable_in_dirs(program: &Path, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    if program.is_absolute() {
        return qualified_external_executable(program);
    }
    // Reject relative multi-component paths (e.g. `./agy`); only bare binary names
    // are searched across absolute PATH entries and standard user/system bin dirs.
    if program.components().count() != 1 {
        return None;
    }
    for dir in search_dirs {
        let candidate = dir.join(program);
        if let Some(qualified) = qualified_external_executable(&candidate) {
            return Some(qualified);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn resolve_executable_in_standard_paths(program: &Path) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH");
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let search_dirs = standard_runtime_search_dirs(path_env.as_deref(), home.as_deref());
    resolve_executable_in_dirs(program, &search_dirs)
}

#[cfg(target_os = "linux")]
fn is_valid_deepseek_api_key(raw: &std::ffi::OsStr) -> bool {
    let Some(value) = raw.to_str() else {
        return false;
    };
    (16..=65_536).contains(&value.len()) && !value.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0))
}

#[cfg(target_os = "linux")]
fn has_selected_cam_account(run_id: &str, provider_id: &str) -> bool {
    if crate::macos_vm_cam::active_catalog_for(provider_id).is_some() {
        return true;
    }
    match crate::account_authority::cam_socket_for_run_selection(run_id, provider_id) {
        Ok(Some(socket)) => {
            return crate::account_authority::selected_binding_via_authority_socket(
                &socket,
                provider_id,
            )
            .ok()
            .flatten()
            .is_some();
        }
        Ok(None) => {}
        Err(_) => return false,
    }
    let Some(data_dir) =
        coding_agent_manager_lib::paths::project_dirs().map(|dirs| dirs.data_dir().to_path_buf())
    else {
        return false;
    };
    coding_agent_manager_lib::account_authority::StoredAccountRegistry::new(
        coding_agent_manager_lib::paths::stored_accounts_path(&data_dir),
    )
    .selected_binding(provider_id)
    .ok()
    .flatten()
    .is_some()
}

#[cfg(any(target_os = "linux", test))]
fn oauth_expiry_unix_seconds(value: &serde_json::Value) -> Option<i64> {
    if let Some(raw) = value.as_i64() {
        return Some(if raw >= 10_000_000_000 {
            raw / 1_000
        } else {
            raw
        });
    }
    if let Some(raw) = value.as_u64() {
        let secs = if raw >= 10_000_000_000 {
            raw / 1_000
        } else {
            raw
        };
        return i64::try_from(secs).ok();
    }
    if let Some(raw) = value.as_f64().filter(|n| n.is_finite() && *n >= 0.0) {
        let secs = if raw >= 10_000_000_000.0 {
            (raw / 1_000.0) as i64
        } else {
            raw as i64
        };
        return Some(secs);
    }
    value.as_str().and_then(parse_strict_rfc3339_unix_seconds)
}

#[cfg(any(target_os = "linux", test))]
fn parse_strict_rfc3339_unix_seconds(raw: &str) -> Option<i64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let digits = |slice: &[u8]| !slice.is_empty() && slice.iter().all(u8::is_ascii_digit);
    if !digits(&bytes[0..4])
        || bytes[4] != b'-'
        || !digits(&bytes[5..7])
        || bytes[7] != b'-'
        || !digits(&bytes[8..10])
        || !matches!(bytes[10], b'T' | b't')
        || !digits(&bytes[11..13])
        || bytes[13] != b':'
        || !digits(&bytes[14..16])
        || bytes[16] != b':'
        || !digits(&bytes[17..19])
    {
        return None;
    }
    let rest = &raw[19..];
    let tz = if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        &after_dot[frac_len..]
    } else {
        rest
    };
    let tz_valid = matches!(tz, "Z" | "z")
        || (tz.len() == 6
            && matches!(tz.as_bytes()[0], b'+' | b'-')
            && digits(&tz.as_bytes()[1..3])
            && tz.as_bytes()[3] == b':'
            && digits(&tz.as_bytes()[4..6]));
    if !tz_valid {
        return None;
    }
    let normalized = raw.to_ascii_uppercase();
    crate::live_claim::parse_timestamp_seconds(&normalized).ok()
}

#[cfg(any(target_os = "linux", test))]
fn is_usable_antigravity_oauth_creds_file_at(path: &Path, now_unix_seconds: i64) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 || meta.len() > 1_048_576 {
        return false;
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.get("signed_in").and_then(serde_json::Value::as_bool) == Some(false) {
        return false;
    }
    let has_refresh_token = object
        .get("refresh_token")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|token| !token.trim().is_empty());
    if has_refresh_token {
        return true;
    }
    let has_access_token = object
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|token| !token.trim().is_empty());
    if !has_access_token {
        return false;
    }
    let mut saw_expiry = false;
    for expiry_key in ["expiry_date", "expires_at"] {
        if let Some(expiry_val) = object.get(expiry_key).filter(|val| !val.is_null()) {
            let Some(expiry_secs) = oauth_expiry_unix_seconds(expiry_val) else {
                return false;
            };
            if expiry_secs <= now_unix_seconds {
                return false;
            }
            saw_expiry = true;
        }
    }
    saw_expiry
}

#[cfg(any(target_os = "linux", test))]
fn is_usable_antigravity_unified_token_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > 65_536 {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return false;
        }
    }
    true
}

#[cfg(any(target_os = "linux", test))]
fn antigravity_local_auth_present_at(home: &Path, now_unix_seconds: i64) -> bool {
    let gemini_dir = home.join(".gemini");
    is_usable_antigravity_unified_token_file(
        &gemini_dir
            .join("antigravity-cli")
            .join("antigravity-oauth-token-unified"),
    ) || is_usable_antigravity_oauth_creds_file_at(
        &gemini_dir.join("oauth_creds.json"),
        now_unix_seconds,
    ) || is_usable_antigravity_oauth_creds_file_at(
        &gemini_dir.join("antigravity-cli").join("oauth_creds.json"),
        now_unix_seconds,
    )
}

#[cfg(any(target_os = "linux", test))]
fn antigravity_local_auth_present(home: &Path) -> bool {
    let now_unix_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_secs()).ok())
        .unwrap_or(i64::MAX);
    antigravity_local_auth_present_at(home, now_unix_seconds)
}

#[cfg(target_os = "linux")]
pub(crate) fn has_ambient_local_auth_for_runtime(runtime: supervise::SupervisorRuntime) -> bool {
    use supervise::SupervisorRuntime;
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match runtime {
        SupervisorRuntime::Antigravity => {
            crate::external_agent::antigravity::has_usable_credential()
                || home.as_deref().is_some_and(antigravity_local_auth_present)
        }
        SupervisorRuntime::Vibe => crate::external_agent::vibe::has_usable_credential(),
        SupervisorRuntime::DeepSeek => {
            std::env::var_os("DEEPSEEK_API_KEY").is_some_and(|v| is_valid_deepseek_api_key(&v))
        }
        SupervisorRuntime::GithubCopilot => {
            crate::external_agent::github_copilot::has_usable_credential()
        }
        SupervisorRuntime::OpenCode => crate::external_agent::opencode::has_usable_credential(),
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn has_local_auth_for_runtime(run_id: &str, runtime: supervise::SupervisorRuntime) -> bool {
    use supervise::SupervisorRuntime;
    match runtime {
        SupervisorRuntime::Antigravity => {
            has_selected_cam_account(run_id, "antigravity-cli")
                || has_ambient_local_auth_for_runtime(runtime)
        }
        SupervisorRuntime::Vibe => {
            has_selected_cam_account(run_id, "vibe-cli")
                || has_ambient_local_auth_for_runtime(runtime)
        }
        SupervisorRuntime::ClaudeCode => has_selected_cam_account(run_id, "claude-code"),
        SupervisorRuntime::DeepSeek => {
            has_selected_cam_account(run_id, "deepseek-cli")
                || has_ambient_local_auth_for_runtime(runtime)
        }
        SupervisorRuntime::GithubCopilot => {
            has_selected_cam_account(run_id, "github-copilot")
                || has_ambient_local_auth_for_runtime(runtime)
        }
        SupervisorRuntime::FireworksNexus => has_selected_cam_account(run_id, "fireworks-nexus"),
        SupervisorRuntime::OpenCode => {
            has_selected_cam_account(run_id, "opencode-cli")
                || has_ambient_local_auth_for_runtime(runtime)
        }
        // Secondary Codex cannot launch under an adapter primary because
        // `runtime_model_catalog_for_launch` requires an independently acquired
        // `RuntimeModelCatalog::Codex`; do not advertise Codex as a secondary
        // runtime until secondary Codex catalog acquisition exists.
        SupervisorRuntime::Codex => false,
        SupervisorRuntime::Grok => has_selected_cam_account(run_id, "grok-cli"),
        SupervisorRuntime::Cursor => has_selected_cam_account(run_id, "cursor"),
        SupervisorRuntime::GeminiCli => has_selected_cam_account(run_id, "gemini-cli"),
        SupervisorRuntime::Fake => false,
    }
}

#[cfg(target_os = "linux")]
fn resolve_primary_runtime_executable(
    repo: &Path,
    runtime: supervise::SupervisorRuntime,
    supplied_runtime_bin: Option<&Path>,
    default_codex_bin: &Path,
) -> Result<PathBuf> {
    use supervise::SupervisorRuntime;
    if let Some(supplied) = supplied_runtime_bin {
        return match runtime {
            SupervisorRuntime::DeepSeek => {
                let path = crate::runtime_adapter::deepseek::resolve_configured_executable(Some(
                    supplied.as_os_str(),
                ))?;
                qualified_external_executable(&path).ok_or_else(|| {
                    anyhow::anyhow!(
                        "configured '{}' executable is not a qualified external program",
                        runtime.as_str()
                    )
                })
            }
            SupervisorRuntime::Grok => {
                let path = crate::runtime_adapter::grok::resolve_configured_grok_executable(Some(
                    supplied.as_os_str(),
                ))?;
                crate::external_agent::qualify_runtime_executable_for_selection(
                    runtime, &path, repo,
                )
            }
            SupervisorRuntime::ClaudeCode => {
                let path = crate::runtime_adapter::claude::resolve_configured_claude_executable(
                    Some(supplied.as_os_str()),
                )?;
                crate::external_agent::qualify_runtime_executable_for_selection(
                    runtime, &path, repo,
                )
            }
            SupervisorRuntime::Cursor
            | SupervisorRuntime::GeminiCli
            | SupervisorRuntime::Antigravity
            | SupervisorRuntime::Vibe
            | SupervisorRuntime::GithubCopilot
            | SupervisorRuntime::OpenCode
            | SupervisorRuntime::FireworksNexus => {
                if supplied.is_absolute() {
                    crate::external_agent::qualify_runtime_executable_for_selection(
                        runtime, supplied, repo,
                    )
                } else {
                    let path = resolve_executable_in_standard_paths(supplied).ok_or_else(|| {
                        anyhow::anyhow!(
                            "no qualified '{}' executable found in standard search paths",
                            runtime.as_str()
                        )
                    })?;
                    crate::external_agent::qualify_runtime_executable_for_selection(
                        runtime, &path, repo,
                    )
                }
            }
            SupervisorRuntime::Codex => {
                crate::external_agent::qualify_runtime_executable_for_selection(
                    SupervisorRuntime::Codex,
                    supplied,
                    repo,
                )
            }
            SupervisorRuntime::Fake => bail!("fake runtime has no external executable"),
        };
    }
    match runtime {
        SupervisorRuntime::Codex => {
            qualify_ambient_cam_runtime_executable(repo, runtime, Some(default_codex_bin))
        }
        SupervisorRuntime::Grok
        | SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::Cursor
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Antigravity
        | SupervisorRuntime::Vibe
        | SupervisorRuntime::DeepSeek
        | SupervisorRuntime::GithubCopilot
        | SupervisorRuntime::OpenCode
        | SupervisorRuntime::FireworksNexus => {
            qualify_ambient_cam_runtime_executable(repo, runtime, None)
        }
        _ => resolve_secondary_runtime_executable(repo, runtime).ok_or_else(|| {
            anyhow::anyhow!(
                "no qualified '{}' executable found in configured or standard search paths",
                runtime.as_str()
            )
        }),
    }
}

/// Search `search_dirs` in priority order and apply runtime-specific `qualify`
/// to every generically valid executable candidate until one qualifies.
/// Candidates that pass generic execute-bit/ownership checks but fail
/// runtime-specific qualification (for example, an execute-only `0111` binary
/// that cannot be opened for hashing) do not mask later qualified installations
/// in `$HOME/.local/bin` or system directories.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn qualify_in_search_dirs<Q>(
    binary_name: &str,
    search_dirs: &[PathBuf],
    qualify: &Q,
) -> Result<Option<PathBuf>>
where
    Q: Fn(&Path) -> Result<PathBuf>,
{
    let program = Path::new(binary_name);
    if program.is_absolute() || program.components().count() != 1 {
        return Ok(None);
    }
    let mut first_error = None;
    for dir in search_dirs {
        let candidate = dir.join(program);
        let Some(canonical) = qualified_external_executable(&candidate) else {
            if first_error.is_none() && std::fs::symlink_metadata(&candidate).is_ok() {
                first_error = Some(match qualify(&candidate) {
                    Err(error) => error,
                    Ok(_) => anyhow::anyhow!(
                        "executable candidate '{}' failed external program qualification",
                        candidate.display()
                    ),
                });
            }
            continue;
        };
        match qualify(&canonical) {
            Ok(qualified) => return Ok(Some(qualified)),
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(None),
    }
}

/// Extract an explicit operator binary override (`MARS_<RUNTIME>_BIN`) from
/// environment lookup without confusing `RuntimeAdapterConfig::defaults_for`'s
/// bare default binary name (`cursor-agent`, `gemini`) for an explicit override.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn explicit_adapter_bin_override_from_lookup<F>(
    runtime: supervise::SupervisorRuntime,
    lookup: F,
) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    let prefix = crate::runtime_adapter::AdapterId::from_runtime(runtime).env_prefix()?;
    lookup(&format!("{prefix}_BIN"))
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Resolve and qualify Claude Code when no frozen executable or explicit
/// `--additional-runtime-bin` binding exists. When `MARS_CLAUDE_BIN` is set,
/// fail closed without searching ambient standard directories. When unset, try
/// the PATH resolver first; if its returned candidate fails qualification (for
/// example, a non-executable `0644` or execute-only `0111` file earlier in
/// `PATH`) or is missing, fall back to qualified candidates across all standard
/// user/system directories while preserving the original error when none qualify.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolve_claude_program_with_fallback<Q>(
    path_candidate: Result<PathBuf>,
    override_bin: Option<&std::ffi::OsStr>,
    search_dirs: &[PathBuf],
    qualify: Q,
) -> Result<PathBuf>
where
    Q: Fn(&Path) -> Result<PathBuf>,
{
    let has_override = override_bin.is_some_and(|value| !value.is_empty());
    let first_error = match path_candidate {
        Ok(candidate) => match qualify(&candidate) {
            Ok(qualified) => return Ok(qualified),
            Err(error) => error,
        },
        Err(error) => error,
    };
    if !has_override {
        if let Ok(Some(qualified)) = qualify_in_search_dirs(
            supervise::SupervisorRuntime::ClaudeCode.default_binary(),
            search_dirs,
            &qualify,
        ) {
            return Ok(qualified);
        }
    }
    Err(first_error)
}

/// Resolve and qualify Cursor / Gemini CLI / Antigravity / Vibe adapter
/// executables identically across intake and automatic secondary binding.
/// Explicit env overrides are passed un-canonicalized straight to adapter
/// qualification so each adapter's own explicit-path rules apply unchanged (for
/// example, `MARS_CURSOR_BIN`, `MARS_ANTIGRAVITY_BIN`, and `MARS_VIBE_BIN` fail
/// closed on explicit symlinks via `resolve_external_program`, while
/// `MARS_GEMINI_BIN` delegates to Gemini's exact canonical Nix pin check
/// without ambient directory fallback); only when no override is configured are
/// ambient standard directories searched. When no candidate exists in any
/// search directory, return `io::ErrorKind::NotFound` so normal intake reports
/// `missing_executable` rather than `unsafe_selection`.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolve_explicit_or_ambient_adapter_program<Q>(
    explicit_override: Option<&Path>,
    default_binary: &str,
    search_dirs: &[PathBuf],
    qualify: Q,
) -> Result<PathBuf>
where
    Q: Fn(&Path) -> Result<PathBuf>,
{
    if let Some(explicit) = explicit_override {
        return qualify(explicit);
    }
    match qualify_in_search_dirs(default_binary, search_dirs, &qualify)? {
        Some(qualified) => Ok(qualified),
        None => Err(anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "no executable '{}' found in PATH or standard runtime directories",
                default_binary
            ),
        ))),
    }
}

/// Single shared CAM runtime discovery and qualification path used by both
/// normal intake (`scheduler::qualify_normal_intake_runtime_with_explicit`)
/// and automatic executable binding (`resolve_secondary_runtime_executable`).
#[cfg(target_os = "linux")]
pub(crate) fn qualify_ambient_cam_runtime_executable(
    repo: &Path,
    runtime: supervise::SupervisorRuntime,
    codex_bin: Option<&Path>,
) -> Result<PathBuf> {
    use supervise::SupervisorRuntime;
    let path_env = std::env::var_os("PATH");
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let search_dirs = standard_runtime_search_dirs(path_env.as_deref(), home.as_deref());
    let qualify = |program: &Path| {
        crate::external_agent::qualify_runtime_executable_for_selection(runtime, program, repo)
    };
    match runtime {
        SupervisorRuntime::Codex => {
            let program = codex_bin.unwrap_or_else(|| Path::new(runtime.default_binary()));
            qualify(program)
        }
        SupervisorRuntime::Grok => {
            let program = crate::runtime_adapter::grok::resolve_configured_grok_executable(
                std::env::var_os("MARS_GROK_BIN").as_deref(),
            )?;
            qualify(&program)
        }
        SupervisorRuntime::ClaudeCode => {
            let override_bin = std::env::var_os("MARS_CLAUDE_BIN").filter(|v| !v.is_empty());
            let path_candidate =
                crate::runtime_adapter::claude::resolve_configured_claude_executable(
                    override_bin.as_deref(),
                );
            resolve_claude_program_with_fallback(
                path_candidate,
                override_bin.as_deref(),
                &search_dirs,
                qualify,
            )
        }
        SupervisorRuntime::Cursor
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Antigravity
        | SupervisorRuntime::Vibe
        | SupervisorRuntime::GithubCopilot
        | SupervisorRuntime::OpenCode
        | SupervisorRuntime::FireworksNexus => {
            // Validate adapter environment overrides without letting
            // `RuntimeAdapterConfig::defaults_for`'s bare default binary name
            // (`cursor-agent` / `gemini` / `agy` / `vibe` / `copilot` / `opencode`)
            // impersonate an explicit override.
            let _ = crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(runtime)?;
            let explicit_override =
                explicit_adapter_bin_override_from_lookup(runtime, |name| std::env::var_os(name));
            resolve_explicit_or_ambient_adapter_program(
                explicit_override.as_deref(),
                runtime.default_binary(),
                &search_dirs,
                qualify,
            )
        }
        SupervisorRuntime::DeepSeek => {
            let _ = crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(runtime)?;
            let explicit_override =
                explicit_adapter_bin_override_from_lookup(runtime, |name| std::env::var_os(name));
            if let Some(explicit) = explicit_override {
                let path = crate::runtime_adapter::deepseek::resolve_configured_executable(Some(
                    explicit.as_os_str(),
                ))?;
                return qualify(&path);
            }
            if crate::macos_vm_cam::active_relay_for(
                crate::account_authority::DEEPSEEK_CLI_PROVIDER_ID,
            )
            .is_some()
                || crate::account_authority::configured_cam_authority_socket().is_some()
            {
                resolve_explicit_or_ambient_adapter_program(
                    None,
                    runtime.default_binary(),
                    &search_dirs,
                    qualify,
                )
            } else {
                let path = crate::runtime_adapter::deepseek::resolve_configured_executable(None)?;
                qualify(&path)
            }
        }
        _ => bail!(
            "ambient CAM qualification requested for non-CAM runtime '{}'",
            runtime.as_str()
        ),
    }
}

#[cfg(target_os = "linux")]
fn resolve_secondary_runtime_executable(
    repo: &Path,
    runtime: supervise::SupervisorRuntime,
) -> Option<PathBuf> {
    use supervise::SupervisorRuntime;
    match runtime {
        SupervisorRuntime::Codex
        | SupervisorRuntime::Grok
        | SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::Cursor
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Antigravity
        | SupervisorRuntime::Vibe
        | SupervisorRuntime::GithubCopilot
        | SupervisorRuntime::OpenCode
        | SupervisorRuntime::FireworksNexus => {
            qualify_ambient_cam_runtime_executable(repo, runtime, None).ok()
        }
        SupervisorRuntime::DeepSeek => {
            if let Some(override_bin) = std::env::var_os("MARS_DSH_BIN").filter(|v| !v.is_empty()) {
                crate::runtime_adapter::deepseek::resolve_configured_executable(Some(&override_bin))
                    .ok()
                    .and_then(|path| qualified_external_executable(&path))
            } else if crate::macos_vm_cam::active_relay_for(
                crate::account_authority::DEEPSEEK_CLI_PROVIDER_ID,
            )
            .is_some()
                || crate::account_authority::configured_cam_authority_socket().is_some()
            {
                qualify_ambient_cam_runtime_executable(repo, runtime, None).ok()
            } else {
                None
            }
        }
        SupervisorRuntime::Fake => None,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn discover_installed_non_cam_secondary_runtimes(
    repo: &Path,
    run_id: &str,
) -> Vec<(supervise::SupervisorRuntime, PathBuf)> {
    let _ = run_id;
    if crate::macos_vm_cam::active_catalog_is_exclusive() {
        return Vec::new();
    }
    use supervise::SupervisorRuntime;
    const NON_CAM_CANDIDATES: &[SupervisorRuntime] = &[
        SupervisorRuntime::Antigravity,
        SupervisorRuntime::Vibe,
        SupervisorRuntime::DeepSeek,
    ];
    let mut discovered = Vec::new();
    for &runtime in NON_CAM_CANDIDATES {
        if !has_ambient_local_auth_for_runtime(runtime) {
            continue;
        }
        if let Some(resolved) = resolve_secondary_runtime_executable(repo, runtime) {
            discovered.push((runtime, resolved));
        }
    }
    discovered
}

#[cfg(target_os = "linux")]
fn discover_installed_secondary_runtimes(
    repo: &Path,
    run_id: &str,
    primary_runtime: supervise::SupervisorRuntime,
) -> Vec<(supervise::SupervisorRuntime, PathBuf)> {
    if crate::macos_vm_cam::active_catalog_is_exclusive() {
        return Vec::new();
    }
    use supervise::SupervisorRuntime;
    const CANDIDATES: &[SupervisorRuntime] = &[
        SupervisorRuntime::Antigravity,
        SupervisorRuntime::Vibe,
        SupervisorRuntime::ClaudeCode,
        SupervisorRuntime::DeepSeek,
        SupervisorRuntime::GithubCopilot,
        SupervisorRuntime::OpenCode,
        SupervisorRuntime::FireworksNexus,
        SupervisorRuntime::Codex,
        SupervisorRuntime::Grok,
    ];
    let mut discovered = Vec::new();
    for &runtime in CANDIDATES {
        if runtime == primary_runtime || !has_local_auth_for_runtime(run_id, runtime) {
            continue;
        }
        if let Some(resolved) = resolve_secondary_runtime_executable(repo, runtime) {
            discovered.push((runtime, resolved));
        }
    }
    discovered
}

#[cfg(test)]
mod gemini_consult_input_tests {
    use super::*;

    fn ask(flags: &[&str]) -> Result<AskConsultArgs> {
        let argv = [
            vec!["mars", "consult", "ask", "--question", "inspect"],
            flags.to_vec(),
        ]
        .concat();
        let parsed = Cli::try_parse_from(argv)?;
        let Command::Consult(ConsultCommand {
            command: ConsultSubcommand::Ask(args),
        }) = parsed.command
        else {
            bail!("expected consult ask");
        };
        Ok(args)
    }

    #[test]
    fn gemini_consult_cli_requires_explicit_model_and_budget_without_other_runtime_defaults(
    ) -> Result<()> {
        assert!(ask(&[])?.gemini_inputs()?.is_none());
        for flags in [
            vec!["--runtime", "gemini"],
            vec!["--runtime", "gemini", "--model", "gemini-2.5-pro"],
            vec!["--runtime", "gemini", "--token-budget", "10"],
            vec![
                "--runtime",
                "gemini",
                "--model",
                "gemini-2.5-pro",
                "--token-budget",
                "0",
            ],
            vec!["--runtime", "codex", "--token-budget", "10"],
            vec!["--runtime", "claude", "--model", "gemini-2.5-pro"],
        ] {
            assert!(ask(&flags)?.gemini_inputs().is_err(), "accepted {flags:?}");
        }
        let inputs = ask(&[
            "--runtime",
            "gemini",
            "--model",
            "gemini-2.5-pro",
            "--token-budget",
            "10",
        ])?
        .gemini_inputs()?
        .context("missing Gemini inputs")?;
        assert_eq!(inputs.model, "gemini-2.5-pro");
        assert_eq!(inputs.token_budget, 10);
        Ok(())
    }
}

fn consult_question(args: &AskConsultArgs) -> Result<String> {
    match (&args.question, &args.question_file) {
        (Some(_), Some(_)) => bail!("use only one of --question or --question-file"),
        (Some(question), None) => Ok(question.clone()),
        (None, Some(path)) => {
            BoundedRegularReader::read_tree_no_follow_utf8(path, MAX_CONSULT_QUESTION_FILE_BYTES)
                .with_context(|| format!("failed to read question file {}", path.display()))
        }
        (None, None) => bail!("one of --question or --question-file is required"),
    }
}

#[derive(Debug, Args)]
struct InboxCommand {
    #[command(subcommand)]
    command: InboxSubcommand,
}

impl InboxCommand {
    fn run(self) -> Result<()> {
        match self.command {
            InboxSubcommand::Scan(args) => {
                let report = inbox::scan_inbox(InboxScanOptions {
                    repo: args.repo,
                    github: args.github,
                    permission_mode: args.permission,
                    max_items: args.max_items,
                    action_policy_override: None,
                    review_policy_file: args.review_policy_file,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox scan refused");
                }
                Ok(())
            }
            InboxSubcommand::Run(args) => {
                let repo = args.repo.clone();
                let _prior_data_guard = bind_inbox_prior_data(&repo, args.prior_data.as_deref())?;
                let resolved = resolve_run_id_for_run(
                    &repo,
                    RunArtifactFamily::Inbox,
                    args.run_id.as_deref(),
                    args.json,
                )?;
                let report = inbox::run_inbox_with_rolling_budget(
                    InboxRunOptions {
                        repo: args.repo,
                        run_id: resolved.run_id,
                        github: args.github,
                        permission_mode: args.permission,
                        dry_run: args.dry_run,
                        max_items: args.max_items,
                        codex_bin: args.codex_bin,
                        machine_global: inbox_machine_global_input(
                            args.machine_global_config,
                            args.machine_global_runtime_root_id,
                        ),
                        review_policy_file: args.review_policy_file,
                    },
                    args.rolling_budget.quota(),
                )?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox run failed");
                }
                Ok(())
            }
            InboxSubcommand::Intake(args) => {
                let _prior_data_guard =
                    bind_inbox_prior_data(&args.repo, args.prior_data.as_deref())?;
                run_inbox_intake_controller(
                    args,
                    crate::pr_intake::produce_repository_pr_intake,
                    print_query_report,
                )
            }
            InboxSubcommand::Status(args) => {
                let report = inbox::inbox_status(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)
            }
            InboxSubcommand::ResumeRepair(args) => {
                let report = inbox::resume_inbox_repair(inbox::InboxResumeRepairOptions {
                    repo: args.repo,
                    run_id: RunId::new(&args.run_id)?,
                    item_index: args.item_index,
                    grant_file: args.grant_file,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox resume-repair refused");
                }
                Ok(())
            }
            InboxSubcommand::Collect(args) => {
                let report = inbox::collect_inbox_run(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)?;
                if report
                    .get("success")
                    .and_then(Value::as_bool)
                    .is_some_and(|success| !success)
                {
                    bail!("inbox run failed");
                }
                Ok(())
            }
            InboxSubcommand::Watch(args) => {
                let _prior_data_guard =
                    bind_inbox_prior_data(&args.repo, args.prior_data.as_deref())?;
                let report = inbox::watch_inbox(InboxWatchOptions {
                    repo: args.repo,
                    poll_seconds: args.poll_seconds,
                    once: args.once,
                    github: args.github,
                    permission_mode: args.permission,
                    dry_run: args.dry_run,
                    max_items: args.max_items,
                    codex_bin: args.codex_bin,
                    machine_global: inbox_machine_global_input(
                        args.machine_global_config,
                        args.machine_global_runtime_root_id,
                    ),
                    review_policy_file: args.review_policy_file,
                })?;
                print_query_report(&report, args.json)?;
                if report.runs.iter().any(|run| !run.success) {
                    bail!("inbox watch observed a failed run");
                }
                Ok(())
            }
            InboxSubcommand::Workspace(command) => command.run(),
            InboxSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Inbox),
        }
    }
}

/// Bind operator priors for the lifetime of an inbox command so independent
/// auditor selection sees the same dataset as `supervise --prior-data`.
fn bind_inbox_prior_data(
    repo: &Path,
    prior_data: Option<&Path>,
) -> Result<Option<supervise::OperatorPriorDataGuard>> {
    prior_data
        .map(|path| supervise::bind_operator_prior_data(repo, path))
        .transpose()
}

fn inbox_intake_options(args: &IntakeInboxArgs) -> Result<InboxRunOptions> {
    Ok(InboxRunOptions {
        repo: args.repo.clone(),
        run_id: RunId::new(PR_INTAKE_PLACEHOLDER_RUN_ID)
            .context("invalid internal PR intake placeholder run id")?,
        github: true,
        permission_mode: Some(InboxPermissionMode::GithubFull),
        dry_run: false,
        max_items: None,
        codex_bin: args.codex_bin.clone(),
        machine_global: None,
        review_policy_file: None,
    })
}

fn run_inbox_intake_controller(
    args: IntakeInboxArgs,
    produce: impl FnOnce(InboxRunOptions, u64) -> crate::pr_intake::PrIntakeProducerReport,
    mut deliver_report: impl FnMut(&crate::pr_intake::PrIntakeProducerReport, bool) -> Result<()>,
) -> Result<()> {
    let options = inbox_intake_options(&args)?;
    let report = produce(options, args.pr);
    deliver_report(&report, args.json)?;
    if !report.success {
        bail!("authenticated PR intake failed");
    }
    Ok(())
}

fn inbox_machine_global_input(
    config: Option<PathBuf>,
    runtime_root_id: Option<String>,
) -> Option<InboxMachineGlobalInput> {
    match (config, runtime_root_id) {
        (Some(config), Some(runtime_root_id)) => Some(InboxMachineGlobalInput {
            config,
            runtime_root_id,
        }),
        _ => None,
    }
}

#[derive(Debug, Subcommand)]
enum InboxSubcommand {
    /// Scan safe issue and pull request candidates without launching work.
    Scan(ScanInboxArgs),
    /// Scan and process selected inbox items under a stable run id.
    Run(RunInboxArgs),
    /// Authenticate and process one exact provider-observed GitHub pull request.
    Intake(IntakeInboxArgs),
    /// Report durable inbox run artifact state.
    Status(StatusInboxArgs),
    /// Resume a two-phase inbox PR repair after operator grant (phase two).
    ResumeRepair(ResumeRepairInboxArgs),
    /// Collect the durable inbox final report.
    Collect(CollectInboxArgs),
    /// Poll for inbox items and react according to policy.
    Watch(WatchInboxArgs),
    /// Scan or run inbox supervision across multiple repositories.
    Workspace(WorkspaceInboxCommand),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct ResumeRepairInboxArgs {
    /// Repository that produced the authenticated inbox repair run.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Authenticated inbox run id from phase one.
    #[arg(long)]
    run_id: String,
    /// One-based inbox item index from the run report.
    #[arg(long)]
    item_index: usize,
    /// Absolute operator-owned grant JSON outside the repository.
    #[arg(long = "grant-file", alias = "grant")]
    grant_file: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WorkspaceInboxCommand {
    #[command(subcommand)]
    command: WorkspaceInboxSubcommand,
}

impl WorkspaceInboxCommand {
    fn run(self) -> Result<()> {
        match self.command {
            WorkspaceInboxSubcommand::Scan(args) => {
                let report = inbox::scan_workspace_inbox(InboxWorkspaceScanOptions {
                    config: args.config,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox workspace scan failed");
                }
                Ok(())
            }
            WorkspaceInboxSubcommand::Run(args) => {
                let report = inbox::run_workspace_inbox(InboxWorkspaceRunOptions {
                    config: args.config,
                    run_id: RunId::new(&args.run_id)?,
                    dry_run: args.dry_run,
                    codex_bin: args.codex_bin,
                    machine_global: inbox_machine_global_input(
                        args.machine_global_config,
                        args.machine_global_runtime_root_id,
                    ),
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox workspace run failed");
                }
                Ok(())
            }
            WorkspaceInboxSubcommand::Watch(args) => {
                let report = inbox::watch_workspace_inbox(InboxWorkspaceWatchOptions {
                    config: args.config,
                    poll_seconds: args.poll_seconds,
                    once: args.once,
                    dry_run: args.dry_run,
                    codex_bin: args.codex_bin,
                    machine_global: inbox_machine_global_input(
                        args.machine_global_config,
                        args.machine_global_runtime_root_id,
                    ),
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("inbox workspace watch failed");
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum WorkspaceInboxSubcommand {
    /// Scan configured repositories without launching work.
    Scan(ScanWorkspaceInboxArgs),
    /// Run configured repositories under a workspace run id.
    Run(RunWorkspaceInboxArgs),
    /// Poll configured repositories and run workspace inbox supervision.
    Watch(WatchWorkspaceInboxArgs),
}

#[derive(Debug, Args)]
struct ScopeCommand {
    #[command(subcommand)]
    command: ScopeSubcommand,
}

impl ScopeCommand {
    fn run(self) -> Result<()> {
        match self.command {
            ScopeSubcommand::Serve {
                args,
                include_task_previews,
            } => scope::serve(ScopeServeOptions {
                repositories: args.repositories,
                workspace: args.workspace,
                bind: args.bind,
                include_task_previews,
            }),
            ScopeSubcommand::Runs { repo, json } => Self::print_report(&scope::runs(&repo)?, json),
            ScopeSubcommand::Topology {
                repo,
                family,
                run,
                projection,
                max_nodes,
                json,
            } => {
                let snapshot =
                    scope::run_topology(&repo, family.as_deref(), &run, projection, max_nodes)?;
                Self::print_report(&snapshot, json)
            }
            ScopeSubcommand::Event(args) => {
                let payload = parse_external_event_payload(&args.payload)?;
                let event = append_external_orchestration_event(
                    args.repo,
                    RunId::new(&args.run)?,
                    &args.node,
                    args.parent.as_deref(),
                    args.role.into(),
                    args.kind.into(),
                    payload,
                )?;
                print_query_report(&event, args.json)
            }
        }
    }

    fn print_report(report: &(impl Serialize + std::fmt::Debug), json: bool) -> Result<()> {
        if json {
            println!("{}", serde_json::to_string(report)?);
            Ok(())
        } else {
            print_query_report(report, false)
        }
    }
}

#[derive(Debug, Subcommand)]
enum ScopeSubcommand {
    /// Serve the localhost-only Scope observability backend.
    Serve {
        #[command(flatten)]
        args: ScopeServeArgs,
        /// Include bounded task previews in topology responses on this server.
        #[arg(long)]
        include_task_previews: bool,
    },
    /// List observed runs in a repository.
    Runs {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Project a run's current organization and evidence.
    Topology {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        family: Option<String>,
        #[arg(long)]
        run: String,
        #[arg(long, value_enum, default_value = "local")]
        projection: scope::Projection,
        #[arg(long)]
        max_nodes: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// Append one disclosure-safe event for an external root or directly spawned child.
    Event(EmitScopeEventArgs),
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExternalEventRoleArg {
    Root,
    Orchestrator,
    Worker,
    Auditor,
}

impl From<ExternalEventRoleArg> for OrchestrationRole {
    fn from(value: ExternalEventRoleArg) -> Self {
        match value {
            ExternalEventRoleArg::Root => Self::Root,
            ExternalEventRoleArg::Orchestrator => Self::Orchestrator,
            ExternalEventRoleArg::Worker => Self::Worker,
            ExternalEventRoleArg::Auditor => Self::Auditor,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExternalEventKindArg {
    Spawn,
    Status,
    Journal,
}

impl From<ExternalEventKindArg> for OrchestrationEventKind {
    fn from(value: ExternalEventKindArg) -> Self {
        match value {
            ExternalEventKindArg::Spawn => Self::Spawn,
            ExternalEventKindArg::Status => Self::Status,
            ExternalEventKindArg::Journal => Self::Journal,
        }
    }
}

#[derive(Debug, Args)]
struct EmitScopeEventArgs {
    /// Repository whose external root-event stream receives this event.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// External driver run id under `.mars/o2-autopilot/runs`.
    #[arg(long)]
    run: String,
    /// Canonical id for the external root or directly spawned child.
    #[arg(long, value_parser = parse_orchestration_node_id)]
    node: String,
    /// Canonical parent node id. Omit it for the topmost external root.
    #[arg(long, value_parser = parse_orchestration_node_id)]
    parent: Option<String>,
    /// External role. The supervisor role is intentionally unavailable here.
    #[arg(long, value_enum)]
    role: ExternalEventRoleArg,
    /// External event kind. Gate and decision kinds are intentionally unavailable here.
    #[arg(long, value_enum)]
    kind: ExternalEventKindArg,
    /// Disclosure-safe JSON: runtime is required; optional status is a short token.
    #[arg(long)]
    payload: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn parse_orchestration_node_id(value: &str) -> Result<String, String> {
    normalize_orchestration_node_id(value).map_err(|error| format!("{error:#}"))
}

fn parse_boxed_orchestration_node_id(value: &str) -> Result<Box<str>, String> {
    parse_orchestration_node_id(value).map(String::into_boxed_str)
}

fn parse_external_event_payload(value: &str) -> Result<ExternalOrchestrationPayload> {
    if value.len() > MAX_EXTERNAL_EVENT_PAYLOAD_CLI_BYTES {
        bail!(
            "external orchestration payload exceeds its {MAX_EXTERNAL_EVENT_PAYLOAD_CLI_BYTES}-byte CLI limit"
        );
    }
    let payload = serde_json::from_str::<ExternalOrchestrationPayload>(value)
        .context("external orchestration payload must match the disclosure-safe schema")?;
    payload.validate()?;
    Ok(payload)
}

#[derive(Debug, Args)]
struct ScopeServeArgs {
    /// Repository path to watch. Repeat to watch multiple repositories.
    #[arg(long = "repo")]
    repositories: Vec<PathBuf>,
    /// Inbox-shaped workspace JSON listing repositories to watch.
    #[arg(long)]
    workspace: Option<PathBuf>,
    /// Loopback address and port for the HTTP server.
    #[arg(long, default_value = "127.0.0.1:7878")]
    bind: String,
}

#[derive(Debug, Args)]
struct ScanWorkspaceInboxArgs {
    /// Workspace inbox JSON config path.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunWorkspaceInboxArgs {
    /// Workspace inbox JSON config path.
    #[arg(long)]
    config: PathBuf,
    /// Stable workspace run id for `.mars/inbox-workspace/runs/<run-id>` artifacts.
    #[arg(long)]
    run_id: String,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Codex-compatible executable to pass through to per-repository inbox runs.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WatchWorkspaceInboxArgs {
    /// Workspace inbox JSON config path.
    #[arg(long)]
    config: PathBuf,
    /// Seconds between poll iterations.
    #[arg(long, default_value_t = 60)]
    poll_seconds: u64,
    /// Run one poll iteration and return.
    #[arg(long)]
    once: bool,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Codex-compatible executable to pass through to per-repository inbox runs.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ScanInboxArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Maximum number of safe items selected for work.
    #[arg(long)]
    max_items: Option<usize>,
    /// Enable real GitHub API reads through the local gh CLI.
    #[arg(long)]
    github: bool,
    /// Select inbox capabilities: fake, github_read, github_local, github_git, github_pr, or
    /// github_full.
    #[arg(long, value_parser = parse_inbox_permission_mode)]
    permission: Option<InboxPermissionMode>,
    /// Absolute operator-owned GitHub review policy file outside the source repository.
    #[arg(long)]
    review_policy_file: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunInboxArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable run id for durable `.mars/inbox/runs/<run-id>` artifacts. Omit to generate one.
    #[arg(long)]
    run_id: Option<String>,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Maximum number of safe items selected for work.
    #[arg(long)]
    max_items: Option<usize>,
    /// Enable real GitHub API reads/comments and GitHub publication through gh.
    #[arg(long)]
    github: bool,
    /// Select inbox capabilities: fake, github_read, github_local, github_git, github_pr, or
    /// github_full.
    #[arg(long, value_parser = parse_inbox_permission_mode)]
    permission: Option<InboxPermissionMode>,
    /// Absolute operator-owned GitHub review policy file outside the source repository.
    #[arg(long)]
    review_policy_file: Option<PathBuf>,
    /// Repository-relative strict versioned operator prior/capability snapshot used to select
    /// the independent auditor.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Codex-compatible executable to invoke. Omit for deterministic local fake mode.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    #[command(flatten)]
    rolling_budget: InboxRollingBudgetArgs,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct IntakeInboxArgs {
    /// Exact GitHub pull request number to observe and authenticate.
    #[arg(long, value_parser = parse_positive_u64, allow_hyphen_values = true)]
    pr: u64,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Codex-compatible executable used for catalog loading and the independent audit.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Repository-relative strict versioned operator prior/capability snapshot used to select
    /// the independent auditor.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, Default, Args)]
struct InboxRollingBudgetArgs {
    /// Hard ceiling for provider tokens consumed across inbox autopilot runs
    /// in the workspace rolling window (default 24h).
    #[arg(long = "max-rolling-tokens", value_parser = parse_positive_usize)]
    max_rolling_tokens: Option<usize>,
    /// Hard ceiling for provider cost consumed across inbox autopilot runs
    /// in the workspace rolling window, in USD.
    #[arg(
        long = "max-rolling-cost-usd",
        value_parser = parse_positive_finite_f64
    )]
    max_rolling_cost_usd: Option<f64>,
    /// Rolling window used with `--max-rolling-tokens` / `--max-rolling-cost-usd`.
    /// Defaults to 86400 seconds (24 hours) when a rolling ceiling is set.
    #[arg(
        long = "rolling-window-seconds",
        value_parser = parse_positive_seconds
    )]
    rolling_window_seconds: Option<u64>,
}

impl InboxRollingBudgetArgs {
    fn quota(self) -> Option<inbox::InboxRollingBudgetQuota> {
        if self.max_rolling_tokens.is_none() && self.max_rolling_cost_usd.is_none() {
            return None;
        }
        Some(inbox::InboxRollingBudgetQuota {
            max_tokens: self.max_rolling_tokens,
            max_cost_usd: self.max_rolling_cost_usd,
            window_seconds: self
                .rolling_window_seconds
                .unwrap_or(inbox::DEFAULT_ROLLING_WINDOW_SECONDS),
        })
    }
}

#[derive(Debug, Args)]
struct StatusInboxArgs {
    /// Run id to inspect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CollectInboxArgs {
    /// Run id to collect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WatchInboxArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Seconds between poll iterations.
    #[arg(long, default_value_t = 60)]
    poll_seconds: u64,
    /// Run one poll iteration and return.
    #[arg(long)]
    once: bool,
    /// Plan item work and reports without launching autopilot.
    #[arg(long)]
    dry_run: bool,
    /// Maximum number of safe items selected for work.
    #[arg(long)]
    max_items: Option<usize>,
    /// Enable real GitHub API reads/comments and GitHub publication through gh.
    #[arg(long)]
    github: bool,
    /// Select inbox capabilities: fake, github_read, github_local, github_git, github_pr, or
    /// github_full.
    #[arg(long, value_parser = parse_inbox_permission_mode)]
    permission: Option<InboxPermissionMode>,
    /// Absolute operator-owned GitHub review policy file outside the source repository.
    #[arg(long)]
    review_policy_file: Option<PathBuf>,
    /// Repository-relative strict versioned operator prior/capability snapshot used to select
    /// the independent auditor.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Codex-compatible executable to invoke. Omit for deterministic local fake mode.
    #[arg(long)]
    codex_bin: Option<PathBuf>,
    /// Exact reviewed config used to gate private runtime output-staging cleanup for item autopilot
    /// dispatch.
    #[arg(long, requires = "machine_global_runtime_root_id")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed root id whose canonical root must contain `/run/user/<uid>`.
    #[arg(long, requires = "machine_global_config")]
    machine_global_runtime_root_id: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AutopilotCommand {
    #[command(subcommand)]
    command: AutopilotSubcommand,
}

impl AutopilotCommand {
    fn run(self) -> Result<()> {
        match self.command {
            AutopilotSubcommand::Plan(_) | AutopilotSubcommand::Run(_) => {
                bail!(RETIRED_AUTOPILOT_EXECUTION_MESSAGE)
            }
            AutopilotSubcommand::Status(args) => {
                let report = autopilot::autopilot_status(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)
            }
            AutopilotSubcommand::Collect(args) => {
                let report =
                    autopilot::collect_autopilot_run(args.repo, RunId::new(&args.run_id)?)?;
                print_query_report(&report, args.json)?;
                if report
                    .get("success")
                    .and_then(Value::as_bool)
                    .is_some_and(|success| !success)
                {
                    bail!("autopilot run failed");
                }
                Ok(())
            }
            AutopilotSubcommand::Artifacts(command) => command.run(RunArtifactFamily::Autopilot),
        }
    }
}

#[derive(Debug, Subcommand)]
enum AutopilotSubcommand {
    /// Retired. Use `mars <instruction>`.
    #[command(hide = true)]
    Plan(RetiredAutopilotArgs),
    /// Retired. Use `mars <instruction>`.
    #[command(hide = true)]
    Run(RetiredAutopilotArgs),
    /// Report durable autopilot run artifact state.
    Status(StatusAutopilotArgs),
    /// Collect the durable autopilot final report.
    Collect(CollectAutopilotArgs),
    /// List, inspect, or prune durable run artifacts.
    Artifacts(ArtifactsCommand),
}

#[derive(Debug, Args)]
struct RetiredAutopilotArgs {
    /// Ignored legacy arguments. The command always returns the retirement message.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    _legacy_args: Vec<OsString>,
}

#[derive(Debug, Args)]
struct StatusAutopilotArgs {
    /// Run id to inspect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CollectAutopilotArgs {
    /// Run id to collect.
    run_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ArtifactsCommand {
    #[command(subcommand)]
    command: ArtifactsSubcommand,
}

impl ArtifactsCommand {
    fn run(self, family: RunArtifactFamily) -> Result<()> {
        match self.command {
            ArtifactsSubcommand::List(args) => {
                let report = artifacts::list_runs(args.repo, family)?;
                print_query_report(&report, args.json)
            }
            ArtifactsSubcommand::Latest(args) => {
                let report = artifacts::latest_run(args.repo, family)?;
                print_query_report(&report, args.json)
            }
            ArtifactsSubcommand::Prune(args) => {
                let policy = args.retention_policy();
                let report =
                    artifacts::prune_runs_with_policy(args.repo, family, &policy, args.dry_run)?;
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum ArtifactsSubcommand {
    /// List run artifact directories newest first.
    List(ListArtifactsArgs),
    /// Show the latest run artifact directory.
    Latest(ListArtifactsArgs),
    /// Delete old run artifact directories under this command family's run root.
    Prune(PruneArtifactsArgs),
}

#[derive(Debug, Args)]
struct ListArtifactsArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct PruneArtifactsArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Keep the latest N run directories.
    #[arg(long, default_value_t = 10)]
    keep: usize,
    /// Reclaim artifacts at least this old even when they are within --keep.
    #[arg(long, value_name = "SECONDS")]
    max_age_seconds: Option<u64>,
    /// Retain at most this many apparent regular-file bytes, newest first.
    #[arg(long, value_name = "BYTES")]
    max_total_bytes: Option<u64>,
    /// Allow idle marker-missing or external artifacts to expire after this grace.
    #[arg(long, value_name = "SECONDS", default_value_t = 7 * 24 * 60 * 60)]
    unfinalized_grace_seconds: u64,
    /// Allow grace-based expiry when a present finalization marker is unverifiable.
    #[arg(long)]
    reclaim_unverifiable: bool,
    /// Confirm that non-cooperating program and legacy artifact writers are stopped.
    #[arg(long)]
    acknowledge_external_writers_stopped: bool,
    /// Report deletions without deleting.
    #[arg(long)]
    dry_run: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

impl PruneArtifactsArgs {
    fn retention_policy(&self) -> ArtifactRetentionPolicy {
        ArtifactRetentionPolicy {
            max_count: self.keep,
            max_age: self.max_age_seconds.map(Duration::from_secs),
            max_total_bytes: self.max_total_bytes,
            unfinalized_grace: Some(Duration::from_secs(self.unfinalized_grace_seconds)),
            reclaim_unverifiable: self.reclaim_unverifiable,
            external_writers_stopped: self.acknowledge_external_writers_stopped,
        }
    }
}

#[derive(Debug, Args)]
struct RepositoryArtifactsCommand {
    #[command(subcommand)]
    command: RepositoryArtifactsSubcommand,
}

impl RepositoryArtifactsCommand {
    fn run(self) -> Result<()> {
        let command = match self.command {
            RepositoryArtifactsSubcommand::List(args) => ArtifactsSubcommand::List(args),
            RepositoryArtifactsSubcommand::Latest(args) => ArtifactsSubcommand::Latest(args),
            RepositoryArtifactsSubcommand::Prune(args) => {
                if let Some(family) = args.family {
                    let policy = args.policy.retention_policy();
                    let report = artifacts::prune_artifacts_with_policy(
                        args.policy.repo,
                        family.into(),
                        &policy,
                        args.policy.dry_run,
                    )?;
                    return print_query_report(&report, args.policy.json);
                }
                ArtifactsSubcommand::Prune(args.policy)
            }
        };
        ArtifactsCommand { command }.run(RunArtifactFamily::Supervise)
    }
}

#[derive(Debug, Subcommand)]
enum RepositoryArtifactsSubcommand {
    /// List run artifact directories newest first.
    List(ListArtifactsArgs),
    /// Show the latest run artifact directory.
    Latest(ListArtifactsArgs),
    /// Reclaim old run artifacts or artifacts from a specified family.
    Prune(RepositoryPruneArtifactsArgs),
}

#[derive(Debug, Args)]
struct RepositoryPruneArtifactsArgs {
    /// Override the default run artifact family.
    #[arg(long, value_enum)]
    family: Option<ArtifactRetentionFamilyArg>,
    #[command(flatten)]
    policy: PruneArtifactsArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ArtifactRetentionFamilyArg {
    Autopilot,
    Consult,
    Inbox,
    Supervise,
    O2Autopilot,
    InboxWorkspace,
    Program,
}

impl From<ArtifactRetentionFamilyArg> for ArtifactRetentionFamily {
    fn from(family: ArtifactRetentionFamilyArg) -> Self {
        match family {
            ArtifactRetentionFamilyArg::Autopilot => Self::Autopilot,
            ArtifactRetentionFamilyArg::Consult => Self::Consult,
            ArtifactRetentionFamilyArg::Inbox => Self::Inbox,
            ArtifactRetentionFamilyArg::Supervise => Self::Supervise,
            ArtifactRetentionFamilyArg::O2Autopilot => Self::O2Autopilot,
            ArtifactRetentionFamilyArg::InboxWorkspace => Self::InboxWorkspace,
            ArtifactRetentionFamilyArg::Program => Self::Program,
        }
    }
}

#[derive(Debug, Args)]
struct ReviewCommand {
    #[command(subcommand)]
    command: ReviewSubcommand,
}

impl ReviewCommand {
    fn run(self) -> Result<()> {
        match self.command {
            ReviewSubcommand::Pr(args) => {
                let target = review::target_from_pr_arg(&args.target)?;
                let reviewer = if let Some(program) = args.reviewer_program {
                    ReviewerConfig {
                        mode: ReviewerMode::ExternalCommand,
                        program: Some(program),
                        args: args.reviewer_args,
                        timeout_seconds: args.timeout_seconds,
                        ..ReviewerConfig::default()
                    }
                } else if let Some(command) = args.reviewer_command {
                    ReviewerConfig {
                        mode: ReviewerMode::ExternalCommand,
                        command: Some(command),
                        timeout_seconds: args.timeout_seconds,
                        ..ReviewerConfig::default()
                    }
                } else {
                    ReviewerConfig {
                        timeout_seconds: args.timeout_seconds,
                        ..ReviewerConfig::default()
                    }
                };
                let report = review::review_pr(ReviewPrOptions {
                    repo: review::repo_path_for_review(args.repo),
                    target,
                    reviewer,
                    attempt: 1,
                    changed_paths: Vec::new(),
                    diff_summary: None,
                })?;
                print_query_report(&report, args.json)?;
                if !report.success {
                    bail!("review pr failed");
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum ReviewSubcommand {
    /// Review a pull request target with a fake or explicit external reviewer.
    Pr(ReviewPrArgs),
}

#[derive(Debug, Args)]
struct ReviewPrArgs {
    /// Pull request number or URL.
    target: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Direct external reviewer program. Omit for deterministic fake review mode.
    #[arg(long, conflicts_with = "reviewer_command")]
    reviewer_program: Option<PathBuf>,
    /// One literal external reviewer argument. Repeat for multiple arguments.
    #[arg(long = "reviewer-arg", requires = "reviewer_program")]
    reviewer_args: Vec<String>,
    /// Legacy shell-string input; retained only to return a fail-closed error.
    #[arg(long, conflicts_with = "reviewer_program")]
    reviewer_command: Option<String>,
    /// Timeout for the external reviewer program.
    #[arg(long)]
    timeout_seconds: Option<u64>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct AgentCommand {
    #[command(subcommand)]
    command: AgentSubcommand,
}

impl AgentCommand {
    fn run(self) -> Result<()> {
        match self.command {
            AgentSubcommand::Run(args) => {
                let json = args.json;
                let reap_repo = args.repo.clone();
                let outcome = (|| {
                    if json {
                        let failure_context = AgentRunFailureContext::from_args(&args);
                        match run_agent_from_args(args) {
                            Ok(report) => {
                                print_agent_run_report(&report, true)?;
                                if !report.success {
                                    bail!(
                                        "{}",
                                        report.error.as_deref().unwrap_or("agent run failed")
                                    );
                                }
                            }
                            Err(error) => {
                                let report = failure_context.into_report(error.to_string());
                                print_agent_run_failure_report(&report)?;
                                bail!("{}", report.error);
                            }
                        }
                    } else {
                        let report = run_agent_from_args(args)?;
                        print_agent_run_report(&report, false)?;
                        if !report.success {
                            bail!("{}", report.error.as_deref().unwrap_or("agent run failed"));
                        }
                    }
                    Ok(())
                })();
                finish_with_merged_worktree_reap(&reap_repo, json, outcome)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum AgentSubcommand {
    /// Run a local provider-backed agent proposal in an isolated worktree.
    Run(RunAgentArgs),
}

#[derive(Debug, Args)]
struct RunAgentArgs {
    /// Task file to render into the provider-neutral prompt.
    task_file: PathBuf,
    /// Stable agent id for the run and linked worktree.
    #[arg(long)]
    agent_id: String,
    /// Repository-relative path to claim. Repeat for multiple paths.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Provider id. Only `fake` is available without explicit real-provider support.
    #[arg(long, default_value = "fake")]
    provider: String,
    /// Deterministic fake provider proposal JSON file.
    #[arg(long)]
    fake_proposal: Option<PathBuf>,
    /// Request id used to select the fake provider response.
    #[arg(long)]
    request_id: Option<String>,
    /// Model label recorded in the provider-neutral request.
    #[arg(long)]
    model: Option<String>,
    /// Validation shell command to run in the agent worktree after proposal execution.
    #[arg(long = "validation")]
    validation_commands: Vec<String>,
    /// Allow provider-proposed shell commands to run in the agent worktree.
    #[arg(long)]
    allow_provider_commands: bool,
    /// Timeout for each provider or validation command, in seconds.
    #[arg(long, default_value_t = 30, value_parser = parse_positive_seconds)]
    command_timeout_seconds: u64,
    /// Keep acquired path claims after the run.
    #[arg(long)]
    keep_claims: bool,
    /// Worktree reuse policy for this agent run.
    #[arg(long, default_value = "clean", value_parser = parse_agent_worktree_reuse_policy)]
    reuse: AgentWorktreeReusePolicy,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone)]
struct AgentRunFailureContext {
    repo: PathBuf,
    agent_id: String,
    provider_id: String,
    request_id: String,
}

impl AgentRunFailureContext {
    fn from_args(args: &RunAgentArgs) -> Self {
        Self {
            repo: args.repo.clone(),
            agent_id: args.agent_id.clone(),
            provider_id: args.provider.clone(),
            request_id: args
                .request_id
                .clone()
                .unwrap_or_else(|| agent::default_request_id(&args.agent_id)),
        }
    }

    fn into_report(self, error: String) -> AgentRunFailureReport {
        AgentRunFailureReport {
            success: false,
            status: "failed",
            repo: self.repo,
            agent_id: self.agent_id,
            provider_id: self.provider_id,
            request_id: self.request_id,
            error,
        }
    }
}

#[derive(Debug, Serialize)]
struct AgentRunFailureReport {
    success: bool,
    status: &'static str,
    repo: PathBuf,
    agent_id: String,
    provider_id: String,
    request_id: String,
    error: String,
}

#[derive(Debug, Args)]
struct AgentsCommand {
    #[command(subcommand)]
    command: AgentsSubcommand,
}

impl AgentsCommand {
    fn run(self) -> Result<()> {
        match self.command {
            AgentsSubcommand::List(args) => {
                let _prior_data_guard = args
                    .prior_data
                    .as_deref()
                    .map(|path| supervise::bind_operator_prior_data(&args.repo, path))
                    .transpose()?;
                let processes = AgentRegistry::query_list(
                    args.repo,
                    &AgentListFilter {
                        run_id: args.run_id,
                    },
                )?;
                print_agent_processes(&processes, args.json)
            }
            AgentsSubcommand::Stop(args) => {
                let _prior_data_guard = args
                    .prior_data
                    .as_deref()
                    .map(|path| supervise::bind_operator_prior_data(&args.repo, path))
                    .transpose()?;
                let registry = AgentRegistry::open(args.repo)?;
                let wait = Duration::from_secs(args.wait_seconds);
                let report = if args.all {
                    if args.selector.is_some() {
                        bail!("agents stop --all does not accept a selector");
                    }
                    let run_id = args
                        .run_id
                        .context("agents stop --all requires --run-id ID")?;
                    registry.stop_run(&run_id, wait)?
                } else {
                    if args.run_id.is_some() {
                        bail!("agents stop --run-id requires --all");
                    }
                    let selector = args
                        .selector
                        .context("agents stop requires a selector or --all --run-id ID")?;
                    registry.stop_selector(&selector, wait)?
                };
                print_agent_stop_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum AgentsSubcommand {
    /// List live registered agent processes without pruning their registries.
    List(ListAgentsArgs),
    /// Stop one unambiguous process, or every process in one explicitly selected run.
    Stop(StopAgentsArgs),
}

#[derive(Debug, Args)]
struct ListAgentsArgs {
    /// Repository whose agent registries should be inspected.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Include only processes belonging to this run id.
    #[arg(long)]
    run_id: Option<String>,
    /// Repository-relative strict versioned operator prior/capability snapshot used to validate
    /// historical launch authority bindings.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StopAgentsArgs {
    /// Run id, task/assignment id, or decimal PID. The selector must match exactly one process.
    selector: Option<String>,
    /// Stop every registered process in the run selected by --run-id.
    #[arg(long)]
    all: bool,
    /// Run id used with --all.
    #[arg(long)]
    run_id: Option<String>,
    /// Repository whose agent registries should be inspected.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Repository-relative strict versioned operator prior/capability snapshot used to validate
    /// historical launch authority bindings.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Seconds to wait after SIGTERM before escalating to SIGKILL.
    #[arg(long, default_value_t = 3)]
    wait_seconds: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct WorktreeCommand {
    #[command(subcommand)]
    command: WorktreeSubcommand,
}

impl WorktreeCommand {
    fn run(self) -> Result<()> {
        match self.command {
            WorktreeSubcommand::Create(args) => {
                let manager =
                    WorktreeManager::new(args.repo).with_relative_paths(args.relative_paths);
                let o2_default = args
                    .o2_launch_retention_defaults
                    .then(crate::worktree::o2_launch_worktree_retention_defaults);
                let retention = WorktreeRetentionPolicy {
                    max_age: args.gc_max_age_seconds.map(Duration::from_secs),
                    max_count: args
                        .gc_max_count
                        .or(o2_default.and_then(|policy| policy.max_count)),
                    max_total_bytes: args.gc_max_total_bytes,
                };
                // The cleanliness capability cannot cross a process boundary, so the
                // CLI derives it here: acquisition succeeds only when the primary
                // repository is observed clean through the bounded status boundary.
                let cleanliness = manager.acquire_repository_cleanliness().context(
                    "managed worktree creation requires a capability-bound repository \
                     cleanliness input",
                )?;
                let record = manager.create_with_repository_cleanliness_and_retention(
                    WorktreeCreateOptions {
                        agent_id: args.agent_id.clone(),
                        branch: args.branch,
                        base: args.base,
                        worktree_root: args.worktree_root.clone(),
                    },
                    retention,
                    &cleanliness,
                )?;
                if args.supersede_retry_predecessor {
                    let lifecycle = manager
                        .lifecycle(WorktreeLifecycleOptions {
                            apply: args.apply_retry_supersession,
                            retry_successor_agent_id: Some(record.name.clone()),
                            worktree_root: args.worktree_root,
                            ..WorktreeLifecycleOptions::default()
                        })
                        .with_context(|| {
                            format!(
                                "worktree '{}' was created, but retry supersession failed; do not blindly retry creation",
                                record.name
                            )
                        })?;
                    print_worktree_create_lifecycle_report(&record, &lifecycle, args.json)
                } else {
                    print_worktree_record(&record, args.json)
                }
            }
            WorktreeSubcommand::Guard(command) => match command.command {
                WorktreeGuardSubcommand::Install(args) => {
                    print_query_report(&install_primary_worktree_guard(args.repo)?, args.json)
                }
                WorktreeGuardSubcommand::Verify(args) => {
                    print_query_report(&verify_primary_worktree_guard(args.repo)?, args.json)
                }
                WorktreeGuardSubcommand::Uninstall(args) => {
                    print_query_report(&uninstall_primary_worktree_guard(args.repo)?, args.json)
                }
            },
            WorktreeSubcommand::Gc(args) => {
                let manager = WorktreeManager::new(args.repo);
                let machine_global_retention = match (
                    args.machine_global_config,
                    args.machine_global_worktree_root_id,
                    args.machine_global_correlation,
                ) {
                    (Some(config), Some(root_id), Some(correction_correlation_id)) => {
                        Some(MachineGlobalRetentionBinding {
                            config,
                            root_id,
                            owner: "mars-worktree-gc".to_string(),
                            correction_correlation_id,
                        })
                    }
                    (None, None, None) => None,
                    _ => bail!(
                        "--machine-global-config, --machine-global-worktree-root-id, and \
                         --machine-global-correlation must be supplied together"
                    ),
                };
                let report = manager.gc(WorktreeGcOptions {
                    worktree_root: args.worktree_root,
                    dry_run: args.dry_run,
                    remove_targets: !args.keep_targets,
                    targets_only: args.targets_only,
                    retention: WorktreeRetentionPolicy {
                        max_age: args.max_age_seconds.map(Duration::from_secs),
                        max_count: args.max_count,
                        max_total_bytes: args.max_total_bytes,
                    },
                    allowed_untracked_paths: args.allow_untracked_paths,
                    exclude_agent_id: None,
                    candidate_agent_ids: None,
                    merged_into_reference: None,
                    superseded_by_agent_id: std::collections::BTreeMap::new(),
                    machine_global_retention,
                })?;
                print_worktree_gc_report(&report, args.json)
            }
            WorktreeSubcommand::Sweep(args) => {
                let report = sweep_workspace_worktrees(WorktreeSweepOptions {
                    workspace: args.workspace,
                    apply: args.apply,
                    remove_targets: !args.keep_targets,
                    targets_only: args.targets_only,
                    retention: WorktreeRetentionPolicy {
                        max_age: args.max_age_seconds.map(Duration::from_secs),
                        max_count: args.max_count,
                        max_total_bytes: args.max_total_bytes,
                    },
                    allowed_untracked_paths: args.allow_untracked_paths,
                })?;
                print_worktree_sweep_report(&report, args.json)
            }
            WorktreeSubcommand::Lifecycle(args) => {
                let machine_global_retention = match (
                    args.machine_global_config,
                    args.machine_global_worktree_root_id,
                    args.machine_global_correlation,
                ) {
                    (Some(config), Some(root_id), Some(correction_correlation_id)) => {
                        Some(MachineGlobalRetentionBinding {
                            config,
                            root_id,
                            owner: "mars-worktree-lifecycle".to_string(),
                            correction_correlation_id,
                        })
                    }
                    (None, None, None) => None,
                    _ => bail!(
                        "--machine-global-config, --machine-global-worktree-root-id, and \
                         --machine-global-correlation must be supplied together"
                    ),
                };
                let mut options = if args.o2_launch_retention {
                    WorktreeLifecycleOptions::o2_launch_defaults()
                } else {
                    WorktreeLifecycleOptions::default()
                };
                options.apply = args.apply;
                options.auto_reap_merged = args.auto_reap_merged;
                options.merged_into_reference = args.trunk_ref;
                options.retry_successor_agent_id = args.retry_successor;
                options.startup_reconcile = args.startup_reconciliation;
                options.destructive_reconciliation = args.destructive_reconciliation;
                options.worktree_root = args.worktree_root;
                options.remove_targets = !args.keep_targets;
                options.allowed_untracked_paths = args.allow_untracked_paths;
                options.machine_global_retention = machine_global_retention;
                if let Some(max_age_seconds) = args.max_age_seconds {
                    options.worktree_retention.max_age = Some(Duration::from_secs(max_age_seconds));
                }
                if let Some(max_count) = args.max_count {
                    options.worktree_retention.max_count = Some(max_count);
                }
                if let Some(max_total_bytes) = args.max_total_bytes {
                    options.worktree_retention.max_total_bytes = Some(max_total_bytes);
                }
                if let Some(policy) = options.artifact_retention.as_mut() {
                    if let Some(keep) = args.artifact_keep {
                        policy.max_count = keep;
                    }
                    if let Some(max_age_seconds) = args.artifact_max_age_seconds {
                        policy.max_age = Some(Duration::from_secs(max_age_seconds));
                    }
                    if let Some(max_total_bytes) = args.artifact_max_total_bytes {
                        policy.max_total_bytes = Some(max_total_bytes);
                    }
                    if let Some(unfinalized_grace_seconds) = args.artifact_unfinalized_grace_seconds
                    {
                        policy.unfinalized_grace =
                            Some(Duration::from_secs(unfinalized_grace_seconds));
                    }
                    policy.reclaim_unverifiable = args.reclaim_unverifiable;
                    policy.external_writers_stopped = args.acknowledge_external_writers_stopped;
                }
                let report = WorktreeManager::new(args.repo).lifecycle(options)?;
                print_worktree_lifecycle_report(&report, args.json)
            }
            WorktreeSubcommand::Remove(args) => {
                let manager = WorktreeManager::new(args.repo);
                let record = manager.remove(&args.agent_id, args.force, args.delete_branch)?;
                print_worktree_record(&record, args.json)
            }
            WorktreeSubcommand::List(args) => {
                let manager = WorktreeManager::new(args.repo);
                let records = manager.query_list()?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&records)?);
                } else if records.is_empty() {
                    println!("No worktrees registered.");
                } else {
                    for record in records {
                        println!(
                            "{}\t{}\t{}",
                            record.name,
                            record.branch,
                            record.path.display()
                        );
                    }
                }
                Ok(())
            }
            WorktreeSubcommand::Pending(args) => {
                let manager = WorktreeManager::new(args.repo);
                let operations = manager.pending_operations()?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&operations)?);
                } else if operations.is_empty() {
                    println!("No pending worktree operations.");
                } else {
                    for operation in operations {
                        println!(
                            "{}\t{}\t{}\t{}\tforce={}",
                            operation.name,
                            operation.kind,
                            operation.phase,
                            operation.path.display(),
                            operation.force
                        );
                    }
                }
                Ok(())
            }
            WorktreeSubcommand::Diff(args) => {
                let claims = resolve_claims(&args.repo, &args.agent_id, args.claim)?;
                let candidate = merge::collect_agent_result(MergeCollectOptions {
                    repo: args.repo,
                    agent_id: args.agent_id,
                    claimed_paths: claims,
                    include_full_diff: args.full_diff,
                    diff_summary_char_limit: merge::DEFAULT_DIFF_SUMMARY_CHAR_LIMIT,
                    validations: Vec::new(),
                })?;
                print_merge_candidate(&candidate, args.json)
            }
        }
    }
}

#[derive(Debug, Args)]
struct SyncCommand {
    #[command(subcommand)]
    command: SyncSubcommand,
}

impl SyncCommand {
    fn run(self) -> Result<()> {
        match self.command {
            SyncSubcommand::Claim(args) => {
                let store = SyncStore::open(args.repo)?;
                let configured_thresholds = args.thresholds.configured_thresholds();
                let timing = args.timing.timing()?.unwrap_or_default();
                let outcome = match configured_thresholds {
                    Some(thresholds) => store.claim_paths_with_telemetry_thresholds_and_timing(
                        &args.agent_id,
                        args.paths,
                        thresholds,
                        timing,
                    )?,
                    None => store.claim_paths_with_timing(&args.agent_id, args.paths, timing)?,
                };
                print_claim_telemetry_outcome(&outcome, args.json)
            }
            SyncSubcommand::Release(args) => {
                let store = SyncStore::open(args.repo)?;
                let released = store.release(ClaimToken::from_u64(args.token))?;
                print_path_claim("Released", &released, args.json)
            }
            SyncSubcommand::ReleaseAgent(args) => {
                let store = SyncStore::open(args.repo)?;
                let released = store.release_by_agent(&args.agent_id)?;
                print_claims(&released, args.json, "No claims released.")
            }
            SyncSubcommand::Owner(args) => {
                let report = SyncStore::query_owner(args.repo, args.path)?;
                print_owner_report(&report, args.json)
            }
            SyncSubcommand::Status(args) => {
                let claims = SyncStore::query_status(args.repo)?;
                print_claim_statuses(&claims, args.json)
            }
            SyncSubcommand::Liveness(args) => {
                let claims = SyncStore::query_liveness(args.repo)?;
                print_claim_liveness(&claims, args.json)
            }
            SyncSubcommand::Heartbeat(args) => {
                let store = SyncStore::open(args.repo)?;
                let report = store.heartbeat(
                    ClaimToken::from_u64(args.token),
                    &args.agent_id,
                    args.timing.timing()?,
                )?;
                print_query_report(&report, args.json)
            }
            SyncSubcommand::Sweep(args) => {
                let store = SyncStore::open(args.repo)?;
                let report = store.sweep_stale()?;
                print_query_report(&report, args.json)
            }
            SyncSubcommand::Takeover(args) => {
                let store = SyncStore::open(args.repo)?;
                let report = store.takeover(
                    ClaimToken::from_u64(args.prior_token),
                    &args.agent_id,
                    args.timing.timing()?,
                )?;
                print_query_report(&report, args.json)
            }
            SyncSubcommand::TakeoverRemote(args) => {
                let predecessor = CoordinationOwnerIdentity::new(
                    &args.predecessor_run_identity,
                    &args.predecessor_activation_nonce,
                )
                .context("invalid predecessor remote owner identity")?;
                let paths = args
                    .paths
                    .iter()
                    .map(normalize_repo_relative_path)
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .context("takeover-remote paths must be repository-relative")?;
                let store = SyncStore::open(args.repo)?;
                let outcome = store.takeover_remote(
                    predecessor,
                    &args.agent_id,
                    paths,
                    args.timing.timing()?,
                )?;
                print_claim_telemetry_outcome(&outcome, args.json)
            }
            SyncSubcommand::History(args) => {
                let history = SyncStore::query_history(args.repo)?;
                print_query_report(&history, args.json)
            }
            SyncSubcommand::Coordination(command) => command.run(),
        }
    }
}

#[derive(Debug, Args)]
struct SyncCoordinationCommand {
    #[command(subcommand)]
    command: SyncCoordinationSubcommand,
}

impl SyncCoordinationCommand {
    fn run(self) -> Result<()> {
        match self.command {
            SyncCoordinationSubcommand::Configure(args) => {
                let report = configure_remote_coordination(&args.repo, &args.config)?;
                print_query_report(&report, args.json)
            }
            SyncCoordinationSubcommand::Status(args) => {
                let report = remote_coordination_status(&args.repo)?;
                print_query_report(&report, args.json)
            }
            SyncCoordinationSubcommand::Observe(args) => {
                let report = remote_coordination_authority_observation(&args.repo)?;
                print_query_report(&report, args.json)
            }
            SyncCoordinationSubcommand::Disable(args) => {
                let report = disable_remote_coordination(&args.repo)?;
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum SyncCoordinationSubcommand {
    /// Validate and persist explicit remote GitHub CAS coordination selection.
    Configure(ConfigureRemoteCoordinationArgs),
    /// Report the authenticated remote coordination selection, if any.
    Status(RemoteCoordinationStatusArgs),
    /// Report trusted remote journal authority (active owners and timing); observation only.
    Observe(RemoteCoordinationStatusArgs),
    /// Clear an explicit remote coordination selection.
    Disable(RemoteCoordinationStatusArgs),
}

#[derive(Debug, Args)]
struct ConfigureRemoteCoordinationArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Repository-relative operator coordination config JSON.
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RemoteCoordinationStatusArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum SyncSubcommand {
    /// Record an exclusive claim for one or more repository-relative paths.
    Claim(ClaimSyncArgs),
    /// Release one claim by token.
    Release(ReleaseSyncArgs),
    /// Release every claim owned by an agent.
    ReleaseAgent(ReleaseAgentSyncArgs),
    /// Report the agent that currently owns a path.
    Owner(OwnerSyncArgs),
    /// List active path claims.
    Status(StatusSyncArgs),
    /// List bounded heartbeat and takeover state for active claims.
    Liveness(StatusSyncArgs),
    /// Refresh one exact-owner claim heartbeat.
    Heartbeat(HeartbeatSyncArgs),
    /// Mark stale claims takeover-eligible without releasing their paths.
    Sweep(SweepSyncArgs),
    /// Atomically replace one takeover-eligible claim with a successor.
    Takeover(TakeoverSyncArgs),
    /// Replace a stale remote owner using an explicitly observed predecessor identity.
    TakeoverRemote(TakeoverRemoteSyncArgs),
    /// List the bounded durable claim-supersession audit history.
    History(StatusSyncArgs),
    /// Configure explicit remote GitHub CAS coordination for sync claims.
    Coordination(SyncCoordinationCommand),
}

#[derive(Debug, Args)]
struct ClaimSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable agent id. Allowed characters: ASCII letters, digits, '.', '_' and '-'.
    agent_id: String,
    /// Repository-relative paths to claim.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[command(flatten)]
    thresholds: MegafileThresholdArgs,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Claim token to release.
    token: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseAgentSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable agent id whose claims should be released.
    agent_id: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct OwnerSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Repository-relative path to inspect.
    path: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args, Default)]
struct ClaimTimingArgs {
    /// Desired heartbeat interval in seconds. Must be paired with --stale-after-seconds.
    #[arg(long, requires = "stale_after_seconds")]
    heartbeat_interval_seconds: Option<u64>,
    /// Age in seconds at which a claim becomes stale. Must be paired with
    /// --heartbeat-interval-seconds.
    #[arg(long, requires = "heartbeat_interval_seconds")]
    stale_after_seconds: Option<u64>,
}

impl ClaimTimingArgs {
    fn timing(&self) -> Result<Option<ClaimTiming>> {
        match (self.heartbeat_interval_seconds, self.stale_after_seconds) {
            (None, None) => Ok(None),
            (Some(heartbeat), Some(stale)) => Ok(Some(ClaimTiming::new(heartbeat, stale)?)),
            _ => bail!("heartbeat interval and stale threshold must be configured together"),
        }
    }
}

#[derive(Debug, Args)]
struct HeartbeatSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Active claim token to refresh.
    token: u64,
    /// Exact stable agent id recorded on the claim.
    agent_id: String,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SweepSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct TakeoverSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact active predecessor token observed as takeover-eligible.
    prior_token: u64,
    /// Stable agent id for the successor claim.
    agent_id: String,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct TakeoverRemoteSyncArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Observed predecessor coordination run identity (comparison input only).
    #[arg(long)]
    predecessor_run_identity: String,
    /// Observed predecessor activation nonce (comparison input only).
    #[arg(long)]
    predecessor_activation_nonce: String,
    /// Stable agent id for the successor claim / remote run identity.
    agent_id: String,
    /// Repository-relative scope paths that must exactly match the predecessor remote scopes.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[command(flatten)]
    timing: ClaimTimingArgs,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalCommand {
    #[command(subcommand)]
    command: MachineGlobalSubcommand,
}

impl MachineGlobalCommand {
    fn run(self) -> Result<()> {
        match self.command {
            MachineGlobalSubcommand::Init(args) => {
                let report = crate::machine_global::init(
                    args.config,
                    args.state_root,
                    args.runtime_root,
                    args.root_id,
                )?;
                print_query_report(&report, args.json)
            }
            MachineGlobalSubcommand::Claim(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let targets = machine_global_declared_coordinates(&args.root_id, args.paths)?;
                let outcome = store.claim(&args.owner, &args.correlation, targets)?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
            MachineGlobalSubcommand::Release(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let released = store.release(&args.owner, args.token.clone())?;
                print_query_report(
                    &MachineGlobalReleaseReport {
                        owner: &args.owner,
                        released,
                    },
                    args.json,
                )
            }
            MachineGlobalSubcommand::Owner(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let target = DeclaredPathCoordinate::new(&args.root_id, &args.path)
                    .context("invalid machine-global owner coordinate")?;
                let claims = store.owner(&target)?;
                print_query_report(&MachineGlobalOwnerReport { target, claims }, args.json)
            }
            MachineGlobalSubcommand::Status(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                print_query_report(&store.status()?, args.json)
            }
            MachineGlobalSubcommand::Retention(command) => command.run(),
        }
    }
}

#[derive(Debug, Subcommand)]
enum MachineGlobalSubcommand {
    /// Initialize a private machine-global config on Linux without replacing existing settings.
    Init(MachineGlobalInitArgs),
    /// Claim one or more paths beneath one configured machine-global root.
    Claim(MachineGlobalClaimArgs),
    /// Release one machine-global claim by token.
    Release(MachineGlobalReleaseArgs),
    /// Report claims intersecting one configured machine-global path.
    Owner(MachineGlobalOwnerArgs),
    /// List privacy-safe machine-global claims and retention operations.
    Status(MachineGlobalStatusArgs),
    /// Quarantine, restore, or purge declared external directories.
    Retention(MachineGlobalRetentionCommand),
}

#[derive(Debug, Args)]
struct MachineGlobalInitArgs {
    /// Config file (defaults to the XDG config directory under mars).
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Private state directory (defaults to mars/state under the XDG data directory).
    #[arg(long, value_name = "PATH")]
    state_root: Option<PathBuf>,
    /// Private directory inside the trusted Linux runtime root.
    #[arg(long, value_name = "PATH")]
    runtime_root: Option<PathBuf>,
    #[arg(long, value_name = "ID", default_value = "runtime")]
    root_id: String,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalClaimArgs {
    /// Stable owner id. Allowed characters: ASCII letters, digits, '.', '_' and '-'.
    owner: String,
    /// Reviewed root id from the explicit machine-global JSON config.
    #[arg(long)]
    root_id: String,
    /// Root-relative paths to claim. Absolute and non-canonical paths are rejected.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalReleaseArgs {
    /// Stable owner id recorded by the claim.
    owner: String,
    /// Claim token to release.
    token: MachineGlobalClaimToken,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalOwnerArgs {
    /// Reviewed root id from the explicit machine-global JSON config.
    #[arg(long)]
    root_id: String,
    /// Root-relative path to inspect.
    #[arg(long)]
    path: PathBuf,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalStatusArgs {
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalRetentionCommand {
    #[command(subcommand)]
    command: MachineGlobalRetentionSubcommand,
}

impl MachineGlobalRetentionCommand {
    fn run(self) -> Result<()> {
        match self.command {
            MachineGlobalRetentionSubcommand::Quarantine(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let targets = machine_global_destructive_targets(&args.root_id, args.paths)?;
                let outcome = store.quarantine(&args.owner, &args.correlation, targets)?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
            MachineGlobalRetentionSubcommand::Restore(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let outcome = store.restore(&args.owner, &args.correlation, args.operation_id)?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
            MachineGlobalRetentionSubcommand::Purge(args) => {
                let store = MachineGlobalStore::open_config(&args.config)?;
                let outcome = store.purge(
                    &args.owner,
                    &args.correlation,
                    args.operation_id,
                    &args.token,
                )?;
                print_machine_global_gate_outcome(outcome, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum MachineGlobalRetentionSubcommand {
    /// Atomically quarantine declared directories after a full target-set gate.
    Quarantine(MachineGlobalQuarantineArgs),
    /// Restore a quarantined operation before permanent purge.
    Restore(MachineGlobalRestoreArgs),
    /// Permanently remove a quarantined operation after its configured grace period.
    Purge(MachineGlobalPurgeArgs),
}

#[derive(Debug, Args)]
struct MachineGlobalQuarantineArgs {
    /// Stable destructive-operation owner id.
    owner: String,
    /// Reviewed root id from the explicit machine-global JSON config.
    #[arg(long)]
    root_id: String,
    /// Complete root-relative target set. Absolute values are refused through GateDenial.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalRestoreArgs {
    /// Stable destructive-operation owner id.
    owner: String,
    /// Retention operation to restore.
    operation_id: RetentionOperationId,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct MachineGlobalPurgeArgs {
    /// Stable destructive-operation owner id.
    owner: String,
    /// Retention operation to purge.
    operation_id: RetentionOperationId,
    /// Secret bearer capability returned by the quarantine operation.
    #[arg(long)]
    token: RetentionOperationToken,
    /// Identity of the correction lifecycle that will consume a typed denial.
    #[arg(long)]
    correlation: String,
    /// Exact canonical path to the bounded, no-follow machine-global JSON config.
    #[arg(long)]
    config: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Serialize)]
struct MachineGlobalReleaseReport<'a> {
    owner: &'a str,
    released: bool,
}

#[derive(Debug, Serialize)]
struct MachineGlobalOwnerReport {
    target: DeclaredPathCoordinate,
    claims: Vec<MachineGlobalClaimSummary>,
}

fn machine_global_declared_coordinates(
    root_id: &str,
    paths: Vec<PathBuf>,
) -> Result<Vec<DeclaredPathCoordinate>> {
    paths
        .into_iter()
        .map(|path| {
            DeclaredPathCoordinate::new(root_id, &path).with_context(|| {
                format!(
                    "invalid machine-global coordinate {root_id}:{}",
                    path.display()
                )
            })
        })
        .collect()
}

fn machine_global_destructive_targets(
    root_id: &str,
    paths: Vec<PathBuf>,
) -> Result<Vec<DestructiveTargetInput>> {
    paths
        .into_iter()
        .map(|path| {
            if path.is_absolute() {
                Ok(DestructiveTargetInput::UndeclaredAbsolute(path))
            } else {
                DeclaredPathCoordinate::new(root_id, &path)
                    .map(DestructiveTargetInput::Declared)
                    .with_context(|| {
                        format!(
                            "invalid machine-global destructive target {root_id}:{}",
                            path.display()
                        )
                    })
            }
        })
        .collect()
}

fn print_machine_global_gate_outcome<T>(outcome: GateOutcome<T>, json: bool) -> Result<()>
where
    T: Serialize + std::fmt::Debug,
{
    match outcome {
        GateOutcome::Allowed(value) => print_query_report(&value, json),
        GateOutcome::Denied(denial) => {
            print_query_report(&denial, json)?;
            bail!("machine-global operation denied")
        }
    }
}

#[derive(Debug, Args)]
struct LiveCommand {
    #[command(subcommand)]
    command: LiveSubcommand,
}

impl LiveCommand {
    fn run(self) -> Result<()> {
        match self.command {
            LiveSubcommand::Status(args) => {
                let now = live_clock(args.now.as_deref())?;
                let report = live_claim::status(args.repo, &now)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Validate(args) => {
                let now = live_clock(args.now.as_deref())?;
                let report = live_claim::validate(args.repo, &now)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Apply(args) => {
                let report = live_claim::apply(args.repo, args.draft, &args.by)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Heartbeat(args) => {
                let report = live_claim::heartbeat(args.repo, &args.claim_id, &args.by)?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::OverrideRelease(args) => {
                let report = live_claim::override_release(
                    args.repo,
                    &args.claim_id,
                    &args.by,
                    &args.reason,
                )?;
                print_query_report(&report, args.json)
            }
            LiveSubcommand::Release(args) => {
                let report = live_claim::release(
                    args.repo,
                    &args.claim_id,
                    &args.by,
                    &args.status,
                    &args.reason,
                )?;
                print_query_report(&report, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum LiveSubcommand {
    /// List live claims and liveness state.
    Status(LiveStatusArgs),
    /// Validate live claim file fields.
    Validate(LiveValidateArgs),
    /// Atomically create a new claim from a fresh external Markdown draft.
    Apply(LiveApplyArgs),
    /// Refresh a claim heartbeat timestamp.
    Heartbeat(LiveHeartbeatArgs),
    /// Move a stale active claim to handoff by explicit override.
    OverrideRelease(LiveOverrideReleaseArgs),
    /// Let the exact owner release a claim as done or handoff.
    Release(LiveReleaseArgs),
}

#[derive(Debug, Args)]
struct LiveStatusArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Deterministic current timestamp for tests.
    #[arg(long)]
    now: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveValidateArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Deterministic current timestamp for tests.
    #[arg(long)]
    now: Option<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveApplyArgs {
    /// Bounded no-follow Markdown draft outside the live claim board.
    draft: PathBuf,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact claim owner applying the draft.
    #[arg(long)]
    by: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveHeartbeatArgs {
    /// Claim id to refresh.
    claim_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Actor refreshing the claim.
    #[arg(long)]
    by: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveOverrideReleaseArgs {
    /// Claim id to move to handoff.
    claim_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Actor performing the override.
    #[arg(long)]
    by: String,
    /// Reason recorded in the audit log.
    #[arg(long)]
    reason: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LiveReleaseArgs {
    /// Claim id to release.
    claim_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Exact recorded owner releasing the claim.
    #[arg(long)]
    by: String,
    /// Terminal release status.
    #[arg(long, default_value = "done", value_parser = ["done", "handoff"])]
    status: String,
    /// Reason recorded in the bounded audit log.
    #[arg(long)]
    reason: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CoordCommand {
    #[command(subcommand)]
    command: CoordSubcommand,
}

impl CoordCommand {
    fn run(self) -> Result<()> {
        match self.command {
            CoordSubcommand::Preview(args) => {
                let json = args.json;
                let repo = args.repo.clone();
                let report = SemanticIntentStore::query_preview(repo, args.into_request())?;
                print_semantic_coordination_report(&report, json)
            }
            CoordSubcommand::Claim(args) => {
                let json = args.json;
                let store = SemanticIntentStore::open(&args.repo)?;
                let report = store.claim(args.into_request())?;
                print_semantic_coordination_report(&report, json)?;
                if report.has_blocking_conflicts {
                    bail!(
                        "semantic claim refused with {} blocking conflict(s)",
                        report.blocking_conflict_count
                    );
                }
                Ok(())
            }
            CoordSubcommand::Release(args) => {
                let store = SemanticIntentStore::open(args.repo)?;
                let released = store.release(SemanticIntentToken::from_u64(args.token))?;
                print_query_report(&released, args.json)
            }
            CoordSubcommand::ReleaseAgent(args) => {
                let store = SemanticIntentStore::open(args.repo)?;
                let released = store.release_by_agent(&args.agent_id)?;
                print_query_report(&released, args.json)
            }
            CoordSubcommand::Status(args) => {
                let intents = SemanticIntentStore::query_status(args.repo)?;
                print_query_report(&intents, args.json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum CoordSubcommand {
    /// Preview semantic conflicts without persisting an intent.
    Preview(CoordIntentArgs),
    /// Claim a semantic intent if it has no blocking conflicts.
    Claim(CoordIntentArgs),
    /// Release one semantic intent by token.
    Release(ReleaseCoordArgs),
    /// Release every semantic intent owned by an agent.
    ReleaseAgent(ReleaseAgentCoordArgs),
    /// List active semantic intents.
    Status(StatusCoordArgs),
}

#[derive(Debug, Args)]
struct CoordIntentArgs {
    /// Stable agent id. Allowed characters: ASCII letters, digits, '.', '_' and '-'.
    agent_id: String,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Repository-relative path included in the semantic intent.
    #[arg(long = "path")]
    paths: Vec<PathBuf>,
    /// Rust symbol name, qualified path, or symbol id. Repeat for multiple symbols.
    #[arg(long = "symbol")]
    symbols: Vec<String>,
    /// Rust module path. Repeat for multiple modules.
    #[arg(long = "module")]
    modules: Vec<String>,
    /// Repository-relative task file summarized with the intent.
    #[arg(long = "task")]
    task_file: Option<PathBuf>,
    /// Note attached to the intent. Repeat for multiple notes.
    #[arg(long = "note")]
    notes: Vec<String>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

impl CoordIntentArgs {
    fn into_request(self) -> SemanticIntentRequest {
        SemanticIntentRequest {
            agent_id: self.agent_id,
            paths: self.paths,
            symbols: self.symbols,
            modules: self.modules,
            task_file: self.task_file,
            notes: self.notes,
        }
    }
}

#[derive(Debug, Args)]
struct ReleaseCoordArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Semantic intent token to release.
    token: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ReleaseAgentCoordArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable agent id whose semantic intents should be released.
    agent_id: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct StatusCoordArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecisionCommand {
    #[command(subcommand)]
    command: DecisionSubcommand,
}

impl DecisionCommand {
    fn run(self) -> Result<()> {
        match self.command {
            DecisionSubcommand::Verify(args) => {
                let (rendered, report) = execute_decision_verify(&args)?;
                println!("{rendered}");
                if !report.verified {
                    bail!(
                        "decision citation verification failed with {} issue(s)",
                        report.failures.len()
                    );
                }
                Ok(())
            }
            DecisionSubcommand::Status(args) => {
                let Some(store) = DecisionStore::open_existing(&args.repo)? else {
                    if args.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "store_present": false,
                                "claims": [],
                                "records": [],
                            }))?
                        );
                    } else {
                        println!("decision store: absent (0 claims, 0 records)");
                    }
                    return Ok(());
                };
                let snapshot = store.load_registry()?.snapshot()?;
                if args.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "store_present": true,
                            "claims": snapshot.claims,
                            "records": snapshot.records,
                        }))?
                    );
                } else {
                    println!(
                        "decision store: present ({} claim(s), {} record(s))",
                        snapshot.claims.len(),
                        snapshot.records.len()
                    );
                    for claim in &snapshot.claims {
                        println!(
                            "  claim {} [{:?}] owner={} resolution={}",
                            claim.question_key(),
                            claim.status(),
                            claim.owning_assignment(),
                            claim.resolution().unwrap_or("<none>")
                        );
                    }
                }
                Ok(())
            }
            DecisionSubcommand::Claim(args) => {
                let store = DecisionStore::open(&args.repo)?;
                let claim =
                    store.claim_open(&args.question_key, &args.question, &args.assignment)?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&claim)?);
                } else {
                    println!(
                        "claimed decision {} under assignment {}",
                        claim.question_key(),
                        claim.owning_assignment()
                    );
                }
                Ok(())
            }
            DecisionSubcommand::Resolve(args) => {
                let store = DecisionStore::open(&args.repo)?;
                let scope = build_cli_decision_scope(
                    &args.question_key,
                    args.modules,
                    args.symbols,
                    args.topics,
                )?;
                let resolved = store.resolve_claim_with_propagation(
                    &args.question_key,
                    &args.assignment,
                    &args.resolution,
                    scope,
                    supervise::AgentRole::Supervisor,
                )?;
                emit_decision_propagation_artifacts(
                    &resolved.propagation,
                    args.emit_follow_up_queue.as_deref(),
                    args.emit_escalations.as_deref(),
                )?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&resolved)?);
                } else {
                    println!(
                        "resolved decision {}={} (assignment={}, stale_citations={}, follow_ups={}, escalations={}{})",
                        resolved.record.question_key(),
                        resolved.record.resolution(),
                        resolved.record.deciding_assignment(),
                        resolved.propagation.invalidation.total_stale_citations,
                        resolved.propagation.follow_up_candidates.len(),
                        resolved.propagation.escalation_proposals.len(),
                        if resolved.propagation.truncated {
                            ", truncated"
                        } else {
                            ""
                        },
                    );
                    for path in &resolved.propagation.invalidation.target_paths {
                        println!("  invalidated: {path}");
                    }
                }
                Ok(())
            }
            DecisionSubcommand::Reconcile(args) => {
                let store = DecisionStore::open(&args.repo)?;
                let scope =
                    build_optional_cli_decision_scope(args.modules, args.symbols, args.topics)?;
                let reconciled = store.reconcile_decision(
                    &args.question_key,
                    &args.assignment,
                    &args.resolution,
                    scope,
                    supervise::AgentRole::Supervisor,
                )?;
                emit_decision_propagation_artifacts(
                    &reconciled.propagation,
                    args.emit_follow_up_queue.as_deref(),
                    args.emit_escalations.as_deref(),
                )?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&reconciled)?);
                } else {
                    println!(
                        "reconciled decision {} (previous={}, new={}, assignment={}, stale_citations={}, follow_ups={}, escalations={}{})",
                        reconciled.outcome.question_key,
                        reconciled
                            .outcome
                            .previous_resolution
                            .as_deref()
                            .unwrap_or("<none>"),
                        reconciled.outcome.new_resolution,
                        reconciled.outcome.record.deciding_assignment(),
                        reconciled.propagation.invalidation.total_stale_citations,
                        reconciled.propagation.follow_up_candidates.len(),
                        reconciled.propagation.escalation_proposals.len(),
                        if reconciled.propagation.truncated {
                            ", truncated"
                        } else {
                            ""
                        },
                    );
                    for path in &reconciled.propagation.invalidation.target_paths {
                        println!("  invalidated: {path}");
                    }
                }
                Ok(())
            }
            DecisionSubcommand::Supersede(args) => {
                let store = DecisionStore::open(&args.repo)?;
                let scope = match args.resolution.as_deref() {
                    Some(_) => {
                        build_optional_cli_decision_scope(args.modules, args.symbols, args.topics)?
                    }
                    None => None,
                };
                let superseded = store.supersede_decision(
                    &args.question_key,
                    &args.assignment,
                    args.resolution.as_deref(),
                    scope,
                    supervise::AgentRole::Supervisor,
                )?;
                emit_decision_propagation_artifacts(
                    &superseded.propagation,
                    args.emit_follow_up_queue.as_deref(),
                    args.emit_escalations.as_deref(),
                )?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&superseded)?);
                } else {
                    println!(
                        "superseded decision {} (previous={}, new={}, stale_citations={}, follow_ups={}, escalations={}{})",
                        superseded.outcome.question_key,
                        superseded
                            .outcome
                            .previous_resolution
                            .as_deref()
                            .unwrap_or("<none>"),
                        superseded
                            .outcome
                            .new_resolution
                            .as_deref()
                            .unwrap_or("<none>"),
                        superseded.propagation.invalidation.total_stale_citations,
                        superseded.propagation.follow_up_candidates.len(),
                        superseded.propagation.escalation_proposals.len(),
                        if superseded.propagation.truncated {
                            ", truncated"
                        } else {
                            ""
                        },
                    );
                    for path in &superseded.propagation.invalidation.target_paths {
                        println!("  invalidated: {path}");
                    }
                }
                Ok(())
            }
            DecisionSubcommand::Invalidations(args) => {
                let Some(store) = DecisionStore::open_existing(&args.repo)? else {
                    bail!(
                        "no authenticated DecisionStore exists in repository for question '{}'",
                        args.question_key
                    );
                };
                let propagation = store.recompute_invalidation_for_question(
                    &args.question_key,
                    supervise::AgentRole::Supervisor,
                )?;
                emit_decision_propagation_artifacts(
                    &propagation,
                    args.emit_follow_up_queue.as_deref(),
                    args.emit_escalations.as_deref(),
                )?;
                if args.json {
                    println!("{}", serde_json::to_string_pretty(&propagation)?);
                } else {
                    println!(
                        "decision invalidations {} (current={}, stale_citations={}, follow_ups={}, escalations={}{})",
                        propagation.invalidation.question_key,
                        propagation
                            .invalidation
                            .new_resolution
                            .as_deref()
                            .unwrap_or("<none>"),
                        propagation.invalidation.total_stale_citations,
                        propagation.follow_up_candidates.len(),
                        propagation.escalation_proposals.len(),
                        if propagation.truncated {
                            ", truncated"
                        } else {
                            ""
                        },
                    );
                    for path in &propagation.invalidation.target_paths {
                        println!("  invalidated: {path}");
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum DecisionSubcommand {
    /// Statically verify source-code `MARS_DECISION_REF(question_key=resolution)` citations.
    Verify(DecisionVerifyArgs),
    /// Inspect existing authenticated design-decision claims and records without creating state.
    Status(DecisionStatusArgs),
    /// Claim ownership of an open design-decision question.
    Claim(DecisionClaimArgs),
    /// Resolve an open design decision and emit downstream invalidation targets for stale citations.
    Resolve(DecisionResolveArgs),
    /// Reconcile an existing design decision to a new resolution and emit downstream invalidation targets.
    Reconcile(DecisionReconcileArgs),
    /// Supersede or reconcile an existing design decision and emit downstream invalidation targets.
    Supersede(DecisionSupersedeArgs),
    /// Recompute downstream invalidation targets, follow-ups, and escalations without mutating state.
    Invalidations(DecisionInvalidationsArgs),
}

#[derive(Debug, Args)]
struct DecisionVerifyArgs {
    /// Repository path to scan and verify.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Optional repository-relative files or directories to verify instead of the full repository.
    #[arg(long = "paths", alias = "path", num_args = 1..)]
    paths: Vec<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecisionStatusArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecisionClaimArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable question key for the design decision.
    #[arg(long = "question-key")]
    question_key: String,
    /// Human-readable design question statement.
    #[arg(long)]
    question: String,
    /// Owning assignment identifier.
    #[arg(long)]
    assignment: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecisionResolveArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable question key to resolve.
    #[arg(long = "question-key")]
    question_key: String,
    /// Owning assignment identifier resolving the claim.
    #[arg(long)]
    assignment: String,
    /// Authoritative resolution string.
    #[arg(long)]
    resolution: String,
    /// Module scope key. Repeat for multiple modules.
    #[arg(long = "module")]
    modules: Vec<String>,
    /// Symbol scope key. Repeat for multiple symbols.
    #[arg(long = "symbol")]
    symbols: Vec<String>,
    /// Topic scope key. Repeat for multiple topics.
    #[arg(long = "topic")]
    topics: Vec<String>,
    /// Optional JSON output path to persist bounded FollowUp candidates.
    #[arg(long = "emit-follow-up-queue")]
    emit_follow_up_queue: Option<PathBuf>,
    /// Optional JSON output path to persist RunEscalationLedger records.
    #[arg(long = "emit-escalations")]
    emit_escalations: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecisionReconcileArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable question key to reconcile.
    #[arg(long = "question-key")]
    question_key: String,
    /// Assignment identifier performing the reconciliation.
    #[arg(long)]
    assignment: String,
    /// New authoritative resolution string.
    #[arg(long)]
    resolution: String,
    /// Optional replacement module scope key. Omit all scope flags to preserve the active scope.
    #[arg(long = "module")]
    modules: Vec<String>,
    /// Optional replacement symbol scope key. Omit all scope flags to preserve the active scope.
    #[arg(long = "symbol")]
    symbols: Vec<String>,
    /// Optional replacement topic scope key. Omit all scope flags to preserve the active scope.
    #[arg(long = "topic")]
    topics: Vec<String>,
    /// Optional JSON output path to persist bounded FollowUp candidates.
    #[arg(long = "emit-follow-up-queue")]
    emit_follow_up_queue: Option<PathBuf>,
    /// Optional JSON output path to persist RunEscalationLedger records.
    #[arg(long = "emit-escalations")]
    emit_escalations: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecisionSupersedeArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable question key to supersede or reconcile.
    #[arg(long = "question-key")]
    question_key: String,
    /// Assignment identifier performing the supersession or reconciliation.
    #[arg(long)]
    assignment: String,
    /// Optional replacement resolution. When omitted, the decision is marked superseded.
    #[arg(long)]
    resolution: Option<String>,
    /// Module scope key for the replacement record. Omit all scope flags to preserve the active scope.
    #[arg(long = "module")]
    modules: Vec<String>,
    /// Symbol scope key for the replacement record. Omit all scope flags to preserve the active scope.
    #[arg(long = "symbol")]
    symbols: Vec<String>,
    /// Topic scope key for the replacement record. Omit all scope flags to preserve the active scope.
    #[arg(long = "topic")]
    topics: Vec<String>,
    /// Optional JSON output path to persist bounded FollowUp candidates.
    #[arg(long = "emit-follow-up-queue")]
    emit_follow_up_queue: Option<PathBuf>,
    /// Optional JSON output path to persist RunEscalationLedger records.
    #[arg(long = "emit-escalations")]
    emit_escalations: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DecisionInvalidationsArgs {
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Stable question key whose downstream invalidations should be recomputed.
    #[arg(long = "question-key")]
    question_key: String,
    /// Optional JSON output path to persist bounded FollowUp candidates.
    #[arg(long = "emit-follow-up-queue")]
    emit_follow_up_queue: Option<PathBuf>,
    /// Optional JSON output path to persist RunEscalationLedger records.
    #[arg(long = "emit-escalations")]
    emit_escalations: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn build_cli_decision_scope(
    question_key: &str,
    modules: Vec<String>,
    symbols: Vec<String>,
    mut topics: Vec<String>,
) -> Result<DecisionScope> {
    if modules.is_empty() && symbols.is_empty() && topics.is_empty() {
        topics.push(question_key.to_string());
    }
    DecisionScope::new(modules, symbols, topics).map_err(Into::into)
}

fn build_optional_cli_decision_scope(
    modules: Vec<String>,
    symbols: Vec<String>,
    topics: Vec<String>,
) -> Result<Option<DecisionScope>> {
    if modules.is_empty() && symbols.is_empty() && topics.is_empty() {
        return Ok(None);
    }
    DecisionScope::new(modules, symbols, topics)
        .map(Some)
        .map_err(Into::into)
}

fn emit_decision_propagation_artifacts(
    propagation: &DecisionPropagationReport,
    follow_up_path: Option<&Path>,
    escalations_path: Option<&Path>,
) -> Result<()> {
    if let Some(path) = follow_up_path {
        let payload = serde_json::json!({
            "version": 1,
            "question_key": propagation.invalidation.question_key,
            "previous_resolution": propagation.invalidation.previous_resolution,
            "new_resolution": propagation.invalidation.new_resolution,
            "deciding_assignment": propagation.invalidation.deciding_assignment,
            "truncated": propagation.invalidation.truncated || propagation.follow_up_candidates_truncated,
            "follow_up_candidates": propagation.follow_up_candidates,
        });
        write_json_artifact_no_symlink(path, &payload)?;
    }
    if let Some(path) = escalations_path {
        let mut ledger = supervise::escalation::RunEscalationLedger::new();
        let ingested_proposal_ids = ledger.ingest_decision_invalidation(
            &propagation.invalidation,
            supervise::AgentRole::Supervisor,
        )?;
        let payload = serde_json::json!({
            "version": 1,
            "question_key": propagation.invalidation.question_key,
            "previous_resolution": propagation.invalidation.previous_resolution,
            "new_resolution": propagation.invalidation.new_resolution,
            "deciding_assignment": propagation.invalidation.deciding_assignment,
            "truncated": propagation.invalidation.truncated || propagation.escalation_proposals_truncated,
            "ingested_proposal_ids": ingested_proposal_ids,
            "escalation_records": ledger.records(),
        });
        write_json_artifact_no_symlink(path, &payload)?;
    }
    Ok(())
}

fn write_json_artifact_no_symlink(path: &Path, value: &impl Serialize) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            bail!(
                "refusing to write decision propagation artifact to symlink or directory '{}'",
                path.display()
            );
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(meta) = std::fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() {
                    bail!(
                        "refusing to write decision propagation artifact through symlinked parent '{}'",
                        parent.display()
                    );
                }
            } else {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "failed to create parent directory for decision propagation artifact '{}'",
                        path.display()
                    )
                })?;
            }
        }
    }
    let encoded = serde_json::to_string_pretty(value)
        .context("failed to serialize decision propagation artifact as JSON")?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path).with_context(|| {
        format!(
            "failed to open decision propagation artifact '{}' for writing",
            path.display()
        )
    })?;
    use std::io::Write as _;
    file.write_all(encoded.as_bytes()).with_context(|| {
        format!(
            "failed to write decision propagation artifact '{}'",
            path.display()
        )
    })?;
    file.write_all(b"\n").with_context(|| {
        format!(
            "failed to finish writing decision propagation artifact '{}'",
            path.display()
        )
    })?;
    Ok(())
}

fn execute_decision_verify(
    args: &DecisionVerifyArgs,
) -> Result<(String, SourceCitationVerificationReport)> {
    let filter = (!args.paths.is_empty()).then_some(args.paths.as_slice());
    let report = verify_source_decision_citations(&args.repo, filter)?;
    let rendered = render_decision_verify_report(&report, args.json)?;
    Ok((rendered, report))
}

fn render_decision_verify_report(
    report: &SourceCitationVerificationReport,
    json: bool,
) -> Result<String> {
    if json {
        return serde_json::to_string_pretty(report)
            .context("failed to serialize decision verification report as JSON");
    }
    let mut lines = Vec::new();
    let status = if report.verified { "OK" } else { "FAILED" };
    lines.push(format!(
        "decision citations: {status} ({}/{} valid, {} failure(s), {} file(s) scanned)",
        report.valid_citations,
        report.total_citations,
        report.failures.len(),
        report.summary.scanned_files
    ));
    for failure in &report.failures {
        lines.push(format!("  - {}", failure.message));
    }
    Ok(lines.join("\n"))
}

#[derive(Debug, Args)]
struct LlmCommand {
    #[command(subcommand)]
    command: LlmSubcommand,
}

impl LlmCommand {
    fn run(self) -> Result<()> {
        match self.command {
            LlmSubcommand::Providers(args) => {
                let providers = LlmProvidersReport {
                    providers: vec![LlmProviderInfo {
                        id: "fake".to_string(),
                        model: "deterministic-fake".to_string(),
                        kind: "local_fake".to_string(),
                        configured: true,
                        network_required: false,
                        notes:
                            "Deterministic test provider for prompt preview and agent run; no credentials or network required."
                                .to_string(),
                        capabilities: ProviderCapabilities::local_fake(),
                    }],
                    network_providers_required: false,
                    network_providers_configured: false,
                };
                print_query_report(&providers, args.json)
            }
            LlmSubcommand::PromptPreview(args) => {
                let json = args.json;
                let report = build_prompt_preview(args)?;
                print_query_report(&report, json)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum LlmSubcommand {
    /// List configured provider boundaries without making network calls.
    Providers(LlmProvidersArgs),
    /// Render a provider-neutral prompt preview without calling a provider.
    PromptPreview(LlmPromptPreviewArgs),
}

#[derive(Debug, Args)]
struct LlmProvidersArgs {
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct LlmPromptPreviewArgs {
    /// Task file to render into the prompt.
    task_file: PathBuf,
    /// Stable agent id for the prompt context.
    #[arg(long)]
    agent_id: String,
    /// Repository-relative path to include as a claimed path and excerpt.
    #[arg(long = "path", required = true)]
    paths: Vec<PathBuf>,
    /// Repository path.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct EvaluationCommand {
    #[command(subcommand)]
    command: EvaluationSubcommand,
}

impl EvaluationCommand {
    fn run(self, state_dir: Option<&Path>) -> Result<()> {
        match self.command {
            EvaluationSubcommand::Run(args) => run_evaluation_command(args),
            EvaluationSubcommand::Rescore(args) => run_evaluation_rescore_command(
                args.manifest,
                args.results,
                match args.family {
                    RescoreResultsFamily::Evaluation => StoredEvaluationResultsFamily::Evaluation,
                    RescoreResultsFamily::Experiment => StoredEvaluationResultsFamily::Experiment,
                },
                args.objective_profile,
                args.repo,
                args.json,
            ),
            EvaluationSubcommand::Experiment(args) => {
                run_evaluation_experiment_command(args, state_dir)
            }
            EvaluationSubcommand::BenchmarkFixture(args) => {
                run_evaluation_benchmark_fixture_command(args)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum EvaluationSubcommand {
    /// Generate deterministic fixture output for every manifest profile and repetition.
    Run(RunEvaluationArgs),
    /// Re-score validated stored results under a different named objective profile.
    Rescore(RescoreEvaluationArgs),
    /// Run the same goal/spec under multiple profiles through isolated Fake supervise.
    Experiment(RunExperimentArgs),
    /// Generate a reproducible medium-scale multi-module, multi-wave Phase B benchmark fixture and manifest.
    BenchmarkFixture(BenchmarkFixtureArgs),
}

#[derive(Debug, Args)]
struct BenchmarkFixtureArgs {
    /// Target directory where the initialized multi-module Git fixture and manifest.json are written.
    #[arg(long, value_name = "DIR")]
    out_dir: PathBuf,
    /// Optional explicit upper bound on total benchmark cost in USD.
    #[arg(long, value_name = "USD")]
    max_budget_usd: Option<f64>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunEvaluationArgs {
    /// Versioned evaluation manifest JSON.
    manifest: PathBuf,
    /// Hand-authored plan whose exact bytes are bound by the manifest.
    #[arg(long)]
    plan_file: PathBuf,
    /// Reserved source-repository path; unused by the current synthetic fixture runner.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Requested mode; the current runner supports deterministic-fake and refuses real-provider.
    #[arg(
        long,
        default_value = "deterministic-fake",
        value_parser = parse_evaluation_execution
    )]
    execution: crate::evaluation::EvaluationExecution,
    /// Acknowledge future real-provider execution; the current runner still refuses it.
    #[arg(long)]
    allow_real_provider: bool,
    /// Stable seed for deterministic fake evaluation fixtures.
    #[arg(
        long,
        default_value_t = crate::evaluation::COMMITTED_FIXTURE_FAKE_SEED
    )]
    fake_seed: u64,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RescoreResultsFamily {
    /// Stored `EvaluationResults` schema v4 plus an `EvaluationManifest`.
    Evaluation,
    /// Stored `ExperimentResults` schema v2 plus an `ExperimentManifest`.
    Experiment,
}

#[derive(Debug, Args)]
struct RescoreEvaluationArgs {
    /// Versioned manifest matching the selected stored-result family.
    #[arg(value_name = "MANIFEST")]
    manifest: PathBuf,
    /// Validated stored evaluation results to re-score; the input is never overwritten.
    #[arg(long, value_name = "RESULTS")]
    results: PathBuf,
    /// Strict stored-result and manifest schema family.
    #[arg(long, value_enum)]
    family: RescoreResultsFamily,
    /// Named objective profile resolved from the repository override or built-ins.
    #[arg(long, value_name = "NAME")]
    objective_profile: String,
    /// Repository path used only to resolve the named objective profile.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunExperimentArgs {
    /// Versioned experiment manifest binding goal/spec, profiles, and repetitions.
    manifest: PathBuf,
    /// Validate manifest and caller-plan comparison bindings offline, without executing any cell.
    #[arg(long)]
    validate_only: bool,
    /// Owns retained artifacts with --execute-held-out; never the evaluated source repository.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Requested mode; deterministic-fake is the default. real-provider requires the full opt-in
    /// tuple.
    #[arg(
        long,
        default_value = "deterministic-fake",
        value_parser = parse_evaluation_execution
    )]
    execution: crate::evaluation::EvaluationExecution,
    /// Acknowledge real-provider execution; required with --execution real-provider and the rest of
    /// the tuple.
    #[arg(long)]
    allow_real_provider: bool,
    /// Explicitly execute declared local argv in contained candidate copies and retain bound
    /// observations.
    #[arg(long)]
    execute_held_out: bool,
    /// Evaluated Git repository for held-out baselines. Requires --execute-held-out and
    /// --base-commit.
    #[arg(long, value_name = "PATH")]
    source_repo: Option<PathBuf>,
    /// Full 40-character commit object name in --source-repo. Requires --execute-held-out and
    /// --source-repo.
    #[arg(long, value_name = "FULL_OID")]
    base_commit: Option<String>,
    /// Operator-owned supervisor plan outside the evaluated source repository. Required with
    /// real-provider.
    #[arg(long, value_name = "PATH")]
    provider_plan: Option<PathBuf>,
    /// Non-Fake runtime for real-provider held-out execution. Required with real-provider.
    #[arg(long, value_enum)]
    runtime: Option<supervise::SupervisorRuntime>,
    /// Explicit runtime executable. Required with real-provider; never inferred from --source-repo.
    #[arg(long, value_name = "PATH")]
    runtime_bin: Option<PathBuf>,
    /// Additional explicit runtime executable allowlist entries (`RUNTIME=ABSOLUTE_EXECUTABLE`).
    /// Real-provider only. Not a parent-runtime or plan-selection override.
    #[arg(
        long = "additional-runtime-bin",
        value_name = "RUNTIME=ABSOLUTE_EXECUTABLE",
        value_parser = parse_additional_runtime_bin
    )]
    additional_runtime_bin: Vec<crate::evaluation::HeldOutAdditionalRuntimeBinding>,
    /// Dated selection priors and capability evidence inside --source-repo. Real-provider only.
    #[arg(long, value_name = "REPO_RELATIVE_FILE")]
    prior_data: Option<PathBuf>,
    /// Exact reviewed machine-global config. Required with real-provider; never inferred from
    /// --source-repo.
    #[arg(long, value_name = "PATH")]
    machine_global_config: Option<PathBuf>,
    /// Reviewed machine-global runtime root id. Required with real-provider; never inferred from
    /// --source-repo.
    #[arg(long)]
    machine_global_runtime_root_id: Option<String>,
    /// Optional strict upper bound on total experiment spend in USD; enforces manifest budget before execution.
    #[arg(long, value_name = "USD")]
    max_budget_usd: Option<f64>,
    /// Optional explicit upper bound on total experiment wall time in seconds.
    #[arg(long, value_name = "SECONDS")]
    max_wall_time_seconds: Option<u64>,
    /// Optional explicit upper bound on total experiment dispatches across all cells.
    #[arg(long, value_name = "COUNT")]
    max_total_dispatches: Option<u32>,
    /// Optional per-dispatch upper-bound cost estimate in USD paired with --max-budget-usd.
    #[arg(long, value_name = "USD")]
    estimated_cost_per_dispatch_usd: Option<f64>,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn parse_additional_runtime_bin(
    value: &str,
) -> std::result::Result<crate::evaluation::HeldOutAdditionalRuntimeBinding, String> {
    let Some((runtime_name, executable)) = value.split_once('=') else {
        return Err("expected RUNTIME=ABSOLUTE_EXECUTABLE".to_string());
    };
    if runtime_name.is_empty() {
        return Err("additional runtime must not be empty".to_string());
    }
    if executable.is_empty() {
        return Err("additional runtime executable must not be empty".to_string());
    }
    let runtime = supervise::SupervisorRuntime::from_str(runtime_name, false)
        .map_err(|_| format!("unknown additional runtime '{runtime_name}'"))?;
    Ok(crate::evaluation::HeldOutAdditionalRuntimeBinding {
        runtime,
        executable: PathBuf::from(executable),
    })
}

fn resolve_held_out_explicit_source_cli(
    execute_held_out: bool,
    source_repo: Option<PathBuf>,
    base_commit: Option<String>,
) -> Result<Option<crate::evaluation::HeldOutExplicitSourceBaseline>> {
    match (source_repo, base_commit) {
        (Some(source_repo), Some(base_commit)) => {
            if !execute_held_out {
                bail!("--source-repo and --base-commit are accepted only with --execute-held-out");
            }
            Ok(Some(crate::evaluation::HeldOutExplicitSourceBaseline {
                source_repo,
                base_commit,
            }))
        }
        (None, None) => Ok(None),
        _ => bail!("--source-repo and --base-commit must be provided together"),
    }
}

fn run_evaluation_experiment_command(
    args: RunExperimentArgs,
    state_dir: Option<&Path>,
) -> Result<()> {
    if args.validate_only {
        if args.execute_held_out
            || args.allow_real_provider
            || args.execution != crate::evaluation::EvaluationExecution::DeterministicFake
            || args.source_repo.is_some()
            || args.base_commit.is_some()
            || args.runtime.is_some()
            || args.runtime_bin.is_some()
            || !args.additional_runtime_bin.is_empty()
            || args.prior_data.is_some()
            || args.machine_global_config.is_some()
            || args.machine_global_runtime_root_id.is_some()
        {
            bail!("--validate-only refuses execution, source, runtime, prior-data and retention options");
        }
        let plan = args
            .provider_plan
            .as_deref()
            .context("--validate-only requires --provider-plan")?;
        let bytes = BoundedRegularReader::read_tree_no_follow(
            &args.manifest,
            MAX_EVALUATION_MANIFEST_BYTES,
        )?;
        let (manifest, _budget) =
            crate::evaluation::parse_experiment_manifest_with_budget(&bytes, true)?;
        let inputs = crate::evaluation::validate_held_out_comparison_inputs(&manifest, plan)?;
        return print_query_report(&inputs, args.json);
    }
    let held_out_explicit_source_baseline = resolve_held_out_explicit_source_cli(
        args.execute_held_out,
        args.source_repo.clone(),
        args.base_commit.clone(),
    )?;
    let real_provider =
        resolve_held_out_real_provider_cli(&args, held_out_explicit_source_baseline.as_ref())?;
    let manifest_bytes =
        BoundedRegularReader::read_tree_no_follow(&args.manifest, MAX_EVALUATION_MANIFEST_BYTES)
            .with_context(|| {
                format!(
                    "failed to read evaluation experiment manifest {}",
                    args.manifest.display()
                )
            })?;
    let (manifest, persisted_budget) = crate::evaluation::parse_experiment_manifest_with_budget(
        &manifest_bytes,
        real_provider.is_some(),
    )
    .with_context(|| {
        format!(
            "failed to parse evaluation experiment manifest {}",
            args.manifest.display()
        )
    })?;
    let effective_budget = resolve_effective_experiment_budget(
        persisted_budget.as_ref(),
        args.max_budget_usd,
        args.max_wall_time_seconds,
        args.max_total_dispatches,
    )?;
    if let Some(request) = real_provider {
        let source_repo = request.source.source_repo.clone();
        let machine_global_config = request.machine_global_retention.config.clone();
        let execution = args.execution;
        let allow_real_provider = args.allow_real_provider;
        let estimated_cost_per_dispatch_usd = args.estimated_cost_per_dispatch_usd;
        let budget_for_preflight = effective_budget.clone();
        let results =
            crate::evaluation::run_held_out_real_provider_experiment_with_admission_and_budget(
                &manifest,
                request,
                &args.repo,
                effective_budget.as_ref(),
                || {
                    admit_evaluation_repository_state(
                        &args.repo,
                        Some(&source_repo),
                        Some(&machine_global_config),
                        state_dir,
                    )?;
                    let budget = budget_for_preflight.as_ref().context(
                        "real-provider experiment execution requires an explicit cost ceiling (--max-budget-usd or manifest benchmark_budget)",
                    )?;
                    crate::evaluation::enforce_effective_benchmark_budget(
                        &manifest,
                        budget,
                        execution,
                        allow_real_provider,
                        estimated_cost_per_dispatch_usd,
                    )
                },
            )?;
        return print_query_report(&results, args.json);
    }
    if let Some(budget) = effective_budget.as_ref() {
        crate::evaluation::enforce_effective_benchmark_budget(
            &manifest,
            budget,
            args.execution,
            args.allow_real_provider,
            args.estimated_cost_per_dispatch_usd,
        )?;
    }
    if args.execute_held_out {
        admit_evaluation_repository_state(
            &args.repo,
            held_out_explicit_source_baseline
                .as_ref()
                .map(|baseline| baseline.source_repo.as_path()),
            None,
            state_dir,
        )?;
        let results = crate::evaluation::run_experiment_with_held_out_source_and_budget(
            &manifest,
            crate::evaluation::ExperimentRunRequest {
                execution: args.execution,
                allow_real_provider: args.allow_real_provider,
            },
            &args.repo,
            held_out_explicit_source_baseline.as_ref(),
            effective_budget.as_ref(),
        )?;
        return print_query_report(&results, args.json);
    }
    admit_evaluation_repository_state(&args.repo, None, None, state_dir)?;
    let results = crate::evaluation::run_fake_supervise_experiment(
        &manifest,
        crate::evaluation::ExperimentRunRequest {
            execution: args.execution,
            allow_real_provider: args.allow_real_provider,
        },
    )?;
    print_query_report(&results, args.json)
}

fn resolve_effective_experiment_budget(
    persisted_budget: Option<&crate::evaluation::BenchmarkBudget>,
    cli_max_budget_usd: Option<f64>,
    cli_max_wall_time_seconds: Option<u64>,
    cli_max_total_dispatches: Option<u32>,
) -> Result<Option<crate::evaluation::EffectiveBenchmarkBudget>> {
    let mut effective = match persisted_budget {
        Some(budget) => crate::evaluation::EffectiveBenchmarkBudget::from(budget),
        None => crate::evaluation::EffectiveBenchmarkBudget {
            max_total_cost_usd: None,
            max_wall_time_seconds: None,
            max_total_dispatches: None,
            max_amplification_ratio: None,
            require_explicit_real_provider_opt_in: true,
        },
    };
    if let Some(cli_cost) = cli_max_budget_usd {
        if !cli_cost.is_finite() || cli_cost <= 0.0 {
            bail!("--max-budget-usd must be finite and positive");
        }
        effective.max_total_cost_usd = Some(match effective.max_total_cost_usd {
            Some(existing) => existing.min(cli_cost),
            None => cli_cost,
        });
    }
    if let Some(cli_wall) = cli_max_wall_time_seconds {
        if cli_wall == 0 {
            bail!("--max-wall-time-seconds must be greater than zero");
        }
        effective.max_wall_time_seconds = Some(match effective.max_wall_time_seconds {
            Some(existing) => existing.min(cli_wall),
            None => cli_wall,
        });
    }
    if let Some(cli_dispatches) = cli_max_total_dispatches {
        if cli_dispatches == 0 {
            bail!("--max-total-dispatches must be greater than zero");
        }
        effective.max_total_dispatches = Some(match effective.max_total_dispatches {
            Some(existing) => existing.min(cli_dispatches),
            None => cli_dispatches,
        });
    }
    effective.validate()?;
    Ok(effective.has_any_limit().then_some(effective))
}

fn run_evaluation_benchmark_fixture_command(args: BenchmarkFixtureArgs) -> Result<()> {
    let mut spec = crate::evaluation::default_multi_workstream_benchmark_spec();
    if let Some(max_budget_usd) = args.max_budget_usd {
        spec.budget.max_total_cost_usd = max_budget_usd;
    }
    let fixture = crate::evaluation::write_multi_workstream_fixture_bundle(&args.out_dir, &spec)?;
    print_query_report(&fixture, args.json)
}

fn resolve_held_out_real_provider_cli(
    args: &RunExperimentArgs,
    explicit_source: Option<&crate::evaluation::HeldOutExplicitSourceBaseline>,
) -> Result<Option<crate::evaluation::HeldOutRealProviderExperimentRequest>> {
    if args.execution != crate::evaluation::EvaluationExecution::RealProvider {
        if args.provider_plan.is_some()
            || args.runtime.is_some()
            || args.runtime_bin.is_some()
            || !args.additional_runtime_bin.is_empty()
            || args.prior_data.is_some()
            || args.machine_global_config.is_some()
            || args.machine_global_runtime_root_id.is_some()
        {
            bail!(
                "provider plan, runtime, prior-data, and retention options require --execution real-provider"
            );
        }
        return Ok(None);
    }
    if !args.execute_held_out {
        bail!("real-provider held-out execution requires --execute-held-out and the complete opt-in tuple");
    }
    let Some(source) = explicit_source.cloned() else {
        bail!(
            "real-provider held-out execution requires --source-repo and --base-commit; refusing to infer evaluated source from --repo"
        );
    };
    let Some(provider_plan) = args.provider_plan.clone() else {
        bail!("real-provider held-out execution requires --provider-plan");
    };
    let Some(runtime) = args.runtime else {
        bail!("real-provider held-out execution requires --runtime");
    };
    let Some(runtime_bin) = args.runtime_bin.clone() else {
        bail!(
            "real-provider held-out execution requires --runtime-bin; refusing to infer the executable from the source repository"
        );
    };
    let (Some(machine_global_config), Some(machine_global_runtime_root_id)) = (
        args.machine_global_config.clone(),
        args.machine_global_runtime_root_id.clone(),
    ) else {
        bail!(
            "real-provider held-out execution requires --machine-global-config and --machine-global-runtime-root-id; refusing to infer retention roots from the source repository"
        );
    };
    Ok(Some(
        crate::evaluation::HeldOutRealProviderExperimentRequest {
            execution: args.execution,
            allow_real_provider: args.allow_real_provider,
            prior_data: args
                .prior_data
                .as_ref()
                .map(|path| {
                    crate::evaluation::HeldOutPriorDataInput::freeze(&source.source_repo, path)
                })
                .transpose()?,
            source,
            provider_plan,
            runtime,
            runtime_executable: runtime_bin,
            additional_runtime_executables: args.additional_runtime_bin.clone(),
            machine_global_retention: MachineGlobalRetentionBinding {
                config: machine_global_config,
                root_id: machine_global_runtime_root_id,
                owner: "mars-evaluation-experiment".to_string(),
                correction_correlation_id: "held-out-real-provider".to_string(),
            },
        },
    ))
}

#[derive(Debug, Args)]
struct EvalHarnessCommand {
    #[command(subcommand)]
    command: EvalHarnessSubcommand,
}

impl EvalHarnessCommand {
    fn run(self) -> Result<()> {
        match self.command {
            EvalHarnessSubcommand::Run(args) => run_eval_harness_command(args),
            EvalHarnessSubcommand::RunV2(args) => run_eval_harness_v2_from_args(args),
        }
    }
}

#[derive(Debug, Subcommand)]
enum EvalHarnessSubcommand {
    /// Complete each role in a mix through the local fake provider and record outcomes.
    ///
    /// Version 1 manifests run the v1 local-fake path. Version 2 manifests are
    /// routed to the #26 v2 operator path.
    Run(RunEvalHarnessArgs),
    /// Run the #26 eval-harness v2 local-fake operator path with machine-readable output.
    #[command(name = "run-v2")]
    RunV2(RunEvalHarnessArgs),
}

#[derive(Debug, Args)]
struct RunEvalHarnessArgs {
    /// Versioned eval-harness manifest JSON.
    manifest: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Deserialize)]
struct EvalHarnessManifestVersionProbe {
    version: u32,
}

fn eval_harness_manifest_version(bytes: &[u8]) -> Result<u32> {
    let probe = serde_json::from_slice::<EvalHarnessManifestVersionProbe>(bytes)
        .context("failed to parse eval harness manifest version")?;
    Ok(probe.version)
}

fn run_eval_harness_command(args: RunEvalHarnessArgs) -> Result<()> {
    let manifest_bytes = BoundedRegularReader::read_tree_no_follow(
        &args.manifest,
        crate::eval_harness::MAX_MANIFEST_BYTES,
    )
    .with_context(|| {
        format!(
            "failed to read eval harness manifest {}",
            args.manifest.display()
        )
    })?;
    match eval_harness_manifest_version(&manifest_bytes)? {
        crate::eval_harness::EVAL_HARNESS_MANIFEST_VERSION => {
            let manifest =
                crate::eval_harness::parse_manifest(&manifest_bytes).with_context(|| {
                    format!(
                        "failed to parse eval harness manifest {}",
                        args.manifest.display()
                    )
                })?;
            let results = crate::eval_harness::run_local_fake_harness(&manifest)?;
            print_query_report(&results, args.json)
        }
        crate::eval_harness::EVAL_HARNESS_MANIFEST_V2_VERSION => {
            run_eval_harness_v2_command(&args.manifest, &manifest_bytes, args.json)
        }
        found => bail!(
            "unsupported eval harness manifest version {found}; supported versions are {} and {}",
            crate::eval_harness::EVAL_HARNESS_MANIFEST_VERSION,
            crate::eval_harness::EVAL_HARNESS_MANIFEST_V2_VERSION
        ),
    }
}

fn run_eval_harness_v2_from_args(args: RunEvalHarnessArgs) -> Result<()> {
    let manifest_bytes = BoundedRegularReader::read_tree_no_follow(
        &args.manifest,
        crate::eval_harness::MAX_MANIFEST_BYTES,
    )
    .with_context(|| {
        format!(
            "failed to read eval harness v2 manifest {}",
            args.manifest.display()
        )
    })?;
    run_eval_harness_v2_command(&args.manifest, &manifest_bytes, args.json)
}

fn run_eval_harness_v2_command(path: &Path, manifest_bytes: &[u8], json: bool) -> Result<()> {
    let manifest = crate::eval_harness::parse_manifest_v2(manifest_bytes).with_context(|| {
        format!(
            "failed to parse eval harness v2 manifest {}",
            path.display()
        )
    })?;
    let results = execute_eval_harness_v2_operator_path(&manifest)?;
    print_query_report(&results, json)
}

/// Route the #26 v2 operator path through the comparable local-fake executor.
fn execute_eval_harness_v2_operator_path(
    manifest: &crate::eval_harness::EvalHarnessManifestV2,
) -> Result<Value> {
    let results =
        crate::eval_harness::execute_v2_local_fake(manifest).map_err(anyhow::Error::from)?;
    serde_json::to_value(results).context("failed to serialize eval-harness v2 result")
}

const SUPERVISE_SNIFF_RUNTIME_REQUIRED: &str =
    "supervise run has no loadable plan at sniff time; pass --runtime";
const SUPERVISE_REAUDIT_RUNTIME_REQUIRED: &str = "supervise re-audit requires --runtime";

/// Resolve the omitted `--runtime` default from a loadable supervisor plan.
///
/// A loaded assignment that omits `runtime` still defaults to Codex. Missing,
/// unparsable, `--from-goal`, and `--literal-goal` plans fail closed and require
/// an explicit `--runtime`. DecisionRef load errors stay DecisionRef errors.
fn sniff_supervise_runtime_from_plan(
    plan_file: &Path,
    repo: &Path,
) -> Result<supervise::SupervisorRuntime> {
    match supervise::load_supervisor_plan_file_in_repo(plan_file, repo) {
        Ok(plan) => Ok(plan
            .assignments
            .first()
            .and_then(|assignment| assignment.runtime)
            .unwrap_or(supervise::SupervisorRuntime::Codex)),
        Err(error) if decision_ref_error_in_chain(&error) => Err(error),
        Err(error) => Err(error.context(SUPERVISE_SNIFF_RUNTIME_REQUIRED)),
    }
}

fn decision_ref_error_in_chain(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<DecisionRefError>().is_some())
}

/// Add capacity alongside the existing registry commands without changing their
/// storage/verification semantics or their included implementation.
#[derive(Debug, Args)]
#[command(
    after_help = "Capacity is a read-only hint, never a reservation or placement authorization. Protected, busy, stale, uncertain or unqualified hosts advertise zero. Snapshot mode is offline inspection only. Pairing and rotation require prior out-of-band identity verification; verify checks supplied public metadata, not a network handshake."
)]
struct PeerCapacityCommand {
    #[arg(long, global = true, value_name = "PATH")]
    registry: Option<PathBuf>,
    #[arg(long, global = true, default_value = "local")]
    owner: String,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: PeerCapacitySubcommand,
}

#[derive(Debug, Subcommand)]
enum PeerCapacitySubcommand {
    /// Read local resources and fresh operator evidence; missing evidence means zero.
    Capacity(PeerCapacityArgs),
    #[command(flatten)]
    Registry(PeerSubcommand),
}

#[derive(Debug, Args)]
struct PeerCapacityArgs {
    /// Filesystem whose available space is sampled. No file is written.
    #[arg(long, default_value = ".", conflicts_with_all = ["snapshot", "ssh_target"])]
    disk_path: PathBuf,
    /// Explicit owner-private, host-bound activity and exact runtime/role evidence.
    #[arg(long, conflicts_with_all = ["snapshot", "ssh_target"])]
    evidence: Option<PathBuf>,
    /// Evaluate a captured snapshot offline; output is labelled snapshot, not authenticated.
    #[arg(long, conflicts_with = "ssh_target")]
    snapshot: Option<PathBuf>,
    /// Explicit paired/pinned target JSON. Requires --registry; never falls back locally.
    #[arg(long, value_name = "PATH")]
    ssh_target: Option<PathBuf>,
    /// Bound both advertisement lifetime and accepted observation age (1-300 seconds).
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
    ttl_secs: u64,
}

impl PeerCapacityCommand {
    fn run(self) -> Result<()> {
        let args = match self.command {
            PeerCapacitySubcommand::Capacity(args) => args,
            PeerCapacitySubcommand::Registry(command) => {
                return PeerCommand {
                    registry: self.registry,
                    owner: self.owner,
                    json: self.json,
                    command,
                }
                .run();
            }
        };
        use crate::peer_capacity::{self, PeerCapacityQueryInput};
        let result = (|| -> Result<()> {
            let input = PeerCapacityQueryInput {
                now_unix_secs: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .context("capacity clock unavailable")?
                    .as_secs(),
                ttl_secs: args.ttl_secs,
            };
            let report = if let Some(path) = args.ssh_target {
                let registry = self
                    .registry
                    .context("remote capacity requires --registry; no ambient trust fallback")?;
                let store = crate::peer_registry::PeerRegistryStore::new(registry, &self.owner)?;
                let target = peer_capacity::read_capacity_json::<
                    peer_capacity::PairedSshCapacityTarget,
                >(&path)
                .map_err(|_| {
                    anyhow::anyhow!("invalid or unavailable bounded SSH capacity target")
                })?;
                peer_capacity::probe_paired_ssh_capacity(&store, &target, input).map_err(|_| {
                    anyhow::anyhow!("paired SSH capacity probe refused; no fallback was attempted")
                })?
            } else if let Some(path) = args.snapshot {
                let snapshot = peer_capacity::read_capacity_json::<
                    peer_capacity::PeerCapacitySnapshot,
                >(&path)
                .map_err(|_| anyhow::anyhow!("invalid or unavailable bounded capacity snapshot"))?;
                peer_capacity::CapacityReport::from_snapshot(snapshot, input)
            } else {
                peer_capacity::probe_local_capacity(
                    &args.disk_path,
                    args.evidence.as_deref(),
                    input,
                )
            };
            print_query_report(&report, self.json)
        })();
        if self.json && result.is_err() {
            eprintln!(
                "{}",
                serde_json::json!({"status":"refused", "code":"capacity_probe_refused", "reason":"capacity probe unavailable, invalid or untrusted; no fallback was attempted"})
            );
        }
        result
    }
}

#[cfg(test)]
mod peer_capacity_cli_tests {
    use super::*;

    #[test]
    fn capacity_routes_without_repository_or_pairing_for_local_probe() -> Result<()> {
        for binary in ["mars", "multi-agent-runtime-system"] {
            let routed = route_literal_instruction_args([binary, "peer", "capacity", "--json"]);
            let cli = Cli::try_parse_from(routed)?;
            gate_repository_state_selection(&cli.matches, None)?;
            assert!(matches!(
                cli.command,
                Command::Peer(PeerCapacityCommand {
                    command: PeerCapacitySubcommand::Capacity(_),
                    ..
                })
            ));
        }
        Ok(())
    }

    #[test]
    fn capacity_refuses_ambiguous_modes_and_unbounded_lifetimes() {
        for args in [
            vec!["--snapshot", "snapshot.json", "--ssh-target", "target.json"],
            vec!["--evidence", "evidence.json", "--snapshot", "snapshot.json"],
            vec!["--ttl-secs", "0"],
            vec!["--ttl-secs", "301"],
            vec!["--ssh-command", "ssh host"],
        ] {
            assert!(
                Cli::try_parse_from([vec!["mars", "peer", "capacity"], args].concat()).is_err()
            );
        }
    }

    #[test]
    fn plan_from_goal_live_planner_flags_parse_and_validate_bounds() -> Result<()> {
        let parsed = Cli::try_parse_from([
            "mars",
            "plan",
            "--from-goal",
            "goal.md",
            "--live-planner",
            "--live-planner-runtime",
            "claude-code",
            "--live-planner-max-refinement-rounds",
            "2",
            "--json",
        ])?;
        let Command::Plan(args) = parsed.command else {
            bail!("expected plan command");
        };
        assert!(args.live_planner);
        assert_eq!(
            args.live_planner_runtime,
            Some(supervise::SupervisorRuntime::ClaudeCode)
        );
        assert_eq!(args.live_planner_max_refinement_rounds, Some(2));
        assert!(args.json);

        // --live-planner requires --from-goal and conflicts with task_file and --shard-preview.
        assert!(Cli::try_parse_from(["mars", "plan", "plan.json", "--live-planner"]).is_err());
        assert!(Cli::try_parse_from([
            "mars",
            "plan",
            "--from-goal",
            "goal.md",
            "--shard-preview",
            "--live-planner"
        ])
        .is_err());
        // --live-planner-runtime requires --live-planner.
        assert!(Cli::try_parse_from([
            "mars",
            "plan",
            "--from-goal",
            "goal.md",
            "--live-planner-runtime",
            "gemini-cli"
        ])
        .is_err());

        // Default deterministic `mars plan --from-goal` (without --live-planner) stays fail-closed
        // on a greenfield repository with 0 matching files.
        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let goal = tempfile::NamedTempFile::new()?;
        std::fs::write(
            goal.path(),
            "Create a brand new Python package under src/app.py.",
        )?;
        let deterministic = Cli::try_parse_from([
            "mars",
            "plan",
            "--repo",
            temp.path().to_str().context("utf8 repo path")?,
            "--from-goal",
            goal.path().to_str().context("utf8 goal path")?,
        ])?;
        let Command::Plan(det_args) = deterministic.command else {
            bail!("expected plan command");
        };
        assert!(!det_args.live_planner);
        assert!(run_supervise_command(SuperviseSubcommand::Plan(det_args), None, None).is_err());

        // Unsupported live planner runtime fails closed cleanly before launching anything.
        let bad_runtime = Cli::try_parse_from([
            "mars",
            "plan",
            "--repo",
            temp.path().to_str().context("utf8 repo path")?,
            "--from-goal",
            goal.path().to_str().context("utf8 goal path")?,
            "--live-planner",
            "--live-planner-runtime",
            "grok",
        ])?;
        let Command::Plan(bad_args) = bad_runtime.command else {
            bail!("expected plan command");
        };
        assert!(run_supervise_command(SuperviseSubcommand::Plan(bad_args), None, None).is_err());

        // --default-machine-global parses on `mars plan` and conflicts with explicit config flags.
        let default_mg = Cli::try_parse_from([
            "mars",
            "plan",
            "--from-goal",
            "goal.md",
            "--live-planner",
            "--default-machine-global",
            "--json",
        ])?;
        let Command::Plan(default_mg_args) = default_mg.command else {
            bail!("expected plan command");
        };
        assert!(default_mg_args.default_machine_global);
        assert!(Cli::try_parse_from([
            "mars",
            "plan",
            "--from-goal",
            "goal.md",
            "--live-planner",
            "--default-machine-global",
            "--machine-global-config",
            "/tmp/mg.json",
        ])
        .is_err());

        // Missing machine-global binding fails early with an actionable error instead of
        // defaulting to `<repo>/mars-machine-global.json`.
        let missing_mg = Cli::try_parse_from([
            "mars",
            "plan",
            "--repo",
            temp.path().to_str().context("utf8 repo path")?,
            "--from-goal",
            goal.path().to_str().context("utf8 goal path")?,
            "--live-planner",
        ])?;
        let Command::Plan(missing_mg_args) = missing_mg.command else {
            bail!("expected plan command");
        };
        let err = execute_supervise_plan(missing_mg_args, None)
            .err()
            .context("missing machine-global binding must fail early")?;
        let err_text = format!("{err:#}");
        assert!(
            err_text.contains("--machine-global-config")
                && err_text.contains("--default-machine-global"),
            "expected actionable machine-global binding error, got: {err_text}"
        );
        assert!(
            !err_text.contains("mars-machine-global.json"),
            "must not fall back to <repo>/mars-machine-global.json: {err_text}"
        );

        // Runtime binary resolution must never forward Codex's `--runtime-bin` to a
        // non-Codex `--live-planner-runtime`.
        let custom_codex = PathBuf::from("/opt/custom/codex");
        let custom_claude = PathBuf::from("/opt/custom/claude");
        let extra = vec![(
            supervise::SupervisorRuntime::ClaudeCode,
            custom_claude.clone(),
        )];
        assert_eq!(
            resolve_live_planner_runtime_bin(
                Some(supervise::SupervisorRuntime::ClaudeCode),
                Some(supervise::SupervisorRuntime::Codex),
                Some(&custom_codex),
                &[],
            ),
            None
        );
        assert_eq!(
            resolve_live_planner_runtime_bin(
                Some(supervise::SupervisorRuntime::GeminiCli),
                None,
                Some(&custom_codex),
                &[],
            ),
            None
        );
        assert_eq!(
            resolve_live_planner_runtime_bin(
                Some(supervise::SupervisorRuntime::ClaudeCode),
                Some(supervise::SupervisorRuntime::Codex),
                Some(&custom_codex),
                &extra,
            ),
            Some(custom_claude.as_path())
        );
        assert_eq!(
            resolve_live_planner_runtime_bin(
                Some(supervise::SupervisorRuntime::Codex),
                Some(supervise::SupervisorRuntime::Codex),
                Some(&custom_codex),
                &[],
            ),
            Some(custom_codex.as_path())
        );
        Ok(())
    }

    #[test]
    fn plan_from_goal_live_planner_end_to_end_with_fake_runner_emits_validated_plan_json(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        let repository = git2::Repository::init(&repo)?;
        {
            let mut config = repository.config()?;
            config.set_str("user.name", "mars test")?;
            config.set_str("user.email", "mars-test@example.invalid")?;
        }
        std::fs::create_dir_all(repo.join("src"))?;
        std::fs::create_dir_all(repo.join("tests"))?;
        std::fs::write(repo.join("README.md"), "# greenfield repo\n")?;
        {
            let mut index = repository.index()?;
            index.add_path(Path::new("README.md"))?;
            index.write()?;
            let tree = repository.find_tree(index.write_tree()?)?;
            let sig = git2::Signature::now("mars test", "mars-test@example.invalid")?;
            repository.commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])?;
        }
        let goal = temp.path().join("goal.md");
        std::fs::write(
            &goal,
            "- Define src/schema.py.\n- Implement src/core.py.\n- Add tests/test_core.py.\n",
        )?;
        let mg_config = temp.path().join("machine-global.json");
        std::fs::write(
            &mg_config,
            serde_json::to_vec(&crate::machine_global::MachineGlobalConfig {
                version: 1,
                state_root: temp.path().join("machine-state"),
                repository_state_root: None,
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mg_config, std::fs::Permissions::from_mode(0o600))?;
        }

        let reply_json = serde_json::json!({
            "assignments": [
                {
                    "id": "schema",
                    "task": "Create src/schema.py.",
                    "fragment_ids": ["fragment-001"],
                    "assigned_paths": [],
                    "new_files": ["src/schema.py"]
                },
                {
                    "id": "impl",
                    "task": "Implement src/core.py.",
                    "fragment_ids": ["fragment-002"],
                    "assigned_paths": [],
                    "new_files": ["src/core.py"],
                    "depends_on": ["schema"]
                },
                {
                    "id": "tests",
                    "task": "Add tests/test_core.py.",
                    "fragment_ids": ["fragment-003"],
                    "assigned_paths": [],
                    "new_files": ["tests/test_core.py"],
                    "depends_on": ["impl"]
                }
            ]
        })
        .to_string();

        let parsed = Cli::try_parse_from([
            "mars",
            "plan",
            "--repo",
            repo.to_str().context("utf8 repo path")?,
            "--from-goal",
            goal.to_str().context("utf8 goal path")?,
            "--live-planner",
            "--live-planner-runtime",
            "claude-code",
            "--machine-global-config",
            mg_config.to_str().context("utf8 mg config path")?,
            "--machine-global-runtime-root-id",
            "runtime-custom",
            "--json",
        ])?;
        let Command::Plan(plan_args) = parsed.command else {
            bail!("expected plan command");
        };

        let expected_mg_config = mg_config.clone();
        let output = supervise::live_planner::with_test_plan_and_bind_override(
            move |launch| {
                assert_eq!(launch.machine_global_retention.config, expected_mg_config);
                assert_eq!(launch.machine_global_retention.root_id, "runtime-custom");
                assert_eq!(
                    launch.runtime,
                    Some(supervise::SupervisorRuntime::ClaudeCode)
                );
                assert!(
                    launch.runtime_bin.is_none(),
                    "non-Codex live planner without --runtime-bin must leave runtime_bin None"
                );
                supervise::live_planner::plan_and_bind_with_fake_runner_for_cli_test(
                    launch,
                    &reply_json,
                )
            },
            || execute_supervise_plan(plan_args, None),
        )?;

        let SupervisePlanOutput::Rendered(plan_doc) = output else {
            bail!("expected rendered plan JSON output");
        };
        let plan_json = serde_json::to_value(&*plan_doc)?;
        let assignments = plan_json
            .get("assignments")
            .and_then(Value::as_array)
            .context("rendered plan JSON missing assignments array")?;
        let ids = assignments
            .iter()
            .filter_map(|item| item.get("id").and_then(Value::as_str))
            .collect::<Vec<_>>();
        assert_eq!(ids, vec!["schema", "impl", "tests"]);
        assert_eq!(
            assignments[0].get("assigned_paths"),
            Some(&serde_json::json!(["src/schema.py"]))
        );
        assert_eq!(assignments[0].get("depends_on"), None);
        assert_eq!(
            assignments[1].get("assigned_paths"),
            Some(&serde_json::json!(["src/core.py"]))
        );
        assert_eq!(
            assignments[1].get("depends_on"),
            Some(&serde_json::json!(["schema"]))
        );
        assert_eq!(
            assignments[2].get("assigned_paths"),
            Some(&serde_json::json!(["tests/test_core.py"]))
        );
        assert_eq!(
            assignments[2].get("depends_on"),
            Some(&serde_json::json!(["impl"]))
        );
        assert_eq!(
            plan_json.get("dependency_waves"),
            Some(&serde_json::json!([["schema"], ["impl"], ["tests"]]))
        );
        Ok(())
    }

    #[cfg(unix)]
    fn cli_live_planner_operator_prior_snapshot_json() -> Result<String> {
        let models = [
            ("codex", "cli-operator-empty-baseline-codex"),
            ("claude-code", "cli-operator-empty-baseline-claude"),
        ];
        let prior_rows = models
            .iter()
            .map(|(runtime, model)| {
                serde_json::json!({
                    "runtime": runtime,
                    "model": model,
                    "observed_on": "2026-10-29",
                    "source_id": "cli-live-planner-empty-baseline-test",
                    "prior_scope": "operator dated prior for CLI live planner empty-baseline test",
                    "limitations": ["test fixture only"],
                    "prohibited": false,
                    "prohibition_reason": null,
                    "prohibited_authority_roles": [],
                    "long_context_eligible": true,
                    "task_shape_ceiling": {
                        "boundedness": ["tightly_bounded", "bounded", "cross_cutting"],
                        "maximum_risk": "critical",
                        "maximum_context": "long",
                        "maximum_horizon": "long"
                    },
                    "strong_gate_fallback_efforts": [],
                    "strength_rank": 90,
                    "api_pricing": {
                        "input_microusd_per_mtok": 2000000,
                        "cached_input_microusd_per_mtok": 500000,
                        "output_microusd_per_mtok": 8000000
                    },
                    "class_fit": [
                        {
                            "task_class": "review_gate",
                            "effort": "medium",
                            "quality_basis_points": 9200,
                            "sample_size": 4,
                            "execution_cost_microunits": 10000,
                            "review_cost_microunits": 0,
                            "rework_cost_microunits": 0,
                            "rereview_cost_microunits": 0
                        },
                        {
                            "task_class": "localized_code_change",
                            "effort": "medium",
                            "quality_basis_points": 9200,
                            "sample_size": 4,
                            "execution_cost_microunits": 10000,
                            "review_cost_microunits": 0,
                            "rework_cost_microunits": 0,
                            "rereview_cost_microunits": 0
                        }
                    ],
                    "authority_evidence": [],
                    "one_shot_environment_fallbacks": []
                })
            })
            .collect::<Vec<_>>();
        let capability_rows = models
            .iter()
            .map(|(_, model)| {
                serde_json::json!({
                    "model": model,
                    "capability": "general_judgment",
                    "eligible": true,
                    "evidence": "operator-declared CLI live planner capability fixture",
                    "as_of": "2026-10-29"
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 1,
            "dataset_id": "cli-operator-live-planner-priors",
            "revision": "baseline.1+cli-operator-live-planner",
            "published_on": "2026-10-29",
            "models": prior_rows,
            "capability_policy": {
                "id": "cli-operator-live-planner-capability-v1",
                "version": 1,
                "source": "operator-owned dated capability fixture",
                "models": capability_rows
            }
        }))?)
    }

    #[test]
    fn plan_from_goal_live_planner_prior_data_parses_and_routes_through_dry_run() -> Result<()> {
        let parsed = Cli::try_parse_from([
            "mars",
            "plan",
            "--from-goal",
            "goal.md",
            "--live-planner",
            "--prior-data",
            "priors.json",
        ])?;
        let Command::Plan(args) = parsed.command else {
            bail!("expected plan command");
        };
        assert!(args.live_planner);
        assert_eq!(args.prior_data, Some(PathBuf::from("priors.json")));

        let omitted =
            Cli::try_parse_from(["mars", "plan", "--from-goal", "goal.md", "--live-planner"])?;
        let Command::Plan(omitted_args) = omitted.command else {
            bail!("expected plan command");
        };
        assert_eq!(omitted_args.prior_data, None);

        let dry_run = Cli::try_parse_from(route_literal_instruction_args([
            "mars",
            "run",
            "--dry-run",
            "--from-goal",
            "goal.md",
            "--live-planner",
            "--prior-data",
            "priors.json",
        ]))?;
        let Command::Plan(dry_run_args) = dry_run.command else {
            bail!("expected dry-run plan command");
        };
        assert!(dry_run_args.live_planner);
        assert_eq!(dry_run_args.prior_data, Some(PathBuf::from("priors.json")));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn plan_and_run_live_planner_thread_prior_data_against_empty_baseline_and_fail_closed_on_invalid_paths(
    ) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        let repository = git2::Repository::init(&repo)?;
        {
            let mut config = repository.config()?;
            config.set_str("user.name", "mars test")?;
            config.set_str("user.email", "mars-test@example.invalid")?;
        }
        std::fs::create_dir_all(repo.join("src"))?;
        std::fs::write(repo.join("README.md"), "# greenfield repo\n")?;
        std::fs::write(
            repo.join("priors.json"),
            cli_live_planner_operator_prior_snapshot_json()?,
        )?;
        {
            let mut index = repository.index()?;
            index.add_path(Path::new("README.md"))?;
            index.add_path(Path::new("priors.json"))?;
            index.write()?;
            let tree = repository.find_tree(index.write_tree()?)?;
            let sig = git2::Signature::now("mars test", "mars-test@example.invalid")?;
            repository.commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])?;
        }
        let goal = temp.path().join("goal.md");
        std::fs::write(&goal, "- Create src/app.py.\n")?;
        let mg_config = temp.path().join("machine-global.json");
        std::fs::write(
            &mg_config,
            serde_json::to_vec(&crate::machine_global::MachineGlobalConfig {
                version: 1,
                state_root: temp.path().join("machine-state"),
                repository_state_root: None,
                supervisor_worktree_root: None,
                roots: Vec::new(),
            })?,
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mg_config, std::fs::Permissions::from_mode(0o600))?;
        }
        let reply_json = serde_json::json!({
            "assignments": [
                {
                    "id": "app",
                    "task": "Create src/app.py.",
                    "fragment_ids": ["fragment-001"],
                    "assigned_paths": [],
                    "new_files": ["src/app.py"]
                }
            ]
        })
        .to_string();

        let repo_str = repo.to_str().context("utf8 repo path")?;
        let goal_str = goal.to_str().context("utf8 goal path")?;
        let mg_str = mg_config.to_str().context("utf8 mg config path")?;

        supervise::live_planner::with_production_empty_baseline_priors_for_cli_test(
            || -> Result<()> {
                // Without --prior-data, live planner selection fails closed against the empty
                // embedded baseline with explicit --prior-data guidance.
                let missing_prior = Cli::try_parse_from([
                    "mars",
                    "plan",
                    "--repo",
                    repo_str,
                    "--from-goal",
                    goal_str,
                    "--live-planner",
                    "--live-planner-runtime",
                    "claude-code",
                    "--machine-global-config",
                    mg_str,
                    "--machine-global-runtime-root-id",
                    "runtime-custom",
                ])?;
                let Command::Plan(missing_prior_args) = missing_prior.command else {
                    bail!("expected plan command");
                };
                let reply_for_missing = reply_json.clone();
                let err = supervise::live_planner::with_test_plan_and_bind_override(
                    move |launch| {
                        assert_eq!(launch.prior_data_relative_path(), None);
                        supervise::live_planner::plan_and_bind_with_fake_runner_for_cli_test(
                            launch,
                            &reply_for_missing,
                        )
                    },
                    || execute_supervise_plan(missing_prior_args, None),
                )
                .err()
                .context("empty baseline without --prior-data must fail closed")?;
                let err_text = format!("{err:#}");
                assert!(
                    err_text.contains("embedded model priors are empty")
                        && err_text.contains("--prior-data"),
                    "expected --prior-data refusal guidance, got: {err_text}"
                );

                // Invalid or out-of-repo --prior-data paths fail closed before any planner turn.
                for bad_prior in ["../escape.json", "missing.json"] {
                    let bad_live = Cli::try_parse_from([
                        "mars",
                        "plan",
                        "--repo",
                        repo_str,
                        "--from-goal",
                        goal_str,
                        "--live-planner",
                        "--prior-data",
                        bad_prior,
                        "--machine-global-config",
                        mg_str,
                        "--machine-global-runtime-root-id",
                        "runtime-custom",
                    ])?;
                    let Command::Plan(bad_live_args) = bad_live.command else {
                        bail!("expected plan command");
                    };
                    let override_called = std::rc::Rc::new(std::cell::Cell::new(false));
                    let override_called_flag = override_called.clone();
                    let err = supervise::live_planner::with_test_plan_and_bind_override(
                        move |_| {
                            override_called_flag.set(true);
                            bail!("override must not run on invalid --prior-data")
                        },
                        || execute_supervise_plan(bad_live_args, None),
                    );
                    assert!(
                        err.is_err(),
                        "bad prior path '{bad_prior}' must fail closed"
                    );
                    assert!(
                        !override_called.get(),
                        "invalid --prior-data '{bad_prior}' must fail before live planner dispatch"
                    );

                    // Deterministic plan mode must also reject invalid/out-of-repo --prior-data.
                    let bad_det = Cli::try_parse_from([
                        "mars",
                        "plan",
                        "--repo",
                        repo_str,
                        "--from-goal",
                        goal_str,
                        "--prior-data",
                        bad_prior,
                    ])?;
                    let Command::Plan(bad_det_args) = bad_det.command else {
                        bail!("expected plan command");
                    };
                    assert!(execute_supervise_plan(bad_det_args, None).is_err());
                }

                // With a valid repository-relative --prior-data snapshot, `mars plan --from-goal
                // --live-planner` succeeds against the empty baseline for both Codex and adapter
                // runtimes.
                for runtime_arg in ["claude-code", "codex"] {
                    let valid = Cli::try_parse_from([
                        "mars",
                        "plan",
                        "--repo",
                        repo_str,
                        "--from-goal",
                        goal_str,
                        "--live-planner",
                        "--live-planner-runtime",
                        runtime_arg,
                        "--prior-data",
                        "priors.json",
                        "--machine-global-config",
                        mg_str,
                        "--machine-global-runtime-root-id",
                        "runtime-custom",
                        "--json",
                    ])?;
                    let Command::Plan(valid_args) = valid.command else {
                        bail!("expected plan command");
                    };
                    let reply_for_valid = reply_json.clone();
                    let output = supervise::live_planner::with_test_plan_and_bind_override(
                        move |launch| {
                            assert_eq!(
                                launch.prior_data_relative_path(),
                                Some(Path::new("priors.json"))
                            );
                            supervise::live_planner::plan_and_bind_with_fake_runner_for_cli_test(
                                launch,
                                &reply_for_valid,
                            )
                        },
                        || execute_supervise_plan(valid_args, None),
                    )?;
                    let SupervisePlanOutput::Rendered(plan_doc) = output else {
                        bail!("expected rendered plan JSON output for {runtime_arg}");
                    };
                    let plan_json = serde_json::to_value(&*plan_doc)?;
                    let assignments = plan_json
                        .get("assignments")
                        .and_then(Value::as_array)
                        .context("rendered plan JSON missing assignments array")?;
                    assert_eq!(assignments.len(), 1);
                    assert_eq!(
                        assignments[0].get("assigned_paths"),
                        Some(&serde_json::json!(["src/app.py"]))
                    );
                }

                // `mars run --from-goal --live-planner --prior-data` threads the frozen operator
                // prior snapshot into `LivePlannerLaunch`.
                let run_cli = Cli::try_parse_from([
                    "mars",
                    "run",
                    "--repo",
                    repo_str,
                    "--from-goal",
                    goal_str,
                    "--live-planner",
                    "--live-planner-runtime",
                    "claude-code",
                    "--prior-data",
                    "priors.json",
                    "--machine-global-config",
                    mg_str,
                    "--machine-global-runtime-root-id",
                    "runtime-custom",
                ])?;
                let Command::Run(run_args) = run_cli.command else {
                    bail!("expected run command");
                };
                let observed_run_prior = std::rc::Rc::new(std::cell::RefCell::new(None));
                let observed_run_prior_ref = observed_run_prior.clone();
                let run_err = supervise::live_planner::with_test_plan_and_bind_override(
                    move |launch| {
                        *observed_run_prior_ref.borrow_mut() =
                            launch.prior_data_relative_path().map(Path::to_path_buf);
                        Ok(supervise::live_planner::LivePlannerOutcome::NeedsOwner(
                            crate::planning::OwnerQuestion {
                                question: "Confirm prior-data forwarding in run?".to_string(),
                                reason: None,
                                options: Vec::new(),
                            },
                        ))
                    },
                    || run_supervise_command(SuperviseSubcommand::Run(*run_args), None, None),
                )
                .err()
                .context("needs_owner live planner outcome must stop run cleanly")?;
                assert!(
                    format!("{run_err:#}").contains("Confirm prior-data forwarding in run?"),
                    "unexpected run error: {run_err:#}"
                );
                assert_eq!(
                    observed_run_prior.borrow().as_deref(),
                    Some(Path::new("priors.json"))
                );
                Ok(())
            },
        )
    }
}

include!("cli/part2.rs");

#[path = "cli_account.rs"]
mod account_commands;
mod darwin_vm_guest;
mod session_commands;
mod setup_commands;
mod steering_commands;
use account_commands::AccountCommand;
use darwin_vm_guest::DarwinVmGuestArgs;
use session_commands::SessionCommand;
use setup_commands::{SetupCommand, WslCommand};
use steering_commands::SteerCommand;

#[cfg(test)]
fn expect_supervise_command(command: Command) -> SuperviseCommand {
    let Command::Supervise(supervise) = command else {
        panic!("expected supervise command");
    };
    *supervise
}

#[cfg(test)]
mod cli_integration_tests {
    use super::*;

    #[test]
    fn run_dry_run_routes_to_the_plan_parser() -> Result<()> {
        for prefix in [
            vec!["mars", "run"],
            vec!["mars", "--state-dir", "/srv/state", "run"],
            vec!["mars", "--state-dir=/srv/state", "run"],
        ] {
            let state_selected = prefix.len() > 2;
            let argv = prefix.into_iter().chain([
                "--dry-run",
                "--from-goal",
                "goal file.md",
                "--machine-global-config",
                "/srv/config.json",
            ]);
            let cli = Cli::try_parse_from(route_literal_instruction_args(argv))?;
            let Command::Plan(args) = cli.command else {
                panic!("dry run must use plan admission and dispatch");
            };
            assert_eq!(args.from_goal.as_deref(), Some(Path::new("goal file.md")));
            assert_eq!(
                cli.state_dir.as_deref(),
                state_selected.then_some(Path::new("/srv/state"))
            );
        }
        let argv = ["mars", "run", "--dry-run", "plan.json", "--runtime", "fake"];
        assert!(Cli::try_parse_from(route_literal_instruction_args(argv)).is_err());

        // --dry-run at any option position before `--` rewrites cleanly to `mars plan`.
        let rewritten = route_literal_instruction_args([
            "mars",
            "run",
            "--repo",
            "/tmp/r",
            "--from-goal",
            "goal.md",
            "--dry-run",
        ]);
        assert_eq!(
            rewritten,
            vec![
                OsString::from("mars"),
                OsString::from("plan"),
                OsString::from("--repo"),
                OsString::from("/tmp/r"),
                OsString::from("--from-goal"),
                OsString::from("goal.md"),
            ]
        );
        let parsed = Cli::try_parse_from(rewritten)?;
        let Command::Plan(plan_args) = parsed.command else {
            panic!("trailing --dry-run must rewrite to Command::Plan");
        };
        assert_eq!(plan_args.repo, Path::new("/tmp/r"));
        assert_eq!(plan_args.from_goal.as_deref(), Some(Path::new("goal.md")));

        // Flag values and arguments after `--` are never misidentified as `--dry-run`.
        let literal_value =
            route_literal_instruction_args(["mars", "run", "--literal-goal", "--dry-run"]);
        assert_eq!(literal_value[1], OsString::from("run"));
        let after_double_dash = route_literal_instruction_args(["mars", "run", "--", "--dry-run"]);
        assert_eq!(after_double_dash[1], OsString::from("run"));
        Ok(())
    }
    #[test]
    fn sharded_preview_requires_goal_file_and_parses_through_dry_run() -> Result<()> {
        let argv = [
            "mars",
            "run",
            "--dry-run",
            "--from-goal",
            "explore.json",
            "--shard-preview",
            "--json",
        ];
        let cli = Cli::try_parse_from(route_literal_instruction_args(argv))?;
        let Command::Plan(args) = cli.command else {
            bail!("expected dry-run plan");
        };
        assert!(args.shard_preview);
        assert!(args.json);
        assert!(Cli::try_parse_from(["mars", "plan", "plan.json", "--shard-preview"]).is_err());

        let (repo, _) = crate::sharding::tests::fixture(&[("README.md", "tracked")])?;
        let goal = tempfile::NamedTempFile::new()?;
        std::fs::write(
            goal.path(),
            r#"{"kind":"sharded_exploration","task":"Inventory tracked files"}"#,
        )?;
        let args = PlanSuperviseArgs {
            from_goal: Some(goal.path().to_path_buf()),
            repo: repo.path().to_path_buf(),
            machine_global_config: None,
            ..args
        };
        run_supervise_command(SuperviseSubcommand::Plan(args), None, None)
    }

    #[test]
    fn catalog_only_refresh_is_an_explicit_account_scoped_command() -> Result<()> {
        let parsed = Cli::try_parse_from(["mars", "refresh-codex-models", "--account-id", "work"])?;
        let Command::RefreshCodexModels(args) = parsed.command else {
            panic!("expected catalog-only refresh");
        };
        assert_eq!(args.account_id, "work");
        assert!(args.data_dir.is_none());
        assert_eq!(args.repo, Path::new("."));
        assert!(Cli::try_parse_from(["mars", "refresh-codex-models"]).is_err());
        assert!(Cli::try_parse_from([
            "mars",
            "refresh-codex-models",
            "--account-id",
            "work",
            "--model",
            "gpt-6.2-sol"
        ])
        .is_err());
        Ok(())
    }
    #[cfg(target_os = "linux")]
    use std::fs;

    #[cfg(target_os = "linux")]
    fn invoke_worker_journal_append(
        journal: &Path,
        identity: &crate::safe_state::FileIdentity,
        patch: &str,
        changed_path: &str,
    ) -> Result<()> {
        let args = vec![
            "mars".to_string(),
            "supervise".to_string(),
            "journal-append".to_string(),
            "--journal".to_string(),
            journal.to_str().unwrap().to_string(),
            "--device".to_string(),
            identity.device.to_string(),
            "--inode".to_string(),
            identity.file.to_string(),
            "--cwd".to_string(),
            journal
                .parent()
                .unwrap()
                .join("worktree")
                .to_str()
                .unwrap()
                .to_string(),
            "--start-timestamp".to_string(),
            "2026-09-30T00:00:00Z".to_string(),
            "--end-timestamp".to_string(),
            "2026-09-30T00:00:01Z".to_string(),
            "--changed-path".to_string(),
            changed_path.to_string(),
            "--observe-changes".to_string(),
            "--".to_string(),
            "apply_patch".to_string(),
            patch.to_string(),
        ];
        Cli::try_parse_from(args)?.run()
    }

    #[cfg(target_os = "linux")]
    fn precreated_journal(path: &Path) -> crate::safe_state::FileIdentity {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        let metadata = file.metadata().unwrap();
        git2::Repository::init(path.parent().unwrap().join("worktree")).unwrap();
        crate::safe_state::FileIdentity {
            device: metadata.dev(),
            file: metadata.ino(),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_preserves_quotes_backslashes_and_patch_newlines() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let patch = "*** Begin Patch\n*** Update File: src/duration.py\n@@\n-\"\"\"old\"\"\"\n+\"\"\"quoted \\\"text\\\" and \\path\"\"\"\n*** End Patch\n";
        fs::create_dir(root.join("worktree/src")).unwrap();
        fs::write(root.join("worktree/src/duration.py"), "first native edit").unwrap();
        invoke_worker_journal_append(&path, &identity, patch, "src/duration.py").unwrap();
        fs::write(root.join("worktree/src/duration.py"), "second native edit").unwrap();
        invoke_worker_journal_append(&path, &identity, patch, "src/duration.py").unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 2);
        assert_eq!(bytes.last(), Some(&b'\n'));
        for line in std::str::from_utf8(&bytes).unwrap().lines() {
            let record: supervise::WorkerExecutionJournalEntry =
                serde_json::from_str(line).unwrap();
            assert_eq!(record.command, vec!["apply_patch", patch]);
            assert_eq!(record.changed_paths, vec![PathBuf::from("src/duration.py")]);
            assert_eq!(record.cwd, root.join("worktree"));
            assert!(record.observation.is_some());
            assert_eq!(record.start_timestamp, "2026-09-30T00:00:00Z");
            assert_eq!(record.end_timestamp, "2026-09-30T00:00:01Z");
        }
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(
            (metadata.dev(), metadata.ino()),
            (identity.device, identity.file)
        );
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(metadata.nlink(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_executes_and_observes_without_changed_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let device = identity.device.to_string();
        let inode = identity.file.to_string();
        let cwd = root.join("worktree");
        Cli::try_parse_from([
            "mars",
            "supervise",
            "journal-append",
            "--journal",
            path.to_str().unwrap(),
            "--device",
            &device,
            "--inode",
            &inode,
            "--cwd",
            cwd.to_str().unwrap(),
            "--start-timestamp",
            "2026-10-16T00:00:00Z",
            "--end-timestamp",
            "2026-10-16T00:00:01Z",
            "--",
            "/bin/sh",
            "-c",
            "printf 'Hello from MARS\\n' > hello.txt",
        ])
        .unwrap()
        .run()
        .unwrap();
        let entries =
            supervise::parse_worker_execution_journal(&fs::read(&path).unwrap(), &path).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].changed_paths, vec![PathBuf::from("hello.txt")]);
        assert_eq!(
            fs::read_to_string(cwd.join("hello.txt")).unwrap(),
            "Hello from MARS\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_duplicate_separator_rejects_before_launch_and_allows_correction(
    ) -> Result<()> {
        let _fallback =
            crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let device = identity.device.to_string();
        let inode = identity.file.to_string();
        let cwd = root.join("worktree");
        let prefix = vec![
            "mars",
            "supervise",
            "journal-append",
            "--journal",
            path.to_str().unwrap(),
            "--device",
            &device,
            "--inode",
            &inode,
            "--cwd",
            cwd.to_str().unwrap(),
            "--auto-timestamps",
        ];
        let mut baseline = prefix.clone();
        baseline.extend(["--observe-changes", "--", "true"]);
        Cli::try_parse_from(baseline)?.run()?;
        let bytes = fs::read(&path)?;
        let mut malformed = prefix.clone();
        malformed.extend([
            "--",
            "--",
            "bash",
            "-lc",
            "printf 'Hello from MARS\\n' >> README.md",
        ]);
        let error = Cli::try_parse_from(malformed)?.run().unwrap_err();
        assert!(error
            .to_string()
            .contains("WorkerJournalPrelaunchRejected: no command launched; journal unchanged"));
        assert!(error.to_string().contains("exactly one --"));
        assert_eq!(fs::read(&path)?, bytes);
        assert!(!cwd.join("README.md").exists());
        let mut corrected = prefix;
        corrected.extend([
            "--",
            "bash",
            "-lc",
            "printf 'Hello from MARS\\n' >> README.md",
        ]);
        Cli::try_parse_from(corrected)?.run()?;
        let records = supervise::parse_worker_execution_journal(&fs::read(&path)?, &path)?;
        assert_eq!(records.len(), 3);
        assert_eq!(
            records[1].command,
            ["bash", "-lc", "printf 'Hello from MARS\\n' >> README.md"]
        );
        assert_eq!(records[1].command, records[2].command);
        assert_eq!(records[2].changed_paths, [PathBuf::from("README.md")]);
        assert_eq!(records[2].cwd, cwd);
        assert_eq!(
            fs::read_to_string(cwd.join("README.md"))?,
            "Hello from MARS\n"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_auto_timestamps_bracket_execution_and_observe_native_edits() -> Result<()> {
        // Exercise the Linux syscall fallback used on this worker host too.
        let _fallback =
            crate::safe_state::LinuxOpenat2Error::force(libc::ENOSYS).with_statx_enosys();
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let device = identity.device.to_string();
        let inode = identity.file.to_string();
        let cwd = root.join("worktree");
        let prefix = vec![
            "mars",
            "supervise",
            "journal-append",
            "--journal",
            path.to_str().unwrap(),
            "--device",
            &device,
            "--inode",
            &inode,
            "--cwd",
            cwd.to_str().unwrap(),
            "--auto-timestamps",
        ];
        let before = crate::orchestration_event::format_rfc3339_utc(std::time::SystemTime::now())?;
        let mut args = prefix.clone();
        args.extend([
            "--",
            "/bin/sh",
            "-c",
            "printf 'Hello from MARS\\n' > README.md",
        ]);
        Cli::try_parse_from(args)?.run()?;
        let after = crate::orchestration_event::format_rfc3339_utc(std::time::SystemTime::now())?;
        let entries = supervise::parse_worker_execution_journal(&fs::read(&path)?, &path)?;
        assert_eq!(entries.len(), 2);
        assert!(before <= entries[0].start_timestamp);
        assert_eq!(entries[0].start_timestamp, entries[0].end_timestamp);
        assert_eq!(entries[0].start_timestamp, entries[1].start_timestamp);
        assert!(entries[1].start_timestamp <= entries[1].end_timestamp);
        assert!(entries[1].end_timestamp <= after);
        assert_eq!(entries[1].changed_paths, [PathBuf::from("README.md")]);
        fs::write(cwd.join("README.md"), "Hello from MARS\nobserved edit\n")?;
        let mut args = prefix.clone();
        args.extend(["--observe-changes", "--", "true"]);
        Cli::try_parse_from(args)?.run()?;
        let entries = supervise::parse_worker_execution_journal(&fs::read(&path)?, &path)?;
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].changed_paths, [PathBuf::from("README.md")]);
        assert!(!entries[2].start_timestamp.is_empty());
        let mut conflicting = prefix;
        conflicting.extend(["--start-timestamp", "invented", "--", "true"]);
        assert!(Cli::try_parse_from(conflicting).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_enosys_executes_and_observes_attributed_edits() {
        use crate::safe_state::LinuxOpenat2Error;
        for statx_enosys in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let path = root.join("worker.jsonl");
            let identity = precreated_journal(&path);
            let cwd = root.join("worktree");
            let repo = git2::Repository::open(&cwd).unwrap();
            fs::write(cwd.join("README.md"), "original\n").unwrap();
            let mut index = repo.index().unwrap();
            index.add_path(Path::new("README.md")).unwrap();
            index.write().unwrap();
            let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
            let signature = git2::Signature::now("Fixture", "fixture@example.invalid").unwrap();
            repo.commit(Some("HEAD"), &signature, &signature, "fixture", &tree, &[])
                .unwrap();
            let mut error = LinuxOpenat2Error::force(libc::ENOSYS);
            if statx_enosys {
                error = error.with_statx_enosys();
            }
            let _error = error;
            let invoke = |observe: bool, command: &[&str]| -> Result<()> {
                let mut args = vec![
                    "mars".to_string(),
                    "supervise".into(),
                    "journal-append".into(),
                    "--journal".into(),
                    path.to_str().unwrap().into(),
                    "--device".into(),
                    identity.device.to_string(),
                    "--inode".into(),
                    identity.file.to_string(),
                    "--cwd".into(),
                    cwd.to_str().unwrap().into(),
                    "--start-timestamp".into(),
                    "2026-10-16T00:00:00Z".into(),
                    "--end-timestamp".into(),
                    "2026-10-16T00:00:01Z".into(),
                ];
                if observe {
                    args.push("--observe-changes".into());
                }
                args.push("--".into());
                args.extend(command.iter().map(|arg| (*arg).to_string()));
                Cli::try_parse_from(args)?.run()
            };
            let command = ["/bin/sh", "-c", "mkdir -p nested; printf 'Hello from MARS\\n' > nested/hello.txt; printf 'edited\\n' >> README.md; chmod +x nested/hello.txt"];
            invoke(false, &command).unwrap();
            fs::write(cwd.join("README.md"), "native edit\n").unwrap();
            let native = [
                "apply_patch",
                "native patch payload with \"quotes\" and \\paths\n",
            ];
            invoke(true, &native).unwrap();
            let entries =
                supervise::parse_worker_execution_journal(&fs::read(&path).unwrap(), &path)
                    .unwrap();
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[1].command, command);
            assert_eq!(
                entries[1].changed_paths,
                vec![
                    PathBuf::from("README.md"),
                    PathBuf::from("nested/hello.txt")
                ]
            );
            assert_eq!(entries[2].command, native);
            assert_eq!(entries[2].changed_paths, vec![PathBuf::from("README.md")]);
            let completed = serde_json::to_value(&entries[1]).unwrap();
            let observed = serde_json::to_value(&entries[2]).unwrap();
            assert_eq!(
                completed["observation"]["after"],
                observed["observation"]["before"]
            );
            assert_ne!(
                completed["observation"]["after"]["README.md"],
                observed["observation"]["after"]["README.md"]
            );
            assert_eq!(
                fs::read_to_string(cwd.join("nested/hello.txt")).unwrap(),
                "Hello from MARS\n"
            );

            // Refuse traversal declarations, journal aliases and observed symlinks.
            let bytes = fs::read(&path).unwrap();
            assert!(invoke_worker_journal_append(&path, &identity, "patch", "../escape").is_err());
            let alias = root.join("alias.jsonl");
            std::os::unix::fs::symlink(&path, &alias).unwrap();
            assert!(invoke_worker_journal_append(&alias, &identity, "patch", "README.md").is_err());
            let outside = root.join("outside");
            fs::write(&outside, "must not be read or changed").unwrap();
            fs::remove_file(cwd.join("README.md")).unwrap();
            std::os::unix::fs::symlink(&outside, cwd.join("README.md")).unwrap();
            assert!(invoke(true, &native).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(
                fs::read_to_string(outside).unwrap(),
                "must not be read or changed"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_refuses_wrong_missing_and_symlink_identity() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let path = root.join("worker.jsonl");
        let identity = precreated_journal(&path);
        let other = root.join("other.jsonl");
        precreated_journal(&other);
        let patch = "*** Begin Patch\n*** Update File: p\n+x\n*** End Patch";
        assert!(invoke_worker_journal_append(&other, &identity, patch, "p").is_err());
        let missing = root.join("missing.jsonl");
        assert!(invoke_worker_journal_append(&missing, &identity, patch, "p").is_err());
        assert!(!missing.exists());
        let alias = root.join("alias.jsonl");
        symlink(&path, &alias).unwrap();
        assert!(invoke_worker_journal_append(&alias, &identity, patch, "p").is_err());
        let ancestor = root.join("alias-dir");
        symlink(&root, &ancestor).unwrap();
        assert!(invoke_worker_journal_append(
            &ancestor.join("worker.jsonl"),
            &identity,
            patch,
            "p"
        )
        .is_err());
        fs::hard_link(&path, root.join("hardlink.jsonl")).unwrap();
        assert!(invoke_worker_journal_append(&path, &identity, patch, "p").is_err());
        assert!(fs::read(&path).unwrap().is_empty());
        assert!(fs::read(&other).unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_preserves_validation_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("worker.jsonl");
        let identity = precreated_journal(&path);
        let error = invoke_worker_journal_append(&path, &identity, " \n ", "p").unwrap_err();
        assert!(error.to_string().contains("omitted the patch payload"));
        let error =
            invoke_worker_journal_append(&path, &identity, "patch", "../escape").unwrap_err();
        assert!(error.to_string().contains("invalid changed_paths"));
        assert!(fs::read(&path).unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_journal_append_cli_refuses_unsafe_mode_locked_file_and_capture_overflow() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("worker.jsonl");
        let identity = precreated_journal(&path);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(invoke_worker_journal_append(&path, &identity, "patch", "p").is_err());
        assert!(fs::read(&path).unwrap().is_empty());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let locked = fs::File::open(&path).unwrap();
        // SAFETY: the test owns a live descriptor and uses no pointer arguments.
        assert_eq!(
            unsafe { libc::flock(locked.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let error = invoke_worker_journal_append(&path, &identity, "patch", "p").unwrap_err();
        assert!(
            error.to_string().contains(
                "timed out after 30000 ms waiting for exclusive worker journal append lock"
            ),
            "{error:#}"
        );
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(fs::read(&path).unwrap().is_empty());
        drop(locked);
        let original = vec![b' '; 1024 * 1024];
        fs::write(&path, &original).unwrap();
        assert!(invoke_worker_journal_append(&path, &identity, "patch", "p").is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[test]
    fn held_out_provider_routing_preserves_legacy_fake_opt_in() {
        let parsed = Cli::try_parse_from([
            "mars",
            "evaluation",
            "experiment",
            "manifest.json",
            "--allow-real-provider",
        ])
        .expect("legacy arguments parse");
        let Command::Evaluation(EvaluationCommand {
            command: EvaluationSubcommand::Experiment(mut args),
        }) = parsed.command
        else {
            panic!("expected experiment");
        };
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect("bare legacy opt-in keeps Fake routing")
            .is_none());
        args.runtime = Some(supervise::SupervisorRuntime::Grok);
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("new provider options require explicit execution mode")
            .to_string()
            .contains("require --execution real-provider"));
        args.runtime = None;
        args.additional_runtime_bin = vec![crate::evaluation::HeldOutAdditionalRuntimeBinding {
            runtime: supervise::SupervisorRuntime::Grok,
            executable: PathBuf::from("/usr/bin/true"),
        }];
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("additional runtime bindings require explicit execution mode")
            .to_string()
            .contains("require --execution real-provider"));
        args.additional_runtime_bin.clear();
        args.prior_data = Some(PathBuf::from("priors.json"));
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("prior-data requires explicit execution mode")
            .to_string()
            .contains("require --execution real-provider"));
        args.prior_data = None;
        args.execution = crate::evaluation::EvaluationExecution::RealProvider;
        assert!(resolve_held_out_real_provider_cli(&args, None)
            .expect_err("real execution requires the complete tuple")
            .to_string()
            .contains("requires --execute-held-out"));
    }

    fn literal_default_config_with_roots(roots: &[(&str, &str)]) -> MachineGlobalConfig {
        MachineGlobalConfig {
            version: 1,
            state_root: PathBuf::from("/state"),
            repository_state_root: None,
            supervisor_worktree_root: None,
            roots: roots
                .iter()
                .map(
                    |(id, path)| crate::machine_global::DeclaredGlobalRootConfig {
                        id: (*id).to_string(),
                        path: PathBuf::from(path),
                        protected_paths: Vec::new(),
                        quarantine_grace_seconds: 60,
                    },
                )
                .collect(),
        }
    }

    #[test]
    fn literal_default_runtime_root_selector_accepts_one_descendant() {
        let config = literal_default_config_with_roots(&[
            ("elsewhere", "/srv/mars/runtime"),
            ("runtime", "/run/user/1000/mars/runtime"),
        ]);
        assert_eq!(
            select_literal_machine_global_runtime_root(&config, Path::new("/run/user/1000"))
                .expect("select the one reviewed descendant"),
            "runtime"
        );
    }

    #[test]
    fn literal_default_runtime_root_selector_refuses_outside_sibling_and_broad_ancestor() {
        for root in [
            "/srv/mars/runtime",
            "/run/user/1001/mars/runtime",
            "/run/user",
        ] {
            let config = literal_default_config_with_roots(&[("runtime", root)]);
            assert!(
                select_literal_machine_global_runtime_root(&config, Path::new("/run/user/1000"))
                    .is_err(),
                "must refuse {root}"
            );
        }
    }

    #[test]
    fn literal_default_runtime_root_selector_refuses_duplicate_and_overlapping_candidates() {
        for roots in [
            vec![
                ("runtime-a", "/run/user/1000/mars/runtime"),
                ("runtime-b", "/run/user/1000/mars/runtime"),
            ],
            vec![
                ("runtime-parent", "/run/user/1000/mars"),
                ("runtime-child", "/run/user/1000/mars/runtime"),
            ],
        ] {
            let config = literal_default_config_with_roots(&roots);
            assert!(
                select_literal_machine_global_runtime_root(&config, Path::new("/run/user/1000"))
                    .is_err(),
                "must refuse ambiguous roots {roots:?}"
            );
        }
    }

    fn resume_repair_args(argv: &[&str]) -> ResumeRepairInboxArgs {
        let parsed = Cli::try_parse_from(argv).expect("inbox resume-repair arguments should parse");
        let Command::Inbox(InboxCommand {
            command: InboxSubcommand::ResumeRepair(args),
        }) = parsed.command
        else {
            panic!("expected inbox resume-repair command");
        };
        args
    }

    #[test]
    fn inbox_resume_repair_parses_required_flags() {
        let args = resume_repair_args(&[
            "mars",
            "inbox",
            "resume-repair",
            "--run-id",
            "inbox-run-1",
            "--item-index",
            "2",
            "--grant",
            "/tmp/grant.json",
        ]);
        assert_eq!(args.run_id, "inbox-run-1");
        assert_eq!(args.item_index, 2);
        assert_eq!(args.grant_file, PathBuf::from("/tmp/grant.json"));
    }

    #[test]
    fn inbox_auditor_commands_parse_prior_data() {
        let run = inbox_run_args(&["mars", "inbox", "run", "--prior-data", "priors.json"]);
        assert_eq!(run.prior_data, Some(PathBuf::from("priors.json")));
        assert_eq!(inbox_run_args(&["mars", "inbox", "run"]).prior_data, None);

        let watch = Cli::try_parse_from([
            "mars",
            "inbox",
            "watch",
            "--once",
            "--prior-data",
            "priors.json",
        ])
        .expect("inbox watch --prior-data should parse");
        let Command::Inbox(InboxCommand {
            command: InboxSubcommand::Watch(watch),
        }) = watch.command
        else {
            panic!("expected inbox watch command");
        };
        assert_eq!(watch.prior_data, Some(PathBuf::from("priors.json")));

        let intake = Cli::try_parse_from([
            "mars",
            "inbox",
            "intake",
            "--pr",
            "7",
            "--prior-data",
            "priors.json",
        ])
        .expect("inbox intake --prior-data should parse");
        let Command::Inbox(InboxCommand {
            command: InboxSubcommand::Intake(intake),
        }) = intake.command
        else {
            panic!("expected inbox intake command");
        };
        assert_eq!(intake.prior_data, Some(PathBuf::from("priors.json")));
    }

    #[test]
    fn binding_inbox_prior_data_supplies_independent_auditor_priors_for_its_scope() -> Result<()> {
        const MODEL: &str = "operator-auditor-fixture";
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        std::fs::create_dir(&repo)?;
        git2::Repository::init(&repo)?;

        assert!(bind_inbox_prior_data(&repo, None)?.is_none());
        let base = supervise::effective_prior_dataset()?;
        assert!(!base.models.iter().any(|prior| prior.model == MODEL));
        let mut prior = base
            .models
            .first()
            .cloned()
            .context("baseline prior row to derive the fixture from")?;
        prior.runtime = "codex".to_string();
        prior.model = MODEL.to_string();
        prior.observed_on = base.published_on.clone();
        prior.source_id = "operator-auditor-fixture".to_string();
        prior.prior_scope = "operator dated prior for inbox auditor binding test".to_string();
        let snapshot = serde_json::json!({
            "schema_version": 1,
            "dataset_id": "operator-inbox-auditor-test",
            "revision": format!("{}+operator-inbox-auditor-test", base.revision),
            "published_on": base.published_on,
            "models": [prior],
            "capability_policy": {
                "id": "operator-inbox-auditor-capability-test",
                "version": 1,
                "source": "operator-owned fixture",
                "models": []
            }
        });
        std::fs::write(repo.join("priors.json"), serde_json::to_vec(&snapshot)?)?;

        {
            let guard = bind_inbox_prior_data(&repo, Some(Path::new("priors.json")))?;
            assert!(guard.is_some());
            let bound = supervise::effective_prior_dataset()?;
            assert!(bound
                .models
                .iter()
                .any(|prior| prior.runtime == "codex" && prior.model == MODEL));
        }
        let restored = supervise::effective_prior_dataset()?;
        assert!(!restored.models.iter().any(|prior| prior.model == MODEL));
        assert!(bind_inbox_prior_data(&repo, Some(Path::new("missing.json"))).is_err());
        Ok(())
    }

    fn inbox_run_args(argv: &[&str]) -> RunInboxArgs {
        let parsed = Cli::try_parse_from(argv).expect("inbox run arguments should parse");
        let Command::Inbox(InboxCommand {
            command: InboxSubcommand::Run(args),
        }) = parsed.command
        else {
            panic!("expected inbox run command");
        };
        args
    }

    fn rescore_args(argv: &[&str]) -> RescoreEvaluationArgs {
        let parsed = Cli::try_parse_from(argv).expect("evaluation rescore arguments should parse");
        let Command::Evaluation(EvaluationCommand {
            command: EvaluationSubcommand::Rescore(args),
        }) = parsed.command
        else {
            panic!("expected evaluation rescore command");
        };
        args
    }

    #[test]
    fn inbox_run_rolling_quota_maps_default_and_explicit_windows() {
        let default_window = inbox_run_args(&[
            "mars",
            "inbox",
            "run",
            "--max-rolling-tokens",
            "42000",
            "--max-rolling-cost-usd",
            "12.5",
        ]);
        assert_eq!(
            default_window.rolling_budget.quota(),
            Some(inbox::InboxRollingBudgetQuota {
                max_tokens: Some(42_000),
                max_cost_usd: Some(12.5),
                window_seconds: inbox::DEFAULT_ROLLING_WINDOW_SECONDS,
            })
        );

        let explicit_window = inbox_run_args(&[
            "mars",
            "inbox",
            "run",
            "--max-rolling-cost-usd",
            "2.75",
            "--rolling-window-seconds",
            "3600",
        ]);
        assert_eq!(
            explicit_window.rolling_budget.quota(),
            Some(inbox::InboxRollingBudgetQuota {
                max_tokens: None,
                max_cost_usd: Some(2.75),
                window_seconds: 3_600,
            })
        );

        let window_only =
            inbox_run_args(&["mars", "inbox", "run", "--rolling-window-seconds", "3600"]);
        assert_eq!(window_only.rolling_budget.quota(), None);
    }

    #[test]
    fn inbox_run_rolling_quota_rejects_invalid_and_supervise_only_flags() {
        for argv in [
            vec!["mars", "inbox", "run", "--max-rolling-tokens", "0"],
            vec!["mars", "inbox", "run", "--max-rolling-cost-usd", "NaN"],
            vec!["mars", "inbox", "run", "--rolling-window-seconds", "0"],
            vec!["mars", "inbox", "run", "--max-tokens", "100"],
            vec!["mars", "inbox", "run", "--max-cost-usd", "1.0"],
            vec!["mars", "inbox", "run", "--max-duration-seconds", "60"],
        ] {
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "invalid or unrelated inbox budget flag must be rejected"
            );
        }
    }

    #[test]
    fn evaluation_rescore_parses_both_strict_result_families() {
        let evaluation = rescore_args(&[
            "mars",
            "evaluation",
            "rescore",
            "manifest.json",
            "--results",
            "results.json",
            "--family",
            "evaluation",
            "--objective-profile",
            "balanced-v1",
            "--repo",
            "repo",
            "--json",
        ]);
        assert_eq!(evaluation.manifest, PathBuf::from("manifest.json"));
        assert_eq!(evaluation.results, PathBuf::from("results.json"));
        assert_eq!(evaluation.family, RescoreResultsFamily::Evaluation);
        assert_eq!(evaluation.objective_profile, "balanced-v1");
        assert_eq!(evaluation.repo, PathBuf::from("repo"));
        assert!(evaluation.json);

        let experiment = rescore_args(&[
            "mars",
            "evaluation",
            "rescore",
            "experiment-manifest.json",
            "--results",
            "experiment-results.json",
            "--family",
            "experiment",
            "--objective-profile",
            "quality-first-v1",
        ]);
        assert_eq!(experiment.family, RescoreResultsFamily::Experiment);
        assert_eq!(experiment.repo, PathBuf::from("."));
        assert!(!experiment.json);
    }

    #[test]
    fn evaluation_rescore_accepts_generated_fixture_manifest_with_benchmark_budget() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let spec = crate::evaluation::default_multi_workstream_benchmark_spec();
        let fixture = crate::evaluation::write_multi_workstream_fixture_bundle(temp.path(), &spec)?;
        let manifest_path = temp.path().join("manifest.json");
        let manifest_bytes = std::fs::read(&manifest_path)?;
        let manifest_text = std::str::from_utf8(&manifest_bytes)?;
        assert!(
            manifest_text.contains("\"benchmark_budget\""),
            "generated fixture manifest.json must persist benchmark_budget"
        );

        let (parsed_manifest, parsed_budget) =
            crate::evaluation::parse_experiment_manifest_with_budget(&manifest_bytes, false)?;
        assert_eq!(parsed_manifest, fixture.manifest);
        assert_eq!(parsed_budget, Some(fixture.budget));

        // Verify `run_evaluation_rescore_command` accepts the generated manifest.json containing
        // `benchmark_budget` and proceeds past manifest parsing into stored-results parsing.
        let results_path = temp.path().join("results.json");
        std::fs::write(&results_path, b"{}")?;
        let err = run_evaluation_rescore_command(
            manifest_path,
            results_path,
            StoredEvaluationResultsFamily::Experiment,
            crate::objective_profile::DEFAULT_OBJECTIVE_PROFILE_ID.to_string(),
            fixture.repo_dir,
            true,
        )
        .expect_err(
            "empty results.json should fail results parsing after manifest parsing succeeds",
        );
        assert!(
            err.to_string()
                .contains("failed to parse stored evaluation results"),
            "expected manifest parsing to succeed and fail only on empty results.json, got: {err:#}"
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn evaluation_rescore_end_to_end_succeeds_for_generated_fixture_manifest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let spec = crate::evaluation::default_multi_workstream_benchmark_spec();
        let fixture = crate::evaluation::write_multi_workstream_fixture_bundle(temp.path(), &spec)?;
        let manifest_path = temp.path().join("manifest.json");
        let stored = crate::evaluation::run_fake_supervise_experiment(
            &fixture.manifest,
            crate::evaluation::ExperimentRunRequest::default(),
        )?;
        let results_path = temp.path().join("results.json");
        std::fs::write(&results_path, serde_json::to_vec_pretty(&stored)?)?;

        run_evaluation_rescore_command(
            manifest_path,
            results_path,
            StoredEvaluationResultsFamily::Experiment,
            crate::objective_profile::DEFAULT_OBJECTIVE_PROFILE_ID.to_string(),
            fixture.repo_dir,
            true,
        )?;
        Ok(())
    }

    #[test]
    fn supervisor_plan_error_envelope_keeps_error_chain() {
        let error = anyhow::anyhow!("bounded-status rejects Git object alternates")
            .context("repository inventory failed");
        let envelope = supervise::supervisor_plan_error_envelope(&error);
        assert!(!envelope.success);
        assert_eq!(envelope.status, "error");
        assert!(envelope.error.contains("repository inventory failed"));
        assert!(envelope
            .causes
            .iter()
            .any(|cause| cause.contains("bounded-status rejects Git object alternates")));
        let value = serde_json::to_value(&envelope).expect("serialize envelope");
        assert_eq!(value["success"], false);
        assert_eq!(value["status"], "error");
        assert!(value["error"].as_str().is_some());
        assert!(value["causes"]
            .as_array()
            .is_some_and(|causes| !causes.is_empty()));
    }

    #[test]
    fn evaluation_rescore_requires_results_family_and_objective_profile() {
        for argv in [
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--family",
                "evaluation",
                "--objective-profile",
                "balanced-v1",
            ],
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--results",
                "results.json",
                "--objective-profile",
                "balanced-v1",
            ],
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--results",
                "results.json",
                "--family",
                "evaluation",
            ],
            vec![
                "mars",
                "evaluation",
                "rescore",
                "manifest.json",
                "--results",
                "results.json",
                "--family",
                "unknown",
                "--objective-profile",
                "balanced-v1",
            ],
        ] {
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "missing or invalid rescore arguments must be rejected"
            );
        }
    }

    fn supervise_run_args(argv: &[&str]) -> RunSuperviseArgs {
        let parsed = Cli::try_parse_from(argv).expect("supervise run arguments should parse");
        let supervise = expect_supervise_command(parsed.command);
        let SuperviseSubcommand::Run(args) = supervise.command else {
            panic!("expected supervise run command");
        };
        args
    }

    const LAUNCH_RETENTION: [&str; 4] = [
        "--machine-global-config",
        "/tmp/mars-machine-global.json",
        "--machine-global-runtime-root-id",
        "runtime",
    ];

    #[test]
    fn supervised_snapshot_flags_are_explicit_and_repeatable() {
        for command in [vec!["mars", "run"], vec!["mars", "supervise", "run"]] {
            let mut argv = command;
            argv.push("plan.json");
            argv.extend(LAUNCH_RETENTION);
            argv.extend(["--snapshot-include-untracked", "one.txt"]);
            let error = Cli::try_parse_from(&argv).expect_err("snapshot opt-in is required");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
            argv.extend([
                "--snapshot-dirty-primary",
                "--snapshot-include-untracked",
                "two.txt",
            ]);
            let parsed = Cli::try_parse_from(&argv).expect("snapshot flags should parse");
            let args = match parsed.command {
                Command::Run(args) => *args,
                Command::Supervise(command) => match command.command {
                    SuperviseSubcommand::Run(args) => args,
                    _ => panic!("expected supervise run"),
                },
                _ => panic!("expected run"),
            };
            assert!(args.snapshot_dirty_primary);
            assert_eq!(
                args.snapshot_include_untracked,
                [PathBuf::from("one.txt"), PathBuf::from("two.txt")]
            );
            argv.push("--allow-dirty-primary");
            assert_eq!(
                Cli::try_parse_from(argv)
                    .expect_err("conflicting flags")
                    .kind(),
                clap::error::ErrorKind::ArgumentConflict,
            );
        }
    }

    #[test]
    fn lima_cam_run_stdin_is_hidden_and_excludes_ambient_runtime_overrides() {
        let mut argv = vec![
            "mars",
            "supervise",
            "run",
            "--literal-goal",
            "create marker.txt",
        ];
        argv.extend(LAUNCH_RETENTION);
        assert!(!supervise_run_args(&argv).lima_cam_run_stdin);
        argv.push("--lima-cam-run-stdin");
        assert!(supervise_run_args(&argv).lima_cam_run_stdin);
        for extra in [
            vec!["--runtime", "claude-code"],
            vec!["--additional-runtime-bin", "claude-code=/tmp/claude"],
            vec!["--cam-authority-socket", "/tmp/cam.sock"],
            vec!["--shared-account-trust", "trust.json"],
            vec!["--ssh-trust", "ssh.json"],
        ] {
            let mut conflicting = argv.clone();
            conflicting.extend(extra);
            assert!(Cli::try_parse_from(conflicting).is_err());
        }
        let help = Cli::try_parse_from(["mars", "supervise", "run", "--help"])
            .expect_err("help exits before running intake")
            .to_string();
        assert!(!help.contains("--lima-cam-run-stdin"));
    }

    #[test]
    fn supervise_shared_account_trust_is_explicit_for_plan_goal_and_literal_routes() {
        for source in [
            vec!["plan.json"],
            vec!["--from-goal", "goal.txt"],
            vec!["--literal-goal", "inspect parser"],
        ] {
            let mut argv = vec!["mars", "supervise", "run"];
            argv.extend(source);
            argv.extend(LAUNCH_RETENTION);
            assert!(supervise_run_args(&argv).shared_account_trust.is_none());
            argv.extend(["--shared-account-trust", "operator-trust.json"]);
            assert_eq!(
                supervise_run_args(&argv).shared_account_trust.as_deref(),
                Some(Path::new("operator-trust.json"))
            );
            argv.extend(["--shared-account-trust", "other.json"]);
            assert!(Cli::try_parse_from(argv).is_err());
        }
    }

    #[test]
    fn supervise_shared_account_trust_requires_a_file_argument() {
        let mut argv = vec!["mars", "supervise", "run", "plan.json"];
        argv.extend(LAUNCH_RETENTION);
        argv.push("--shared-account-trust");
        assert!(Cli::try_parse_from(argv).is_err());
    }

    #[test]
    fn supervise_grok_acp_qualification_is_explicit_cli_only() {
        let mut argv = vec![
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--runtime",
            "codex",
            "--run-id",
            "qualification-01",
        ];
        argv.extend(LAUNCH_RETENTION);
        assert!(!supervise_run_args(&argv).qualify_grok_acp);
        argv.push("--qualify-grok-acp");
        assert!(supervise_run_args(&argv).qualify_grok_acp);
        assert!(!supervise_run_args(&argv).qualify_deepseek_headless);
        argv.push("--qualify-deepseek-headless");
        assert!(Cli::try_parse_from(&argv).is_err());
    }

    #[test]
    fn supervise_deepseek_qualification_requires_explicit_top_level_intake() {
        let mut argv = vec![
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--runtime",
            "codex",
            "--run-id",
            "qualification-01",
        ];
        argv.extend(LAUNCH_RETENTION);
        assert!(!supervise_run_args(&argv).qualify_deepseek_headless);
        argv.push("--qualify-deepseek-headless");
        assert!(supervise_run_args(&argv).qualify_deepseek_headless);
        let no_run_id: Vec<_> = argv
            .iter()
            .copied()
            .filter(|arg| !matches!(*arg, "--run-id" | "qualification-01"))
            .collect();
        assert!(Cli::try_parse_from(no_run_id).is_err());
        let no_runtime: Vec<_> = argv
            .iter()
            .copied()
            .filter(|arg| !matches!(*arg, "--runtime" | "codex"))
            .collect();
        assert!(Cli::try_parse_from(no_runtime).is_err());
        for forbidden in [
            vec!["--parent-node", "parent"],
            vec!["--allow-primary-worktree"],
            vec!["--qualify-grok-acp"],
        ] {
            let mut invalid = argv.clone();
            invalid.extend(forbidden);
            assert!(Cli::try_parse_from(invalid).is_err());
        }
    }

    #[test]
    fn supervise_run_parses_explicit_runtime_overrides_for_literal_and_goal_sources() {
        let literal = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "--literal-goal",
            "Update README.md",
            "--runtime",
            "fake",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(literal.runtime, Some(supervise::SupervisorRuntime::Fake));
        assert_eq!(literal.literal_goal.as_deref(), Some("Update README.md"));

        let from_goal = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "--from-goal",
            "goal.md",
            "--runtime",
            "grok",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(from_goal.runtime, Some(supervise::SupervisorRuntime::Grok));
        assert_eq!(from_goal.from_goal, Some(PathBuf::from("goal.md")));
    }

    #[test]
    fn supervise_run_parses_bounded_additional_runtime_bindings() {
        let args = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--runtime",
            "codex",
            "--runtime-bin",
            "/opt/codex",
            "--additional-runtime-bin",
            "grok=/opt/grok",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(args.additional_runtime_bin.len(), 1);
        assert_eq!(
            args.additional_runtime_bin[0].runtime,
            supervise::SupervisorRuntime::Grok
        );
        assert_eq!(
            args.additional_runtime_bin[0].executable,
            PathBuf::from("/opt/grok")
        );
        assert!(Cli::try_parse_from([
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--additional-runtime-bin",
            "unknown=/opt/agent",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ])
        .is_err());
    }

    #[test]
    fn explicit_additional_runtime_binding_preserves_non_codex_normal_intake_primary() -> Result<()>
    {
        use supervise::SupervisorRuntime;

        let codex = PathBuf::from("/opt/codex");
        let claude = PathBuf::from("/opt/claude");
        let agy = PathBuf::from("/opt/agy");

        // Automatic normal intake with `--runtime-bin <codex>` and
        // `--additional-runtime-bin antigravity=<agy>` selecting Claude Code
        // must qualify Claude Code rather than failing because the Codex
        // override was discarded.
        let (primary, additional) = plan_explicit_runtime_executable_binding(
            None,
            SupervisorRuntime::ClaudeCode,
            true,
            Some(&codex),
            &[(SupervisorRuntime::Antigravity, agy.clone())],
            || Ok(claude.clone()),
        )?;
        assert_eq!(primary, claude);
        assert_eq!(
            additional,
            vec![(SupervisorRuntime::Antigravity, agy.clone())]
        );

        // If the winning non-Codex primary was itself supplied via
        // `--additional-runtime-bin`, promote it to primary and remove it from
        // the secondary allowlist so freeze_supervise_runtime_allowlist does
        // not reject a duplicate primary runtime.
        let (promoted_primary, remaining) = plan_explicit_runtime_executable_binding(
            None,
            SupervisorRuntime::ClaudeCode,
            true,
            Some(&codex),
            &[
                (SupervisorRuntime::ClaudeCode, claude.clone()),
                (SupervisorRuntime::Antigravity, agy.clone()),
            ],
            || panic!("explicit matching additional binding must not fall back to ambient lookup"),
        )?;
        assert_eq!(promoted_primary, claude);
        assert_eq!(
            remaining,
            vec![(SupervisorRuntime::Antigravity, agy.clone())]
        );

        // If Codex wins normal intake, the explicit `--runtime-bin` remains the primary.
        let (codex_primary, codex_additional) = plan_explicit_runtime_executable_binding(
            None,
            SupervisorRuntime::Codex,
            true,
            Some(&codex),
            &[(SupervisorRuntime::Antigravity, agy.clone())],
            || panic!("Codex primary must use explicit --runtime-bin"),
        )?;
        assert_eq!(codex_primary, codex);
        assert_eq!(
            codex_additional,
            vec![(SupervisorRuntime::Antigravity, agy.clone())]
        );

        // Failing to qualify the winning non-Codex primary fails closed and
        // preserves the underlying qualification refusal reason.
        let qualify_err = plan_explicit_runtime_executable_binding(
            None,
            SupervisorRuntime::GeminiCli,
            true,
            Some(&codex),
            &[(SupervisorRuntime::Antigravity, agy.clone())],
            || {
                Err(
                    anyhow::anyhow!("Gemini bootstrap requires pinned MARS_GEMINI_NODE_BIN")
                        .context("runtime adapter executable qualification refused"),
                )
            },
        )
        .expect_err("unqualified non-Codex primary must fail closed");
        let rendered = format!("{qualify_err:#}");
        assert!(rendered.contains("failed to qualify primary 'gemini-cli'"));
        assert!(
            rendered.contains("runtime adapter executable qualification refused"),
            "missing qualification refusal context: {rendered}"
        );
        assert!(
            rendered.contains("Gemini bootstrap requires pinned MARS_GEMINI_NODE_BIN"),
            "missing underlying qualification cause: {rendered}"
        );

        // Explicit `--runtime` without `--runtime-bin` still refuses
        // `--additional-runtime-bin` with the original contract error.
        let missing_bin_err = plan_explicit_runtime_executable_binding(
            Some(SupervisorRuntime::Codex),
            SupervisorRuntime::Codex,
            false,
            None,
            &[(SupervisorRuntime::Antigravity, agy.clone())],
            || Ok(claude.clone()),
        )
        .expect_err("explicit --runtime without --runtime-bin must fail");
        assert!(missing_bin_err
            .to_string()
            .contains("--additional-runtime-bin requires an explicit --runtime-bin"));

        // Automatic normal intake without `--runtime-bin` must also refuse
        // `--additional-runtime-bin`, even when an additional entry matches the
        // winning non-Codex runtime.
        let intake_missing_bin_err = plan_explicit_runtime_executable_binding(
            None,
            SupervisorRuntime::ClaudeCode,
            true,
            None,
            &[(SupervisorRuntime::ClaudeCode, claude.clone())],
            || Ok(claude.clone()),
        )
        .expect_err("automatic intake without --runtime-bin must refuse --additional-runtime-bin");
        assert!(intake_missing_bin_err
            .to_string()
            .contains("--additional-runtime-bin requires an explicit --runtime-bin"));

        // Duplicate entries in `--additional-runtime-bin` fail closed.
        let dup_err = plan_explicit_runtime_executable_binding(
            None,
            SupervisorRuntime::ClaudeCode,
            true,
            Some(&codex),
            &[
                (SupervisorRuntime::ClaudeCode, claude.clone()),
                (SupervisorRuntime::ClaudeCode, agy),
            ],
            || Err(anyhow::anyhow!("duplicate check runs first")),
        )
        .expect_err("duplicate additional runtime entries must fail closed");
        assert!(dup_err.to_string().contains("is duplicated"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn ambient_claude_discovery_searches_standard_dirs_only_without_env_override() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir()?;
        let home = std::fs::canonicalize(temp.path())?;
        let local_bin = home.join(".local/bin");
        std::fs::create_dir_all(&local_bin)?;
        let claude = local_bin.join("claude");
        std::fs::write(&claude, b"#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755))?;
        let canonical_claude = std::fs::canonicalize(&claude)?;

        // P2-2: put a non-executable `0644` `claude` in the only PATH directory,
        // mirroring `resolve_configured_claude_executable` returning `Ok(rejected)`
        // for diagnostics while a qualified `$HOME/.local/bin/claude` exists outside PATH.
        let path_dir = home.join("only-path");
        std::fs::create_dir_all(&path_dir)?;
        let non_exec_claude = path_dir.join("claude");
        std::fs::write(&non_exec_claude, b"not executable\n")?;
        std::fs::set_permissions(&non_exec_claude, std::fs::Permissions::from_mode(0o644))?;
        let canonical_non_exec = std::fs::canonicalize(&non_exec_claude)?;

        let search_dirs =
            standard_runtime_search_dirs(Some(path_dir.as_os_str()), Some(home.as_path()));
        let qualify_readable_non_symlink = |program: &Path| -> Result<PathBuf> {
            if std::fs::symlink_metadata(program)?.file_type().is_symlink() {
                bail!("explicit external executable may not be a symlink");
            }
            let canonical = std::fs::canonicalize(program)?;
            crate::external_agent::validate_external_program_identity(&canonical, false)?;
            // Mirror Claude/adapter executable hashing: execute-only (`0111`)
            // files pass generic identity checks yet fail readable qualification.
            let mode = std::fs::metadata(&canonical)?.permissions().mode();
            if mode & 0o444 == 0 {
                bail!("executable is not readable for identity hashing");
            }
            let _ = std::fs::File::open(&canonical)?;
            Ok(canonical)
        };

        // Rejected PATH candidate (0644) falls through to qualified `$HOME/.local/bin/claude`.
        assert_eq!(
            resolve_claude_program_with_fallback(
                Ok(canonical_non_exec.clone()),
                None,
                &search_dirs,
                qualify_readable_non_symlink,
            )?,
            canonical_claude
        );
        // Execute-only (`0111`) PATH candidate passes generic executable validation
        // yet fails readable qualification; fallback must continue searching past
        // the rejected first PATH entry to discover readable `$HOME/.local/bin/claude`.
        std::fs::set_permissions(&non_exec_claude, std::fs::Permissions::from_mode(0o111))?;
        assert!(qualified_external_executable(&non_exec_claude).is_some());
        assert_eq!(
            resolve_claude_program_with_fallback(
                Ok(canonical_non_exec.clone()),
                None,
                &search_dirs,
                qualify_readable_non_symlink,
            )?,
            canonical_claude
        );
        // Missing PATH candidate (NotFound) also discovers `$HOME/.local/bin/claude`.
        assert_eq!(
            resolve_claude_program_with_fallback(
                Err(anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "not found in PATH",
                ))),
                Some(std::ffi::OsStr::new("")),
                &search_dirs,
                qualify_readable_non_symlink,
            )?,
            canonical_claude
        );
        // Explicit `MARS_CLAUDE_BIN` refuses ambient fallback even when `$HOME/.local/bin/claude` exists.
        assert!(resolve_claude_program_with_fallback(
            Ok(canonical_non_exec),
            Some(std::ffi::OsStr::new("/nonexistent/override-claude")),
            &search_dirs,
            qualify_readable_non_symlink,
        )
        .is_err());

        // P2-3 + ambient Cursor/Gemini discovery:
        // `RuntimeAdapterConfig::defaults_for` always populates bare default
        // binary names (`cursor-agent`, `gemini`), so explicit override extraction
        // must inspect `{prefix}_BIN` directly. When unset or empty, ambient
        // standard-dir discovery finds qualified binaries (even past an earlier
        // `0111` unreadable candidate); when explicitly set to a symlink,
        // qualification receives the un-canonicalized path and fails closed.
        let cursor_defaults = crate::runtime_adapter::RuntimeAdapterConfig::defaults_for(
            crate::runtime_adapter::AdapterId::Cursor,
        );
        assert_eq!(
            cursor_defaults.binary.as_deref(),
            Some(Path::new("cursor-agent"))
        );
        let gemini_defaults = crate::runtime_adapter::RuntimeAdapterConfig::defaults_for(
            crate::runtime_adapter::AdapterId::GeminiCli,
        );
        assert_eq!(gemini_defaults.binary.as_deref(), Some(Path::new("gemini")));
        assert_eq!(
            explicit_adapter_bin_override_from_lookup(supervise::SupervisorRuntime::Cursor, |_| {
                None
            }),
            None
        );
        assert_eq!(
            explicit_adapter_bin_override_from_lookup(
                supervise::SupervisorRuntime::GeminiCli,
                |name| (name == "MARS_GEMINI_BIN").then(|| std::ffi::OsString::from("")),
            ),
            None
        );

        let cursor_wrapper = local_bin.join("cursor-agent");
        std::fs::write(&cursor_wrapper, b"#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&cursor_wrapper, std::fs::Permissions::from_mode(0o755))?;
        let canonical_cursor = std::fs::canonicalize(&cursor_wrapper)?;
        let unreadable_cursor = path_dir.join("cursor-agent");
        std::fs::write(&unreadable_cursor, b"#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&unreadable_cursor, std::fs::Permissions::from_mode(0o111))?;
        let cursor_symlink = home.join("cursor-symlink");
        std::os::unix::fs::symlink(&canonical_cursor, &cursor_symlink)?;

        let explicit_cursor_symlink = explicit_adapter_bin_override_from_lookup(
            supervise::SupervisorRuntime::Cursor,
            |name| (name == "MARS_CURSOR_BIN").then(|| cursor_symlink.as_os_str().to_os_string()),
        );
        assert_eq!(
            explicit_cursor_symlink.as_deref(),
            Some(cursor_symlink.as_path())
        );
        let symlink_err = resolve_explicit_or_ambient_adapter_program(
            explicit_cursor_symlink.as_deref(),
            "cursor-agent",
            &search_dirs,
            qualify_readable_non_symlink,
        )
        .expect_err(
            "explicit absolute Cursor symlink must fail closed without pre-canonicalization",
        );
        assert!(symlink_err.to_string().contains("may not be a symlink"));
        assert_eq!(
            resolve_explicit_or_ambient_adapter_program(
                explicit_adapter_bin_override_from_lookup(
                    supervise::SupervisorRuntime::Cursor,
                    |_| None,
                )
                .as_deref(),
                "cursor-agent",
                &search_dirs,
                qualify_readable_non_symlink,
            )?,
            canonical_cursor
        );

        let gemini_wrapper = local_bin.join("gemini");
        std::fs::write(&gemini_wrapper, b"#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&gemini_wrapper, std::fs::Permissions::from_mode(0o755))?;
        let canonical_gemini = std::fs::canonicalize(&gemini_wrapper)?;
        // Explicit `MARS_GEMINI_BIN` refuses ambient fallback when rejected by
        // qualification (mirroring Gemini's exact-pin check without touching
        // ambient standard dirs).
        let explicit_gemini_override = explicit_adapter_bin_override_from_lookup(
            supervise::SupervisorRuntime::GeminiCli,
            |name| {
                (name == "MARS_GEMINI_BIN")
                    .then(|| std::ffi::OsString::from("/nonexistent/unpinned-gemini"))
            },
        );
        assert!(resolve_explicit_or_ambient_adapter_program(
            explicit_gemini_override.as_deref(),
            "gemini",
            &search_dirs,
            |program| {
                if program == canonical_gemini {
                    Ok(canonical_gemini.clone())
                } else {
                    bail!("unpinned Gemini executable refused: {}", program.display())
                }
            },
        )
        .is_err());
        assert_eq!(
            resolve_explicit_or_ambient_adapter_program(
                explicit_adapter_bin_override_from_lookup(
                    supervise::SupervisorRuntime::GeminiCli,
                    |_| None,
                )
                .as_deref(),
                "gemini",
                &search_dirs,
                qualify_readable_non_symlink,
            )?,
            canonical_gemini
        );

        // Antigravity (`agy`) and Vibe (`vibe`) follow the exact same fail-closed
        // explicit-or-ambient CAM qualification rules:
        // - Standard search directories qualify safe executables (even past an
        //   earlier unreadable `0111` or group-writable `0777` candidate).
        // - Explicit `MARS_ANTIGRAVITY_BIN` / `MARS_VIBE_BIN` symlinks fail closed.
        // - Missing binaries with no override return `io::ErrorKind::NotFound`
        //   (classified as `missing_executable`, not `unsafe_selection`).
        // - An unsafe-only candidate on disk fails closed (NOT `NotFound`).
        for (runtime, env_name, bin_name) in [
            (
                supervise::SupervisorRuntime::Antigravity,
                "MARS_ANTIGRAVITY_BIN",
                "agy",
            ),
            (supervise::SupervisorRuntime::Vibe, "MARS_VIBE_BIN", "vibe"),
        ] {
            let empty_dirs = vec![home.join("empty-search-dir")];
            let missing_err = resolve_explicit_or_ambient_adapter_program(
                explicit_adapter_bin_override_from_lookup(runtime, |_| None).as_deref(),
                bin_name,
                &empty_dirs,
                qualify_readable_non_symlink,
            )
            .expect_err("absent adapter binary must return NotFound");
            assert!(
                missing_err.chain().any(|cause| cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)),
                "absent {bin_name} must classify as missing_executable (NotFound), got: {missing_err:#}"
            );

            let unsafe_only_dir = home.join(format!("unsafe-only-{bin_name}"));
            std::fs::create_dir_all(&unsafe_only_dir)?;
            let unsafe_bin = unsafe_only_dir.join(bin_name);
            std::fs::write(&unsafe_bin, b"#!/bin/sh\nexit 0\n")?;
            std::fs::set_permissions(&unsafe_bin, std::fs::Permissions::from_mode(0o777))?;
            let unsafe_err = resolve_explicit_or_ambient_adapter_program(
                None,
                bin_name,
                &[unsafe_only_dir],
                qualify_readable_non_symlink,
            )
            .expect_err("group/world-writable-only binary must fail closed");
            assert!(
                !unsafe_err.chain().any(|cause| cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)),
                "unsafe-only {bin_name} must classify as unsafe_selection, got: {unsafe_err:#}"
            );

            let safe_bin = local_bin.join(bin_name);
            std::fs::write(&safe_bin, b"#!/bin/sh\nexit 0\n")?;
            std::fs::set_permissions(&safe_bin, std::fs::Permissions::from_mode(0o755))?;
            let canonical_bin = std::fs::canonicalize(&safe_bin)?;
            let bad_earlier = path_dir.join(bin_name);
            std::fs::write(&bad_earlier, b"#!/bin/sh\nexit 0\n")?;
            std::fs::set_permissions(&bad_earlier, std::fs::Permissions::from_mode(0o111))?;

            assert_eq!(
                resolve_explicit_or_ambient_adapter_program(
                    explicit_adapter_bin_override_from_lookup(runtime, |_| None).as_deref(),
                    bin_name,
                    &search_dirs,
                    qualify_readable_non_symlink,
                )?,
                canonical_bin
            );

            let symlink = home.join(format!("{bin_name}-symlink"));
            std::os::unix::fs::symlink(&canonical_bin, &symlink)?;
            let explicit_symlink = explicit_adapter_bin_override_from_lookup(runtime, |name| {
                (name == env_name).then(|| symlink.as_os_str().to_os_string())
            });
            assert_eq!(explicit_symlink.as_deref(), Some(symlink.as_path()));
            let symlink_err = resolve_explicit_or_ambient_adapter_program(
                explicit_symlink.as_deref(),
                bin_name,
                &search_dirs,
                qualify_readable_non_symlink,
            )
            .expect_err("explicit symlink override must fail closed");
            assert!(symlink_err.to_string().contains("may not be a symlink"));
        }
        Ok(())
    }

    #[test]
    fn supervise_role_category_override_defaults_to_automatic() {
        let supervise = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "plan.json",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(supervise.role_category_override.role_category, None);
    }

    #[test]
    fn supervise_role_category_override_parses_operator_values() {
        let supervise = supervise_run_args(&[
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--role-category",
            "read_only_researcher",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ]);
        assert_eq!(
            supervise.role_category_override.role_category,
            Some(OperatorRoleCategory::ReadOnlyResearcher)
        );
    }

    #[test]
    fn supervise_rejects_unknown_role_category() {
        let argv = [
            "mars",
            "supervise",
            "run",
            "plan.json",
            "--role-category",
            "weak_model",
            LAUNCH_RETENTION[0],
            LAUNCH_RETENTION[1],
            LAUNCH_RETENTION[2],
            LAUNCH_RETENTION[3],
        ];
        assert!(
            Cli::try_parse_from(argv).is_err(),
            "supervise must reject an unknown role category"
        );
    }

    #[test]
    fn operator_role_category_stamp_records_operator_override_and_keeps_automatic_default() {
        let mut plan = serde_json::json!({
            "assignments": [
                {
                    "id": "child-1",
                    "role": "child_orchestrator",
                    "worker_assignments": [
                        {"id": "worker-1", "role": "worker"}
                    ]
                }
            ]
        });
        stamp_operator_role_category_override(
            &mut plan,
            OperatorRoleCategory::ReadOnlyReviewAuditor,
        )
        .expect("stamp override");

        assert_eq!(
            plan["assignments"][0]["role_category"],
            "read_only_review_auditor"
        );
        assert_eq!(
            plan["assignments"][0]["selection_source"],
            OPERATOR_OVERRIDE_SELECTION_SOURCE
        );
        assert_eq!(
            plan["assignments"][0]["worker_assignments"][0]["role_category"],
            "read_only_review_auditor"
        );
        assert_eq!(
            plan["assignments"][0]["worker_assignments"][0]["selection_source"],
            "operator_override"
        );
        assert_eq!(
            serde_json::to_value(supervise::AssignmentSelectionSource::OperatorOverride)
                .expect("serialize selection source"),
            "operator_override"
        );
        assert_eq!(
            serde_json::to_value(supervise::AssignmentSelectionSource::Automatic)
                .expect("serialize automatic source"),
            "automatic"
        );
    }

    #[test]
    fn sync_coordination_configure_parses_repo_relative_config() {
        let parsed = Cli::try_parse_from([
            "mars",
            "sync",
            "coordination",
            "configure",
            "config/coordination.json",
            "--repo",
            ".",
            "--json",
        ])
        .expect("sync coordination configure should parse");
        let Command::Sync(SyncCommand {
            command:
                SyncSubcommand::Coordination(SyncCoordinationCommand {
                    command: SyncCoordinationSubcommand::Configure(args),
                }),
        }) = parsed.command
        else {
            panic!("expected sync coordination configure command");
        };
        assert_eq!(args.config, PathBuf::from("config/coordination.json"));
        assert!(args.json);
    }

    #[test]
    fn sync_coordination_observe_parses() {
        let parsed = Cli::try_parse_from([
            "mars",
            "sync",
            "coordination",
            "observe",
            "--repo",
            ".",
            "--json",
        ])
        .expect("sync coordination observe should parse");
        let Command::Sync(SyncCommand {
            command:
                SyncSubcommand::Coordination(SyncCoordinationCommand {
                    command: SyncCoordinationSubcommand::Observe(args),
                }),
        }) = parsed.command
        else {
            panic!("expected sync coordination observe command");
        };
        assert!(args.json);
    }

    #[test]
    fn sync_takeover_remote_parses() {
        let parsed = Cli::try_parse_from([
            "mars",
            "sync",
            "takeover-remote",
            "--predecessor-run-identity",
            "run-a",
            "--predecessor-activation-nonce",
            "nonce-a",
            "agent-b",
            "src/a.rs",
            "--json",
        ])
        .expect("sync takeover-remote should parse");
        let Command::Sync(SyncCommand {
            command: SyncSubcommand::TakeoverRemote(args),
        }) = parsed.command
        else {
            panic!("expected sync takeover-remote command");
        };
        assert_eq!(args.predecessor_run_identity, "run-a");
        assert_eq!(args.agent_id, "agent-b");
        assert_eq!(args.paths, vec![PathBuf::from("src/a.rs")]);
    }

    fn eval_harness_run_args(argv: &[&str]) -> RunEvalHarnessArgs {
        let parsed = Cli::try_parse_from(argv).expect("eval-harness arguments should parse");
        match parsed.command {
            Command::EvalHarness(EvalHarnessCommand {
                command: EvalHarnessSubcommand::Run(args) | EvalHarnessSubcommand::RunV2(args),
            }) => args,
            _ => panic!("expected eval-harness run command"),
        }
    }

    #[test]
    fn eval_harness_run_v2_subcommand_parses_manifest_and_json_flag() {
        let run = eval_harness_run_args(&[
            "mars",
            "eval-harness",
            "run-v2",
            "tests/fixtures/eval_harness/manifest-v2.json",
            "--json",
        ]);
        assert_eq!(
            run.manifest,
            PathBuf::from("tests/fixtures/eval_harness/manifest-v2.json")
        );
        assert!(run.json);

        let auto = eval_harness_run_args(&[
            "mars",
            "eval-harness",
            "run",
            "tests/fixtures/eval_harness/manifest-v2.json",
        ]);
        assert!(!auto.json);
    }

    #[test]
    fn eval_harness_v2_version_probe_distinguishes_v1_and_v2() {
        assert_eq!(
            eval_harness_manifest_version(br#"{"version":1,"experiment_id":"x"}"#).expect("v1"),
            1
        );
        assert_eq!(
            eval_harness_manifest_version(br#"{"version":2,"experiment_id":"x"}"#).expect("v2"),
            2
        );
        assert!(eval_harness_manifest_version(br#"{"experiment_id":"x"}"#).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn standard_runtime_search_dirs_includes_user_and_system_fallbacks_without_duplicates() {
        let home = PathBuf::from("/home/tester");
        let path_env =
            std::ffi::OsString::from("/custom/bin:relative/ignored:/usr/bin:/custom/bin");
        let dirs = standard_runtime_search_dirs(Some(path_env.as_os_str()), Some(&home));
        assert_eq!(dirs[0], PathBuf::from("/custom/bin"));
        assert!(!dirs.contains(&PathBuf::from("relative/ignored")));
        for expected in [
            PathBuf::from("/home/tester/.local/bin"),
            PathBuf::from("/home/tester/.nix-profile/bin"),
            PathBuf::from("/home/tester/.npm-global/bin"),
            PathBuf::from("/home/tester/.cargo/bin"),
            PathBuf::from("/run/current-system/sw/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
        ] {
            assert!(
                dirs.contains(&expected),
                "missing expected search dir {}",
                expected.display()
            );
        }
        let unique: std::collections::BTreeSet<_> = dirs.iter().collect();
        assert_eq!(unique.len(), dirs.len());
    }

    #[test]
    fn effective_primary_runtime_bin_override_does_not_leak_codex_override_to_other_intake_winners()
    {
        let codex_override = Path::new("/opt/bin/codex");
        // Automatic normal intake where Grok or Claude wins must not bind Codex's override.
        assert_eq!(
            effective_primary_runtime_bin_override(
                None,
                supervise::SupervisorRuntime::Grok,
                true,
                Some(codex_override),
            ),
            None
        );
        assert_eq!(
            effective_primary_runtime_bin_override(
                None,
                supervise::SupervisorRuntime::ClaudeCode,
                true,
                Some(codex_override),
            ),
            None
        );
        // Automatic normal intake where Codex wins preserves the Codex override.
        assert_eq!(
            effective_primary_runtime_bin_override(
                None,
                supervise::SupervisorRuntime::Codex,
                true,
                Some(codex_override),
            ),
            Some(codex_override)
        );
        // Explicit --runtime grok --runtime-bin /opt/bin/grok keeps the override.
        let grok_override = Path::new("/opt/bin/grok");
        assert_eq!(
            effective_primary_runtime_bin_override(
                Some(supervise::SupervisorRuntime::Grok),
                supervise::SupervisorRuntime::Grok,
                false,
                Some(grok_override),
            ),
            Some(grok_override)
        );
        // A qualified primary executable must always freeze even when zero
        // secondaries were discovered, preventing ambient CAM accounts without
        // qualified binaries from entering selection.
        let codex_primary = PathBuf::from("/usr/bin/codex");
        assert_eq!(
            plan_discovered_runtime_executable_binding(
                supervise::SupervisorRuntime::Codex,
                Ok(codex_primary.clone()),
                Vec::new(),
                false,
                false,
                None,
            )
            .expect("explicit Codex with zero secondaries must freeze primary"),
            Some((codex_primary.clone(), Vec::new()))
        );
        // Attached quota config filters auto-discovered secondaries to declared
        // quota runtimes (excluding unconfigured DeepSeek/Vibe while preserving
        // declared quota runtimes).
        let discovered_mix = vec![
            (
                supervise::SupervisorRuntime::DeepSeek,
                PathBuf::from("/usr/bin/dsh"),
            ),
            (
                supervise::SupervisorRuntime::Vibe,
                PathBuf::from("/usr/bin/vibe"),
            ),
        ];
        let codex_only_quota = std::collections::BTreeSet::from(["codex".to_string()]);
        assert_eq!(
            plan_discovered_runtime_executable_binding(
                supervise::SupervisorRuntime::Codex,
                Ok(codex_primary.clone()),
                discovered_mix.clone(),
                false,
                false,
                Some(&codex_only_quota),
            )
            .expect("codex-only quota must drop unconfigured auto-discovered secondaries"),
            Some((codex_primary.clone(), Vec::new()))
        );
        let codex_deepseek_quota =
            std::collections::BTreeSet::from(["codex".to_string(), "deepseek".to_string()]);
        assert_eq!(
            plan_discovered_runtime_executable_binding(
                supervise::SupervisorRuntime::Codex,
                Ok(codex_primary.clone()),
                discovered_mix.clone(),
                false,
                false,
                Some(&codex_deepseek_quota),
            )
            .expect("codex+deepseek quota retains deepseek and drops vibe"),
            Some((
                codex_primary.clone(),
                vec![(
                    supervise::SupervisorRuntime::DeepSeek,
                    PathBuf::from("/usr/bin/dsh")
                )]
            ))
        );
        // Missing/unqualified primary fails closed for normal intake, explicit
        // adapter --runtime-bin, or non-empty discovered secondaries (preserving
        // the underlying qualification refusal reason), and defers to downstream
        // qualification only when none of those require binding.
        let gemini_refusal = plan_discovered_runtime_executable_binding(
            supervise::SupervisorRuntime::GeminiCli,
            Err(anyhow::anyhow!("missing Gemini pin env vars")
                .context("runtime adapter executable qualification refused")),
            Vec::new(),
            true,
            false,
            None,
        )
        .expect_err("normal intake primary qualification refusal must fail closed");
        let gemini_refusal_text = format!("{gemini_refusal:#}");
        assert!(gemini_refusal_text
            .contains("failed to qualify primary 'gemini-cli' executable for runtime binding"));
        assert!(gemini_refusal_text.contains("runtime adapter executable qualification refused"));
        assert!(gemini_refusal_text.contains("missing Gemini pin env vars"));
        assert!(plan_discovered_runtime_executable_binding(
            supervise::SupervisorRuntime::ClaudeCode,
            Err(anyhow::anyhow!("claude qualification refused")),
            Vec::new(),
            false,
            true,
            None,
        )
        .is_err());
        assert!(plan_discovered_runtime_executable_binding(
            supervise::SupervisorRuntime::Codex,
            Err(anyhow::anyhow!("codex qualification refused")),
            discovered_mix,
            false,
            false,
            None,
        )
        .is_err());
        assert_eq!(
            plan_discovered_runtime_executable_binding(
                supervise::SupervisorRuntime::Codex,
                Err(anyhow::anyhow!("deferred primary qualification")),
                Vec::new(),
                false,
                false,
                None,
            )
            .expect("unqualified default primary with no secondaries defers downstream"),
            None
        );

        // Explicit mixed-runtime / only-runtime resume keeps raw supplied path,
        // while ordinary resume normalizes and fails closed on qualification errors.
        let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(
            resolve_resume_primary_runtime_bin(
                repo,
                supervise::SupervisorRuntime::ClaudeCode,
                Some(Path::new("claude")),
                Path::new("codex"),
                false,
            )
            .expect("explicit resume preserves raw override"),
            Some(PathBuf::from("claude"))
        );
        assert_eq!(
            resolve_resume_primary_runtime_bin(
                repo,
                supervise::SupervisorRuntime::ClaudeCode,
                None,
                Path::new("codex"),
                true,
            )
            .expect("absent resume override returns None"),
            None
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let temp = tempfile::tempdir().expect("tempdir for resume executable qualification");
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o755))
                .expect("set safe tempdir permissions");
            let canonical_dir = std::fs::canonicalize(temp.path()).expect("canonical tempdir");
            let claude_bin = canonical_dir.join("claude");
            std::fs::write(&claude_bin, "#!/bin/sh\nexit 0\n").expect("write mock claude");
            std::fs::set_permissions(&claude_bin, std::fs::Permissions::from_mode(0o755))
                .expect("set safe executable permissions");
            let search_dirs = vec![canonical_dir.clone()];

            // Ordinary resume normalizes a resolvable bare override to its canonical path.
            let qualify_in_dirs = |supplied: &Path| {
                resolve_executable_in_dirs(supplied, &search_dirs)
                    .ok_or_else(|| anyhow::anyhow!("executable did not pass qualification"))
            };
            let normalized = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::ClaudeCode,
                Some(Path::new("claude")),
                true,
                qualify_in_dirs,
            )
            .expect("ordinary resume normalizes qualified bare executable");
            assert_eq!(normalized, Some(claude_bin.clone()));

            // Ordinary resume accepts the exact canonical absolute executable,
            // while rejecting noncanonical aliases (symlinks or dot segments)
            // so `bind_resume`'s canonical-path contract is never bypassed.
            let canonical_resume = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::Vibe,
                Some(&claude_bin),
                true,
                qualify_in_dirs,
            )
            .expect("ordinary resume accepts canonical absolute path");
            assert_eq!(canonical_resume, Some(claude_bin.clone()));

            let alias = canonical_dir.join("vibe-alias");
            std::os::unix::fs::symlink(&claude_bin, &alias).expect("create symlink alias");
            let alias_err = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::Vibe,
                Some(&alias),
                true,
                qualify_in_dirs,
            )
            .expect_err("ordinary resume must reject symlinked absolute primary alias");
            assert!(
                alias_err
                    .to_string()
                    .contains("absolute canonical path without symlinks"),
                "unexpected alias error: {alias_err:#}"
            );
            let dot_path = canonical_dir.join("./claude");
            let dot_err = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::Vibe,
                Some(&dot_path),
                true,
                qualify_in_dirs,
            )
            .expect_err("ordinary resume must reject noncanonical dot-segment primary path");
            assert!(
                dot_err
                    .to_string()
                    .contains("absolute canonical path without symlinks"),
                "unexpected dot-path error: {dot_err:#}"
            );

            // Explicit mixed-runtime resume does not consult ambient search dirs.
            let explicit = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::ClaudeCode,
                Some(Path::new("claude")),
                false,
                qualify_in_dirs,
            )
            .expect("explicit resume preserves raw override");
            assert_eq!(explicit, Some(PathBuf::from("claude")));

            // Qualification failure (e.g., executable becomes group-writable) must fail
            // closed for both bare and canonical paths rather than falling back to raw path.
            std::fs::set_permissions(&claude_bin, std::fs::Permissions::from_mode(0o775))
                .expect("make mock claude group-writable");
            let bare_err = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::ClaudeCode,
                Some(Path::new("claude")),
                true,
                qualify_in_dirs,
            )
            .expect_err("group-writable bare override must fail qualification on resume");
            assert!(
                bare_err.to_string().contains("failed to qualify primary"),
                "unexpected error: {bare_err:#}"
            );
            assert!(
                format!("{bare_err:#}").contains("executable did not pass qualification"),
                "missing qualification cause: {bare_err:#}"
            );
            let abs_err = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::ClaudeCode,
                Some(&claude_bin),
                true,
                qualify_in_dirs,
            )
            .expect_err("group-writable canonical path must fail qualification on resume");
            assert!(
                abs_err.to_string().contains("failed to qualify primary"),
                "unexpected error: {abs_err:#}"
            );

            // Fake runtime skips external qualification even on ordinary resume.
            let fake = resolve_resume_primary_runtime_bin_with(
                supervise::SupervisorRuntime::Fake,
                Some(Path::new("fake-bin")),
                true,
                |_| {
                    Err(anyhow::anyhow!(
                        "fake runtime must not invoke qualification"
                    ))
                },
            )
            .expect("Fake runtime skips external qualification");
            assert_eq!(fake, Some(PathBuf::from("fake-bin")));
        }
    }

    #[test]
    fn antigravity_local_auth_present_requires_usable_oauth_credentials() -> Result<()> {
        let empty = tempfile::tempdir()?;
        assert!(!antigravity_local_auth_present(empty.path()));

        // Negative cases: empty dir, zero-byte sentinel, empty JSON object,
        // blank token values, signed_in=false, unrelated JSON keys, state-only
        // pbtxt without credentials, and malformed JSON.
        let with_empty_cli_dir = tempfile::tempdir()?;
        std::fs::create_dir_all(with_empty_cli_dir.path().join(".gemini/antigravity-cli"))?;
        assert!(!antigravity_local_auth_present(with_empty_cli_dir.path()));

        let with_zero_byte_unified = tempfile::tempdir()?;
        std::fs::create_dir_all(with_zero_byte_unified.path().join(".gemini"))?;
        std::fs::write(
            with_zero_byte_unified
                .path()
                .join(".gemini/antigravity-unified-session"),
            b"",
        )?;
        assert!(!antigravity_local_auth_present(
            with_zero_byte_unified.path()
        ));

        let now = 1_750_000_000_i64;
        for invalid_oauth in [
            b"{}".as_slice(),
            br#"{"access_token":""}"#,
            br#"{"access_token":"   "}"#,
            br#"{"signed_in":false,"access_token":"present"}"#,
            br#"{"unrelated":"nonempty"}"#,
            br#"{"id_token":"eyJhbGciOiJSUzI1NiJ9.payload.sig"}"#,
            br#"{"access_token":"missing-expiry"}"#,
            br#"{"access_token":"null-expiry","expiry_date":null,"expires_at":null}"#,
            br#"{"access_token":"expired-s","expires_at":1749999999}"#,
            br#"{"access_token":"expired-ms","expiry_date":1749999999000}"#,
            br#"{"access_token":"expired-rfc3339","expires_at":"2020-01-01T00:00:00Z"}"#,
            br#"{"access_token":"bad-expiry","expires_at":"not-a-timestamp"}"#,
            br#"{"access_token":"malformed-frac","expires_at":"2099-01-01T00:00:00.invalidZ"}"#,
            br#"{"access_token":"empty-frac","expires_at":"2099-01-01T00:00:00.Z"}"#,
            br#"{"access_token":"invalid-leap-second","expires_at":"2099-01-01T12:34:60Z"}"#,
            br#"{"access_token":"non-month-end-leap","expires_at":"2099-01-01T23:59:60Z"}"#,
            br#"{"access_token":"missing-tz","expires_at":"2099-01-01T00:00:00"}"#,
            br#"{"access_token":"date-only","expires_at":"2099-01-01"}"#,
            br#"{"access_token":"quoted","expires_at":"\"2099-01-01T00:00:00Z\""}"#,
            b"not json",
        ] {
            let dir = tempfile::tempdir()?;
            std::fs::create_dir_all(dir.path().join(".gemini"))?;
            std::fs::write(dir.path().join(".gemini/oauth_creds.json"), invalid_oauth)?;
            assert!(
                !antigravity_local_auth_present_at(dir.path(), now),
                "invalid oauth fixture must be rejected: {}",
                String::from_utf8_lossy(invalid_oauth)
            );
        }

        let with_state_only = tempfile::tempdir()?;
        std::fs::create_dir_all(with_state_only.path().join(".gemini/antigravity"))?;
        std::fs::write(
            with_state_only
                .path()
                .join(".gemini/antigravity/antigravity_state.pbtxt"),
            b"signed_in: false\n",
        )?;
        assert!(!antigravity_local_auth_present_at(
            with_state_only.path(),
            now
        ));

        // Positive cases: non-expired access_token or refresh_token (even if
        // access_token is expired).
        let with_cli_oauth = tempfile::tempdir()?;
        std::fs::create_dir_all(with_cli_oauth.path().join(".gemini/antigravity-cli"))?;
        std::fs::write(
            with_cli_oauth
                .path()
                .join(".gemini/antigravity-cli/oauth_creds.json"),
            br#"{"access_token":"present","expiry_date":1750003600000}"#,
        )?;
        assert!(antigravity_local_auth_present_at(
            with_cli_oauth.path(),
            now
        ));

        for valid_rfc3339 in [
            br#"{"access_token":"valid-frac","expires_at":"2099-01-01T00:00:00.123456Z"}"#
                .as_slice(),
            br#"{"access_token":"long-frac","expires_at":"2099-01-01T00:00:00.1234567890Z"}"#,
            br#"{"access_token":"valid-leap-utc","expires_at":"2099-06-30T23:59:60Z"}"#,
            br#"{"access_token":"valid-leap-offset","expires_at":"2099-07-01T08:59:60+09:00"}"#,
        ] {
            let with_rfc3339 = tempfile::tempdir()?;
            std::fs::create_dir_all(with_rfc3339.path().join(".gemini"))?;
            std::fs::write(
                with_rfc3339.path().join(".gemini/oauth_creds.json"),
                valid_rfc3339,
            )?;
            assert!(
                antigravity_local_auth_present_at(with_rfc3339.path(), now),
                "valid RFC 3339 oauth fixture must be accepted: {}",
                String::from_utf8_lossy(valid_rfc3339)
            );
        }

        let with_oauth = tempfile::tempdir()?;
        std::fs::create_dir_all(with_oauth.path().join(".gemini"))?;
        std::fs::write(
            with_oauth.path().join(".gemini/oauth_creds.json"),
            br#"{"access_token":"expired","expiry_date":1000,"refresh_token":"present"}"#,
        )?;
        assert!(antigravity_local_auth_present_at(with_oauth.path(), now));

        // Real `agy login` writes `$HOME/.gemini/antigravity-cli/antigravity-oauth-token-unified`.
        // Accept non-empty owner-only regular files; reject empty, group-readable, and symlinks.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let with_unified = tempfile::tempdir()?;
            let cli_dir = with_unified.path().join(".gemini/antigravity-cli");
            std::fs::create_dir_all(&cli_dir)?;
            let token_path = cli_dir.join("antigravity-oauth-token-unified");

            std::fs::write(&token_path, b"")?;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;
            assert!(!antigravity_local_auth_present_at(with_unified.path(), now));

            std::fs::write(&token_path, b"opaque-oauth-token-bytes")?;
            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644))?;
            assert!(
                !antigravity_local_auth_present_at(with_unified.path(), now),
                "group/world-readable unified token must fail closed"
            );

            std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;
            assert!(antigravity_local_auth_present_at(with_unified.path(), now));

            let outside = with_unified.path().join("outside-token");
            std::fs::write(&outside, b"opaque-oauth-token-bytes")?;
            std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o600))?;
            std::fs::remove_file(&token_path)?;
            std::os::unix::fs::symlink(&outside, &token_path)?;
            assert!(
                !antigravity_local_auth_present_at(with_unified.path(), now),
                "symlinked unified token must fail closed"
            );
        }
        Ok(())
    }

    #[test]
    fn supervise_resolve_escalation_cli_parses_approve_and_reject_flags() -> Result<()> {
        let approve_cli = Cli::try_parse_from([
            "mars",
            "supervise",
            "resolve-escalation",
            "--run-id",
            "run-1",
            "--proposal-id",
            "esc-arch",
            "--decision",
            "approve",
            "--decided-by",
            "owner",
            "--note",
            "Approved for bounded scope",
            "--override-path",
            "src/auth.rs",
            "--guidance",
            "Keep changes minimal",
            "--json",
        ])?;
        match approve_cli.command {
            Command::Supervise(cmd) => match cmd.command {
                SuperviseSubcommand::ResolveEscalation(args) => {
                    assert_eq!(args.run_id, "run-1");
                    assert_eq!(args.proposal_id, "esc-arch");
                    assert!(matches!(args.decision, EscalationDecisionKindArg::Approve));
                    assert_eq!(args.decided_by, "owner");
                    assert_eq!(args.note, "Approved for bounded scope");
                    assert_eq!(args.override_paths, vec![PathBuf::from("src/auth.rs")]);
                    assert_eq!(args.guidance.as_deref(), Some("Keep changes minimal"));
                    assert!(args.json);
                }
                other => panic!("expected ResolveEscalation, got {other:?}"),
            },
            other => panic!("expected Supervise, got {other:?}"),
        }

        let reject_cli = Cli::try_parse_from([
            "mars",
            "supervise",
            "resolve-escalation",
            "--run-id",
            "run-1",
            "--proposal-id",
            "esc-defer",
            "--decision",
            "reject",
            "--decided-by",
            "owner",
            "--note",
            "Defer",
            "--rationale",
            "Out of scope",
        ])?;
        match reject_cli.command {
            Command::Supervise(cmd) => match cmd.command {
                SuperviseSubcommand::ResolveEscalation(args) => {
                    assert!(matches!(args.decision, EscalationDecisionKindArg::Reject));
                    assert_eq!(args.rationale.as_deref(), Some("Out of scope"));
                }
                other => panic!("expected ResolveEscalation, got {other:?}"),
            },
            other => panic!("expected Supervise, got {other:?}"),
        }

        let continue_cli = Cli::try_parse_from([
            "mars",
            "supervise",
            "resume",
            "run-1",
            "--continue-approved",
            "--shared-account-trust",
            "/tmp/account-trust.json",
            "--runtime",
            "codex",
            "--max-rolling-tokens",
            "50000",
            "--rolling-window-seconds",
            "3600",
            "--machine-global-config",
            "/tmp/mg.json",
            "--machine-global-runtime-root-id",
            "runtime-root",
            "--json",
        ])?;
        match continue_cli.command {
            Command::Supervise(cmd) => match cmd.command {
                SuperviseSubcommand::Resume(args) => {
                    assert_eq!(args.run_id, "run-1");
                    assert!(args.continue_approved);
                    assert_eq!(
                        args.shared_account_trust.as_deref(),
                        Some(Path::new("/tmp/account-trust.json"))
                    );
                    assert_eq!(args.runtime, Some(supervise::SupervisorRuntime::Codex));
                    assert!(args.budget.rolling_quota().is_some());
                    assert_eq!(
                        args.machine_global_config.as_deref(),
                        Some(Path::new("/tmp/mg.json"))
                    );
                    assert_eq!(
                        args.machine_global_runtime_root_id.as_deref(),
                        Some("runtime-root")
                    );
                    assert!(args.json);
                }
                other => panic!("expected Resume, got {other:?}"),
            },
            other => panic!("expected Supervise, got {other:?}"),
        }
        Ok(())
    }

    #[test]
    fn ambient_normal_intake_selection_preserves_frozen_document_and_validates_decision(
    ) -> Result<()> {
        let repo = tempfile::tempdir()?;
        git2::Repository::init(repo.path())?;
        let frozen = crate::selection::routing_policy::load_routing_policy(repo.path())?;
        let plan_bytes = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "task": "Create marker.txt with one line: ready",
            "assignments": [{
                "id": "first-task",
                "phase": "execution",
                "role": "worker",
                "role_category": "non_delegating_terminal_worker",
                "assigned_paths": ["marker.txt"]
            }],
            "resolved_routing_policy": frozen,
        }))?;
        let fresh_doc = || {
            supervise::SupervisorPlanDocument::from_authored_autopilot_bytes(
                repo.path(),
                &plan_bytes,
            )
        };
        let document = fresh_doc()?;
        let original_policy = document.get("resolved_routing_policy").cloned();
        let original_task = document.get("task").cloned();

        let input = crate::selection::selection_test_base_input();
        let receipt = crate::selection::routing_policy::RoutingPolicyReceipt {
            frozen: frozen.clone(),
            role: "worker".to_string(),
            features: crate::selection::routing_policy::TaskRoutingFeatures {
                complexity: 2,
                risk: 1,
                horizon: 1,
                context_tokens: 1_000,
                scope_paths: 1,
                scope_modules: 1,
                dependency_edges: 0,
                independent_groups: 1,
                evidence: Vec::new(),
            },
        };
        let mut base_decision =
            crate::selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        base_decision.choice.as_mut().unwrap().candidate.runtime = "antigravity".to_string();
        base_decision.choice.as_mut().unwrap().candidate.model = "gemini-4-neon-high".to_string();

        let (runtime, preserved) = apply_normal_intake_selection_to_document(
            supervise::NormalIntakeSelection::AmbientLocalAuth {
                runtime: supervise::SupervisorRuntime::Antigravity,
                decision: Box::new(base_decision.clone()),
            },
            &frozen,
            document,
        )?;
        assert_eq!(runtime, supervise::SupervisorRuntime::Antigravity);
        assert_eq!(
            preserved.get("resolved_routing_policy"),
            original_policy.as_ref()
        );
        assert_eq!(preserved.get("task"), original_task.as_ref());
        assert_eq!(
            effective_primary_runtime_bin_override(
                None,
                runtime,
                true,
                Some(Path::new("/opt/bin/codex")),
            ),
            None
        );

        // Mismatched candidate runtime fails closed.
        let mut wrong_runtime = base_decision.clone();
        wrong_runtime.choice.as_mut().unwrap().candidate.runtime = "vibe".to_string();
        assert!(apply_normal_intake_selection_to_document(
            supervise::NormalIntakeSelection::AmbientLocalAuth {
                runtime: supervise::SupervisorRuntime::Antigravity,
                decision: Box::new(wrong_runtime),
            },
            &frozen,
            fresh_doc()?,
        )
        .is_err());

        // Non-selected decision status fails closed.
        let mut failed_status = base_decision.clone();
        failed_status.status = crate::selection::DecisionStatus::FailClosed;
        assert!(apply_normal_intake_selection_to_document(
            supervise::NormalIntakeSelection::AmbientLocalAuth {
                runtime: supervise::SupervisorRuntime::Antigravity,
                decision: Box::new(failed_status),
            },
            &frozen,
            fresh_doc()?,
        )
        .is_err());

        // Mismatched frozen routing policy receipt fails closed.
        let mut wrong_policy = base_decision;
        wrong_policy.routing_policy.as_mut().unwrap().frozen.sha256 =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();
        assert!(apply_normal_intake_selection_to_document(
            supervise::NormalIntakeSelection::AmbientLocalAuth {
                runtime: supervise::SupervisorRuntime::Antigravity,
                decision: Box::new(wrong_policy),
            },
            &frozen,
            fresh_doc()?,
        )
        .is_err());

        Ok(())
    }
}

#[cfg(test)]
mod tests;
