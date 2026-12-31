//! Optional live planning for goals that deterministic planning cannot scope.
//!
//! Provider-neutral read-only planning turns (Codex, Claude, Gemini CLI, or
//! Antigravity) propose exact files, greenfield `new_files`, dependency-ordered
//! waves (`depends_on`), and optional bounded multi-step recursive subtree
//! refinement (`needs_refinement`). MARS validates every reply against the real
//! repository, binds the lowered plan to the run with the repository key, and
//! archives it with the run artifacts. Later lowering of the same goal, on
//! either launch route or on resume, reuses that plan. Any failure ends the
//! launch before a run exists, so no Worker starts. The same holds when the
//! planner asks the owner one question instead of guessing.
use super::*;
use crate::{
    artifacts::{
        repository_auth_writer, repository_authenticator_key_only,
        state_auth::{sha256_hex, AuthenticationDomain, AuthenticationTag},
    },
    external_agent::run_external_agent,
    llm::{
        provider::{validate_request, ProviderCapabilities, ProviderError},
        LlmProvider, LlmRequest, LlmResponse, RedactionSummary, Transcript, Usage, WorkProposal,
    },
    machine_global::MachineGlobalRetentionBinding,
    mutation_taxonomy::{
        admit_assignment_child_process_intent, admit_consult_codex_process_intent,
        AssignmentProcessLaunchKind, ASSIGNMENT_CHILD_PROCESS_DUTY, CONSULTANT_PROCESS_DUTY,
    },
    planning::{OwnerQuestion, ProviderInventoryMode, ProviderNeedsOwner, ProviderPlanningConfig},
    runtime_adapter::RuntimeAdapterConfig,
    safe_state::BoundedRegularReader,
    selection::{
        routing_policy::{
            bind_routing_policy, current_routing_policy, load_routing_policy,
            seal_selected_candidate, validate_selected_launch, FrozenRoutingPolicy,
            RoutingPolicyReceipt, TaskRoutingFeatures,
        },
        BudgetSignal, DecisionStatus, DynamicSignals, ObjectiveProfileRef, OperatorConstraints,
        RuntimePoolState, SelectionInput,
    },
};
use anyhow::ensure;
use std::{
    cell::{Cell, RefCell},
    marker::PhantomData,
    rc::Rc,
    sync::Arc,
};

const ARTIFACT: &str = "planner/plan.json";
const RECORD_SCHEMA_VERSION: u32 = 1;
const MAX_RECORD_BYTES: u64 = 16 * 1024 * 1024;
const RECORD_TAG_DOMAIN: AuthenticationDomain =
    AuthenticationDomain::new(b"MACO\0live-planner-record\0v1\0");
/// Same bound as the deterministic preclaim scope limit (`post_work_verification::MAX_PATHS`).
const MAX_ASSIGNMENT_PATHS: usize = 16;
/// Path ceiling for aggregated internal `Planning` nodes whose paths cover
/// their children's scopes.
const MAX_PLANNING_NODE_PATHS: usize = post_work_verification::MAX_PLANNING_NODE_PATHS;
/// Maximum provider tree depth admitted by the live planner (1..=4).
const MAX_PLANNER_DEPTH: usize = 4;
/// Strict hard ceiling on multi-step recursive subtree refinement rounds.
pub(crate) const MAX_REFINEMENT_ROUNDS: usize = 3;
/// Default bounded refinement rounds when not overridden by CLI.
pub(crate) const DEFAULT_MAX_REFINEMENT_ROUNDS: usize = 2;
const MAX_PLANNING_DURATION: Duration = Duration::from_secs(600);
const RESERVATION_TOKENS: usize = 1_024;
/// Request label only. The provider selects the exact model at launch and reports
/// it in the response.
const CONFIGURED_MODEL: &str = "configured-default";

/// Supported read-only runtimes for the live planner.
pub(crate) fn is_supported_live_planner_runtime(runtime: SupervisorRuntime) -> bool {
    matches!(
        runtime,
        SupervisorRuntime::Codex
            | SupervisorRuntime::ClaudeCode
            | SupervisorRuntime::GeminiCli
            | SupervisorRuntime::Antigravity
    )
}

fn effective_live_planner_runtime(runtime: Option<SupervisorRuntime>) -> SupervisorRuntime {
    runtime.unwrap_or(SupervisorRuntime::Codex)
}

fn provider_id_for_runtime(runtime: SupervisorRuntime) -> String {
    format!("{}-live-planner", runtime_name(runtime))
}

/// Generate a fresh run ID for standalone `mars plan --from-goal --live-planner`.
pub(crate) fn generated_plan_run_id() -> Result<RunId> {
    super::generated_run_id()
}
/// One `0700` subdirectory of the planner scratch per artifact class, matching
/// `mars consult`: only `incoming/` becomes the child-writable artifact root, so
/// the read-only prompt and the parent-owned event log stay outside it.
const PROMPT_SCRATCH: &str = "prompt";
const CAPTURE_SCRATCH: &str = "capture";
const INCOMING_SCRATCH: &str = "incoming";

/// Creates the planner scratch root with `0700` at creation time on Unix.
fn create_live_planner_scratch() -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("mars-live-planner-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder
        .tempdir()
        .context("failed to create live planner scratch")
}

/// Creates one private `0700` subdirectory of the planner scratch.
fn create_planner_scratch_subdir(scratch: &Path, name: &str) -> Result<PathBuf> {
    let path = scratch.join(name);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&path)
            .with_context(|| format!("failed to create live planner scratch {name}"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(&path)
            .with_context(|| format!("failed to create live planner scratch {name}"))?;
    }
    Ok(path)
}

/// What the operator allowed for one fresh goal run.
pub(crate) struct LivePlannerLaunch<'a> {
    pub repo: &'a Path,
    pub run_id: &'a RunId,
    pub goal: &'a str,
    pub runtime: Option<SupervisorRuntime>,
    pub codex_bin: &'a Path,
    /// Explicit executable for the selected live planner runtime. Never falls
    /// back to `codex_bin` when the live planner runtime is non-Codex.
    pub runtime_bin: Option<&'a Path>,
    pub budget_overrides: RunBudgetLimits,
    pub budget_max_duration_seconds: Option<u64>,
    pub rolling_quota: Option<crate::budget_ledger::RollingBudgetQuota>,
    pub machine_global_retention: MachineGlobalRetentionBinding,
    pub max_refinement_rounds: usize,
}

/// Optional operator prior/capability input bound for one live planner run.
#[derive(Clone, Copy)]
pub(crate) enum LivePlannerPriorData<'a> {
    /// Repository-relative operator prior/capability snapshot path (`--prior-data`).
    RepoRelativePath(&'a Path),
    /// Validated repository-local operator prior/capability snapshot.
    Frozen(&'a FrozenOperatorPriorData),
    /// In-memory operator prior/capability snapshot for focused unit tests.
    #[cfg(test)]
    Snapshot(&'a super::prior_input::OperatorPriorSnapshot),
}

/// [`LivePlannerLaunch`] paired with optional operator prior data.
pub(crate) struct LivePlannerLaunchWithPriors<'a> {
    pub launch: LivePlannerLaunch<'a>,
    pub prior_data: Option<LivePlannerPriorData<'a>>,
}

impl<'a> std::ops::Deref for LivePlannerLaunchWithPriors<'a> {
    type Target = LivePlannerLaunch<'a>;

    fn deref(&self) -> &Self::Target {
        &self.launch
    }
}

impl<'a> LivePlannerLaunch<'a> {
    /// Attach an optional repository-relative `--prior-data` path to this launch.
    pub(crate) fn with_prior_data(
        self,
        prior_data: Option<&'a Path>,
    ) -> LivePlannerLaunchWithPriors<'a> {
        LivePlannerLaunchWithPriors {
            launch: self,
            prior_data: prior_data.map(LivePlannerPriorData::RepoRelativePath),
        }
    }

    /// Attach an optional validated [`FrozenOperatorPriorData`] snapshot to this launch.
    pub(crate) fn with_frozen_prior_data(
        self,
        prior_data: Option<&'a FrozenOperatorPriorData>,
    ) -> LivePlannerLaunchWithPriors<'a> {
        LivePlannerLaunchWithPriors {
            launch: self,
            prior_data: prior_data.map(LivePlannerPriorData::Frozen),
        }
    }

    /// Attach an optional in-memory operator prior snapshot for focused tests.
    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn with_operator_prior_snapshot(
        self,
        snapshot: Option<&'a super::prior_input::OperatorPriorSnapshot>,
    ) -> LivePlannerLaunchWithPriors<'a> {
        LivePlannerLaunchWithPriors {
            launch: self,
            prior_data: snapshot.map(LivePlannerPriorData::Snapshot),
        }
    }
}

pub(crate) trait LivePlannerLaunchRequest<'a> {
    fn as_launch(&self) -> &LivePlannerLaunch<'a>;
    fn operator_prior_data(&self) -> Option<LivePlannerPriorData<'a>>;
}

impl<'a> LivePlannerLaunchRequest<'a> for LivePlannerLaunch<'a> {
    fn as_launch(&self) -> &LivePlannerLaunch<'a> {
        self
    }

    fn operator_prior_data(&self) -> Option<LivePlannerPriorData<'a>> {
        None
    }
}

impl<'a> LivePlannerLaunchRequest<'a> for LivePlannerLaunchWithPriors<'a> {
    fn as_launch(&self) -> &LivePlannerLaunch<'a> {
        &self.launch
    }

    fn operator_prior_data(&self) -> Option<LivePlannerPriorData<'a>> {
        self.prior_data
    }
}

fn bind_live_planner_prior_data(
    repo: &Path,
    prior_data: Option<LivePlannerPriorData<'_>>,
) -> Result<Option<OperatorPriorDataGuard>> {
    match prior_data {
        None => Ok(None),
        Some(LivePlannerPriorData::RepoRelativePath(path)) => {
            super::prior_input::bind_operator_prior_data(repo, path).map(Some)
        }
        Some(LivePlannerPriorData::Frozen(snapshot)) => {
            snapshot.verify_source(repo)?;
            FrozenOperatorPriorData::bind_for_repo(Some(snapshot), repo).map(Some)
        }
        #[cfg(test)]
        Some(LivePlannerPriorData::Snapshot(snapshot)) => {
            super::prior_input::bind_test_operator_prior_snapshot(snapshot).map(Some)
        }
    }
}

#[derive(Debug)]
struct BoundPlan {
    repo: PathBuf,
    run_id: String,
    goal_sha256: String,
    /// Normalized plan document, kept as text so that every load is identical.
    plan: String,
    budget: RunBudgetReport,
    #[cfg(all(test, not(target_os = "linux")))]
    unsigned_test_plan: bool,
}

thread_local! {
    static BOUND: RefCell<Option<Arc<BoundPlan>>> = const { RefCell::new(None) };
}

/// Keeps the planner's plan bound to the launching thread for one run.
pub(crate) struct LivePlannerGuard {
    previous: Option<Arc<BoundPlan>>,
    _thread_affine: PhantomData<Rc<()>>,
}

impl Drop for LivePlannerGuard {
    fn drop(&mut self) {
        BOUND.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

fn install(plan: BoundPlan) -> LivePlannerGuard {
    BOUND.with(|slot| LivePlannerGuard {
        previous: slot.borrow_mut().replace(Arc::new(plan)),
        _thread_affine: PhantomData,
    })
}

fn bound() -> Option<Arc<BoundPlan>> {
    BOUND.with(|slot| slot.borrow().clone())
}

/// What the live planner decided for one goal.
pub(crate) enum LivePlannerOutcome {
    /// Deterministic planning is enough, and no planner ran.
    Deterministic,
    /// The guard keeps the validated plan bound for the run.
    Planned(LivePlannerGuard),
    /// The goal needs an owner decision. Nothing was bound or created.
    NeedsOwner(OwnerQuestion),
}

#[cfg(test)]
pub(crate) struct LivePlannerLaunchView<'a> {
    pub launch: &'a LivePlannerLaunch<'a>,
    pub prior_data: Option<LivePlannerPriorData<'a>>,
}

#[cfg(test)]
impl<'a> std::ops::Deref for LivePlannerLaunchView<'a> {
    type Target = LivePlannerLaunch<'a>;

    fn deref(&self) -> &Self::Target {
        self.launch
    }
}

#[cfg(all(test, unix))]
impl<'a> LivePlannerLaunchView<'a> {
    pub(crate) fn prior_data_relative_path(&self) -> Option<&Path> {
        match self.prior_data {
            Some(LivePlannerPriorData::RepoRelativePath(path)) => Some(path),
            Some(LivePlannerPriorData::Frozen(snapshot)) => {
                Some(Path::new(&snapshot.provenance().relative_path))
            }
            Some(LivePlannerPriorData::Snapshot(_)) => Some(Path::new("prior.json")),
            None => None,
        }
    }
}

#[cfg(test)]
impl<'a> LivePlannerLaunchRequest<'a> for LivePlannerLaunchView<'a> {
    fn as_launch(&self) -> &LivePlannerLaunch<'a> {
        self.launch
    }

    fn operator_prior_data(&self) -> Option<LivePlannerPriorData<'a>> {
        self.prior_data
    }
}

#[cfg(test)]
type TestPlanAndBindOverride =
    Box<dyn Fn(&LivePlannerLaunchView<'_>) -> Result<LivePlannerOutcome>>;

#[cfg(test)]
thread_local! {
    static TEST_PLAN_AND_BIND_OVERRIDE: RefCell<Option<TestPlanAndBindOverride>> =
        const { RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_plan_and_bind_override<T>(
    override_fn: impl Fn(&LivePlannerLaunchView<'_>) -> Result<LivePlannerOutcome> + 'static,
    f: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<TestPlanAndBindOverride>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_PLAN_AND_BIND_OVERRIDE.with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let previous =
        TEST_PLAN_AND_BIND_OVERRIDE.with(|slot| slot.borrow_mut().replace(Box::new(override_fn)));
    let _restore = Restore(previous);
    f()
}

/// Plan `launch.goal` with the live planner if deterministic planning is not
/// enough. Every failure is an error.
pub(crate) fn plan_and_bind<'a>(
    request: &impl LivePlannerLaunchRequest<'a>,
) -> Result<LivePlannerOutcome> {
    let launch = request.as_launch();
    let prior_data = request.operator_prior_data();
    let _prior_data_guard = bind_live_planner_prior_data(launch.repo, prior_data)?;
    #[cfg(test)]
    {
        let override_result = TEST_PLAN_AND_BIND_OVERRIDE.with(|slot| {
            slot.borrow().as_ref().map(|override_fn| {
                let view = LivePlannerLaunchView { launch, prior_data };
                override_fn(&view)
            })
        });
        if let Some(result) = override_result {
            return result;
        }
    }
    plan_and_bind_with_runner_bound(launch, &select_live_model, &run_external_agent)
}

/// Exact Researcher model and effort from the selected runtime's catalog and the
/// repository routing policy, which the caller has bound.
fn select_live_model(
    launch: &LivePlannerLaunch<'_>,
    policy: &FrozenRoutingPolicy,
) -> Result<ExecutableResearcherSelection> {
    let runtime = effective_live_planner_runtime(launch.runtime);
    match runtime {
        SupervisorRuntime::Codex => {
            let program = launch.runtime_bin.unwrap_or(launch.codex_bin);
            let catalog = load_live_planner_codex_catalog(launch.run_id, program, launch.repo)
                .map_err(|failure| anyhow!(failure.summary))?;
            select_executable_researcher_codex(&catalog, policy)
        }
        SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Antigravity => {
            select_executable_researcher_for_adapter_runtime(runtime, policy)
        }
        other => bail!(
            "live planner runtime '{}' is unsupported; use codex, claude-code, gemini-cli, or antigravity",
            runtime_name(other)
        ),
    }
}

/// Provider-neutral Researcher model selection for non-Codex read-only runtimes
/// (`ClaudeCode`, `GeminiCli`, `Antigravity`) under the bound routing policy.
fn select_executable_researcher_for_adapter_runtime(
    runtime: SupervisorRuntime,
    routing_policy: &FrozenRoutingPolicy,
) -> Result<ExecutableResearcherSelection> {
    ensure!(
        current_routing_policy().as_ref() == Some(routing_policy),
        "{} Researcher selection requires the caller's matching frozen routing policy",
        runtime_name(runtime)
    );
    let role = AgentRole::Researcher;
    let runtime_id = runtime_name(runtime);
    let task = task_profile_for_role(role);
    let priors = selector_priors_with_terminal_worker_economics()?;
    let runtime_catalog = runtime_catalog_from_priors(
        runtime_id,
        &RuntimeModelCatalog::OperatorDeclared,
        &task,
        &priors,
    )?;
    let catalog_revision = runtime_catalog.revision.clone();
    let (calibration_name, calibration_version) = priors
        .objective_profiles
        .first()
        .map(|calibration| (calibration.name.clone(), calibration.version))
        .context("built-in selector data has no objective profile")?;
    let mut allowed_runtimes = BTreeSet::new();
    allowed_runtimes.insert(runtime_id.to_string());
    let mut input = SelectionInput {
        task,
        assignment_shape_identity: None,
        catalogs: vec![runtime_catalog],
        pools: vec![RuntimePoolState {
            account_id: None,
            quota_group: None,
            runtime: runtime_id.to_string(),
            admission_open: true,
            pool_reference: None,
            pool_kind: None,
            entitlement_bounded: true,
            entitlement_capacity_units: 1,
            entitlement_remaining_units: 1,
            pool_pressure_basis_points: 0,
            reset_remaining_basis_points: None,
            expected_burn_before_reset_basis_points: None,
            observed_consumption_units: 0,
            marginal_cost_microunits: 0,
            exhausted: false,
            limit_closed: false,
            soft_reached: false,
            exhaustion_behavior: None,
            authorized_alternatives: Vec::new(),
            observation_revision: catalog_revision,
            observation_source: None,
            admission_provenance:
                "crate-internal live planner admits one non-delegating read-only researcher"
                    .to_string(),
            failover_provenance: None,
        }],
        quota_source: None,
        constraints: OperatorConstraints {
            allowed_runtimes,
            allowed_models: BTreeSet::new(),
            forbidden_runtimes: BTreeSet::new(),
            forbidden_models: BTreeSet::new(),
            forbidden_candidates: BTreeSet::new(),
            allow_debug_override: false,
        },
        priors,
        objective_profile: ObjectiveProfileRef {
            name: calibration_name,
            version: calibration_version,
            expected_digest: None,
        },
        resolved_objective_profile: crate::objective_profile::default_resolved_objective_profile()
            .context("resolve live planner objective profile")?,
        outcomes: Vec::new(),
        signals: DynamicSignals {
            retry_count: 0,
            budget_signal: BudgetSignal::Continue,
            previous_choice: None,
            prior_failed_choices: Vec::new(),
            previous_catalog_digest: None,
            environment_rejections: Vec::new(),
            review_author_runtime: None,
            accepted_task_cost_context: None,
            accepted_task_cost_observations: Vec::new(),
        },
        debug_override: None,
        operational_observations: None,
    };
    input.operational_observations = Some(super::selection_bridge::live_operational_observations(
        &input,
    ));
    crate::selection::runtime_model_policy::constrain(&mut input);
    let receipt = RoutingPolicyReceipt {
        frozen: routing_policy.clone(),
        role: role.as_str().to_string(),
        features: TaskRoutingFeatures {
            scope_paths: 0,
            scope_modules: 0,
            complexity: 0,
            risk: 0,
            horizon: 0,
            context_tokens: 0,
            dependency_edges: 0,
            independent_groups: 1,
            evidence: vec![
                "Read-only live planner turn before execution; dimensions are unassessed lower bounds"
                    .to_string(),
            ],
        },
    };
    let provenance =
        crate::selection::select_with_loaded_routing_policy(&input, &[], Some(&receipt)).map_err(
            |error| anyhow!("{runtime_id} Researcher selector rejected its input: {error}"),
        )?;
    if provenance.status != DecisionStatus::Selected {
        bail!(
            "{runtime_id} Researcher selector failed closed ({:?}): {}",
            provenance.status,
            super::selection_bridge::selection_refusal_message(&provenance, role)
        );
    }
    let candidate = &provenance
        .choice
        .as_ref()
        .context("Researcher selector reported selected status without a choice")?
        .candidate;
    let model = candidate.model.as_str();
    ensure!(
        runtime_from_name(&candidate.runtime)? == runtime,
        "{runtime_id} Researcher selector returned mismatched runtime '{}'",
        candidate.runtime
    );
    super::model_policy::reject_static_tier_override_of_measured(role, model)
        .with_context(|| format!("selected model '{model}' cannot receive Researcher authority"))?;
    let capability = trusted_model_capability(model).with_context(|| {
        format!("selected Researcher model '{model}' lost its trusted capability evidence")
    })?;
    validate_phase_model_binding(role, OrchestrationPhase::Planning, None, capability)
        .with_context(|| {
            format!("selected model '{model}' is below the Researcher planning floor")
        })?;
    seal_selected_candidate(role.as_str(), &provenance)?;
    Ok(ExecutableResearcherSelection {
        model: model.to_string(),
        effort: selector_effort_as_str(candidate.effort).to_string(),
    })
}

#[cfg(all(test, unix))]
fn plan_and_bind_with_runner<'a>(
    request: &impl LivePlannerLaunchRequest<'a>,
    model_selector: &ModelSelector<'_>,
    runner: &dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
) -> Result<LivePlannerOutcome> {
    let launch = request.as_launch();
    let _prior_data_guard =
        bind_live_planner_prior_data(launch.repo, request.operator_prior_data())?;
    plan_and_bind_with_runner_bound(launch, model_selector, runner)
}

fn plan_and_bind_with_runner_bound(
    launch: &LivePlannerLaunch<'_>,
    model_selector: &ModelSelector<'_>,
    runner: &dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
) -> Result<LivePlannerOutcome> {
    ensure!(
        launch.max_refinement_rounds <= MAX_REFINEMENT_ROUNDS,
        "live planner max_refinement_rounds {} exceeds ceiling {}",
        launch.max_refinement_rounds,
        MAX_REFINEMENT_ROUNDS
    );
    if planning::contract_first_goal_document(launch.goal)?.is_some() {
        plan_api::supervisor_plan_and_consultant_from_goal_spec(
            launch.repo,
            "",
            launch.goal,
            None,
        )?;
        return Ok(LivePlannerOutcome::Deterministic);
    }
    let Some(reason) = planning_need(launch.repo, "", launch.goal) else {
        return Ok(LivePlannerOutcome::Deterministic);
    };
    require_available(launch.runtime)
        .with_context(|| format!("this goal needs the live planner ({reason})"))?;
    // Read once: the launch and the lowered plan use the same frozen policy.
    let policy = load_routing_policy(&discover_repo_root(launch.repo)?)
        .context("failed to load the live planner routing policy")?;
    // The run later binds the same quota again. Its restored ledger keeps this
    // charge without writing it to the rolling ledger a second time.
    let _rolling = launch
        .rolling_quota
        .map(|quota| {
            crate::budget_ledger::bind_rolling_budget(launch.repo, quota, launch.run_id.as_str())
        })
        .transpose()?;
    let ledger = RunBudgetLedger::new_composed(
        RunBudgetLimits::default(),
        launch.budget_overrides,
        None,
        launch.budget_max_duration_seconds,
    )
    .context("failed to initialize the live planner budget")?;
    let runtime = effective_live_planner_runtime(launch.runtime);
    let mut provider =
        RuntimeLivePlanner::new(runtime, launch, &policy, &ledger, model_selector, runner);
    let planned = bind_with_provider_and_refinement(
        launch.repo,
        launch.run_id,
        "",
        launch.goal,
        &policy,
        &mut provider,
        &ledger,
        launch.max_refinement_rounds,
    );
    planner_outcome(planned)
        .with_context(|| format!("live planning failed before any Worker launch ({reason})"))
}

/// Separate a valid question for the owner from every other planning failure.
fn planner_outcome(planned: Result<LivePlannerGuard>) -> Result<LivePlannerOutcome> {
    match planned {
        Ok(guard) => Ok(LivePlannerOutcome::Planned(guard)),
        Err(error) => match error.downcast::<ProviderNeedsOwner>() {
            Ok(ProviderNeedsOwner(question)) => Ok(LivePlannerOutcome::NeedsOwner(question)),
            Err(error) => Err(error),
        },
    }
}

const NEEDS_OWNER_SCHEMA_VERSION: u32 = 1;

/// The `--json` output of a run that ends with a question for the owner.
#[derive(Debug, Serialize)]
pub(crate) struct NeedsOwnerReport<'a> {
    schema_version: u32,
    status: &'static str,
    run_id: &'a str,
    question: &'a str,
    reason: Option<&'a str>,
    options: &'a [String],
    workers_launched: u32,
}

impl<'a> NeedsOwnerReport<'a> {
    pub(crate) fn new(run_id: &'a RunId, question: &'a OwnerQuestion) -> Self {
        Self {
            schema_version: NEEDS_OWNER_SCHEMA_VERSION,
            status: "needs_owner",
            run_id: run_id.as_str(),
            question: &question.question,
            reason: question.reason.as_deref(),
            options: &question.options,
            workers_launched: 0,
        }
    }
}

/// The owner-facing text of the same question.
pub(crate) fn needs_owner_message(question: &OwnerQuestion) -> String {
    let mut message = format!(
        "the goal needs an owner decision; no Worker was started\nQuestion: {}",
        question.question
    );
    if let Some(reason) = &question.reason {
        message.push_str(&format!("\nReason: {reason}"));
    }
    if !question.options.is_empty() {
        message.push_str("\nOptions:");
        for (index, option) in question.options.iter().enumerate() {
            message.push_str(&format!("\n  {}. {option}", index + 1));
        }
    }
    message.push_str("\nState the answer in the goal and run it again.");
    message
}

#[cfg(test)]
pub(super) fn bind_with_provider(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
    ledger: &RunBudgetLedger,
) -> Result<LivePlannerGuard> {
    bind_with_provider_and_refinement(
        repo,
        run_id,
        goal,
        spec,
        policy,
        provider,
        ledger,
        DEFAULT_MAX_REFINEMENT_ROUNDS,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bind_with_provider_and_refinement(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
    ledger: &RunBudgetLedger,
    max_refinement_rounds: usize,
) -> Result<LivePlannerGuard> {
    let repo = discover_repo_root(repo)?;
    let loaded = plan_with_provider_and_refinement(
        &repo,
        run_id,
        goal,
        spec,
        policy,
        provider,
        max_refinement_rounds,
    )?;
    let budget = ledger.report()?;
    ensure!(
        budget.new_dispatch_allowed,
        "live planning used the remaining run budget"
    );
    let plan = plan_text(&loaded)?;
    load_plan(&repo, run_id.as_str(), &plan)?;
    Ok(install(BoundPlan {
        repo,
        run_id: run_id.as_str().to_string(),
        goal_sha256: goal_sha256(goal, spec),
        plan,
        budget,
        #[cfg(all(test, not(target_os = "linux")))]
        unsigned_test_plan: false,
    }))
}

/// Why the deterministic plan cannot be used as it is. A complete plan whose
/// every assignment has a typed contract or a check known before launch needs
/// no planner.
fn planning_need(repo: &Path, goal: &str, spec: &str) -> Option<&'static str> {
    if crate::sharding::is_sharded_goal(spec) {
        return None;
    }
    let Ok(proposal) = planning::propose_task_decomposition(repo, goal, spec) else {
        return Some("deterministic planning could not resolve the goal");
    };
    if proposal.assignments.is_empty() {
        return Some("deterministic planning found no files");
    }
    if !proposal.coverage_gaps.is_empty() {
        return Some("part of the goal matches no file");
    }
    if proposal.diagnostics.degraded {
        return Some("deterministic planning was degraded");
    }
    let Ok(loaded) =
        plan_api::supervisor_plan_and_consultant_from_goal_spec(repo, goal, spec, None)
    else {
        return Some("the deterministic plan is not dispatchable");
    };
    let assignments = &loaded.plan.assignments;
    if assignments
        .iter()
        .any(|assignment| assignment.assigned_paths.len() > MAX_ASSIGNMENT_PATHS)
    {
        return Some("the deterministic scope is too large");
    }
    let typed = |assignment: &OrchestratorAssignment| {
        assignment
            .notes
            .as_deref()
            .is_some_and(|notes| notes.starts_with(post_work_verification::PREFIX))
    };
    if assignments.iter().all(typed) {
        return None;
    }
    if asks_for_new_test(&format!("{goal}\n{spec}"))
        && !assignments
            .iter()
            .flat_map(|assignment| &assignment.assigned_paths)
            .any(|path| scheduler::is_recognized_test_target(path))
    {
        return Some("the goal asks for a test that no assigned file can hold");
    }
    let untyped = assignments
        .iter()
        .filter(|assignment| !typed(assignment))
        .cloned()
        .collect::<Vec<_>>();
    (scheduler::verification_known_before_launch(repo, &untyped) != Some(true))
        .then_some("the inferred scope has no check known before launch")
}

/// `add ... test` in one sentence. A false match costs one planning turn.
fn asks_for_new_test(text: &str) -> bool {
    text.to_ascii_lowercase()
        .split(['\n', ';'])
        .flat_map(|line| line.split(". "))
        .any(|sentence| {
            let words = sentence
                .split(|c: char| !c.is_ascii_alphanumeric())
                .collect::<Vec<_>>();
            words
                .iter()
                .position(|word| matches!(*word, "add" | "create" | "write" | "include"))
                .is_some_and(|verb| {
                    words[verb..]
                        .iter()
                        .any(|word| matches!(*word, "test" | "tests"))
                })
        })
}

fn require_available(runtime: Option<SupervisorRuntime>) -> Result<()> {
    let effective = effective_live_planner_runtime(runtime);
    ensure!(
        is_supported_live_planner_runtime(effective),
        "the live planner supports codex, claude-code, gemini-cli, or antigravity; got '{}'",
        runtime_name(effective)
    );
    #[cfg(not(target_os = "linux"))]
    bail!("the live planner requires managed Linux containment");
    #[cfg(target_os = "linux")]
    {
        if effective == SupervisorRuntime::Codex {
            let catalogs = scheduler::vm_cam_catalogs_for_selection()?;
            if !catalogs.is_empty() && scheduler::vm_cam_catalog_is_exclusive() {
                let mut has_codex = false;
                for catalog in &catalogs {
                    let (bound_runtime, _) = scheduler::vm_cam_observation_from_catalog(catalog)?;
                    if bound_runtime == SupervisorRuntime::Codex {
                        has_codex = true;
                    }
                }
                ensure!(
                    has_codex,
                    "the attached VM account has no Codex launch authority for the live planner"
                );
            }
        }
        Ok(())
    }
}

/// Derive the live planner's provider tree max depth from the frozen routing
/// policy, clamped safely to `1..=MAX_PLANNER_DEPTH`. Provider roots lower to
/// `MIN_SUPERVISOR_DEPTH` (depth 2), so subtracting `MIN_SUPERVISOR_DEPTH - 1`
/// keeps lowered supervisor depth aligned with `policy.policy.tree.max_depth`.
fn planner_max_depth(policy: &FrozenRoutingPolicy) -> usize {
    policy
        .policy
        .tree
        .effective_max_depth()
        .saturating_sub(usize::from(MIN_SUPERVISOR_DEPTH).saturating_sub(1))
        .clamp(1, MAX_PLANNER_DEPTH)
}

/// Recursively collect `new_files` across every node in the validated provider
/// assignment tree (roots and nested descendants).
fn collect_provider_tree_new_files(
    nodes: &[planning::ProviderTaskAssignmentTree],
    new_files: &mut BTreeMap<String, Vec<PathBuf>>,
) {
    for node in nodes {
        new_files.insert(node.id.clone(), node.new_files.clone());
        collect_provider_tree_new_files(&node.child_assignments, new_files);
    }
}

fn schedule_is_ancestor<'a>(
    parents: &BTreeMap<&str, Option<&'a str>>,
    ancestor: &str,
    mut descendant: &'a str,
) -> bool {
    let mut visited = BTreeSet::new();
    while let Some(Some(parent)) = parents.get(descendant) {
        if *parent == ancestor {
            return true;
        }
        if !visited.insert(*parent) {
            break;
        }
        descendant = parent;
    }
    false
}

/// Verify every lowered planner assignment (including nested assignments) obeys
/// the path ceiling (`MAX_ASSIGNMENT_PATHS` for execution leaves,
/// `MAX_PLANNING_NODE_PATHS` for aggregated internal `Planning` nodes),
/// canonical repo-relative path rules, parent-covers-child containment, and
/// sibling scope disjointness.
fn validate_lowered_planner_assignments(
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
    new_files: &BTreeMap<String, Vec<PathBuf>>,
) -> Result<()> {
    for assignment in &plan.assignments {
        ensure!(
            !assignment.assigned_paths.is_empty(),
            "planner assignment '{}' has no assigned files",
            assignment.id
        );
        let max_paths = if assignment.phase == AssignmentPhase::Planning {
            MAX_PLANNING_NODE_PATHS
        } else {
            MAX_ASSIGNMENT_PATHS
        };
        ensure!(
            assignment.assigned_paths.len() <= max_paths,
            "planner assignment '{}' has more than {max_paths} files",
            assignment.id
        );
        for path in &assignment.assigned_paths {
            let normalized = normalize_repo_relative_path(path).with_context(|| {
                format!(
                    "planner assignment '{}' has non-canonical path '{}'",
                    assignment.id,
                    path.display()
                )
            })?;
            ensure!(
                !normalized.as_os_str().is_empty() && normalized == *path,
                "planner assignment '{}' path '{}' is not canonical repo-relative",
                assignment.id,
                path.display()
            );
        }
    }
    let parents = schedule
        .iter()
        .map(|entry| {
            (
                entry.assignment_id.as_str(),
                entry.parent_assignment_id.as_deref(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let assignments_by_id = plan
        .assignments
        .iter()
        .map(|assignment| (assignment.id.as_str(), assignment))
        .collect::<BTreeMap<_, _>>();
    for assignment in &plan.assignments {
        if let Some(Some(parent_id)) = parents.get(assignment.id.as_str()) {
            let parent = assignments_by_id.get(parent_id).with_context(|| {
                format!(
                    "planner assignment '{}' references unknown parent '{parent_id}'",
                    assignment.id
                )
            })?;
            for child_path in &assignment.assigned_paths {
                ensure!(
                    parent
                        .assigned_paths
                        .iter()
                        .any(|parent_path| path_is_covered_by_claim(child_path, parent_path)),
                    "planner child assignment '{}' owns path '{}' outside parent '{}' scope",
                    assignment.id,
                    child_path.display(),
                    parent.id
                );
            }
        }
    }
    let leaf_new_files = plan
        .assignments
        .iter()
        .filter(|assignment| assignment.phase == AssignmentPhase::Execution)
        .filter_map(|assignment| new_files.get(&assignment.id))
        .flatten()
        .collect::<BTreeSet<_>>();
    for assignment in &plan.assignments {
        if assignment.phase != AssignmentPhase::Planning {
            continue;
        }
        if let Some(planned_new_files) = new_files.get(&assignment.id) {
            if let Some(orphan) = planned_new_files
                .iter()
                .find(|path| !leaf_new_files.contains(*path))
            {
                bail!(
                    "planner internal assignment '{}' declares new_file '{}' that no execution leaf creates",
                    assignment.id,
                    orphan.display()
                );
            }
        }
    }
    for (left_index, left) in plan.assignments.iter().enumerate() {
        for right in &plan.assignments[left_index + 1..] {
            if schedule_is_ancestor(&parents, &left.id, &right.id)
                || schedule_is_ancestor(&parents, &right.id, &left.id)
            {
                continue;
            }
            for left_path in &left.assigned_paths {
                for right_path in &right.assigned_paths {
                    ensure!(
                        !path_is_covered_by_claim(left_path, right_path)
                            && !path_is_covered_by_claim(right_path, left_path),
                        "planner sibling assignments '{}' and '{}' overlap on '{}' and '{}'",
                        left.id,
                        right.id,
                        left_path.display(),
                        right_path.display()
                    );
                }
            }
        }
    }
    Ok(())
}

/// Lowered planner artifacts before cryptographic contract attachment.
type LoweredPlannerOutput = (
    LoadedSupervisorPlan,
    BTreeMap<String, Vec<PathBuf>>,
    BTreeMap<String, Vec<String>>,
);

/// Collect only the outermost (top-down) nodes requesting refinement in the
/// current round. Refining an ancestor replaces its entire child subtree, so
/// queueing a descendant alongside its ancestor in the same round would either
/// wastefully refine before replacement or fail against a stale ID.
fn collect_top_down_refinement_targets(
    nodes: &[planning::ProviderTaskAssignmentTree],
    requested: &BTreeSet<String>,
    out: &mut Vec<String>,
) {
    for node in nodes {
        if requested.contains(&node.id) {
            out.push(node.id.clone());
            continue;
        }
        collect_top_down_refinement_targets(&node.child_assignments, requested, out);
    }
}

/// Ask `provider` for a policy-bounded (possibly recursive) plan, execute up to
/// `max_refinement_rounds` (capped at `MAX_REFINEMENT_ROUNDS`) of focused
/// read-only subtree refinement whenever nodes request `needs_refinement: true`,
/// validate every assignment, recursive `new_files` declaration, and DAG-ordered
/// `depends_on` edges, and return the lowered plan alongside `new_files` and
/// `depends_on`.
fn lower_provider_plan_for_live_planner_with_refinement(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
    max_refinement_rounds: usize,
) -> Result<LoweredPlannerOutput> {
    ensure!(
        max_refinement_rounds <= MAX_REFINEMENT_ROUNDS,
        "live planner max_refinement_rounds {max_refinement_rounds} exceeds ceiling {MAX_REFINEMENT_ROUNDS}"
    );
    let max_child_assignments = policy
        .policy
        .tree
        .effective_max_workers()
        .min(crate::selection::routing_policy::DEFAULT_PROTOCOL_MAX_WORKERS);
    let max_depth = planner_max_depth(policy);
    let config =
        ProviderPlanningConfig::new(format!("{}-planner", run_id.as_str()), CONFIGURED_MODEL)
            .with_max_child_assignments(max_child_assignments)
            .with_max_depth(max_depth)
            .with_inventory_mode(ProviderInventoryMode::SelfExplore);
    let mut session =
        planning::propose_task_decomposition_with_provider(repo, goal, spec, provider, &config)?;
    let mut round = 0usize;
    while !session.refinement_requested_ids().is_empty() {
        round = round.saturating_add(1);
        ensure!(
            round <= max_refinement_rounds,
            "live planner subtree refinement exceeded the maximum of {max_refinement_rounds} round(s) with unrefined assignment(s): {:?}",
            session.refinement_requested_ids()
        );
        let mut targets = Vec::new();
        collect_top_down_refinement_targets(
            session.provider_assignment_tree(),
            session.refinement_requested_ids(),
            &mut targets,
        );
        ensure!(
            !targets.is_empty(),
            "live planner refinement target(s) {:?} are absent from the provider assignment tree",
            session.refinement_requested_ids()
        );
        for target_id in targets {
            if !session.refinement_requested_ids().contains(&target_id) {
                continue;
            }
            planning::refine_provider_subtree_with_provider(
                repo,
                &mut session,
                &target_id,
                round,
                provider,
                &config,
            )?;
        }
    }
    let mut loaded = plan_api::supervisor_plan_and_consultant_from_provider_session(
        goal,
        spec,
        None,
        &session,
        Some(repo),
        Some(policy.clone()),
    )?;
    let mut new_files = BTreeMap::new();
    collect_provider_tree_new_files(session.provider_assignment_tree(), &mut new_files);
    let dependencies = session.assignment_dependencies().clone();
    validate_lowered_planner_assignments(
        &loaded.plan,
        &loaded.plan_metadata.assignment_schedule,
        &new_files,
    )?;
    if !dependencies.is_empty() {
        plan_validation::validate_plan_dependency_dag(
            &loaded.plan.assignments,
            &loaded.plan_metadata.assignment_schedule,
            Some(&dependencies),
        )?;
    }
    for assignment in &mut loaded.plan.assignments {
        if assignment.phase != AssignmentPhase::Execution {
            continue;
        }
        let created = new_files.get(&assignment.id).filter(|new| !new.is_empty());
        if let (Some(created), Some(task)) = (created, &mut assignment.task) {
            task.push_str("\n\nCreate these new files:");
            for path in created {
                task.push_str(&format!("\n- {}", path.display()));
            }
        }
    }
    post_work_verification::validate_plan(&loaded.plan)?;
    Ok((loaded, new_files, dependencies))
}

#[cfg(test)]
fn lower_provider_plan_for_live_planner(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
) -> Result<(LoadedSupervisorPlan, BTreeMap<String, Vec<PathBuf>>)> {
    let (loaded, new_files, _) = lower_provider_plan_for_live_planner_with_refinement(
        repo,
        run_id,
        goal,
        spec,
        policy,
        provider,
        DEFAULT_MAX_REFINEMENT_ROUNDS,
    )?;
    Ok((loaded, new_files))
}

/// Ask `provider` for a policy-bounded (flat or recursive) plan, validate it,
/// and bind it.
#[cfg(test)]
fn plan_with_provider(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
) -> Result<LoadedSupervisorPlan> {
    plan_with_provider_and_refinement(
        repo,
        run_id,
        goal,
        spec,
        policy,
        provider,
        DEFAULT_MAX_REFINEMENT_ROUNDS,
    )
}

fn plan_with_provider_and_refinement(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
    max_refinement_rounds: usize,
) -> Result<LoadedSupervisorPlan> {
    let (mut loaded, new_files, dependencies) =
        lower_provider_plan_for_live_planner_with_refinement(
            repo,
            run_id,
            goal,
            spec,
            policy,
            provider,
            max_refinement_rounds,
        )?;
    let authenticator = repository_auth_writer(repo)?.into_authenticator()?;
    post_work_verification::attach_planner_with_dependencies(
        repo,
        &authenticator,
        run_id.as_str(),
        &new_files,
        &dependencies,
        &mut loaded.plan.assignments,
    )?;
    post_work_verification::validate_plan(&loaded.plan)?;
    // Shapes cover the final assignment inputs, so bind them last.
    plan_api::bind_generated_assignment_shapes(loaded)
}

fn plan_text(loaded: &LoadedSupervisorPlan) -> Result<String> {
    let value = supervisor_plan_report_value(
        &loaded.plan,
        &loaded.consultant,
        &loaded.assignment_metadata,
        &loaded.plan_metadata,
    )?;
    Ok(serde_json::to_string(&value)?)
}

fn load_plan(repo: &Path, run_id: &str, plan: &str) -> Result<LoadedSupervisorPlan> {
    let loaded = plan_api::parse_supervisor_plan_with_consultant_in_repo(plan, Some(repo))
        .context("the live planner plan failed ordinary plan validation")?;
    ensure!(
        !loaded.plan.assignments.is_empty(),
        "the live planner plan has no assignment"
    );
    post_work_verification::validate_plan(&loaded.plan)?;
    let mut execution_workers = 0usize;
    for assignment in &loaded.plan.assignments {
        if assignment.phase == AssignmentPhase::Execution && assignment.role == AgentRole::Worker {
            let contract = post_work_verification::declaration(assignment)?
                .context("a live planner assignment lost its verification contract")?;
            ensure!(
                contract
                    .planner()
                    .is_some_and(|planner| planner.run_id == run_id),
                "the live planner plan belongs to another run"
            );
            post_work_verification::authenticate(repo, &contract)?;
            post_work_verification::bound_execution(&loaded.plan.assignments, &contract)?;
            execution_workers += 1;
        } else {
            post_work_verification::ensure_valid_planner_internal_node(assignment).context(
                "a live planner non-worker node is not an uncontracted Planning ChildOrchestrator",
            )?;
        }
    }
    ensure!(
        execution_workers > 0,
        "the live planner plan has no execution Worker assignment"
    );
    Ok(loaded)
}

fn goal_sha256(goal: &str, spec: &str) -> String {
    sha256_hex(format!("{}\0{goal}\0{spec}", goal.len()).as_bytes())
}

/// The bound plan for this goal. Both launch routes lower a goal through one
/// function, which asks here first, so the planner runs at most once per run.
pub(super) fn bound_plan(
    repo: &Path,
    goal: &str,
    spec: &str,
) -> Result<Option<LoadedSupervisorPlan>> {
    let Some(bound) = bound() else {
        return Ok(None);
    };
    if bound.repo != discover_repo_root(repo)? || bound.goal_sha256 != goal_sha256(goal, spec) {
        return Ok(None);
    }
    #[cfg(all(test, not(target_os = "linux")))]
    if bound.unsigned_test_plan {
        return plan_api::parse_supervisor_plan_with_consultant_in_repo(
            &bound.plan,
            Some(&bound.repo),
        )
        .map(Some);
    }
    load_plan(&bound.repo, &bound.run_id, &bound.plan).map(Some)
}

/// The planner's charge, which the run ledger starts from.
pub(super) fn bound_budget(repo: &Path, run_id: &RunId) -> Option<RunBudgetReport> {
    bound()
        .filter(|bound| bound.repo == repo && bound.run_id == run_id.as_str())
        .map(|bound| bound.budget.clone())
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema_version: u32,
    run_id: String,
    goal_sha256: String,
    /// The effective plan that the scheduler was given.
    plan: String,
    budget: RunBudgetReport,
}

/// The tag covers the exact payload text, not a re-encoded value.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedRecord {
    payload: String,
    tag: AuthenticationTag,
}

/// The record to archive for this run, made before the run is reserved. A plan
/// with planner contracts but without the matching binding is refused, so a
/// contract copied from another run never starts a Worker.
pub(super) fn record_for_run(
    repo: &Path,
    run_id: &RunId,
    loaded: &LoadedSupervisorPlan,
) -> Result<Option<Vec<u8>>> {
    let mut contracts = Vec::new();
    for assignment in &loaded.plan.assignments {
        // Malformed or altered contracts stay in the plan and park in pre-claim.
        if let Ok(Some(contract)) = post_work_verification::declaration(assignment) {
            if contract.planner().is_some()
                && post_work_verification::authenticate(repo, &contract).is_ok()
            {
                contracts.push(contract);
            }
        }
    }
    if contracts.is_empty() {
        return Ok(None);
    }
    let bound = bound()
        .filter(|bound| bound.repo == repo && bound.run_id == run_id.as_str())
        .context(
            "this plan carries a live planner contract from another run; start from its goal",
        )?;
    ensure!(
        contracts.iter().all(|contract| {
            contract
                .planner()
                .is_some_and(|planner| planner.run_id == run_id.as_str())
        }),
        "the live planner contract belongs to another run"
    );
    let payload = serde_json::to_string(&Record {
        schema_version: RECORD_SCHEMA_VERSION,
        run_id: bound.run_id.clone(),
        goal_sha256: bound.goal_sha256.clone(),
        plan: plan_text(loaded)?,
        budget: bound.budget.clone(),
    })?;
    let tag =
        repository_authenticator_key_only(repo)?.sign(RECORD_TAG_DOMAIN, payload.as_bytes())?;
    let record = serde_json::to_vec_pretty(&SignedRecord { payload, tag })?;
    ensure!(
        u64::try_from(record.len()).is_ok_and(|bytes| bytes <= MAX_RECORD_BYTES),
        "the live planner record is too large"
    );
    Ok(Some(record))
}

pub(super) fn archive(writer: &mut ArtifactRunWriter, record: Option<&[u8]>) -> Result<()> {
    if let Some(record) = record {
        writer.write_bytes(ARTIFACT, record, ArtifactFileDisposition::PrivateEvidence)?;
    }
    Ok(())
}

/// The archived plan of an existing run, for resume. This never plans again: a
/// missing, altered or mismatched record of a planner run is an error.
pub(super) fn archived_plan(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
) -> Result<Option<LoadedSupervisorPlan>> {
    let run_dir = crate::artifacts::run_dir(repo, RunArtifactFamily::Supervise, run_id);
    let read = |relative: &str| {
        BoundedRegularReader::read_relative_optional(&run_dir, relative, MAX_RECORD_BYTES)
    };
    let Some(record) = read(ARTIFACT)? else {
        if let Some(plan) = read("assignments/supervisor-plan.json")? {
            let plan: SupervisorPlan =
                serde_json::from_slice(&plan).context("archived supervisor plan is invalid")?;
            ensure!(
                !plan.assignments.iter().any(|assignment| {
                    post_work_verification::declaration(assignment)
                        .is_ok_and(|contract| contract.is_some_and(|c| c.planner().is_some()))
                }),
                "the archived live planner plan of run '{}' is missing",
                run_id.as_str()
            );
        }
        return Ok(None);
    };
    let signed: SignedRecord =
        serde_json::from_slice(&record).context("the archived live planner plan is invalid")?;
    repository_authenticator_key_only(repo)?
        .verify_tag(RECORD_TAG_DOMAIN, signed.payload.as_bytes(), &signed.tag)
        .context("the archived live planner plan is not authentic")?;
    let record: Record = serde_json::from_str(&signed.payload)
        .context("the archived live planner plan is invalid")?;
    ensure!(
        record.schema_version == RECORD_SCHEMA_VERSION && record.run_id == run_id.as_str(),
        "the archived live planner plan belongs to another run or version"
    );
    ensure!(
        record.goal_sha256 == goal_sha256(goal, spec),
        "the goal differs from the goal that the live planner planned"
    );
    load_plan(repo, run_id.as_str(), &record.plan).map(Some)
}

/// Resolves and seals the exact model and effort for one planner launch under
/// the bound routing policy.
type ModelSelector<'a> = dyn Fn(&LivePlannerLaunch<'_>, &FrozenRoutingPolicy) -> Result<ExecutableResearcherSelection>
    + 'a;

/// Provider-neutral budgeted, contained, read-only planner turn per request
/// across MARS's supported read-only runtimes (`Codex`, `ClaudeCode`,
/// `GeminiCli`, `Antigravity`).
struct RuntimeLivePlanner<'a> {
    runtime: SupervisorRuntime,
    provider_id: String,
    launch: &'a LivePlannerLaunch<'a>,
    policy: &'a FrozenRoutingPolicy,
    ledger: &'a RunBudgetLedger,
    model_selector: &'a ModelSelector<'a>,
    runner: &'a dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
    attempt: Cell<usize>,
}

impl<'a> RuntimeLivePlanner<'a> {
    fn new(
        runtime: SupervisorRuntime,
        launch: &'a LivePlannerLaunch<'a>,
        policy: &'a FrozenRoutingPolicy,
        ledger: &'a RunBudgetLedger,
        model_selector: &'a ModelSelector<'a>,
        runner: &'a dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
    ) -> Self {
        Self {
            runtime,
            provider_id: provider_id_for_runtime(runtime),
            launch,
            policy,
            ledger,
            model_selector,
            runner,
            attempt: Cell::new(0),
        }
    }
}

impl LlmProvider for RuntimeLivePlanner<'_> {
    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            max_context_tokens: usize::MAX,
            max_output_tokens: usize::MAX,
            supports_command_proposals: false,
            supports_patch_proposals: false,
            supports_transcripts: false,
        }
    }

    fn complete(&mut self, request: LlmRequest) -> Result<LlmResponse, ProviderError> {
        validate_request(&request)?;
        self.launch(&request)
            .map_err(|error| ProviderError::Provider(format!("{error:#}")))
    }
}

#[cfg(test)]
type TestLivePlannerDefaultProgramResolver = Box<dyn Fn(SupervisorRuntime) -> Result<PathBuf>>;

#[cfg(test)]
std::thread_local! {
    static TEST_LIVE_PLANNER_DEFAULT_PROGRAM_OVERRIDE: std::cell::RefCell<
        Option<TestLivePlannerDefaultProgramResolver>,
    > = std::cell::RefCell::new(None);
}

#[cfg(test)]
fn with_test_live_planner_default_program_override<T>(
    resolver: impl Fn(SupervisorRuntime) -> Result<PathBuf> + 'static,
    f: impl FnOnce() -> T,
) -> T {
    struct Reset(Option<TestLivePlannerDefaultProgramResolver>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_LIVE_PLANNER_DEFAULT_PROGRAM_OVERRIDE
                .with(|slot| *slot.borrow_mut() = self.0.take());
        }
    }
    let previous = TEST_LIVE_PLANNER_DEFAULT_PROGRAM_OVERRIDE
        .with(|slot| slot.borrow_mut().replace(Box::new(resolver)));
    let _reset = Reset(previous);
    f()
}

fn resolve_default_live_planner_program(runtime: SupervisorRuntime) -> Result<PathBuf> {
    #[cfg(test)]
    if let Some(result) = TEST_LIVE_PLANNER_DEFAULT_PROGRAM_OVERRIDE
        .with(|slot| slot.borrow().as_ref().map(|resolver| resolver(runtime)))
    {
        return result;
    }
    configured_runtime_program(runtime, None)
}

/// Build a runtime-appropriate read-only `ExternalAgentCommand` for one live
/// planner turn on `Codex`, `ClaudeCode`, `GeminiCli`, or `Antigravity`.
#[allow(clippy::too_many_arguments)]
fn build_live_planner_command(
    runtime: SupervisorRuntime,
    launch: &LivePlannerLaunch<'_>,
    selection: &ExecutableResearcherSelection,
    prompt: &Path,
    capture_log: PathBuf,
    output_path: PathBuf,
    subject: &str,
    attempt: usize,
    timeout: Duration,
) -> Result<ExternalAgentCommand> {
    ensure!(
        is_supported_live_planner_runtime(runtime),
        "live planner runtime '{}' is unsupported",
        runtime_name(runtime)
    );
    let program = match runtime {
        SupervisorRuntime::Codex => launch.runtime_bin.unwrap_or(launch.codex_bin).to_path_buf(),
        SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Antigravity => match launch.runtime_bin {
            Some(bin) => bin.to_path_buf(),
            None => resolve_default_live_planner_program(runtime)?,
        },
        other => bail!(
            "live planner runtime '{}' is unsupported",
            runtime_name(other)
        ),
    };
    let mut command = match runtime {
        SupervisorRuntime::Codex => ExternalAgentCommand::codex_read_only_consultant(
            program,
            launch.repo,
            prompt,
            capture_log,
            output_path,
            timeout,
        )
        .with_model_selection(
            Some(selection.model.clone()),
            Some(selection.effort.clone()),
        ),
        SupervisorRuntime::ClaudeCode => {
            let adapter_config = RuntimeAdapterConfig::try_from_environment(runtime)?
                .with_claude_read_only_template();
            ExternalAgentCommand::for_supervised_launch(
                program,
                launch.repo,
                prompt,
                capture_log,
                output_path,
                timeout,
            )
            .with_workspace_access(WorkspaceAccess::ReadOnly)
            .with_runtime_adapter(runtime, adapter_config)
            .with_model_selection(
                Some(selection.model.clone()),
                Some(selection.effort.clone()),
            )
        }
        SupervisorRuntime::GeminiCli => {
            let adapter_config = RuntimeAdapterConfig::try_from_environment(runtime)?;
            ExternalAgentCommand::for_supervised_launch(
                program,
                launch.repo,
                prompt,
                capture_log,
                output_path,
                timeout,
            )
            .with_workspace_access(WorkspaceAccess::ReadOnly)
            .with_runtime_adapter(runtime, adapter_config)
            // Gemini CLI is model-only; effort is used for routing selection only.
            .with_model_selection(Some(selection.model.clone()), None)
        }
        SupervisorRuntime::Antigravity => {
            let adapter_config = RuntimeAdapterConfig::try_from_environment(runtime)?;
            ExternalAgentCommand::for_supervised_launch(
                program,
                launch.repo,
                prompt,
                capture_log,
                output_path,
                timeout,
            )
            .with_workspace_access(WorkspaceAccess::ReadOnly)
            .with_runtime_adapter(runtime, adapter_config)
            .with_model_selection(
                Some(selection.model.clone()),
                Some(selection.effort.clone()),
            )
        }
        other => bail!(
            "live planner runtime '{}' is unsupported",
            runtime_name(other)
        ),
    }
    .with_machine_global_retention(launch.machine_global_retention.clone())
    .with_agent_lifecycle(
        launch.repo,
        AgentRole::Researcher.as_str(),
        launch.run_id.as_str(),
        subject,
    );

    let (kind, grant) = match runtime {
        SupervisorRuntime::Codex => (
            AssignmentProcessLaunchKind::ConsultCodex,
            admit_consult_codex_process_intent(
                launch.run_id.as_str(),
                subject,
                attempt,
                Path::new("codex"),
                command.model.as_deref(),
                CONSULTANT_PROCESS_DUTY,
            )
            .map_err(|error| anyhow!("live planner launch grant refused: {}", error.cause_id()))?,
        ),
        SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Antigravity => (
            AssignmentProcessLaunchKind::AssignmentChild,
            admit_assignment_child_process_intent(
                launch.run_id.as_str(),
                subject,
                attempt,
                Path::new("codex"),
                command.model.as_deref(),
                ASSIGNMENT_CHILD_PROCESS_DUTY,
            )
            .map_err(|error| anyhow!("live planner launch grant refused: {}", error.cause_id()))?,
        ),
        other => bail!(
            "live planner runtime '{}' is unsupported",
            runtime_name(other)
        ),
    };
    command = command.with_assignment_process_launch(kind, grant);
    Ok(command)
}

impl RuntimeLivePlanner<'_> {
    fn launch(&self, request: &LlmRequest) -> Result<LlmResponse> {
        let launch = self.launch;
        let attempt = self.attempt.get().saturating_add(1);
        self.attempt.set(attempt);
        let timeout = launch
            .budget_max_duration_seconds
            .map(Duration::from_secs)
            .unwrap_or(MAX_PLANNING_DURATION)
            .min(MAX_PLANNING_DURATION);
        // Same frozen account as the later Codex roles of this run.
        #[cfg(target_os = "linux")]
        if self.runtime == SupervisorRuntime::Codex {
            scheduler::freeze_selected_codex_launch_binding(Some(launch.run_id.as_str()))?;
        }
        // The policy and the sealed selection authorize the launch until the
        // runner returns. Dropping the guard restores the previous state.
        let _policy = bind_routing_policy(Some(self.policy.clone()))?;
        let selection = (self.model_selector)(launch, self.policy)
            .context("failed to select an authoritative live planner model")?;
        let scratch = create_live_planner_scratch()?;
        let prompt_dir = create_planner_scratch_subdir(scratch.path(), PROMPT_SCRATCH)?;
        let capture_dir = create_planner_scratch_subdir(scratch.path(), CAPTURE_SCRATCH)?;
        let incoming_dir = create_planner_scratch_subdir(scratch.path(), INCOMING_SCRATCH)?;
        let prompt = prompt_dir.join("prompt.txt");
        fs::write(&prompt, request.prompt.render())?;
        let subject = format!("{}-planner", launch.run_id.as_str());
        let mut command = build_live_planner_command(
            self.runtime,
            launch,
            &selection,
            &prompt,
            capture_dir.join("events.jsonl"),
            incoming_dir.join("plan.json"),
            &subject,
            attempt,
            timeout,
        )?;

        // The launch path checks the evidence requirements too, but only after
        // the reservation. A refusal here reserves and charges nothing.
        command
            .validate_role_execution_evidence()
            .map_err(|error| anyhow!("live planner launch refused: {error}"))?;
        validate_selected_launch(
            AgentRole::Researcher.as_str(),
            runtime_name(self.runtime),
            &selection.model,
            &selection.effort,
        )?;

        let mut reservation = self.reserve(&command)?;
        command.bind_live_token_grant(self.ledger.live_token_grant(reservation.reservation.id)?);
        reservation.mark_invoked_for_runtime(self.runtime)?;
        let run = (self.runner)(&command);
        let settlement = reservation.settle_bound_runtime(&run, &command)?;
        if !run.scratch_quiescence_verified() {
            // Something may still write there; keep the directory.
            let _ = scratch.keep();
            bail!("the live planner scratch is not quiescent");
        }
        planner_reply(
            &run,
            self.runtime,
            &self.provider_id,
            request,
            selection.model,
            settlement.observed_usage.unwrap_or_default(),
        )
    }

    fn reserve(&self, command: &ExternalAgentCommand) -> Result<DispatchBudgetReservation<'_>> {
        let budget = SupervisorBudgetConfig {
            worker_live_token_limits: BTreeMap::new(),
            limits: self.launch.budget_overrides,
            role_token_reservations: BTreeMap::from([(AgentRole::Researcher, RESERVATION_TOKENS)]),
        };
        // Only model prices are read from the plan, and there are none.
        let unpriced: SupervisorPlan = serde_json::from_value(json!({}))?;
        match reserve_dispatch_budget_cancellable(
            &unpriced,
            &budget,
            self.ledger,
            (AgentRole::Researcher, self.runtime),
            command,
            &ExecutorSelection::Local,
            &ProcessCancellation::default(),
        )? {
            DispatchBudgetAdmission::Admitted(reservation) => Ok(reservation),
            DispatchBudgetAdmission::Refused(refusal) => {
                bail!("the run budget refused the live planner: {refusal:?}")
            }
        }
    }
}

/// Accept only the complete last message of a verified, successful run.
fn planner_reply(
    run: &ExternalAgentRun,
    runtime: SupervisorRuntime,
    provider_id: &str,
    request: &LlmRequest,
    model: String,
    usage: Usage,
) -> Result<LlmResponse> {
    ensure!(!run.timed_out, "the live planner timed out");
    ensure!(
        run.succeeded() && external_safety_verified(run, runtime),
        "the live planner run failed or was not contained: {}",
        run.error.as_deref().unwrap_or("no verified completion")
    );
    let reply = run
        .output_last_message()
        .context("the live planner returned no final message")?;
    ensure!(
        reply.len() <= request.budget.max_output_chars,
        "the live planner reply exceeds {} bytes",
        request.budget.max_output_chars
    );
    let reply = std::str::from_utf8(reply)
        .context("the live planner reply is not UTF-8")?
        .trim();
    ensure!(
        serde_json::from_str::<Value>(reply).is_ok_and(|reply| reply.is_object()),
        "the live planner reply is not one JSON object"
    );
    Ok(LlmResponse {
        request_id: request.request_id.clone(),
        provider_id: provider_id.to_string(),
        model,
        proposal: WorkProposal::summary(reply),
        usage,
        transcript: Transcript::default(),
        redactions: RedactionSummary::default(),
    })
}

#[cfg(all(test, unix))]
mod scratch_mode_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn live_planner_scratch_and_subdirs_are_mode_0700() -> Result<()> {
        let scratch = create_live_planner_scratch()?;
        let mode = |path: &Path| -> Result<u32> {
            Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o777)
        };
        assert_eq!(mode(scratch.path())?, 0o700);
        for name in [PROMPT_SCRATCH, CAPTURE_SCRATCH, INCOMING_SCRATCH] {
            let sub = create_planner_scratch_subdir(scratch.path(), name)?;
            assert_eq!(mode(&sub)?, 0o700);
        }
        Ok(())
    }
}

#[cfg(test)]
mod recursive_planning_tests {
    use super::*;
    use crate::llm::FakeProvider;
    use crate::planning::with_index_inventory_for_test;

    const RUN: &str = "recursive-run";
    const REQUEST: &str = "recursive-run-planner-proposal";

    fn init_repo(files: &[(&str, &str)], dirs: &[&str]) -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().expect("tempdir");
        let repo = temp.path().join("repo");
        let repository = Repository::init(&repo).expect("init repo");
        for dir in dirs {
            fs::create_dir_all(repo.join(dir)).expect("create dir");
        }
        let mut index = repository.index().expect("index");
        for (path, contents) in files {
            let full = repo.join(path);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&full, contents).expect("write file");
            index.add_path(Path::new(path)).expect("stage file");
        }
        index.write().expect("write index");
        if !files.is_empty() {
            let tree = repository
                .find_tree(index.write_tree().expect("write tree"))
                .expect("find tree");
            let sig =
                git2::Signature::now("mars test", "mars-test@example.invalid").expect("signature");
            repository
                .commit(Some("HEAD"), &sig, &sig, "baseline", &tree, &[])
                .expect("commit baseline");
        }
        let repo = fs::canonicalize(repo).expect("canonical repo");
        (temp, repo)
    }

    fn policy_with_tree(repo: &Path, max_depth: usize, max_workers: usize) -> FrozenRoutingPolicy {
        let mut frozen = load_routing_policy(repo).expect("routing policy");
        frozen.policy.tree.max_depth = Some(max_depth);
        frozen.policy.tree.max_workers = Some(max_workers);
        frozen.policy.tree.max_workers_per_coordinator = None;
        frozen.sha256 = sha256_hex(&serde_json::to_vec(&frozen.policy).expect("encode policy"));
        frozen
    }

    fn scripted(reply: &Value) -> FakeProvider {
        let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
        provider
            .push_json_response(REQUEST, reply)
            .expect("script reply");
        provider
    }

    #[test]
    fn planner_max_depth_clamps_policy_depth_safely() {
        let (_temp, repo) = init_repo(&[("README.md", "# empty\n")], &[]);
        let bundled = load_routing_policy(&repo).expect("bundled routing policy");
        assert_eq!(bundled.policy.tree.max_workers, None);
        assert_eq!(bundled.policy.tree.max_depth, None);
        assert_eq!(
            bundled.policy.tree.effective_max_workers(),
            crate::selection::routing_policy::DEFAULT_PROTOCOL_MAX_WORKERS
        );
        assert_eq!(planner_max_depth(&bundled), MAX_PLANNER_DEPTH);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 1, 8)), 1);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 2, 8)), 1);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 3, 8)), 2);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 4, 8)), 3);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 5, 8)), 4);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 12, 8)), 4);
    }

    #[test]
    fn bundled_policy_admits_more_than_thirty_two_workers_while_repo_override_caps() -> Result<()> {
        let files = (0..36)
            .map(|index| (format!("src/mod_{index:02}.py"), "X = 1\n"))
            .collect::<Vec<_>>();
        let file_refs = files
            .iter()
            .map(|(path, content)| (path.as_str(), *content))
            .collect::<Vec<_>>();
        let (_temp, repo) = init_repo(&file_refs, &[]);
        let bundled = load_routing_policy(&repo)?;
        let run_id = RunId::new(RUN)?;
        let goal = (0..36)
            .map(|index| format!("- Update src/mod_{index:02}.py."))
            .collect::<Vec<_>>()
            .join("\n");
        let assignments = (0..36)
            .map(|index| {
                json!({
                    "id": format!("worker-{index:02}"),
                    "task": format!("Update src/mod_{index:02}.py."),
                    "fragment_ids": [format!("fragment-{:03}", index + 1)],
                    "assigned_paths": [format!("src/mod_{index:02}.py")],
                    "new_files": []
                })
            })
            .collect::<Vec<_>>();
        let reply = json!({"assignments": assignments});

        let mut provider = scripted(&reply);
        let lowered = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner_with_refinement(
                &repo,
                &run_id,
                "",
                &goal,
                &bundled,
                &mut provider,
                0,
            )
        })?;
        assert_eq!(lowered.0.plan.assignments.len(), 36);

        // Explicit repo-local cap (max_workers: 2, max_depth: 3) is strictly enforced.
        let mut override_policy = bundled.policy.clone();
        override_policy.tree.max_workers = Some(2);
        override_policy.tree.max_depth = Some(3);
        fs::write(
            repo.join(crate::selection::routing_policy::ROUTING_POLICY_FILE),
            serde_json::to_vec(&override_policy)?,
        )?;
        let capped = load_routing_policy(&repo)?;
        assert_eq!(capped.policy.tree.effective_max_workers(), 2);
        assert_eq!(capped.policy.tree.effective_max_depth(), 3);
        assert_eq!(planner_max_depth(&capped), 2);
        let mut capped_provider = scripted(&reply);
        let error = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner_with_refinement(
                &repo,
                &run_id,
                "",
                &goal,
                &capped,
                &mut capped_provider,
                0,
            )
        })
        .expect_err("explicit repo-local max_workers cap must refuse 36 workers");
        assert!(
            error.to_string().contains("at most 2 are allowed"),
            "unexpected error: {error:#}"
        );
        Ok(())
    }

    #[test]
    fn recursive_multi_depth_plan_lowers_with_nested_new_files_and_validates() -> Result<()> {
        let (_temp, repo) = init_repo(
            &[
                ("foo.py", "def foo():\n    return 1\n"),
                ("bar.py", "def bar():\n    return 2\n"),
            ],
            &["tests"],
        );
        let policy = policy_with_tree(&repo, 4, 12);
        let run_id = RunId::new(RUN)?;
        let goal =
            "- Fix foo.py and add tests/test_foo.py.\n- Fix bar.py and add tests/test_bar.py.";

        let recursive_reply = json!({
            "assignments": [{
                "id": "root-plan",
                "task": "Coordinate foo and bar workstreams.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": ["foo.py", "bar.py"],
                "new_files": ["tests/test_foo.py", "tests/test_bar.py"],
                "child_assignments": [
                    {
                        "id": "sub-plan-foo",
                        "task": "Plan foo implementation and regression test.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": ["foo.py"],
                        "new_files": ["tests/test_foo.py"],
                        "child_assignments": [{
                            "id": "leaf-foo",
                            "task": "Fix foo.py and create its regression test.",
                            "fragment_ids": ["fragment-001"],
                            "assigned_paths": ["foo.py"],
                            "new_files": ["tests/test_foo.py"]
                        }]
                    },
                    {
                        "id": "leaf-bar",
                        "task": "Fix bar.py and create its regression test.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": ["bar.py"],
                        "new_files": ["tests/test_bar.py"]
                    }
                ]
            }]
        });

        let mut provider = scripted(&recursive_reply);
        let (loaded, new_files) = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner(&repo, &run_id, "", goal, &policy, &mut provider)
        })?;
        let loaded = plan_api::bind_generated_assignment_shapes(loaded)?;
        post_work_verification::validate_plan(&loaded.plan)?;

        assert_eq!(loaded.plan.max_depth, 4);
        assert_eq!(loaded.plan.assignments.len(), 4);
        assert_eq!(loaded.plan.assignments[0].id, "root-plan");
        assert_eq!(loaded.plan.assignments[0].phase, AssignmentPhase::Planning);
        assert_eq!(loaded.plan.assignments[1].id, "sub-plan-foo");
        assert_eq!(loaded.plan.assignments[1].phase, AssignmentPhase::Planning);
        assert_eq!(loaded.plan.assignments[2].id, "leaf-foo");
        assert_eq!(loaded.plan.assignments[2].phase, AssignmentPhase::Execution);
        assert_eq!(loaded.plan.assignments[2].role, AgentRole::Worker);
        assert_eq!(loaded.plan.assignments[3].id, "leaf-bar");
        assert_eq!(loaded.plan.assignments[3].phase, AssignmentPhase::Execution);
        assert_eq!(loaded.plan.assignments[3].role, AgentRole::Worker);

        // Nested leaf new_files must be collected recursively and attached to leaf tasks.
        assert_eq!(
            new_files.get("leaf-foo"),
            Some(&vec![PathBuf::from("tests/test_foo.py")])
        );
        assert_eq!(
            new_files.get("leaf-bar"),
            Some(&vec![PathBuf::from("tests/test_bar.py")])
        );
        assert!(loaded.plan.assignments[2]
            .task
            .as_deref()
            .is_some_and(|task| task.contains("Create these new files:\n- tests/test_foo.py")));
        assert!(loaded.plan.assignments[3]
            .task
            .as_deref()
            .is_some_and(|task| task.contains("Create these new files:\n- tests/test_bar.py")));
        // Read-only internal planning nodes must not receive file creation instructions.
        assert!(loaded.plan.assignments[0]
            .task
            .as_deref()
            .is_none_or(|task| !task.contains("Create these new files:")));

        // Exceeding policy depth (depth 3 tree when policy allows only flat depth 1) fails closed.
        let shallow_policy = policy_with_tree(&repo, 2, 12);
        let mut provider = scripted(&recursive_reply);
        assert!(with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner(
                &repo,
                &run_id,
                "",
                goal,
                &shallow_policy,
                &mut provider,
            )
        })
        .is_err());

        // Overlapping sibling new_files under a recursive root must fail closed.
        let overlapping_reply = json!({
            "assignments": [{
                "id": "root-plan",
                "task": "Coordinate overlapping leaves.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": ["foo.py", "bar.py"],
                "new_files": ["tests/shared.py"],
                "child_assignments": [
                    {
                        "id": "leaf-foo",
                        "task": "Update foo.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": ["foo.py"],
                        "new_files": ["tests/shared.py"]
                    },
                    {
                        "id": "leaf-bar",
                        "task": "Update bar.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": ["bar.py"],
                        "new_files": ["tests/shared.py"]
                    }
                ]
            }]
        });
        let mut provider = scripted(&overlapping_reply);
        assert!(with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner(&repo, &run_id, "", goal, &policy, &mut provider)
        })
        .is_err());

        // Exceeding MAX_ASSIGNMENT_PATHS (16) on an execution leaf fails closed.
        let extra_files = (0..=MAX_PLANNING_NODE_PATHS)
            .map(|index| format!("src/f{index:02}.py"))
            .collect::<Vec<_>>();
        let owned_pairs = extra_files
            .iter()
            .map(|path| (path.as_str(), "X = 1\n"))
            .collect::<Vec<_>>();
        let (_wide_temp, wide_repo) = init_repo(&owned_pairs, &[]);
        let wide_policy = policy_with_tree(&wide_repo, 4, 12);
        let oversized_leaf_reply = json!({
            "assignments": [{
                "id": "too-many-files",
                "task": "Touch too many files.",
                "fragment_ids": ["fragment-001"],
                "assigned_paths": &extra_files[..=MAX_ASSIGNMENT_PATHS],
                "new_files": []
            }]
        });
        let mut provider = scripted(&oversized_leaf_reply);
        let error = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner(
                &wide_repo,
                &run_id,
                "",
                "Update all files.",
                &wide_policy,
                &mut provider,
            )
        })
        .expect_err("oversized execution leaf must fail closed");
        assert!(
            format!("{error:#}").contains(&format!("more than {MAX_ASSIGNMENT_PATHS} files")),
            "{error:#}"
        );

        // An internal Planning node aggregating 20 paths (<= MAX_PLANNING_NODE_PATHS)
        // across two 10-file leaves is admitted, while > MAX_PLANNING_NODE_PATHS fails closed.
        let aggregated_reply = json!({
            "assignments": [{
                "id": "wide-root",
                "task": "Coordinate two 10-file branches.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": &extra_files[..20],
                "new_files": [],
                "child_assignments": [
                    {
                        "id": "branch-a",
                        "task": "Update first 10 files.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": &extra_files[..10],
                        "new_files": []
                    },
                    {
                        "id": "branch-b",
                        "task": "Update next 10 files.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": &extra_files[10..20],
                        "new_files": []
                    }
                ]
            }]
        });
        let mut provider = scripted(&aggregated_reply);
        let (aggregated, _) = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner(
                &wide_repo,
                &run_id,
                "",
                "- Update first batch.\n- Update second batch.",
                &wide_policy,
                &mut provider,
            )
        })?;
        assert_eq!(aggregated.plan.assignments[0].assigned_paths.len(), 20);

        let oversized_planning_reply = json!({
            "assignments": [{
                "id": "too-wide-root",
                "task": "Coordinate too many aggregated files.",
                "fragment_ids": ["fragment-001", "fragment-002", "fragment-003"],
                "assigned_paths": &extra_files[..=MAX_PLANNING_NODE_PATHS],
                "new_files": [],
                "child_assignments": [
                    {
                        "id": "part-1",
                        "task": "Update batch 1.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": &extra_files[..11],
                        "new_files": []
                    },
                    {
                        "id": "part-2",
                        "task": "Update batch 2.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": &extra_files[11..22],
                        "new_files": []
                    },
                    {
                        "id": "part-3",
                        "task": "Update batch 3.",
                        "fragment_ids": ["fragment-003"],
                        "assigned_paths": &extra_files[22..=MAX_PLANNING_NODE_PATHS],
                        "new_files": []
                    }
                ]
            }]
        });
        let mut provider = scripted(&oversized_planning_reply);
        let error = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner(
                &wide_repo,
                &run_id,
                "",
                "- Update batch 1.\n- Update batch 2.\n- Update batch 3.",
                &wide_policy,
                &mut provider,
            )
        })
        .expect_err("oversized planning node must fail closed");
        assert!(
            format!("{error:#}").contains(&format!("more than {MAX_PLANNING_NODE_PATHS} files")),
            "{error:#}"
        );

        Ok(())
    }

    #[test]
    fn greenfield_empty_repo_lowers_new_files_only_plan_via_live_planner() -> Result<()> {
        let (_temp, repo) = init_repo(&[], &["src", "tests"]);
        let policy = policy_with_tree(&repo, 4, 8);
        let run_id = RunId::new(RUN)?;
        let goal = "- Create src/app.py.\n- Create tests/test_app.py.";
        let greenfield_reply = json!({
            "assignments": [{
                "id": "greenfield-root",
                "task": "Plan greenfield Python module and tests.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": [],
                "new_files": ["src/app.py", "tests/test_app.py"],
                "child_assignments": [
                    {
                        "id": "create-app",
                        "task": "Create src/app.py.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": [],
                        "new_files": ["src/app.py"]
                    },
                    {
                        "id": "create-tests",
                        "task": "Create tests/test_app.py.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": [],
                        "new_files": ["tests/test_app.py"]
                    }
                ]
            }]
        });
        let mut provider = scripted(&greenfield_reply);
        let (loaded, new_files) = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner(&repo, &run_id, "", goal, &policy, &mut provider)
        })?;
        post_work_verification::validate_plan(&loaded.plan)?;
        assert_eq!(loaded.plan.assignments.len(), 3);
        assert_eq!(
            loaded.plan.assignments[1].assigned_paths,
            vec![PathBuf::from("src/app.py")]
        );
        assert_eq!(
            loaded.plan.assignments[2].assigned_paths,
            vec![PathBuf::from("tests/test_app.py")]
        );
        assert_eq!(
            new_files.get("create-app"),
            Some(&vec![PathBuf::from("src/app.py")])
        );
        assert_eq!(
            new_files.get("create-tests"),
            Some(&vec![PathBuf::from("tests/test_app.py")])
        );
        Ok(())
    }

    #[test]
    #[cfg_attr(
        not(target_os = "linux"),
        ignore = "creating the repository key needs Linux"
    )]
    fn recursive_plan_with_provider_attaches_leaf_contracts_and_roundtrips_load_plan() -> Result<()>
    {
        let (_temp, repo) = init_repo(
            &[
                ("foo.py", "def foo():\n    return 1\n"),
                ("bar.py", "def bar():\n    return 2\n"),
            ],
            &["tests"],
        );
        let policy = policy_with_tree(&repo, 4, 8);
        let run_id = RunId::new(RUN)?;
        let goal =
            "- Fix foo.py and add tests/test_foo.py.\n- Fix bar.py and add tests/test_bar.py.";
        let reply = json!({
            "assignments": [{
                "id": "root-plan",
                "task": "Coordinate foo and bar.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": ["foo.py", "bar.py"],
                "new_files": ["tests/test_foo.py", "tests/test_bar.py"],
                "child_assignments": [
                    {
                        "id": "leaf-foo",
                        "task": "Fix foo.py.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": ["foo.py"],
                        "new_files": ["tests/test_foo.py"]
                    },
                    {
                        "id": "leaf-bar",
                        "task": "Fix bar.py.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": ["bar.py"],
                        "new_files": ["tests/test_bar.py"]
                    }
                ]
            }]
        });
        let mut provider = scripted(&reply);
        let loaded = with_index_inventory_for_test(|| {
            plan_with_provider(&repo, &run_id, "", goal, &policy, &mut provider)
        })?;
        post_work_verification::validate_plan(&loaded.plan)?;
        let serialized = plan_text(&loaded)?;
        let reloaded = load_plan(&repo, run_id.as_str(), &serialized)?;
        assert_eq!(reloaded.plan.assignments.len(), 3);
        assert!(post_work_verification::declaration(&reloaded.plan.assignments[0])?.is_none());
        let leaf_foo_contract = post_work_verification::declaration(&reloaded.plan.assignments[1])?
            .expect("leaf-foo contract");
        let leaf_bar_contract = post_work_verification::declaration(&reloaded.plan.assignments[2])?
            .expect("leaf-bar contract");
        assert_eq!(
            post_work_verification::bound_execution(
                &reloaded.plan.assignments,
                &leaf_foo_contract
            )?
            .id,
            "leaf-foo"
        );
        assert_eq!(
            post_work_verification::bound_execution(
                &reloaded.plan.assignments,
                &leaf_bar_contract
            )?
            .id,
            "leaf-bar"
        );
        let preclaim =
            scheduler::preclaim_committed_repository_for_test(&repo, &reloaded.plan.assignments)?;
        assert_eq!(preclaim[0], (true, true));
        assert_eq!(preclaim[1], (true, true));
        assert_eq!(preclaim[2], (true, true));

        // Tampering with the internal Planning node invalidates the cryptographically
        // bound assignment_set_sha256 for the Planning root and both Execution leaves.
        let mut tampered = reloaded.plan.clone();
        tampered.assignments[0].task = Some("Tampered planning task.".to_string());
        assert!(
            post_work_verification::bound_execution(&tampered.assignments, &leaf_foo_contract)
                .is_err()
        );
        let tampered_preclaim =
            scheduler::preclaim_committed_repository_for_test(&repo, &tampered.assignments)?;
        assert_eq!(tampered_preclaim[0], (false, false));
        assert_eq!(tampered_preclaim[1], (false, false));
        assert_eq!(tampered_preclaim[2], (false, false));

        // A 20-file aggregated Planning root across two 10-file execution leaves
        // passes plan_with_provider, load_plan, and preclaim (including preclaim[0]).
        let wide_files = (0..20)
            .map(|index| format!("src/w{index:02}.py"))
            .collect::<Vec<_>>();
        let wide_pairs = wide_files
            .iter()
            .map(|path| (path.as_str(), "X = 1\n"))
            .collect::<Vec<_>>();
        let (_wide_temp, wide_repo) = init_repo(&wide_pairs, &[]);
        let wide_policy = policy_with_tree(&wide_repo, 4, 8);
        let wide_reply = json!({
            "assignments": [{
                "id": "wide-root",
                "task": "Coordinate two 10-file branches.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": &wide_files,
                "new_files": [],
                "child_assignments": [
                    {
                        "id": "wide-a",
                        "task": "Update first 10 files.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": &wide_files[..10],
                        "new_files": []
                    },
                    {
                        "id": "wide-b",
                        "task": "Update next 10 files.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": &wide_files[10..20],
                        "new_files": []
                    }
                ]
            }]
        });
        let mut wide_provider = scripted(&wide_reply);
        let wide_loaded = with_index_inventory_for_test(|| {
            plan_with_provider(
                &wide_repo,
                &run_id,
                "",
                "- Update first batch.\n- Update second batch.",
                &wide_policy,
                &mut wide_provider,
            )
        })?;
        let wide_reloaded = load_plan(&wide_repo, run_id.as_str(), &plan_text(&wide_loaded)?)?;
        let wide_preclaim = scheduler::preclaim_committed_repository_for_test(
            &wide_repo,
            &wide_reloaded.plan.assignments,
        )?;
        assert_eq!(
            wide_preclaim,
            vec![(true, true), (true, true), (true, true)]
        );
        Ok(())
    }

    #[test]
    fn bounded_multi_step_refinement_and_dependency_waves_lower_under_single_o2() -> Result<()> {
        let (_temp, repo) = init_repo(&[], &["src", "tests"]);
        let policy = policy_with_tree(&repo, 4, 12);
        let run_id = RunId::new(RUN)?;
        let goal = "- Define src/schema.py.\n- Implement src/core.py.\n- Add tests/test_core.py.";

        let initial_reply = json!({
            "assignments": [{
                "id": "root-build",
                "task": "Plan greenfield multi-stage build.",
                "fragment_ids": ["fragment-001", "fragment-002", "fragment-003"],
                "assigned_paths": [],
                "new_files": ["src/schema.py", "src/core.py", "tests/test_core.py"],
                "needs_refinement": true
            }]
        });
        let round1_reply = json!({
            "assignments": [
                {
                    "id": "stage-schema",
                    "task": "Create src/schema.py.",
                    "fragment_ids": ["fragment-001"],
                    "assigned_paths": [],
                    "new_files": ["src/schema.py"]
                },
                {
                    "id": "stage-work",
                    "task": "Implement core and tests after schema.",
                    "fragment_ids": ["fragment-002", "fragment-003"],
                    "assigned_paths": [],
                    "new_files": ["src/core.py", "tests/test_core.py"],
                    "depends_on": ["stage-schema"],
                    "needs_refinement": true
                }
            ]
        });
        let round2_reply = json!({
            "assignments": [
                {
                    "id": "leaf-tests",
                    "task": "Add tests/test_core.py.",
                    "fragment_ids": ["fragment-003"],
                    "assigned_paths": [],
                    "new_files": ["tests/test_core.py"],
                    "depends_on": ["leaf-core"]
                },
                {
                    "id": "leaf-core",
                    "task": "Implement src/core.py.",
                    "fragment_ids": ["fragment-002"],
                    "assigned_paths": [],
                    "new_files": ["src/core.py"]
                }
            ]
        });

        let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
        provider.push_json_response(REQUEST, &initial_reply)?;
        provider.push_json_response("recursive-run-planner-refine-01-root-build", &round1_reply)?;
        provider.push_json_response("recursive-run-planner-refine-02-stage-work", &round2_reply)?;

        let (loaded, new_files, dependencies) = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner_with_refinement(
                &repo,
                &run_id,
                "",
                goal,
                &policy,
                &mut provider,
                2,
            )
        })?;
        assert_eq!(provider.calls().len(), 3);
        let ids = loaded
            .plan
            .assignments
            .iter()
            .map(|assignment| assignment.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            vec![
                "root-build",
                "stage-schema",
                "stage-work",
                "leaf-core",
                "leaf-tests"
            ]
        );
        assert_eq!(
            dependencies.get("stage-work"),
            Some(&vec!["stage-schema".to_string()])
        );
        assert_eq!(
            dependencies.get("leaf-tests"),
            Some(&vec!["leaf-core".to_string()])
        );
        assert_eq!(
            new_files.get("leaf-core"),
            Some(&vec![PathBuf::from("src/core.py")])
        );

        // Exceeding max_refinement_rounds (cap = 1 when 2 rounds are requested) must fail closed.
        let mut capped_provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
        capped_provider.push_json_response(REQUEST, &initial_reply)?;
        capped_provider
            .push_json_response("recursive-run-planner-refine-01-root-build", &round1_reply)?;
        let error = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner_with_refinement(
                &repo,
                &run_id,
                "",
                goal,
                &policy,
                &mut capped_provider,
                1,
            )
        })
        .expect_err("exceeding max_refinement_rounds must fail closed");
        assert!(
            format!("{error:#}").contains("exceeded the maximum of 1 round(s)"),
            "{error:#}"
        );

        // Configuring max_refinement_rounds > MAX_REFINEMENT_ROUNDS fails closed immediately.
        let mut unused_provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
        let error = lower_provider_plan_for_live_planner_with_refinement(
            &repo,
            &run_id,
            "",
            goal,
            &policy,
            &mut unused_provider,
            MAX_REFINEMENT_ROUNDS + 1,
        )
        .expect_err("rounds above hard cap must fail closed");
        assert!(
            format!("{error:#}").contains("exceeds ceiling"),
            "{error:#}"
        );
        assert!(unused_provider.calls().is_empty());
        Ok(())
    }

    #[test]
    fn recursive_stage_depends_on_lowers_binds_and_enforces_subtree_fresh_and_resumed_admission(
    ) -> Result<()> {
        let (_temp, repo) = init_repo(&[], &["src"]);
        let policy = policy_with_tree(&repo, 4, 12);
        let run_id = RunId::new(RUN)?;
        let goal = "- Define src/schema.py.\n- Implement src/core.py.";

        let initial_reply = json!({
            "assignments": [{
                "id": "root-build",
                "task": "Plan staged greenfield build.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": [],
                "new_files": ["src/schema.py", "src/core.py"],
                "needs_refinement": true
            }]
        });
        let round1_reply = json!({
            "assignments": [
                {
                    "id": "stage-schema",
                    "task": "Coordinate schema creation.",
                    "fragment_ids": ["fragment-001"],
                    "assigned_paths": [],
                    "new_files": ["src/schema.py"],
                    "needs_refinement": true
                },
                {
                    "id": "stage-work",
                    "task": "Coordinate core implementation after schema.",
                    "fragment_ids": ["fragment-002"],
                    "assigned_paths": [],
                    "new_files": ["src/core.py"],
                    "depends_on": ["stage-schema"],
                    "needs_refinement": true
                }
            ]
        });
        let round2_schema_reply = json!({
            "assignments": [{
                "id": "leaf-schema",
                "task": "Create src/schema.py.",
                "fragment_ids": ["fragment-001"],
                "assigned_paths": [],
                "new_files": ["src/schema.py"]
            }]
        });
        let round2_work_reply = json!({
            "assignments": [{
                "id": "leaf-core",
                "task": "Implement src/core.py.",
                "fragment_ids": ["fragment-002"],
                "assigned_paths": [],
                "new_files": ["src/core.py"]
            }]
        });

        let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
        provider.push_json_response(REQUEST, &initial_reply)?;
        provider.push_json_response("recursive-run-planner-refine-01-root-build", &round1_reply)?;
        provider.push_json_response(
            "recursive-run-planner-refine-02-stage-schema",
            &round2_schema_reply,
        )?;
        provider.push_json_response(
            "recursive-run-planner-refine-02-stage-work",
            &round2_work_reply,
        )?;

        #[cfg(target_os = "linux")]
        let loaded = with_index_inventory_for_test(|| {
            plan_with_provider_and_refinement(&repo, &run_id, "", goal, &policy, &mut provider, 2)
        })?;
        #[cfg(not(target_os = "linux"))]
        let loaded = {
            let (loaded, _new_files, _dependencies) = with_index_inventory_for_test(|| {
                lower_provider_plan_for_live_planner_with_refinement(
                    &repo,
                    &run_id,
                    "",
                    goal,
                    &policy,
                    &mut provider,
                    2,
                )
            })?;
            loaded
        };

        // Serialize through the real bound-plan JSON serializer and reload through the real loader.
        let serialized_text = plan_text(&loaded)?;
        let archived_plan: Value = serde_json::from_str(&serialized_text)?;
        #[cfg(target_os = "linux")]
        let reloaded = load_plan(&repo, run_id.as_str(), &serialized_text)?;
        #[cfg(not(target_os = "linux"))]
        let reloaded =
            plan_api::parse_supervisor_plan_with_consultant_in_repo(&serialized_text, Some(&repo))?;

        let ids = reloaded
            .plan
            .assignments
            .iter()
            .map(|a| a.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            vec![
                "root-build",
                "stage-schema",
                "leaf-schema",
                "stage-work",
                "leaf-core"
            ]
        );
        // Verify internal Planning stage `stage-work` preserved its `depends_on` through serialization and reload.
        assert_eq!(
            reloaded.assignment_metadata.depends_on.get("stage-work"),
            Some(&vec!["stage-schema".to_string()])
        );
        let serialized_assignments = archived_plan
            .get("assignments")
            .and_then(Value::as_array)
            .context("serialized recursive plan missing assignments")?;
        assert_eq!(
            serialized_assignments[3].get("depends_on"),
            Some(&json!(["stage-schema"]))
        );
        assert!(archived_plan.get("dependency_waves").is_some());

        let schedule = &reloaded.plan_metadata.assignment_schedule;
        let accepted = |id: &str, role: AgentRole| AssignmentExecutionOutcome {
            report: Some(OrchestratorReviewReport {
                id: id.to_string(),
                role,
                assigned_paths: Vec::new(),
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                claim_token: None,
                semantic_intent_token: None,
                commands_run: Vec::new(),
                environment_failures: Vec::new(),
                files_changed: Vec::new(),
                validation_results: Vec::new(),
                findings: Vec::new(),
                escalation_proposals: Vec::new(),
                field_guide_entries: Vec::new(),
                worker_reports: Vec::new(),
                audit_reports: Vec::new(),
                review_lens_aggregate: None,
                decomposition_completions: Vec::new(),
                licensed_breakage_review: None,
                generated_follow_up_tasks: Vec::new(),
                gate_denials: Vec::new(),
                gate_correction_outcomes: Vec::new(),
                accepted: true,
                rejected: false,
                status: ReviewStatus::Succeeded,
                remaining_risk: String::new(),
                next_safe_action: String::new(),
            }),
            ..AssignmentExecutionOutcome::default()
        };

        // Drive BOTH fresh edges (from reloaded plan + metadata) and resumed edges (from archived JSON).
        let fresh_edges = plan_validation::merged_plan_dependency_edges(
            &reloaded.plan.assignments,
            &reloaded.assignment_metadata,
            None,
        )?;
        let resumed_edges = plan_validation::merged_plan_dependency_edges(
            &reloaded.plan.assignments,
            &AssignmentMetadata::new(),
            Some(&archived_plan),
        )?;
        for (mode, edges) in [("fresh", fresh_edges), ("resumed", resumed_edges)] {
            let mut outcomes: Vec<Option<AssignmentExecutionOutcome>> =
                (0..5).map(|_| None).collect();
            // Step 1: root-build and stage-schema succeed, leaf-schema has NOT run yet.
            outcomes[0] = Some(accepted("root-build", AgentRole::ChildOrchestrator));
            outcomes[1] = Some(accepted("stage-schema", AgentRole::ChildOrchestrator));

            assert_eq!(
                gate_health::assignment_admission_state_with_plan(
                    2,
                    Some(&reloaded.plan),
                    schedule,
                    &outcomes,
                    &[],
                    &edges,
                )?,
                AssignmentAdmissionState::Ready,
                "{mode}: leaf-schema must be Ready once stage-schema succeeds"
            );
            assert_eq!(
                gate_health::assignment_admission_state_with_plan(
                    3,
                    Some(&reloaded.plan),
                    schedule,
                    &outcomes,
                    &[],
                    &edges,
                )?,
                AssignmentAdmissionState::Waiting,
                "{mode}: stage-work must remain Waiting after stage-schema succeeds until leaf-schema succeeds"
            );
            assert_eq!(
                gate_health::assignment_admission_state_with_plan(
                    4,
                    Some(&reloaded.plan),
                    schedule,
                    &outcomes,
                    &[],
                    &edges,
                )?,
                AssignmentAdmissionState::Waiting,
                "{mode}: leaf-core must remain Waiting until leaf-schema succeeds"
            );
            // Only leaf-schema (index 2) is selectable while leaf-schema is incomplete.
            let pending_after_stage_schema: BTreeSet<usize> = [2, 3, 4].into_iter().collect();
            assert_eq!(
                scheduler::select_ready_nonoverlapping_assignment_with_revisions_and_edges(
                    &pending_after_stage_schema,
                    schedule,
                    &outcomes,
                    &reloaded.plan,
                    std::iter::empty(),
                    &[],
                    &edges,
                )?,
                Some(2),
                "{mode}: scheduler must admit leaf-schema before stage-work/leaf-core"
            );
            assert_eq!(
                scheduler::select_ready_nonoverlapping_assignment_with_revisions_and_edges(
                    &BTreeSet::from([3, 4]),
                    schedule,
                    &outcomes,
                    &reloaded.plan,
                    [2].into_iter(),
                    &[],
                    &edges,
                )?,
                None,
                "{mode}: neither stage-work nor leaf-core may run concurrently with leaf-schema"
            );

            // Descendant inheritance guard: even if stage-work already had an accepted outcome
            // while leaf-schema is still incomplete, leaf-core MUST still wait.
            let hypothetical: Vec<Option<AssignmentExecutionOutcome>> = vec![
                Some(accepted("root-build", AgentRole::ChildOrchestrator)),
                Some(accepted("stage-schema", AgentRole::ChildOrchestrator)),
                None,
                Some(accepted("stage-work", AgentRole::ChildOrchestrator)),
                None,
            ];
            assert_eq!(
                gate_health::assignment_admission_state_with_plan(
                    4,
                    Some(&reloaded.plan),
                    schedule,
                    &hypothetical,
                    &[],
                    &edges,
                )?,
                AssignmentAdmissionState::Waiting,
                "{mode}: leaf-core must inherit stage-work's wait on leaf-schema"
            );

            // Step 2: once leaf-schema succeeds, stage-work becomes Ready; after stage-work succeeds, leaf-core becomes Ready.
            outcomes[2] = Some(accepted("leaf-schema", AgentRole::Worker));
            assert_eq!(
                gate_health::assignment_admission_state_with_plan(
                    3,
                    Some(&reloaded.plan),
                    schedule,
                    &outcomes,
                    &[],
                    &edges,
                )?,
                AssignmentAdmissionState::Ready,
                "{mode}: stage-work must become Ready once leaf-schema succeeds"
            );
            outcomes[3] = Some(accepted("stage-work", AgentRole::ChildOrchestrator));
            assert_eq!(
                gate_health::assignment_admission_state_with_plan(
                    4,
                    Some(&reloaded.plan),
                    schedule,
                    &outcomes,
                    &[],
                    &edges,
                )?,
                AssignmentAdmissionState::Ready,
                "{mode}: leaf-core must become Ready once stage-work and stage-schema subtree succeed"
            );

            // Step 3: if leaf-schema FAILS after stage-schema succeeded, BOTH stage-work and leaf-core are suppressed.
            let mut failed_outcomes: Vec<Option<AssignmentExecutionOutcome>> =
                (0..5).map(|_| None).collect();
            failed_outcomes[0] = Some(accepted("root-build", AgentRole::ChildOrchestrator));
            failed_outcomes[1] = Some(accepted("stage-schema", AgentRole::ChildOrchestrator));
            let mut failed_leaf_schema = accepted("leaf-schema", AgentRole::Worker);
            failed_leaf_schema.assignment_failed = true;
            if let Some(report) = failed_leaf_schema.report.as_mut() {
                report.accepted = false;
                report.rejected = true;
                report.status = ReviewStatus::Rejected;
            }
            failed_outcomes[2] = Some(failed_leaf_schema);
            let mut pending_failed: BTreeSet<usize> = [3, 4].into_iter().collect();
            let mut suppressed = Vec::new();
            gate_health::suppress_failed_descendants_with_revisions_and_edges(
                &mut pending_failed,
                &mut failed_outcomes,
                &reloaded.plan,
                schedule,
                &[],
                &edges,
                |assignment, prereq| {
                    suppressed.push((assignment.id.clone(), prereq.to_string()));
                    Ok(())
                },
            )?;
            assert!(
                pending_failed.is_empty(),
                "{mode}: failed leaf-schema must suppress all downstream work without deadlock"
            );
            assert_eq!(
                suppressed,
                vec![
                    ("stage-work".to_string(), "stage-schema".to_string()),
                    ("leaf-core".to_string(), "stage-work".to_string()),
                ]
            );
        }
        Ok(())
    }

    #[test]
    fn provider_neutral_live_planner_builds_read_only_commands_for_all_supported_runtimes(
    ) -> Result<()> {
        let (_temp, repo) = init_repo(&[("foo.py", "def foo():\n    return 1\n")], &["tests"]);
        let run_id = RunId::new(RUN)?;
        let scratch = create_live_planner_scratch()?;
        let prompt = scratch.path().join("prompt.txt");
        fs::write(&prompt, "{}")?;
        let retention = MachineGlobalRetentionBinding {
            config: repo.join("unused-machine-global.json"),
            root_id: "runtime".to_string(),
            owner: "mars-test".to_string(),
            correction_correlation_id: RUN.to_string(),
        };

        for (runtime, model, effort, expected_effort) in [
            (
                SupervisorRuntime::Codex,
                "gpt-6.3-astra",
                "medium",
                Some("medium"),
            ),
            (
                SupervisorRuntime::ClaudeCode,
                "claude-sonnet-4-6",
                "medium",
                Some("medium"),
            ),
            (
                SupervisorRuntime::GeminiCli,
                "gemini-2.5-pro",
                "medium",
                None,
            ),
            (
                SupervisorRuntime::Antigravity,
                "gemini-4-carbon-medium",
                "medium",
                Some("medium"),
            ),
        ] {
            assert!(is_supported_live_planner_runtime(runtime));
            let launch = LivePlannerLaunch {
                repo: &repo,
                run_id: &run_id,
                goal: "Fix foo.py",
                runtime: Some(runtime),
                codex_bin: Path::new("/custom/codex-should-not-leak"),
                runtime_bin: None,
                budget_overrides: RunBudgetLimits::default(),
                budget_max_duration_seconds: None,
                rolling_quota: None,
                machine_global_retention: retention.clone(),
                max_refinement_rounds: DEFAULT_MAX_REFINEMENT_ROUNDS,
            };
            let selection = ExecutableResearcherSelection {
                model: model.to_string(),
                effort: effort.to_string(),
            };
            let command = with_test_live_planner_default_program_override(
                |rt| Ok(PathBuf::from(rt.default_binary())),
                || {
                    build_live_planner_command(
                        runtime,
                        &launch,
                        &selection,
                        &prompt,
                        scratch
                            .path()
                            .join(format!("{}-events.jsonl", runtime_name(runtime))),
                        scratch
                            .path()
                            .join(format!("{}-plan.json", runtime_name(runtime))),
                        "recursive-run-planner",
                        1,
                        MAX_PLANNING_DURATION,
                    )
                },
            )?;
            if runtime == SupervisorRuntime::Codex {
                assert_eq!(
                    command.program,
                    Path::new("/custom/codex-should-not-leak"),
                    "Codex runtime should use codex_bin when runtime_bin is omitted"
                );
            } else {
                assert_ne!(
                    command.program,
                    Path::new("/custom/codex-should-not-leak"),
                    "non-Codex runtime {} must never inherit codex_bin",
                    runtime_name(runtime)
                );
                let explicit_bin = PathBuf::from(format!("/opt/{}-bin", runtime_name(runtime)));
                let explicit_launch = LivePlannerLaunch {
                    runtime_bin: Some(&explicit_bin),
                    ..launch
                };
                let explicit_cmd = build_live_planner_command(
                    runtime,
                    &explicit_launch,
                    &selection,
                    &prompt,
                    scratch
                        .path()
                        .join(format!("{}-explicit-events.jsonl", runtime_name(runtime))),
                    scratch
                        .path()
                        .join(format!("{}-explicit-plan.json", runtime_name(runtime))),
                    "recursive-run-planner",
                    2,
                    MAX_PLANNING_DURATION,
                )?;
                assert_eq!(explicit_cmd.program, explicit_bin);
            }
            assert_eq!(
                command.workspace_access,
                WorkspaceAccess::ReadOnly,
                "live planner command for {} must stay read-only",
                runtime_name(runtime)
            );
            assert_eq!(command.model.as_deref(), Some(model));
            assert_eq!(command.reasoning_effort.as_deref(), expected_effort);
            if runtime != SupervisorRuntime::Codex {
                assert!(
                    command.runtime_adapter.is_some(),
                    "{} must bind a runtime adapter",
                    runtime_name(runtime)
                );
            }
        }

        // Unsupported runtimes fail closed.
        for unsupported in [
            SupervisorRuntime::Grok,
            SupervisorRuntime::Fake,
            SupervisorRuntime::Vibe,
        ] {
            assert!(!is_supported_live_planner_runtime(unsupported));
            assert!(require_available(Some(unsupported)).is_err());
        }
        Ok(())
    }

    #[test]
    fn top_down_refinement_skips_descendants_of_refined_ancestor_in_same_round() -> Result<()> {
        let (_temp, repo) = init_repo(&[], &["src", "tests"]);
        let policy = policy_with_tree(&repo, 4, 12);
        let run_id = RunId::new(RUN)?;
        let goal = "- Create src/a.py.\n- Create src/b.py.";

        // Both parent (`parent-stage`) and children (`alpha-child` sorting before parent,
        // `zeta-child` sorting after parent) request refinement in the initial tree.
        // Top-down refinement must refine ONLY `parent-stage` in round 1 and must never
        // refine the invalidated children before or after `parent-stage` replaces them.
        let initial_reply = json!({
            "assignments": [{
                "id": "parent-stage",
                "task": "Coordinate a and b.",
                "fragment_ids": ["fragment-001", "fragment-002"],
                "assigned_paths": [],
                "new_files": ["src/a.py", "src/b.py"],
                "needs_refinement": true,
                "child_assignments": [
                    {
                        "id": "alpha-child",
                        "task": "Stale child sorting before parent.",
                        "fragment_ids": ["fragment-001"],
                        "assigned_paths": [],
                        "new_files": ["src/a.py"],
                        "needs_refinement": true
                    },
                    {
                        "id": "zeta-child",
                        "task": "Stale child sorting after parent.",
                        "fragment_ids": ["fragment-002"],
                        "assigned_paths": [],
                        "new_files": ["src/b.py"],
                        "needs_refinement": true
                    }
                ]
            }]
        });
        let parent_refinement = json!({
            "assignments": [
                {
                    "id": "leaf-a",
                    "task": "Create src/a.py.",
                    "fragment_ids": ["fragment-001"],
                    "assigned_paths": [],
                    "new_files": ["src/a.py"]
                },
                {
                    "id": "leaf-b",
                    "task": "Create src/b.py.",
                    "fragment_ids": ["fragment-002"],
                    "assigned_paths": [],
                    "new_files": ["src/b.py"]
                }
            ]
        });

        let mut provider = FakeProvider::new("scripted", CONFIGURED_MODEL);
        provider.push_json_response(REQUEST, &initial_reply)?;
        provider.push_json_response(
            "recursive-run-planner-refine-01-parent-stage",
            &parent_refinement,
        )?;

        let (loaded, _new_files, _dependencies) = with_index_inventory_for_test(|| {
            lower_provider_plan_for_live_planner_with_refinement(
                &repo,
                &run_id,
                "",
                goal,
                &policy,
                &mut provider,
                2,
            )
        })?;
        assert_eq!(
            provider.calls().len(),
            2,
            "only initial proposal + ancestor refinement should execute"
        );
        let ids = loaded
            .plan
            .assignments
            .iter()
            .map(|assignment| assignment.id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, vec!["parent-stage", "leaf-a", "leaf-b"]);
        Ok(())
    }

    #[test]
    fn select_executable_researcher_for_adapter_runtime_selects_valid_models() -> Result<()> {
        let (_temp, repo) = init_repo(&[("README.md", "# test\n")], &[]);
        let policy = load_routing_policy(&repo)?;
        for runtime in [
            SupervisorRuntime::Antigravity,
            SupervisorRuntime::ClaudeCode,
        ] {
            let _policy = bind_routing_policy(Some(policy.clone()))?;
            let selected = select_executable_researcher_for_adapter_runtime(runtime, &policy)?;
            assert!(
                !selected.model.is_empty(),
                "{} selected empty model",
                runtime_name(runtime)
            );
            assert!(
                matches!(
                    selected.effort.as_str(),
                    "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra"
                ),
                "{} selected unknown effort '{}'",
                runtime_name(runtime),
                selected.effort
            );
            let capability = trusted_model_capability(&selected.model).with_context(|| {
                format!(
                    "{} selected model '{}' without trusted capability evidence",
                    runtime_name(runtime),
                    selected.model
                )
            })?;
            validate_phase_model_binding(
                AgentRole::Researcher,
                OrchestrationPhase::Planning,
                None,
                capability,
            )?;
            validate_selected_launch(
                AgentRole::Researcher.as_str(),
                runtime_name(runtime),
                &selected.model,
                &selected.effort,
            )?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn operator_live_planner_prior_snapshot_json() -> Result<String> {
        let models = [
            ("codex", "operator-empty-baseline-codex"),
            ("claude-code", "operator-empty-baseline-claude"),
            ("gemini-cli", "operator-empty-baseline-gemini"),
            ("antigravity", "operator-empty-baseline-agy"),
        ];
        let prior_rows = models
            .iter()
            .map(|(runtime, model)| {
                json!({
                    "runtime": runtime,
                    "model": model,
                    "observed_on": "2026-10-29",
                    "source_id": "operator-live-planner-empty-baseline-test",
                    "prior_scope": "operator dated prior for live planner empty-baseline test",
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
                json!({
                    "model": model,
                    "capability": "general_judgment",
                    "eligible": true,
                    "evidence": "operator-declared planning capability fixture",
                    "as_of": "2026-10-29"
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "dataset_id": "operator-live-planner-priors",
            "revision": "baseline.1+operator-live-planner",
            "published_on": "2026-10-29",
            "models": prior_rows,
            "capability_policy": {
                "id": "operator-live-planner-capability-v1",
                "version": 1,
                "source": "operator-owned dated capability fixture",
                "models": capability_rows
            }
        }))?)
    }

    #[cfg(unix)]
    #[test]
    fn live_planner_selects_models_from_operator_prior_snapshot_against_empty_baseline_and_restores_scope(
    ) -> Result<()> {
        with_production_empty_baseline_priors_for_cli_test(|| -> Result<()> {
            let prior_json = operator_live_planner_prior_snapshot_json()?;
            let (_temp, repo) = init_repo(
                &[
                    ("foo.py", "def foo():\n    return 1\n"),
                    ("priors.json", prior_json.as_str()),
                ],
                &["tests"],
            );
            let policy = load_routing_policy(&repo)?;
            assert!(selector_priors_with_terminal_worker_economics()?
                .models
                .is_empty());

            // Against the empty baseline without --prior-data, both Codex and adapter
            // Researcher selectors fail closed with explicit --prior-data guidance.
            {
                let _policy = bind_routing_policy(Some(policy.clone()))?;
                let mut codex_catalog = CodexRuntimeModelCatalog::from_slugs([
                    "gpt-6.3-astra",
                    "operator-empty-baseline-codex",
                ])?;
                codex_catalog.client_version = Some("0.179.0".to_string());
                let err = select_executable_researcher_codex(&codex_catalog, &policy)
                    .expect_err("empty baseline Codex Researcher selection must fail closed");
                let msg = format!("{err:#}");
                assert!(
                    msg.contains("embedded model priors are empty") && msg.contains("--prior-data"),
                    "expected --prior-data guidance for Codex, got: {msg}"
                );
            }
            for runtime in [
                SupervisorRuntime::ClaudeCode,
                SupervisorRuntime::GeminiCli,
                SupervisorRuntime::Antigravity,
            ] {
                let _policy = bind_routing_policy(Some(policy.clone()))?;
                let err = select_executable_researcher_for_adapter_runtime(runtime, &policy)
                    .expect_err("empty baseline adapter Researcher selection must fail closed");
                let msg = format!("{err:#}");
                assert!(
                    msg.contains("embedded model priors are empty") && msg.contains("--prior-data"),
                    "{}: expected --prior-data guidance, got: {msg}",
                    runtime_name(runtime)
                );
            }

            let expected_models = [
                (SupervisorRuntime::Codex, "operator-empty-baseline-codex"),
                (
                    SupervisorRuntime::ClaudeCode,
                    "operator-empty-baseline-claude",
                ),
                (
                    SupervisorRuntime::GeminiCli,
                    "operator-empty-baseline-gemini",
                ),
                (
                    SupervisorRuntime::Antigravity,
                    "operator-empty-baseline-agy",
                ),
            ];
            for (_, expected_model) in expected_models {
                assert!(trusted_model_capability(expected_model).is_none());
            }
            assert!(super::super::prior_input::current_priors().is_none());

            let run_id = RunId::new(RUN)?;
            let retention = MachineGlobalRetentionBinding {
                config: repo.join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-test".to_string(),
                correction_correlation_id: RUN.to_string(),
            };
            let question_reply = json!({
                "needs_owner": {
                    "question": "Which module should own the new check?"
                }
            })
            .to_string();

            // Invalid or out-of-repo prior paths fail closed before any planner turn,
            // even when the goal would otherwise resolve deterministically.
            for bad_prior in [Path::new("../escape.json"), Path::new("missing.json")] {
                let bad_launch = LivePlannerLaunch {
                    repo: &repo,
                    run_id: &run_id,
                    goal: "Fix foo.py.",
                    runtime: Some(SupervisorRuntime::Codex),
                    codex_bin: Path::new("codex"),
                    runtime_bin: None,
                    budget_overrides: RunBudgetLimits::default(),
                    budget_max_duration_seconds: None,
                    rolling_quota: None,
                    machine_global_retention: retention.clone(),
                    max_refinement_rounds: DEFAULT_MAX_REFINEMENT_ROUNDS,
                }
                .with_prior_data(Some(bad_prior));
                assert!(plan_and_bind(&bad_launch).is_err());
                assert!(super::super::prior_input::current_priors().is_none());
            }

            // With an explicit operator prior snapshot on LivePlannerLaunch, plan_and_bind
            // installs both priors and capability policy during selection and execution
            // across Codex and all adapter runtimes, then restores the empty baseline on return.
            for (runtime, expected_model) in expected_models {
                let launch = LivePlannerLaunch {
                    repo: &repo,
                    run_id: &run_id,
                    goal: "fix the bug in foo.py and add a regression test",
                    runtime: Some(runtime),
                    codex_bin: Path::new("codex"),
                    runtime_bin: None,
                    budget_overrides: RunBudgetLimits::default(),
                    budget_max_duration_seconds: None,
                    rolling_quota: None,
                    machine_global_retention: retention.clone(),
                    max_refinement_rounds: DEFAULT_MAX_REFINEMENT_ROUNDS,
                }
                .with_prior_data(Some(Path::new("priors.json")));

                let observed_model = RefCell::new(None);
                let selector =
                    |_: &LivePlannerLaunch<'_>, policy: &FrozenRoutingPolicy| match runtime {
                        SupervisorRuntime::Codex => {
                            let mut catalog =
                                CodexRuntimeModelCatalog::from_slugs([expected_model])?;
                            catalog.client_version = Some("0.179.0".to_string());
                            select_executable_researcher_codex(&catalog, policy)
                        }
                        SupervisorRuntime::ClaudeCode
                        | SupervisorRuntime::GeminiCli
                        | SupervisorRuntime::Antigravity => {
                            select_executable_researcher_for_adapter_runtime(runtime, policy)
                        }
                        other => bail!("unexpected runtime '{}'", runtime_name(other)),
                    };
                let outcome = with_test_live_planner_default_program_override(
                    |rt| Ok(PathBuf::from(rt.default_binary())),
                    || {
                        plan_and_bind_with_runner(&launch, &selector, &|command| {
                            assert_eq!(
                                trusted_model_capability(expected_model),
                                Some(ModelCapabilityClass::GeneralJudgment)
                            );
                            *observed_model.borrow_mut() = command.model.clone();
                            fs::write(&command.output_last_message, &question_reply)
                                .expect("write fake question reply");
                            super::super::tests::injected_verified_run(command)
                        })
                    },
                );
                #[cfg(target_os = "linux")]
                {
                    let outcome = outcome?;
                    assert!(matches!(outcome, LivePlannerOutcome::NeedsOwner(_)));
                    assert_eq!(
                        observed_model.into_inner().as_deref(),
                        Some(expected_model),
                        "runtime {} must launch with operator prior model",
                        runtime_name(runtime)
                    );
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = outcome;
                }

                // Scoped guard must restore prior state on return.
                assert!(super::super::prior_input::current_priors().is_none());
                assert!(trusted_model_capability(expected_model).is_none());
                assert!(selector_priors_with_terminal_worker_economics()?
                    .models
                    .is_empty());
            }
            Ok(())
        })
    }
}

#[cfg(all(test, unix))]
pub(crate) fn with_production_empty_baseline_priors_for_cli_test<T>(f: impl FnOnce() -> T) -> T {
    super::selection_bridge::with_production_empty_baseline_priors_for_test(f)
}

#[cfg(test)]
pub(crate) fn plan_and_bind_with_fake_runner_for_cli_test<'a>(
    request: &impl LivePlannerLaunchRequest<'a>,
    reply_json: &str,
) -> Result<LivePlannerOutcome> {
    let launch = request.as_launch();
    let _prior_data_guard =
        bind_live_planner_prior_data(launch.repo, request.operator_prior_data())?;
    let runtime = effective_live_planner_runtime(launch.runtime);
    let policy = load_routing_policy(&discover_repo_root(launch.repo)?)
        .context("failed to load live planner routing policy in CLI test")?;
    let ledger = RunBudgetLedger::new_composed(
        RunBudgetLimits::default(),
        launch.budget_overrides,
        None,
        launch.budget_max_duration_seconds,
    )?;
    let reply = reply_json.to_string();
    let model_selector = |_: &LivePlannerLaunch<'_>, policy: &FrozenRoutingPolicy| match runtime {
        SupervisorRuntime::Codex => {
            let mut slugs = BTreeSet::from(["gpt-6.3-astra".to_string()]);
            if let Some(priors) = super::prior_input::current_priors() {
                slugs.extend(
                    priors
                        .models
                        .into_iter()
                        .filter(|prior| prior.runtime == runtime_name(SupervisorRuntime::Codex))
                        .map(|prior| prior.model),
                );
            }
            let mut catalog = CodexRuntimeModelCatalog::from_slugs(slugs)?;
            catalog.client_version = Some("0.179.0".to_string());
            select_executable_researcher_codex(&catalog, policy)
        }
        SupervisorRuntime::ClaudeCode
        | SupervisorRuntime::GeminiCli
        | SupervisorRuntime::Antigravity => {
            select_executable_researcher_for_adapter_runtime(runtime, policy)
        }
        other => bail!("unsupported test runtime '{}'", runtime_name(other)),
    };
    let runner = move |command: &ExternalAgentCommand| {
        assert_eq!(command.workspace_access, WorkspaceAccess::ReadOnly);
        fs::write(&command.output_last_message, &reply).expect("write fake live planner reply");
        super::tests::injected_verified_run(command)
    };
    let mut provider =
        RuntimeLivePlanner::new(runtime, launch, &policy, &ledger, &model_selector, &runner);
    with_test_live_planner_default_program_override(
        |rt| Ok(PathBuf::from(rt.default_binary())),
        || {
            #[cfg(target_os = "linux")]
            {
                let planned = crate::planning::with_index_inventory_for_test(|| {
                    bind_with_provider_and_refinement(
                        launch.repo,
                        launch.run_id,
                        "",
                        launch.goal,
                        &policy,
                        &mut provider,
                        &ledger,
                        launch.max_refinement_rounds,
                    )
                });
                planner_outcome(planned)
            }
            #[cfg(not(target_os = "linux"))]
            {
                let (loaded, _new_files, _dependencies) =
                    crate::planning::with_index_inventory_for_test(|| {
                        lower_provider_plan_for_live_planner_with_refinement(
                            launch.repo,
                            launch.run_id,
                            "",
                            launch.goal,
                            &policy,
                            &mut provider,
                            launch.max_refinement_rounds,
                        )
                    })?;
                let plan = plan_text(&loaded)?;
                let budget = ledger.report()?;
                let guard = install(BoundPlan {
                    repo: discover_repo_root(launch.repo)?,
                    run_id: launch.run_id.as_str().to_string(),
                    goal_sha256: goal_sha256("", launch.goal),
                    plan,
                    budget,
                    unsigned_test_plan: true,
                });
                Ok(LivePlannerOutcome::Planned(guard))
            }
        },
    )
}

#[cfg(test)]
#[path = "live_planner/tests.rs"]
pub(super) mod tests;
