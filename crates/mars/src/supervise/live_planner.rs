//! Optional live planning for goals that deterministic planning cannot scope.
//!
//! One read-only Codex turn proposes the exact files. MARS validates the reply
//! against the real repository, binds the lowered plan to the run with the
//! repository key, and archives it with the run artifacts. Later lowering of the
//! same goal, on either launch route or on resume, reuses that plan. Any failure
//! ends the launch before a run exists, so no Worker starts. The same holds when
//! the planner asks the owner one question instead of guessing.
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
        admit_consult_codex_process_intent, AssignmentProcessLaunchKind, CONSULTANT_PROCESS_DUTY,
    },
    planning::{OwnerQuestion, ProviderInventoryMode, ProviderNeedsOwner, ProviderPlanningConfig},
    safe_state::BoundedRegularReader,
    selection::routing_policy::{
        bind_routing_policy, load_routing_policy, validate_selected_launch, FrozenRoutingPolicy,
    },
};
use anyhow::ensure;
use std::{cell::RefCell, marker::PhantomData, rc::Rc, sync::Arc};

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
/// Policy-bounded ceiling for planner assignments/workers.
const MAX_WORKERS: usize = 32;
/// Maximum provider tree depth admitted by the live planner (1..=4).
const MAX_PLANNER_DEPTH: usize = 4;
const MAX_PLANNING_DURATION: Duration = Duration::from_secs(600);
const RESERVATION_TOKENS: usize = 1_024;
const PROVIDER_ID: &str = "codex-live-planner";
/// Request label only. The provider selects the exact model at launch and reports
/// it in the response.
const CONFIGURED_MODEL: &str = "configured-default";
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
    pub budget_overrides: RunBudgetLimits,
    pub budget_max_duration_seconds: Option<u64>,
    pub rolling_quota: Option<crate::budget_ledger::RollingBudgetQuota>,
    pub machine_global_retention: MachineGlobalRetentionBinding,
}

#[derive(Debug)]
struct BoundPlan {
    repo: PathBuf,
    run_id: String,
    goal_sha256: String,
    /// Normalized plan document, kept as text so that every load is identical.
    plan: String,
    budget: RunBudgetReport,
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

/// Plan `launch.goal` with the live planner if deterministic planning is not
/// enough. Every failure is an error.
pub(crate) fn plan_and_bind(launch: &LivePlannerLaunch<'_>) -> Result<LivePlannerOutcome> {
    plan_and_bind_with_runner(launch, &select_live_model, &run_external_agent)
}

/// Exact Researcher model and effort from the live Codex catalog and the
/// repository routing policy, which the caller has bound.
fn select_live_model(
    launch: &LivePlannerLaunch<'_>,
    policy: &FrozenRoutingPolicy,
) -> Result<ExecutableResearcherSelection> {
    let catalog = load_live_planner_codex_catalog(launch.run_id, launch.codex_bin, launch.repo)
        .map_err(|failure| anyhow!(failure.summary))?;
    select_executable_researcher_codex(&catalog, policy)
}

fn plan_and_bind_with_runner(
    launch: &LivePlannerLaunch<'_>,
    model_selector: &ModelSelector<'_>,
    runner: &dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
) -> Result<LivePlannerOutcome> {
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
    let mut provider = CodexLivePlanner {
        launch,
        policy: &policy,
        ledger: &ledger,
        model_selector,
        runner,
    };
    let planned = bind_with_provider(
        launch.repo,
        launch.run_id,
        "",
        launch.goal,
        &policy,
        &mut provider,
        &ledger,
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

pub(super) fn bind_with_provider(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
    ledger: &RunBudgetLedger,
) -> Result<LivePlannerGuard> {
    let repo = discover_repo_root(repo)?;
    let loaded = plan_with_provider(&repo, run_id, goal, spec, policy, provider)?;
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
    ensure!(
        runtime.is_none_or(|runtime| runtime == SupervisorRuntime::Codex),
        "the live planner runs on Codex; use --runtime codex or omit --runtime"
    );
    #[cfg(not(target_os = "linux"))]
    bail!("the live planner requires managed Linux containment");
    #[cfg(target_os = "linux")]
    {
        ensure!(
            scheduler::vm_cam_catalog_for_selection()?.is_none(),
            "the attached VM account has no Codex launch authority for the live planner"
        );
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
        .max_depth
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

/// Ask `provider` for a policy-bounded (possibly recursive) plan, lower and
/// validate every assignment and recursive `new_files` declaration, and return
/// the lowered plan with its per-assignment `new_files` map.
fn lower_provider_plan_for_live_planner(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
) -> Result<(LoadedSupervisorPlan, BTreeMap<String, Vec<PathBuf>>)> {
    let max_child_assignments = MAX_WORKERS.min(policy.policy.tree.max_workers);
    let max_depth = planner_max_depth(policy);
    let config =
        ProviderPlanningConfig::new(format!("{}-planner", run_id.as_str()), CONFIGURED_MODEL)
            .with_max_child_assignments(max_child_assignments)
            .with_max_depth(max_depth)
            .with_inventory_mode(ProviderInventoryMode::SelfExplore);
    let session =
        planning::propose_task_decomposition_with_provider(repo, goal, spec, provider, &config)?;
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
    validate_lowered_planner_assignments(
        &loaded.plan,
        &loaded.plan_metadata.assignment_schedule,
        &new_files,
    )?;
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
    Ok((loaded, new_files))
}

/// Ask `provider` for a policy-bounded (flat or recursive) plan, validate it,
/// and bind it.
fn plan_with_provider(
    repo: &Path,
    run_id: &RunId,
    goal: &str,
    spec: &str,
    policy: &FrozenRoutingPolicy,
    provider: &mut dyn LlmProvider,
) -> Result<LoadedSupervisorPlan> {
    let (mut loaded, new_files) =
        lower_provider_plan_for_live_planner(repo, run_id, goal, spec, policy, provider)?;
    let authenticator = repository_auth_writer(repo)?.into_authenticator()?;
    post_work_verification::attach_planner(
        repo,
        &authenticator,
        run_id.as_str(),
        &new_files,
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

/// One budgeted, contained, read-only Codex turn per request.
struct CodexLivePlanner<'a> {
    launch: &'a LivePlannerLaunch<'a>,
    policy: &'a FrozenRoutingPolicy,
    ledger: &'a RunBudgetLedger,
    model_selector: &'a ModelSelector<'a>,
    runner: &'a dyn Fn(&ExternalAgentCommand) -> ExternalAgentRun,
}

impl LlmProvider for CodexLivePlanner<'_> {
    fn provider_id(&self) -> &str {
        PROVIDER_ID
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

impl CodexLivePlanner<'_> {
    fn launch(&self, request: &LlmRequest) -> Result<LlmResponse> {
        let launch = self.launch;
        let timeout = launch
            .budget_max_duration_seconds
            .map(Duration::from_secs)
            .unwrap_or(MAX_PLANNING_DURATION)
            .min(MAX_PLANNING_DURATION);
        // Same frozen account as the later Codex roles of this run.
        #[cfg(target_os = "linux")]
        scheduler::freeze_selected_codex_launch_binding(Some(launch.run_id.as_str()))?;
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
        let mut command = ExternalAgentCommand::codex_read_only_consultant(
            launch.codex_bin,
            launch.repo,
            &prompt,
            capture_dir.join("events.jsonl"),
            incoming_dir.join("plan.json"),
            timeout,
        )
        .with_model_selection(
            Some(selection.model.clone()),
            Some(selection.effort.clone()),
        )
        .with_machine_global_retention(launch.machine_global_retention.clone())
        .with_agent_lifecycle(
            launch.repo,
            AgentRole::Researcher.as_str(),
            launch.run_id.as_str(),
            subject.as_str(),
        );
        let grant = admit_consult_codex_process_intent(
            launch.run_id.as_str(),
            &subject,
            1,
            Path::new("codex"),
            command.model.as_deref(),
            CONSULTANT_PROCESS_DUTY,
        )
        .map_err(|error| anyhow!("live planner launch grant refused: {}", error.cause_id()))?;
        command = command
            .with_assignment_process_launch(AssignmentProcessLaunchKind::ConsultCodex, grant);

        // The launch path checks the evidence requirements too, but only after
        // the reservation. A refusal here reserves and charges nothing.
        command
            .validate_role_execution_evidence()
            .map_err(|error| anyhow!("live planner launch refused: {error}"))?;
        validate_selected_launch(
            AgentRole::Researcher.as_str(),
            runtime_name(SupervisorRuntime::Codex),
            &selection.model,
            &selection.effort,
        )?;

        let mut reservation = self.reserve(&command)?;
        command.bind_live_token_grant(self.ledger.live_token_grant(reservation.reservation.id)?);
        reservation.mark_invoked_for_runtime(SupervisorRuntime::Codex)?;
        let run = (self.runner)(&command);
        let settlement = reservation.settle_bound_runtime(&run, &command)?;
        if !run.scratch_quiescence_verified() {
            // Something may still write there; keep the directory.
            let _ = scratch.keep();
            bail!("the live planner scratch is not quiescent");
        }
        planner_reply(
            &run,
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
            (AgentRole::Researcher, SupervisorRuntime::Codex),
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
    request: &LlmRequest,
    model: String,
    usage: Usage,
) -> Result<LlmResponse> {
    ensure!(!run.timed_out, "the live planner timed out");
    ensure!(
        run.succeeded() && external_safety_verified(run, SupervisorRuntime::Codex),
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
        provider_id: PROVIDER_ID.to_string(),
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
        frozen.policy.tree.max_depth = max_depth;
        frozen.policy.tree.max_workers = max_workers;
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
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 1, 8)), 1);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 2, 8)), 1);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 3, 8)), 2);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 4, 8)), 3);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 5, 8)), 4);
        assert_eq!(planner_max_depth(&policy_with_tree(&repo, 12, 8)), 4);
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
}

#[cfg(test)]
#[path = "live_planner/tests.rs"]
pub(super) mod tests;
