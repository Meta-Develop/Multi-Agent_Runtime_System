use std::path::Path;

#[cfg(test)]
use super::accepted_task_cost::observed_cost_per_accepted_task_microunits;
use super::accepted_task_cost::{
    attempt_cost_record, rollup_cost_per_accepted_task, rollup_selection_cost_cohorts,
    AttemptCostRecord,
};
use super::environment_observation::AccountObserveOutcomeKind;
use super::*;
use crate::selection::OutcomeResult;
use anyhow::ensure;

#[cfg(target_os = "linux")]
use coding_agent_manager_lib::account_authority::{
    authority_id_for, AccountObserveRequest, ObserveCategory, StoredAccountRegistry,
};
#[cfg(target_os = "linux")]
use coding_agent_manager_lib::paths::{project_dirs, stored_accounts_path};
#[cfg(target_os = "linux")]
use coding_agent_manager_lib::providers::observe_selected_account;

mod active_session;
mod authored_check_admission;
mod preclaim;
#[cfg(all(test, target_os = "linux"))]
mod quarantine_tests;
use crate::active_session_gate::coordinator::{
    bind_worker_coordinator, current_worker_cancellation, current_worker_coordinator,
    ActiveSessionCoordinator,
};
use active_session::{
    execute_with_serial_active_session_monitor, SchedulerActiveSessionGate,
    ACTIVE_SESSION_ADMISSION_POLL, ACTIVE_SESSION_CANCELLATION_POLL,
};
#[cfg(test)]
use preclaim::evaluate_preclaim_viability;
#[cfg(test)]
pub(super) use preclaim::preclaim_committed_repository_for_test;
pub(super) use preclaim::{
    assignment_requires_file_change, is_recognized_test_target, verification_known_before_launch,
};
use preclaim::{
    parked_preclaim_outcome, persist_preclaim_decision, preclaim_assignment, PreclaimDecision,
    PreclaimRunEvidence,
};
#[cfg(all(test, target_os = "linux"))]
pub(super) use quarantine_tests::exercise as exercise_quarantined_assignment_schedule;

/// Admission policy for concurrently runnable supervisor children.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SupervisorConcurrencyPolicy {
    /// Use the conservative network-bound child default before quota and host-resource inputs
    /// are composed by admission preflight.
    ///
    /// The issue #24 swarm-health circuit breaker remains the admission safety backstop: higher
    /// default fan-out never bypasses its pre-dispatch check or active-child drain behavior.
    #[default]
    Auto,
    /// Run at most this explicit positive number of children.
    Fixed(NonZeroUsize),
}

impl SupervisorConcurrencyPolicy {
    pub(crate) const fn resolve(self, capacity: HostProcessCapacity) -> usize {
        match self {
            Self::Auto => capacity.supervisor_children(),
            Self::Fixed(limit) => limit.get(),
        }
    }

    pub(crate) const fn configured_limit(self) -> Option<usize> {
        match self {
            Self::Auto => None,
            Self::Fixed(limit) => Some(limit.get()),
        }
    }
}

impl fmt::Display for SupervisorConcurrencyPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => formatter.write_str("auto"),
            Self::Fixed(limit) => write!(formatter, "{limit}"),
        }
    }
}

impl FromStr for SupervisorConcurrencyPolicy {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        if value == "auto" {
            return Ok(Self::Auto);
        }
        let parsed = value
            .parse::<usize>()
            .map_err(|_| "--max-concurrent-children must be at least 1 or 'auto'".to_string())?;
        NonZeroUsize::new(parsed)
            .map(Self::Fixed)
            .ok_or_else(|| "--max-concurrent-children must be at least 1 or 'auto'".to_string())
    }
}

#[cfg(test)]
type BeforeSupervisorFinalReportPersistHook = Box<dyn FnMut(&mut SupervisorFinalReport)>;

#[cfg(test)]
thread_local! {
    static BEFORE_SUPERVISOR_FINAL_REPORT_PERSIST_HOOK: std::cell::RefCell<Option<BeforeSupervisorFinalReportPersistHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
thread_local! {
    static SUPERVISOR_EVIDENCE_PROVIDER: std::cell::RefCell<Option<SupervisorEvidenceProvider>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
struct SupervisorEvidenceProvider {
    preclaim_run_evidence: Option<PreclaimRunEvidence>,
    primary_worktree_snapshots: std::collections::VecDeque<PrimaryWorktreeSnapshot>,
}

#[cfg(test)]
static SUPERVISOR_EVIDENCE_PROVIDER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
struct SupervisorEvidenceProviderGuard {
    _serialized: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for SupervisorEvidenceProviderGuard {
    fn drop(&mut self) {
        let remaining = SUPERVISOR_EVIDENCE_PROVIDER.with(|slot| slot.borrow_mut().take());
        if !std::thread::panicking() {
            let remaining = remaining.expect("supervisor evidence provider disappeared");
            assert!(
                remaining.preclaim_run_evidence.is_none()
                    && remaining.primary_worktree_snapshots.is_empty(),
                "injected supervisor evidence was not consumed: preclaim={}, primary_snapshots={}",
                usize::from(remaining.preclaim_run_evidence.is_some()),
                remaining.primary_worktree_snapshots.len(),
            );
        }
    }
}

#[cfg(test)]
fn set_supervisor_evidence_provider_for_test(
    preclaim_run_evidence: PreclaimRunEvidence,
    primary_worktree_snapshots: [PrimaryWorktreeSnapshot; 2],
) -> SupervisorEvidenceProviderGuard {
    assert!(
        SUPERVISOR_EVIDENCE_PROVIDER.with(|slot| slot.borrow().is_none()),
        "supervisor evidence provider is already active on this test thread"
    );
    let serialized = SUPERVISOR_EVIDENCE_PROVIDER_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    SUPERVISOR_EVIDENCE_PROVIDER.with(|slot| {
        let mut slot = slot.borrow_mut();
        debug_assert!(slot.is_none());
        *slot = Some(SupervisorEvidenceProvider {
            preclaim_run_evidence: Some(preclaim_run_evidence),
            primary_worktree_snapshots: primary_worktree_snapshots.into_iter().collect(),
        });
    });
    SupervisorEvidenceProviderGuard {
        _serialized: serialized,
    }
}

#[cfg(test)]
fn take_supervisor_preclaim_run_evidence() -> Option<PreclaimRunEvidence> {
    SUPERVISOR_EVIDENCE_PROVIDER.with(|slot| {
        slot.borrow_mut().as_mut().map(|provider| {
            provider
                .preclaim_run_evidence
                .take()
                .expect("injected supervisor pre-claim evidence was already consumed")
        })
    })
}

#[cfg(test)]
fn take_supervisor_primary_worktree_snapshot() -> Option<PrimaryWorktreeSnapshot> {
    SUPERVISOR_EVIDENCE_PROVIDER.with(|slot| {
        slot.borrow_mut().as_mut().map(|provider| {
            provider
                .primary_worktree_snapshots
                .pop_front()
                .expect("injected supervisor primary-worktree snapshots were exhausted")
        })
    })
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn set_before_supervisor_final_report_persist_hook(
    hook: impl FnMut(&mut SupervisorFinalReport) + 'static,
) {
    BEFORE_SUPERVISOR_FINAL_REPORT_PERSIST_HOOK
        .with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_before_supervisor_final_report_persist_hook(report: &mut SupervisorFinalReport) {
    BEFORE_SUPERVISOR_FINAL_REPORT_PERSIST_HOOK.with(|slot| {
        if let Some(mut hook) = slot.borrow_mut().take() {
            hook(report);
        }
    });
}

#[cfg(test)]
thread_local! {
    static FORCE_DEGRADED_CHECKPOINT_FINALIZATION: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_force_degraded_checkpoint_finalization() {
    FORCE_DEGRADED_CHECKPOINT_FINALIZATION.with(|flag| flag.set(true));
}

#[cfg(test)]
fn take_force_degraded_checkpoint_finalization() -> bool {
    FORCE_DEGRADED_CHECKPOINT_FINALIZATION.with(|flag| flag.replace(false))
}

#[cfg(test)]
thread_local! {
    static LIVE_GRANT_ADMISSION_OBSERVER: std::cell::RefCell<Option<std::sync::mpsc::Sender<usize>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
#[cfg(target_os = "linux")]
pub(crate) fn set_live_grant_admission_observer(sender: std::sync::mpsc::Sender<usize>) {
    LIVE_GRANT_ADMISSION_OBSERVER.with(|observer| *observer.borrow_mut() = Some(sender));
}

#[cfg(test)]
thread_local! {
    static CONCURRENT_RELEASE_ERROR_OBSERVER: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_concurrent_release_error_observer(sender: std::sync::mpsc::Sender<()>) {
    CONCURRENT_RELEASE_ERROR_OBSERVER.with(|observer| *observer.borrow_mut() = Some(sender));
}

#[cfg(test)]
fn admission_commit_abort_injections(
) -> &'static std::sync::Mutex<std::collections::BTreeMap<String, usize>> {
    static INJECTIONS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<String, usize>>,
    > = std::sync::OnceLock::new();
    INJECTIONS.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

#[cfg(test)]
pub(crate) fn set_abort_admission_commit_on_spawn(run_id: &RunId, remaining: usize) {
    let mut injections = admission_commit_abort_injections()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if remaining == 0 {
        injections.remove(run_id.as_str());
    } else {
        injections.insert(run_id.as_str().to_string(), remaining);
    }
}

#[cfg(test)]
fn take_abort_admission_commit_on_spawn(run_id: &RunId) -> bool {
    let mut injections = admission_commit_abort_injections()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let should_abort = match injections.get_mut(run_id.as_str()) {
        Some(remaining) => {
            *remaining = remaining.saturating_sub(1);
            *remaining == 0
        }
        None => false,
    };
    if should_abort {
        injections.remove(run_id.as_str());
    }
    should_abort
}

fn assignments_overlap(left: &OrchestratorAssignment, right: &OrchestratorAssignment) -> bool {
    left.assigned_paths.iter().any(|left_path| {
        right
            .assigned_paths
            .iter()
            .any(|right_path| paths_overlap(left_path, right_path))
    })
}

fn plan_has_overlapping_assignments(plan: &SupervisorPlan) -> bool {
    plan.assignments
        .iter()
        .enumerate()
        .any(|(left_index, left)| {
            plan.assignments
                .iter()
                .skip(left_index.saturating_add(1))
                .any(|right| assignments_overlap(left, right))
        })
}

fn validated_scheduler_assignment_schedule(
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
) -> Result<Vec<AssignmentScheduleEntry>> {
    let flattened_assignments = plan
        .assignments
        .iter()
        .enumerate()
        .map(|(flattened_index, assignment)| AssignmentScheduleEntry {
            assignment_id: assignment.id.clone(),
            parent_assignment_id: None,
            depth: MIN_SUPERVISOR_DEPTH,
            flattened_index,
        })
        .collect::<Vec<_>>();
    let supplied = if metadata.assignment_schedule.is_empty() {
        flattened_assignments.clone()
    } else {
        metadata.assignment_schedule.clone()
    };
    validate_assignment_schedule(supplied, &flattened_assignments, plan.max_depth)
        .context("supervisor scheduler rejected the validated assignment schedule")
}

fn has_multiple_independent_assignment_scopes(
    schedule: &[AssignmentScheduleEntry],
    plan_metadata: &SupervisorPlanMetadata,
) -> bool {
    let schedule_has_independent_scopes = (0..schedule.len()).any(|left_index| {
        (left_index.saturating_add(1)..schedule.len()).any(|right_index| {
            !schedule_entries_share_strict_lineage(schedule, left_index, right_index)
        })
    });
    schedule_has_independent_scopes || plan_metadata.spec_fragment_ids.len() > 1
}

pub(super) fn release_assignment_resources_after_completion(
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
    max_concurrent_children: usize,
) -> bool {
    max_concurrent_children > 1
        || plan_has_overlapping_assignments(plan)
        || schedule
            .iter()
            .any(|entry| entry.parent_assignment_id.is_some())
}

pub(super) fn semantic_preview_intents_for_assignment(
    assignment_index: usize,
    schedule: &[AssignmentScheduleEntry],
    planned: &[(usize, SemanticIntent)],
) -> Vec<SemanticIntent> {
    planned
        .iter()
        .filter(|(planned_index, _)| {
            !schedule_entries_share_strict_lineage(schedule, *planned_index, assignment_index)
        })
        .map(|(_, intent)| intent.clone())
        .collect()
}

fn prepare_semantic_warn_assignments(
    store: &SemanticIntentStore,
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
) -> Result<Vec<PreparedSemanticAssignment>> {
    prepare_semantic_warn_assignments_slice(store, plan, schedule, 0)
}

fn prepare_semantic_warn_assignments_slice(
    store: &SemanticIntentStore,
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
    start_index: usize,
) -> Result<Vec<PreparedSemanticAssignment>> {
    let mut prepared = plan.assignments[start_index..]
        .iter()
        .map(|_| PreparedSemanticAssignment::default())
        .collect::<Vec<_>>();
    if plan.semantic_coordination != SemanticCoordinationMode::Warn {
        return Ok(prepared);
    }

    let mut planned_preview_intents = Vec::<(usize, SemanticIntent)>::new();
    for (offset, assignment) in plan.assignments[start_index..].iter().enumerate() {
        let index = start_index + offset;
        let additional_active =
            semantic_preview_intents_for_assignment(index, schedule, &planned_preview_intents);
        let report = match store.preview_with_additional_active(
            semantic_assignment_request(assignment),
            &additional_active,
        ) {
            Ok(report) => report,
            Err(error) if semantic_resolution_error(&error) => {
                prepared[offset]
                    .findings
                    .push(semantic_resolution_finding(assignment, &error));
                prepared[offset].assignment_failed = true;
                continue;
            }
            Err(error) => return Err(error),
        };
        if report.has_blocking_conflicts || report.has_advisory_conflicts {
            let conflict_count = report
                .blocking_conflict_count
                .saturating_add(report.advisory_conflict_count);
            prepared[offset].findings.push(Finding {
                severity: FindingSeverity::Warning,
                message: format!(
                    "semantic coordination warn-mode preview for assignment '{}' found {} conflict(s)",
                    assignment.id,
                    conflict_count
                ),
                paths: assignment.assigned_paths.clone(),
            });
            prepared[offset]
                .health_signals
                .push(SwarmHealthSignal::SemanticConflictWarned {
                    conflicts: conflict_count,
                });
        }
        prepared[offset].token = Some(report.intent.token.get());
        planned_preview_intents.push((index, report.intent));
    }
    Ok(prepared)
}

struct AssignmentSchedulerContext<'context, 'writer> {
    /// Selector-resolved execution plan used for every dispatched duty.
    plan: &'context SupervisorPlan,
    /// Caller-authenticated plan retained for generated follow-up intent.
    requested_plan: &'context SupervisorPlan,
    budget_config: &'context SupervisorBudgetConfig,
    consultant: &'context SupervisorConsultantPlan,
    assignment_metadata: &'context AssignmentMetadata,
    evidence_only_reaudit: Option<&'context EvidenceOnlyReauditSource>,
    options: &'context SupervisorRunOptions,
    repo: &'context Path,
    run_dir: &'context Path,
    dirs: &'context RunDirs,
    execution_runtime: SupervisorExecutionRuntime,
    execution_target: Option<&'context SupervisorExecutionTarget>,
    worktree_creation: SupervisorWorktreeCreation<'context>,
    manager: &'context WorktreeManager,
    existing_ids: &'context BTreeSet<String>,
    sync_store: &'context SyncStore,
    semantic_store: &'context SemanticIntentStore,
    prepared_semantic_assignments: &'context [PreparedSemanticAssignment],
    assignment_schedule: &'context [AssignmentScheduleEntry],
    field_guide: &'context SupervisorFieldGuidePrompt,
    artifacts: &'context Mutex<SharedSupervisorArtifacts<'writer>>,
    budget_ledger: &'context RunBudgetLedger,
    runtime_model_catalog: &'context RuntimeModelCatalog,
    external_runner: &'context CancellableExternalRunner<'context>,
    release_per_assignment: bool,
}

impl AssignmentSchedulerContext<'_, '_> {
    fn prepare_dispatch_selection(
        &self,
        controller: &mut BudgetDegradationController,
        assignment: &OrchestratorAssignment,
        report: &RunBudgetReport,
    ) -> Result<Option<AssignmentBudgetPolicy>> {
        let policy = controller.assignment_policy(AssignmentBudgetPolicyRequest {
            assignment,
            requested_reasoning_effort: self.assignment_metadata.reasoning_effort(&assignment.id),
            report,
            plan: self.plan,
            requested_plan: self.requested_plan,
            assignment_metadata: self.assignment_metadata,
            catalog: self.runtime_model_catalog,
            runtime: self.options.runtime,
        });
        let relative = PathBuf::from("selection-decisions/assignments")
            .join(normalize_agent_id(&assignment.id)?)
            .join("initial.json");
        super::selection_bridge::write_launch_selection_receipt(
            self.artifacts,
            &relative,
            policy.as_ref().map(|policy| {
                policy
                    .as_ref()
                    .map(|policy| policy.selector_decisions.as_slice())
                    .unwrap_or_default()
            }),
        )?;
        policy
    }
}

fn is_managed_execution_coordinator(assignment: &OrchestratorAssignment) -> bool {
    assignment.role == AgentRole::ChildOrchestrator
        && assignment.phase == AssignmentPhase::Execution
        && assignment.effective_role_category() == RoleCategory::DelegatingCoordinator
        && !assignment.worker_assignments.is_empty()
}

pub(super) fn configure_coordinator_dispatch_budget<'a>(
    ledger: &RunBudgetLedger,
    budget: &SupervisorBudgetConfig,
    assignments: impl Iterator<Item = &'a OrchestratorAssignment>,
    review_lens_count: usize,
    max_concurrent_children: usize,
) -> Result<()> {
    use crate::supervise_budget::PlannedBudgetDispatch;

    if max_concurrent_children <= 1 || ledger.effective_limits().hard_tokens.is_none() {
        return Ok(());
    }
    let mut coordinators = Vec::new();
    let mut researchers = Vec::new();
    let mut direct_workers = Vec::new();
    for assignment in assignments {
        if is_managed_execution_coordinator(assignment) {
            coordinators.push(assignment);
        } else if assignment.role == AgentRole::Worker {
            direct_workers.push(assignment);
        } else if assignment.role == AgentRole::Researcher
            || super::sharded_exploration::is_shard(assignment)
        {
            researchers.push(assignment);
        }
    }
    if researchers.is_empty()
        && (coordinators.is_empty()
            || (direct_workers.is_empty()
                && coordinators.len() < 2
                && !coordinators
                    .iter()
                    .any(|coordinator| coordinator.worker_assignments.len() > 1)))
    {
        return Ok(());
    }
    let mut dispatches = Vec::new();
    let mut add = |owner: &str, role: AgentRole, task_id: String| -> Result<()> {
        let estimate_tokens = budget.reservation_tokens(role).with_context(|| {
            format!("run budget has no token reservation for {}", role.as_str())
        })?;
        dispatches.push(PlannedBudgetDispatch {
            owner: owner.to_owned(),
            task_id,
            role,
            estimate_tokens,
        });
        Ok(())
    };
    for assignment in researchers.into_iter().chain(direct_workers) {
        add(&assignment.id, assignment.role, assignment.id.clone())?;
        if super::sharded_exploration::is_shard(assignment) {
            for index in 0..review_lens_count {
                add(
                    &assignment.id,
                    AgentRole::Auditor,
                    review_lens_auditor_id(assignment, index),
                )?;
            }
        }
    }
    for coordinator in coordinators {
        // The managed source and continuation use the same task identity.
        add(&coordinator.id, coordinator.role, coordinator.id.clone())?;
        add(&coordinator.id, coordinator.role, coordinator.id.clone())?;
        for worker in &coordinator.worker_assignments {
            add(&coordinator.id, worker.role, worker.id.clone())?;
        }
        for index in 0..review_lens_count {
            add(
                &coordinator.id,
                AgentRole::Auditor,
                review_lens_auditor_id(coordinator, index),
            )?;
        }
    }
    ledger.configure_planned_dispatches(dispatches)?;
    Ok(())
}

fn append_dynamic_o1_planned_dispatches<'a>(
    ledger: &RunBudgetLedger,
    budget: &SupervisorBudgetConfig,
    assignments: impl Iterator<Item = &'a OrchestratorAssignment>,
    review_lens_count: usize,
    planned_dispatches_enabled: bool,
) -> Result<()> {
    use crate::supervise_budget::PlannedBudgetDispatch;

    if !planned_dispatches_enabled || ledger.effective_limits().hard_tokens.is_none() {
        return Ok(());
    }
    let collected_assignments: Vec<&OrchestratorAssignment> = assignments.collect();
    let has_concurrent_wave_scope = collected_assignments.len() >= 2
        || collected_assignments.iter().any(|assignment| {
            is_managed_execution_coordinator(assignment) && assignment.worker_assignments.len() > 1
        });
    if !has_concurrent_wave_scope {
        return Ok(());
    }
    let mut dispatches = Vec::new();
    let mut add = |owner: &str, role: AgentRole, task_id: String| -> Result<()> {
        let estimate_tokens = budget.reservation_tokens(role).with_context(|| {
            format!("run budget has no token reservation for {}", role.as_str())
        })?;
        dispatches.push(PlannedBudgetDispatch {
            owner: owner.to_owned(),
            task_id,
            role,
            estimate_tokens,
        });
        Ok(())
    };
    for assignment in collected_assignments {
        add(&assignment.id, assignment.role, assignment.id.clone())?;
        if is_managed_execution_coordinator(assignment) {
            add(&assignment.id, assignment.role, assignment.id.clone())?;
            for worker in &assignment.worker_assignments {
                add(&assignment.id, worker.role, worker.id.clone())?;
            }
        }
        for index in 0..review_lens_count {
            add(
                &assignment.id,
                AgentRole::Auditor,
                review_lens_auditor_id(assignment, index),
            )?;
        }
    }
    if !dispatches.is_empty() {
        ledger.append_planned_dispatches(dispatches)?;
    }
    Ok(())
}

#[cfg(test)]
fn protect_concurrent_coordinator_dispatches(
    ledger: &RunBudgetLedger,
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
    outcomes: &[Option<AssignmentExecutionOutcome>],
    pending: BTreeSet<usize>,
    selected: Vec<usize>,
    width: usize,
) -> Result<()> {
    protect_concurrent_coordinator_dispatches_with_revisions(
        ledger,
        plan,
        schedule,
        outcomes,
        pending,
        selected,
        width,
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn protect_concurrent_coordinator_dispatches_with_revisions(
    ledger: &RunBudgetLedger,
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
    outcomes: &[Option<AssignmentExecutionOutcome>],
    mut pending: BTreeSet<usize>,
    mut selected: Vec<usize>,
    width: usize,
    plan_revisions: &[super::dynamic_replan::PlanRevision],
) -> Result<()> {
    // Follow the actual admission order, revision dependency edges, and
    // path-conflict check. Only owners that can fill the current slots should
    // hold headroom against live grants.
    while selected.len() < width {
        let Some(index) = select_ready_nonoverlapping_assignment_with_revisions(
            &pending,
            schedule,
            outcomes,
            plan,
            selected.iter().copied(),
            plan_revisions,
        )?
        else {
            break;
        };
        pending.remove(&index);
        selected.push(index);
    }
    ledger.protect_concurrent_dispatch_owners(
        selected
            .into_iter()
            .map(|index| plan.assignments[index].id.clone()),
    )?;
    Ok(())
}

fn refresh_coordinator_dispatch_budget(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &SchedulerProgress,
    pending: &BTreeSet<usize>,
    selected: impl Iterator<Item = usize>,
) -> Result<()> {
    if !context.budget_ledger.has_planned_dispatches()? {
        return Ok(());
    }
    let pending = pending
        .iter()
        .copied()
        .filter(|index| {
            progress
                .prepared_preclaim_decisions
                .as_ref()
                .is_none_or(|decisions| decisions[*index].allows_path_claim())
        })
        .collect();
    protect_concurrent_coordinator_dispatches_with_revisions(
        context.budget_ledger,
        context.plan,
        context.assignment_schedule,
        &progress.indexed_outcomes,
        pending,
        selected.collect(),
        progress.budget_degradation.effective_fan_out,
        &progress.plan_revisions,
    )
}

struct SchedulerProgress<'contract> {
    indexed_outcomes: Vec<Option<AssignmentExecutionOutcome>>,
    plan_revisions: Vec<super::dynamic_replan::PlanRevision>,
    prepared_preclaim_decisions: Option<Vec<PreclaimDecision>>,
    prepared_preclaim_evidence: Option<PreclaimRunEvidence>,
    contract_first: Option<&'contract contract_first::ContractFirst>,
    health_breaker: SwarmHealthCircuitBreaker,
    budget_prevented_dispatch: bool,
    budget_denied_assignment_indices: BTreeSet<usize>,
    circuit_breaker_trip: Option<CircuitBreakerTrip>,
    breaker_prevented_admission: bool,
    concurrency: SchedulerConcurrencyTracker,
    budget_degradation: BudgetDegradationController,
    field_guide_store: Option<FieldGuideStore>,
    active_field_guide: Option<SupervisorFieldGuidePrompt>,
    field_guide_propagation: RunFieldGuidePropagationState,
    field_guide_mutation_failed: bool,
    field_guide_mutation_errors: Vec<String>,
}

impl SchedulerProgress<'_> {
    #[cfg(test)]
    fn new(assignment_count: usize, max_concurrent_children: usize) -> Self {
        Self::new_with_selection_state(
            assignment_count,
            max_concurrent_children,
            None,
            SupervisorRuntime::Fake,
        )
        .expect("scheduler progress without automatic selection is valid")
    }

    fn new_with_selection_state(
        assignment_count: usize,
        max_concurrent_children: usize,
        automatic_selection_state: Option<SupervisorAutomaticSelectionState>,
        runtime: SupervisorRuntime,
    ) -> Result<Self> {
        Ok(Self {
            indexed_outcomes: (0..assignment_count).map(|_| None).collect(),
            plan_revisions: Vec::new(),
            prepared_preclaim_decisions: None,
            prepared_preclaim_evidence: None,
            contract_first: None,
            health_breaker: SwarmHealthCircuitBreaker::default(),
            budget_prevented_dispatch: false,
            budget_denied_assignment_indices: BTreeSet::new(),
            circuit_breaker_trip: None,
            breaker_prevented_admission: false,
            concurrency: SchedulerConcurrencyTracker::new(),
            budget_degradation: BudgetDegradationController::new_with_selection_state(
                max_concurrent_children,
                automatic_selection_state,
                runtime,
            )?,
            field_guide_store: None,
            active_field_guide: None,
            field_guide_propagation: RunFieldGuidePropagationState::default(),
            field_guide_mutation_failed: false,
            field_guide_mutation_errors: Vec::new(),
        })
    }

    fn install_field_guide(
        &mut self,
        store: Option<FieldGuideStore>,
        prompt: SupervisorFieldGuidePrompt,
    ) {
        self.field_guide_store = store;
        self.active_field_guide = Some(prompt);
    }

    fn active_field_guide<'a>(
        &'a self,
        fallback: &'a SupervisorFieldGuidePrompt,
    ) -> &'a SupervisorFieldGuidePrompt {
        self.active_field_guide.as_ref().unwrap_or(fallback)
    }

    fn active_field_guide_for_paths(
        &self,
        fallback: &SupervisorFieldGuidePrompt,
        assigned_paths: &[PathBuf],
    ) -> Result<SupervisorFieldGuidePrompt> {
        if !assigned_paths.is_empty() {
            if let Some(store) = &self.field_guide_store {
                return SupervisorFieldGuidePrompt::from_store_for_paths(store, assigned_paths);
            }
        }
        Ok(self.active_field_guide(fallback).clone())
    }

    fn install_preclaim_decisions(&mut self, decisions: Vec<PreclaimDecision>) -> Result<()> {
        if decisions.len() != self.indexed_outcomes.len() {
            bail!(
                "prepared pre-claim decision count {} does not match assignment count {}",
                decisions.len(),
                self.indexed_outcomes.len()
            );
        }
        self.prepared_preclaim_decisions = Some(decisions);
        Ok(())
    }

    fn push_preclaim_decision(&mut self, decision: PreclaimDecision) {
        if let Some(decisions) = self.prepared_preclaim_decisions.as_mut() {
            decisions.push(decision);
        }
    }

    fn prepared_preclaim_decision(&self, index: usize) -> Result<Option<PreclaimDecision>> {
        let Some(decisions) = self.prepared_preclaim_decisions.as_ref() else {
            return Ok(None);
        };
        decisions
            .get(index)
            .cloned()
            .map(Some)
            .with_context(|| format!("missing prepared pre-claim decision at index {index}"))
    }

    fn commit_completed_selection_prefix(
        &mut self,
        runtime: SupervisorRuntime,
        run_dir: &Path,
    ) -> Result<()> {
        self.budget_degradation.commit_completed_selection_prefix(
            &self.indexed_outcomes,
            runtime,
            run_dir,
        )
    }
}

fn propagate_completed_assignment_field_guide(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &mut SchedulerProgress<'_>,
    completed_succeeded: bool,
    completed_report: Option<&OrchestratorReviewReport>,
) {
    propagate_completed_assignment_field_guide_core(
        context.plan,
        &context.options.run_id,
        context.artifacts,
        progress,
        completed_succeeded,
        completed_report,
    );
}

fn propagate_completed_assignment_field_guide_core(
    plan: &SupervisorPlan,
    run_id: &RunId,
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    progress: &mut SchedulerProgress<'_>,
    completed_succeeded: bool,
    completed_report: Option<&OrchestratorReviewReport>,
) {
    if progress.field_guide_mutation_failed {
        return;
    }
    let Some(store) = progress.field_guide_store.clone() else {
        return;
    };
    let Some(report) = completed_report else {
        return;
    };
    if !completed_succeeded
        || report_failed(report)
        || !report_has_field_guide_suggestions(report)
        || progress
            .field_guide_propagation
            .contains_assignment(&report.id)
    {
        return;
    }
    let propagation_result = with_supervisor_artifacts(artifacts, |writer, journal| {
        let appended = append_accepted_field_guide_drafts_incremental(
            plan,
            std::slice::from_ref(report),
            &mut progress.field_guide_propagation,
            run_id,
            Some(&store),
            journal,
            writer,
        )?;
        if appended == 0 {
            return Ok(None);
        }
        let refreshed = SupervisorFieldGuidePrompt::from_store(&store)
            .context("failed to refresh authenticated field guide after mid-run append")?;
        record_field_guide_event_strict(
            journal,
            writer,
            &report.id,
            Some(run_id.as_str()),
            OrchestrationRole::Supervisor,
            json!({
                "field_guide_event_kind": FieldGuideEventKind::PromptInjectionEvidence,
                "phase": "intra_run_refresh",
                "source_assignment_id": report.id,
                "appended_entry_count": appended,
                "prompt_sha256": refreshed.prompt_sha256(),
                "entry_count": refreshed.entry_count,
                "line_count": refreshed.line_count,
                "rendered_bytes": refreshed.rendered_bytes,
                "line_cap": MAX_SUPERVISE_FIELD_GUIDE_LINES,
                "byte_cap": MAX_SUPERVISE_FIELD_GUIDE_BYTES,
                "cap_applied": refreshed.cap_applied,
                "omitted_entry_count": refreshed.omitted_entry_count,
            }),
        )?;
        Ok(Some(refreshed))
    });
    match propagation_result {
        Ok(Some(refreshed)) => {
            progress.active_field_guide = Some(refreshed);
        }
        Ok(None) => {}
        Err(error) => {
            progress.field_guide_mutation_failed = true;
            progress.field_guide_mutation_errors.push(format!(
                "accepted field-guide suggestions were not fully persisted: {error:#}; do not retry blindly when planned mutation evidence exists"
            ));
        }
    }
}

pub(super) fn observe_peer_advisory_chatter_health(
    run_dir: &Path,
    run_id: &RunId,
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    breaker: &mut SwarmHealthCircuitBreaker,
) -> Result<Option<CircuitBreakerTrip>> {
    let new_chatter_rejections =
        super::messaging_bridge::drain_peer_advisory_chatter_pressure(run_dir)?;
    if new_chatter_rejections == 0 {
        return Ok(None);
    }
    let metrics = super::messaging_bridge::snapshot_peer_advisory_metrics(run_dir)?;
    record_peer_advisory_chatter_health_event(
        artifacts,
        run_id,
        new_chatter_rejections,
        metrics.as_ref(),
    )?;
    let mut opened_trip = None;
    for _ in 0..new_chatter_rejections {
        if let Some(CircuitBreakerTransition::Opened(trip)) =
            breaker.observe(SwarmHealthSignal::ClaimAcquisitionDenied)
        {
            if opened_trip.is_none() {
                opened_trip = Some(trip);
            }
        }
    }
    Ok(opened_trip)
}

fn is_default_automatic_review_lens_set(
    lenses: &[ReviewLensConfig],
    initial_auditor: &RoleModelSelection,
) -> bool {
    let defaults = default_supervisor_review_lenses();
    if lenses.len() != defaults.len() {
        return false;
    }
    for (index, (lens, default_lens)) in lenses.iter().zip(defaults.iter()).enumerate() {
        if lens.id != default_lens.id || lens.information_scope != default_lens.information_scope {
            return false;
        }
        let ReviewLensBackendConfig::Model {
            backend_id,
            model,
            model_provider,
            reasoning_effort,
        } = &lens.backend
        else {
            return false;
        };
        if model_provider.is_some() {
            return false;
        }
        if index == 0 {
            if backend_id != "automatic" {
                return false;
            }
            let unbound_automatic =
                model.eq_ignore_ascii_case("automatic") && reasoning_effort.is_none();
            let bound_to_initial_auditor = initial_auditor.model.as_deref() == Some(model.as_str())
                && initial_auditor.reasoning_effort.as_deref() == reasoning_effort.as_deref();
            if !unbound_automatic && !bound_to_initial_auditor {
                return false;
            }
        } else if backend_id != "automatic"
            && super::selection_bridge::runtime_from_backend_id(backend_id).is_none()
        {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct AssignmentBudgetPolicy {
    /// Inner dispatch inherits the run bound, including provider, quota, host
    /// capacity and any subsequent fan-out degradation. Zero fails closed to one.
    pub(super) worker_dispatch_limit: usize,
    model_overrides: BTreeMap<AgentRole, RoleModelSelection>,
    worker_effort_degradation_steps: usize,
    assignment_reasoning_effort: Option<ReasoningEffort>,
    selector_state: Option<SupervisorAutomaticSelectionState>,
    selector_overrides: BTreeMap<AgentRole, RoleModelSelection>,
    selector_runtime_overrides: BTreeMap<AgentRole, SupervisorRuntime>,
    reselected_auditor_provenance: Option<crate::selection::SelectionProvenance>,
    pub(super) selector_decisions: Vec<SupervisorSelectionEvent>,
    pub(super) initial_selector_decisions: Vec<SupervisorSelectionEvent>,
    pub(super) active_budget_signal: crate::selection::BudgetSignal,
    this_run_run_dir: Option<PathBuf>,
}

impl AssignmentBudgetPolicy {
    pub(super) fn apply(&self, plan: &SupervisorPlan) -> SupervisorPlan {
        let mut effective = plan.clone();
        for (role, selection) in &self.model_overrides {
            effective.role_models.insert(*role, selection.clone());
        }
        let mut roles = vec![
            AgentRole::ChildOrchestrator,
            AgentRole::Worker,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
        ];
        if plan
            .assignments
            .iter()
            .any(|assignment| assignment.role == AgentRole::Researcher)
        {
            roles.push(AgentRole::Researcher);
        }
        for role in roles {
            let mut selection = effective_role_model_selection(&effective, role);
            let resolved = resolve_reasoning_effort(
                role,
                self.assignment_reasoning_effort,
                configured_role_model_selection(plan, role)
                    .reasoning_effort
                    .as_deref(),
                if role == AgentRole::Worker {
                    self.worker_effort_degradation_steps
                } else {
                    0
                },
            );
            selection.reasoning_effort = Some(resolved.resolved);
            effective.role_models.insert(role, selection);
        }
        let mechanical_worker_binding_active =
            self.model_overrides.contains_key(&AgentRole::Worker)
                || self.worker_effort_degradation_steps > 0;
        let initial_auditor = effective_role_model_selection(plan, AgentRole::Auditor);
        for (role, selection) in &self.selector_overrides {
            if *role != AgentRole::Worker || !mechanical_worker_binding_active {
                effective.role_models.insert(*role, selection.clone());
            }
        }
        if let Some(auditor) = self.selector_overrides.get(&AgentRole::Auditor) {
            if let (Some(selected_model), Some(selected_effort)) =
                (&auditor.model, &auditor.reasoning_effort)
            {
                let initial_auditor_runtime = self
                    .initial_selector_decisions
                    .iter()
                    .find(|event| event.role == AgentRole::Auditor)
                    .and_then(|event| event.provenance.choice.as_ref())
                    .and_then(|choice| {
                        super::selection_bridge::runtime_from_name(&choice.candidate.runtime).ok()
                    });
                let selected_auditor_runtime = self
                    .selector_runtime_overrides
                    .get(&AgentRole::Auditor)
                    .copied();
                let is_default_automatic_lenses = self
                    .selector_state
                    .as_ref()
                    .map(|state| state.uses_automatic_default_review_lenses())
                    .unwrap_or_else(|| {
                        is_default_automatic_review_lens_set(&plan.review_lenses, &initial_auditor)
                    });
                let model_or_effort_changed = initial_auditor.model.as_deref()
                    != Some(selected_model.as_str())
                    || initial_auditor.reasoning_effort.as_deref()
                        != Some(selected_effort.as_str());
                let runtime_changed = match (initial_auditor_runtime, selected_auditor_runtime) {
                    (Some(initial), Some(selected)) => initial != selected,
                    (None, Some(selected)) => plan.review_lenses.iter().any(|lens| {
                        super::selection_bridge::runtime_from_backend_id(lens.backend.backend_id())
                            == Some(selected)
                    }),
                    _ => false,
                };
                let auditor_changed = self.reselected_auditor_provenance.is_some()
                    || model_or_effort_changed
                    || runtime_changed;

                if is_default_automatic_lenses {
                    if auditor_changed {
                        let rebound_from_provenance = self
                            .reselected_auditor_provenance
                            .as_ref()
                            .is_some_and(|provenance| {
                                let primary_runtime = selected_auditor_runtime
                                    .or(initial_auditor_runtime)
                                    .or_else(|| {
                                        provenance.choice.as_ref().and_then(|choice| {
                                            super::selection_bridge::runtime_from_name(
                                                &choice.candidate.runtime,
                                            )
                                            .ok()
                                        })
                                    });
                                let Some(primary_runtime) = primary_runtime else {
                                    return false;
                                };
                                let launchable = self
                                    .selector_state
                                    .as_ref()
                                    .map(|state| state.review_launchable_runtimes(primary_runtime))
                                    .unwrap_or_else(|| {
                                        BTreeSet::from([runtime_name(primary_runtime)])
                                    });
                                effective.review_lenses = default_supervisor_review_lenses();
                                super::selection_bridge::bind_automatic_review_lenses_to_auditor_selection(
                                    &mut effective,
                                    Some(provenance),
                                    primary_runtime,
                                    &launchable,
                                )
                                .is_ok()
                            });
                        if !rebound_from_provenance {
                            for lens in &mut effective.review_lenses {
                                if let ReviewLensBackendConfig::Model {
                                    backend_id,
                                    model,
                                    reasoning_effort,
                                    ..
                                } = &mut lens.backend
                                {
                                    *backend_id = "automatic".to_string();
                                    *model = selected_model.clone();
                                    *reasoning_effort = Some(selected_effort.clone());
                                }
                            }
                        }
                    }
                } else if model_or_effort_changed || runtime_changed {
                    for lens in &mut effective.review_lenses {
                        if let ReviewLensBackendConfig::Model {
                            backend_id,
                            model,
                            reasoning_effort,
                            ..
                        } = &mut lens.backend
                        {
                            let explicit_lens_runtime =
                                super::selection_bridge::runtime_from_backend_id(backend_id);
                            let targets_other_runtime = explicit_lens_runtime.is_some()
                                && explicit_lens_runtime != selected_auditor_runtime;
                            if !targets_other_runtime
                                && initial_auditor.model.as_deref() == Some(model.as_str())
                                && initial_auditor.reasoning_effort.as_deref()
                                    == reasoning_effort.as_deref()
                            {
                                *model = selected_model.clone();
                                *reasoning_effort = Some(selected_effort.clone());
                            }
                        }
                    }
                }
            }
        }
        // Review triples have already been selector-authorized. Assignment effort
        // overrides and role floors cannot rewrite a lens after that decision.
        effective
    }

    pub(super) fn current_retry_count_for_role(&self, role: AgentRole) -> u32 {
        self.selector_state
            .as_ref()
            .map_or(0, |state| state.current_retry_count_for_role(role))
    }

    pub(super) fn next_retry_count_for_role(&self, role: AgentRole) -> u32 {
        self.current_retry_count_for_role(role).saturating_add(1)
    }

    pub(super) fn reselect(
        &mut self,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        request: SelectorReselectionRequest<'_>,
    ) -> Result<Vec<SupervisorSelectionEvent>> {
        self.reselect_with_context(runtime, catalog, request, None, None)
    }

    pub(super) fn reselect_nested_worker(
        &mut self,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        parent_id: &str,
        request: SelectorReselectionRequest<'_>,
    ) -> Result<Vec<SupervisorSelectionEvent>> {
        self.reselect_with_context(runtime, catalog, request, Some(parent_id), None)
    }

    pub(super) fn reselect_with_weekly_source(
        &mut self,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        request: SelectorReselectionRequest<'_>,
        weekly_continuation_source: Option<SupervisorRuntime>,
    ) -> Result<Vec<SupervisorSelectionEvent>> {
        self.reselect_with_context(runtime, catalog, request, None, weekly_continuation_source)
    }

    fn reselect_with_context(
        &mut self,
        runtime: SupervisorRuntime,
        catalog: &RuntimeModelCatalog,
        request: SelectorReselectionRequest<'_>,
        nested_parent_id: Option<&str>,
        weekly_continuation_source: Option<SupervisorRuntime>,
    ) -> Result<Vec<SupervisorSelectionEvent>> {
        let SelectorReselectionRequest {
            roles,
            assignment_id,
            attempt,
            primary_cause,
            retry_count,
            budget_signal,
            environment_rejections,
        } = request;
        let Some(state) = self.selector_state.as_mut() else {
            return Ok(Vec::new());
        };
        if let Some(run_dir) = self.this_run_run_dir.as_deref() {
            let load = load_this_run_outcome_records(run_dir)?;
            state.set_this_run_outcomes(load.records, load.exclusions);
        }
        let reselection = reselect_assignment_from_supplied_catalog_snapshot_with_parent(
            state,
            runtime,
            catalog,
            roles,
            retry_count,
            budget_signal,
            environment_rejections,
            assignment_id,
            nested_parent_id,
            weekly_continuation_source,
        )?;
        self.selector_overrides.extend(reselection.overrides);
        self.selector_runtime_overrides
            .extend(reselection.runtime_overrides);
        if let Some((_, provenance)) = reselection
            .decisions
            .iter()
            .find(|(role, _)| *role == AgentRole::Auditor)
        {
            self.reselected_auditor_provenance = Some(provenance.clone());
        }
        Ok(reselection
            .decisions
            .into_iter()
            .map(|(role, provenance)| SupervisorSelectionEvent {
                assignment_id: assignment_id.map(str::to_string),
                parent_assignment_id: nested_parent_id.map(str::to_string),
                attempt,
                role,
                primary_cause,
                provenance,
            })
            .collect())
    }

    fn expected_top_level_assignment_id(&self, index: usize) -> Option<&str> {
        self.selector_state
            .as_ref()
            .and_then(|state| state.expected_top_level_assignment_id(index))
    }

    fn commit_completed_selection_events_for_assignment(
        &mut self,
        runtime: SupervisorRuntime,
        expected_root_assignment_id: Option<&str>,
        dispatched_worker_choice: Option<&crate::selection::CandidateKey>,
        events: &[SupervisorSelectionEvent],
    ) -> Result<()> {
        let Some(state) = self.selector_state.as_mut() else {
            if events.is_empty() {
                return Ok(());
            }
            bail!("completed automatic-selection events have no manager replay state");
        };
        let bindings = state.commit_completed_selection_events_for_assignment(
            runtime,
            expected_root_assignment_id,
            dispatched_worker_choice,
            events,
        )?;
        self.selector_overrides.extend(bindings.model_overrides);
        self.selector_runtime_overrides
            .extend(bindings.runtime_overrides);
        if let Some(event) = events
            .iter()
            .rev()
            .find(|event| event.role == AgentRole::Auditor)
        {
            self.reselected_auditor_provenance = Some(event.provenance.clone());
        }
        Ok(())
    }

    pub(super) fn selected_runtime_for(&self, role: AgentRole) -> Option<SupervisorRuntime> {
        self.selector_runtime_overrides.get(&role).copied()
    }

    pub(super) fn account_observe_environment_decision_for_runtime(
        &self,
        runtime: SupervisorRuntime,
    ) -> Option<(AccountObserveOutcomeKind, Option<u64>)> {
        self.selector_state
            .as_ref()
            .and_then(|state| state.account_observe_environment_decision_for_runtime(runtime))
    }

    pub(super) fn refresh_observed_accepted_task_cost(
        &mut self,
        run_dir: &Path,
        reports: &[OrchestratorReviewReport],
    ) {
        self.this_run_run_dir = Some(run_dir.to_path_buf());
        let cohorts =
            this_run_accepted_task_cost_cohorts(&load_this_run_attempt_cost_rows(run_dir), reports);
        if let Some(state) = self.selector_state.as_mut() {
            state.set_observed_accepted_task_cost(
                cohorts
                    .map(|cohorts| cohorts.observations())
                    .unwrap_or_default(),
            );
        }
    }

    #[cfg(test)]
    pub(super) fn set_selector_binding_for_test(
        &mut self,
        role: AgentRole,
        runtime: SupervisorRuntime,
        selection: RoleModelSelection,
    ) {
        self.selector_overrides.insert(role, selection);
        self.selector_runtime_overrides.insert(role, runtime);
    }

    #[cfg(test)]
    pub(super) fn set_reselected_auditor_provenance_for_test(
        &mut self,
        provenance: crate::selection::SelectionProvenance,
    ) {
        self.reselected_auditor_provenance = Some(provenance);
    }

    #[cfg(test)]
    pub(super) fn set_assignment_reasoning_effort_for_test(
        &mut self,
        reasoning_effort: Option<ReasoningEffort>,
    ) {
        self.assignment_reasoning_effort = reasoning_effort;
    }

    #[cfg(test)]
    pub(super) fn set_selected_runtime_for_test(
        &mut self,
        role: AgentRole,
        runtime: SupervisorRuntime,
    ) {
        self.selector_runtime_overrides.insert(role, runtime);
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn set_selector_state_for_test(&mut self, state: SupervisorAutomaticSelectionState) {
        self.selector_state = Some(state);
    }

    #[cfg(all(test, unix))]
    pub(super) fn from_selector_state_for_test(
        state: SupervisorAutomaticSelectionState,
        runtime: SupervisorRuntime,
    ) -> Result<Self> {
        let bindings = state.executable_bindings(runtime)?;
        Ok(Self {
            selector_state: Some(state),
            selector_overrides: bindings.model_overrides,
            selector_runtime_overrides: bindings.runtime_overrides,
            ..Self::default()
        })
    }

    #[cfg(all(test, unix))]
    pub(super) fn attach_quota_ledger_for_test(&mut self, ledger: RunBudgetLedger) {
        if let Some(state) = self.selector_state.as_mut() {
            state.attach_quota_ledger_for_test(ledger);
        }
    }
}

pub(super) struct SelectorReselectionRequest<'a> {
    pub(super) roles: &'a [AgentRole],
    pub(super) assignment_id: Option<&'a str>,
    pub(super) attempt: usize,
    pub(super) primary_cause: SupervisorSelectionEventCause,
    pub(super) retry_count: u32,
    pub(super) budget_signal: crate::selection::BudgetSignal,
    pub(super) environment_rejections: &'a [TypedSelectorEnvironmentRejection],
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum BudgetDegradationRung {
    #[default]
    ModelTier,
    Effort,
    FanOut,
    Exhausted,
}

#[derive(Debug, Clone)]
struct BudgetDegradationController {
    rung: BudgetDegradationRung,
    policy: AssignmentBudgetPolicy,
    worker_binding_trigger: Option<BudgetDegradationTrigger>,
    effective_fan_out: usize,
    records: Vec<BudgetDegradationRecord>,
    assignment_effort_bindings: Vec<AssignmentEffortBinding>,
    last_new_dispatch_allowed: bool,
    next_selection_commit_index: usize,
    dispatched_worker_choices: BTreeMap<String, crate::selection::CandidateKey>,
}

pub(super) struct AssignmentBudgetPolicyRequest<'a> {
    pub(super) assignment: &'a OrchestratorAssignment,
    pub(super) requested_reasoning_effort: Option<ReasoningEffort>,
    pub(super) report: &'a RunBudgetReport,
    pub(super) plan: &'a SupervisorPlan,
    pub(super) requested_plan: &'a SupervisorPlan,
    pub(super) assignment_metadata: &'a AssignmentMetadata,
    pub(super) catalog: &'a RuntimeModelCatalog,
    pub(super) runtime: SupervisorRuntime,
}

impl BudgetDegradationController {
    #[cfg(test)]
    fn new(max_concurrent_children: usize) -> Self {
        Self::new_with_selection_state(max_concurrent_children, None, SupervisorRuntime::Fake)
            .expect("budget controller without automatic selection is valid")
    }

    fn new_with_selection_state(
        max_concurrent_children: usize,
        automatic_selection_state: Option<SupervisorAutomaticSelectionState>,
        runtime: SupervisorRuntime,
    ) -> Result<Self> {
        let selector_bindings = automatic_selection_state
            .as_ref()
            .map(|state| state.executable_bindings(runtime))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            rung: BudgetDegradationRung::ModelTier,
            policy: AssignmentBudgetPolicy {
                selector_state: automatic_selection_state,
                selector_overrides: selector_bindings.model_overrides,
                selector_runtime_overrides: selector_bindings.runtime_overrides,
                ..AssignmentBudgetPolicy::default()
            },
            worker_binding_trigger: None,
            effective_fan_out: max_concurrent_children.max(1),
            records: Vec::new(),
            assignment_effort_bindings: Vec::new(),
            last_new_dispatch_allowed: true,
            next_selection_commit_index: 0,
            dispatched_worker_choices: BTreeMap::new(),
        })
    }

    fn register_dynamic_assignment(
        &mut self,
        assignment: &OrchestratorAssignment,
        entry: AssignmentScheduleEntry,
    ) -> Result<()> {
        if let Some(state) = self.policy.selector_state.as_mut() {
            state.register_dynamic_assignment(assignment, entry)?;
        }
        Ok(())
    }

    fn commit_completed_selection_prefix(
        &mut self,
        indexed_outcomes: &[Option<AssignmentExecutionOutcome>],
        runtime: SupervisorRuntime,
        run_dir: &Path,
    ) -> Result<()> {
        while let Some(Some(outcome)) = indexed_outcomes.get(self.next_selection_commit_index) {
            let expected_assignment_id = self
                .policy
                .expected_top_level_assignment_id(self.next_selection_commit_index)
                .map(str::to_string);
            let dispatched_worker = expected_assignment_id
                .as_deref()
                .and_then(|id| self.dispatched_worker_choices.get(id))
                .cloned();
            self.policy
                .commit_completed_selection_events_for_assignment(
                    runtime,
                    expected_assignment_id.as_deref(),
                    dispatched_worker.as_ref(),
                    &outcome.selection_decisions,
                )
                .with_context(|| {
                    format!(
                        "failed to commit automatic-selection events for schedule index {}",
                        self.next_selection_commit_index
                    )
                })?;
            if let Some(id) = expected_assignment_id.as_deref() {
                self.dispatched_worker_choices.remove(id);
            }
            self.next_selection_commit_index = self
                .next_selection_commit_index
                .checked_add(1)
                .context("automatic-selection schedule commit index overflowed")?;
        }
        let reports = indexed_outcomes
            .iter()
            .take(self.next_selection_commit_index)
            .filter_map(|slot| slot.as_ref().and_then(|outcome| outcome.report.clone()))
            .collect::<Vec<_>>();
        self.policy
            .refresh_observed_accepted_task_cost(run_dir, &reports);
        Ok(())
    }

    fn assignment_policy(
        &mut self,
        request: AssignmentBudgetPolicyRequest<'_>,
    ) -> Result<Option<AssignmentBudgetPolicy>> {
        let assignment = request.assignment;
        let requested_reasoning_effort = request.requested_reasoning_effort;
        let report = request.report;
        let plan = request.plan;
        let assignment_metadata = request.assignment_metadata;
        if !report.new_dispatch_allowed || report.action == BudgetAction::OwnerEscalation {
            self.record_halt(&assignment.id, report);
            return Ok(None);
        }
        let budget_trigger = report.action == BudgetAction::Degrade
            && report.reasons.iter().any(|reason| {
                matches!(
                    reason,
                    BudgetReason::SoftTokenCeilingReached | BudgetReason::SoftCostCeilingReached
                )
            });
        let mechanical_duties = assignment_mechanical_duties(assignment, assignment_metadata);
        let records_before = self.records.len();
        let low_difficulty_trigger = !budget_trigger
            && self.rung == BudgetDegradationRung::ModelTier
            && mechanical_duties.is_some();
        if low_difficulty_trigger || (budget_trigger && mechanical_duties.is_some()) {
            self.advance(
                &request,
                mechanical_duties.as_deref(),
                if budget_trigger {
                    BudgetDegradationTrigger::BudgetPressure
                } else {
                    BudgetDegradationTrigger::LowDifficultyMechanical
                },
            )?;
        }
        let (mut selection_roles, selection_cause, budget_signal) = if budget_trigger {
            (
                vec![
                    AgentRole::ChildOrchestrator,
                    AgentRole::Worker,
                    AgentRole::Auditor,
                ],
                SupervisorSelectionEventCause::BudgetDegrade,
                crate::selection::BudgetSignal::Degrade,
            )
        } else {
            (
                vec![assignment.role],
                SupervisorSelectionEventCause::Initial,
                crate::selection::BudgetSignal::Continue,
            )
        };
        if assignment.role == AgentRole::Researcher
            && !selection_roles.contains(&AgentRole::Researcher)
        {
            selection_roles.push(AgentRole::Researcher);
        }
        if assignment.role == AgentRole::ChildOrchestrator
            && assignment
                .worker_assignments
                .iter()
                .any(|worker| worker.role == AgentRole::Worker)
            && !selection_roles.contains(&AgentRole::Worker)
        {
            selection_roles.push(AgentRole::Worker);
        }
        selection_roles.retain(|role| {
            *role == assignment.role
                || *role == AgentRole::Auditor
                || assignment
                    .worker_assignments
                    .iter()
                    .any(|worker| worker.role == *role)
        });
        if let Some(state) = self.policy.selector_state.as_ref() {
            state.validate_current_assignment(plan, assignment)?;
        }
        let selector_decisions = self.policy.reselect(
            request.runtime,
            request.catalog,
            SelectorReselectionRequest {
                roles: &selection_roles,
                assignment_id: Some(&assignment.id),
                attempt: 0,
                primary_cause: selection_cause,
                retry_count: 0,
                budget_signal,
                environment_rejections: &[],
            },
        )?;
        self.last_new_dispatch_allowed = report.new_dispatch_allowed;
        let mut policy = self.policy.clone();
        if let Some(worker_choice) = policy
            .selector_state
            .as_ref()
            .and_then(|state| state.selected_candidate_for(AgentRole::Worker))
        {
            self.dispatched_worker_choices
                .insert(assignment.id.clone(), worker_choice);
        }
        policy.worker_dispatch_limit = self.effective_fan_out;
        if mechanical_duties.is_none() {
            policy.model_overrides.remove(&AgentRole::Worker);
            policy.worker_effort_degradation_steps = 0;
        }
        policy.assignment_reasoning_effort = requested_reasoning_effort;
        policy.active_budget_signal = budget_signal;
        policy.selector_decisions = selector_decisions;
        if mechanical_duties.is_some()
            && self.records.len() == records_before
            && (policy.model_overrides.contains_key(&AgentRole::Worker)
                || policy.worker_effort_degradation_steps > 0)
        {
            self.record_inherited_worker_binding(&request, &policy)?;
        }
        self.record_assignment_effort_bindings(
            assignment,
            requested_reasoning_effort,
            plan,
            &policy,
        );
        Ok(Some(policy))
    }

    fn advance(
        &mut self,
        request: &AssignmentBudgetPolicyRequest<'_>,
        mechanical_duties: Option<&[MechanicalTerminalDuty]>,
        trigger: BudgetDegradationTrigger,
    ) -> Result<()> {
        let assignment = request.assignment;
        let requested_reasoning_effort = request.requested_reasoning_effort;
        let report = request.report;
        let plan = request.plan;
        let requested_plan = request.requested_plan;
        let catalog = request.catalog;
        let runtime = request.runtime;
        let mut before_policy = self.policy.clone();
        before_policy.assignment_reasoning_effort = requested_reasoning_effort;
        let before_effective = resolved_budget_role_binding(
            &before_policy,
            plan,
            AgentRole::Worker,
            catalog,
            runtime,
        )?;
        let change = match self.rung {
            BudgetDegradationRung::ModelTier => {
                let duties = mechanical_duties.with_context(|| {
                    format!(
                        "Worker model degradation for assignment '{}' requires every Worker to declare a typed mechanical_duty",
                        assignment.id
                    )
                })?;
                let configured = self
                    .policy
                    .model_overrides
                    .get(&AgentRole::Worker)
                    .cloned()
                    .unwrap_or_else(|| effective_role_model_selection(plan, AgentRole::Worker));
                let resolved = catalog.resolve_role_model_selection(&configured, runtime)?;
                let before = resolved.selection.model.clone().with_context(|| {
                    format!(
                        "Worker model degradation for assignment '{}' requires a distinct resolved model before applying the requested ladder",
                        assignment.id
                    )
                })?;
                let requested_worker =
                    configured_role_model_selection(requested_plan, AgentRole::Worker);
                let candidates = match &requested_worker.unavailable_model_fallback {
                    UnavailableModelFallback::OrderedCatalogChain(chain) => {
                        &chain.budget_degrade_models
                    }
                    _ => {
                        bail!(
                            "Worker model degradation refused for assignment '{}': the requested-plan Worker role has no budget_degrade_models ladder",
                            assignment.id
                        )
                    }
                };
                let Some(before_capability) = trusted_model_capability(&before) else {
                    bail!(
                        "Worker model degradation refused for assignment '{}': the resolved Worker model has no trusted capability class, so ModelTier cannot select a strictly-lower candidate",
                        assignment.id
                    )
                };
                let Some((resolved_candidate_index, after)) = candidates
                    .iter()
                    .enumerate()
                    .find(|(_, model)| {
                        model.as_str() != before
                            && mechanical_worker_model_is_eligible(model, duties)
                            && matches!(
                                (catalog, runtime),
                                (RuntimeModelCatalog::Codex(_), SupervisorRuntime::Codex)
                            )
                            && catalog
                                .availability(Some(model.as_str()), runtime)
                                .is_ok_and(|availability| {
                                    availability == RoleModelAvailability::Available
                                })
                            && trusted_model_capability(model).is_some_and(|target_capability| {
                                target_capability < before_capability
                            })
                    })
                    .map(|(index, model)| (index, model.clone()))
                else {
                    bail!(
                        "Worker model degradation refused for assignment '{}': the requested-plan budget_degrade_models ladder has no distinct runtime-advertised authority-eligible strictly-lower target",
                        assignment.id
                    )
                };
                self.policy.model_overrides.insert(
                    AgentRole::Worker,
                    RoleModelSelection {
                        model: Some(after.clone()),
                        reasoning_effort: resolved.selection.reasoning_effort,
                        unavailable_model_fallback: UnavailableModelFallback::FailClosed,
                    },
                );
                self.rung = BudgetDegradationRung::Effort;
                BudgetDegradationChange::ModelTier {
                    role: AgentRole::Worker,
                    before,
                    after,
                    resolved_candidate_index,
                }
            }
            BudgetDegradationRung::Effort => {
                mechanical_duties.with_context(|| {
                    format!(
                        "Worker effort degradation for assignment '{}' requires every Worker to declare a typed mechanical_duty",
                        assignment.id
                    )
                })?;
                let before = resolve_reasoning_effort(
                    AgentRole::Worker,
                    requested_reasoning_effort,
                    effective_role_model_selection(plan, AgentRole::Worker)
                        .reasoning_effort
                        .as_deref(),
                    self.policy.worker_effort_degradation_steps,
                )
                .resolved;
                self.policy.worker_effort_degradation_steps = self
                    .policy
                    .worker_effort_degradation_steps
                    .saturating_add(1);
                let after = resolve_reasoning_effort(
                    AgentRole::Worker,
                    requested_reasoning_effort,
                    effective_role_model_selection(plan, AgentRole::Worker)
                        .reasoning_effort
                        .as_deref(),
                    self.policy.worker_effort_degradation_steps,
                )
                .resolved;
                self.rung = BudgetDegradationRung::FanOut;
                BudgetDegradationChange::ReasoningEffort {
                    role: AgentRole::Worker,
                    before,
                    after,
                }
            }
            BudgetDegradationRung::FanOut => {
                let before = self.effective_fan_out;
                self.effective_fan_out = (before / 2).max(1);
                self.rung = BudgetDegradationRung::Exhausted;
                if self.effective_fan_out == before {
                    return Ok(());
                }
                BudgetDegradationChange::FanOut {
                    before,
                    after: self.effective_fan_out,
                }
            }
            BudgetDegradationRung::Exhausted => return Ok(()),
        };
        let mut assignment_policy = self.policy.clone();
        assignment_policy.assignment_reasoning_effort = requested_reasoning_effort;
        let effective = assignment_policy.apply(plan);
        let worker_effective = effective_role_model_selection(&effective, AgentRole::Worker);
        let worker_resolved = catalog.resolve_role_model_selection(&worker_effective, runtime)?;
        let after_effective = BudgetDegradationRoleBinding {
            model: worker_resolved.selection.model,
            reasoning_effort: worker_resolved.selection.reasoning_effort,
        };
        let child_effective =
            effective_role_model_selection(&effective, AgentRole::ChildOrchestrator);
        let child_resolved = catalog.resolve_role_model_selection(&child_effective, runtime)?;
        if matches!(
            &change,
            BudgetDegradationChange::ReasoningEffort {
                role: AgentRole::Worker,
                ..
            } | BudgetDegradationChange::ModelTier {
                role: AgentRole::Worker,
                ..
            }
        ) {
            self.worker_binding_trigger = Some(trigger);
        }
        self.records.push(BudgetDegradationRecord {
            sequence: self.records.len().saturating_add(1),
            assignment_id: assignment.id.clone(),
            trigger,
            budget_action: report.action,
            budget_reasons: report.reasons.clone(),
            change,
            role_binding_transition: Some(BudgetDegradationRoleBindingTransition {
                role: AgentRole::Worker,
                before: before_effective,
                after: after_effective,
            }),
            effective_child_model: child_resolved.selection.model,
            effective_child_reasoning_effort: child_resolved.selection.reasoning_effort,
            effective_fan_out: self.effective_fan_out,
            observation: BudgetDegradationObservation::AdmissionPolicyResolved,
        });
        Ok(())
    }

    fn record_inherited_worker_binding(
        &mut self,
        request: &AssignmentBudgetPolicyRequest<'_>,
        policy: &AssignmentBudgetPolicy,
    ) -> Result<()> {
        if self.records.iter().any(|record| {
            record.assignment_id == request.assignment.id
                && matches!(
                    record.change,
                    BudgetDegradationChange::RoleBindingApplied {
                        role: AgentRole::Worker
                    }
                )
        }) {
            return Ok(());
        }
        let trigger = self.worker_binding_trigger.with_context(|| {
            format!(
                "inherited Worker binding for assignment '{}' has no originating degradation trigger",
                request.assignment.id
            )
        })?;
        let mut base_policy = AssignmentBudgetPolicy {
            assignment_reasoning_effort: request.requested_reasoning_effort,
            ..AssignmentBudgetPolicy::default()
        };
        base_policy.selector_decisions.clear();
        let before = resolved_budget_role_binding(
            &base_policy,
            request.plan,
            AgentRole::Worker,
            request.catalog,
            request.runtime,
        )?;
        let after = resolved_budget_role_binding(
            policy,
            request.plan,
            AgentRole::Worker,
            request.catalog,
            request.runtime,
        )?;
        let effective = policy.apply(request.plan);
        let child = effective_role_model_selection(&effective, AgentRole::ChildOrchestrator);
        let child = request
            .catalog
            .resolve_role_model_selection(&child, request.runtime)?;
        self.records.push(BudgetDegradationRecord {
            sequence: self.records.len().saturating_add(1),
            assignment_id: request.assignment.id.clone(),
            trigger,
            budget_action: request.report.action,
            budget_reasons: request.report.reasons.clone(),
            change: BudgetDegradationChange::RoleBindingApplied {
                role: AgentRole::Worker,
            },
            role_binding_transition: Some(BudgetDegradationRoleBindingTransition {
                role: AgentRole::Worker,
                before,
                after,
            }),
            effective_child_model: child.selection.model,
            effective_child_reasoning_effort: child.selection.reasoning_effort,
            effective_fan_out: self.effective_fan_out,
            observation: BudgetDegradationObservation::AdmissionPolicyResolved,
        });
        Ok(())
    }

    fn record_halt(&mut self, assignment_id: &str, report: &RunBudgetReport) {
        if self.records.iter().any(|record| {
            record.assignment_id == assignment_id
                && matches!(record.change, BudgetDegradationChange::Halt { .. })
        }) {
            return;
        }
        self.records.push(BudgetDegradationRecord {
            sequence: self.records.len().saturating_add(1),
            assignment_id: assignment_id.to_string(),
            trigger: BudgetDegradationTrigger::BudgetPressure,
            budget_action: report.action,
            budget_reasons: report.reasons.clone(),
            change: BudgetDegradationChange::Halt {
                before_new_dispatch_allowed: self.last_new_dispatch_allowed,
                after_new_dispatch_allowed: report.new_dispatch_allowed,
            },
            role_binding_transition: None,
            effective_child_model: self
                .policy
                .model_overrides
                .get(&AgentRole::ChildOrchestrator)
                .and_then(|selection| selection.model.clone()),
            effective_child_reasoning_effort: self
                .assignment_effort_bindings
                .iter()
                .rev()
                .find(|binding| binding.role == AgentRole::ChildOrchestrator)
                .map(|binding| binding.resolved_reasoning_effort.clone()),
            effective_fan_out: self.effective_fan_out,
            observation: BudgetDegradationObservation::AdmissionPolicyResolved,
        });
    }

    fn record_assignment_effort_bindings(
        &mut self,
        assignment: &OrchestratorAssignment,
        requested_reasoning_effort: Option<ReasoningEffort>,
        plan: &SupervisorPlan,
        policy: &AssignmentBudgetPolicy,
    ) {
        // These bindings describe the assignment admission policy only. Retry-time selector
        // decisions remain attempt-aware in `selection_decisions` and command evidence; do not
        // overwrite this admission record and misrepresent a later retry as the initial binding.
        let effective_plan = policy.apply(plan);
        let mut push = |duty_id: String,
                        role: AgentRole,
                        requested: Option<ReasoningEffort>,
                        fallback: Option<&str>,
                        active_effort: Option<&str>,
                        budget_steps: usize,
                        process_observation: ProcessObservation,
                        unavailable_reason: Option<String>| {
            let mut resolved = resolve_reasoning_effort(role, requested, fallback, budget_steps);
            if let Some(active_effort) = active_effort {
                if resolved.resolved != active_effort {
                    resolved.fallback = active_effort.to_string();
                    resolved.resolved = active_effort.to_string();
                    resolved.observation = EffortResolutionObservation::BudgetDegraded;
                }
            }
            self.assignment_effort_bindings
                .push(AssignmentEffortBinding {
                    assignment_id: assignment.id.clone(),
                    duty_id,
                    role,
                    requested_reasoning_effort: resolved.requested,
                    fallback_reasoning_effort: resolved.fallback,
                    resolved_reasoning_effort: resolved.resolved,
                    resolution_observation: resolved.observation,
                    process_observation,
                    unavailable_reason,
                });
        };
        let child_fallback =
            configured_role_model_selection(plan, AgentRole::ChildOrchestrator).reasoning_effort;
        let active_child_effort =
            configured_role_model_selection(&effective_plan, AgentRole::ChildOrchestrator)
                .reasoning_effort;
        push(
            assignment.id.clone(),
            AgentRole::ChildOrchestrator,
            requested_reasoning_effort,
            child_fallback.as_deref(),
            active_child_effort.as_deref(),
            0,
            ProcessObservation::SchedulerObserved,
            Some(
                "admission-only effort binding; retry-time active effort is recorded in selection_decisions and process command evidence"
                    .to_string(),
            ),
        );
        let worker_fallback =
            configured_role_model_selection(plan, AgentRole::Worker).reasoning_effort;
        let active_worker_effort =
            configured_role_model_selection(&effective_plan, AgentRole::Worker).reasoning_effort;
        for worker in &assignment.worker_assignments {
            push(
                worker.id.clone(),
                AgentRole::Worker,
                requested_reasoning_effort,
                worker_fallback.as_deref(),
                active_worker_effort.as_deref(),
                policy.worker_effort_degradation_steps,
                ProcessObservation::NotProcessObservable,
                Some(
                    "admission-only nested-worker effort binding; retry-time active effort is recorded in selection_decisions and prompt evidence, and MARS does not separately observe a worker process or runtime identity"
                        .to_string(),
                ),
            );
        }
        let gate_fallback =
            configured_role_model_selection(plan, AgentRole::GateClassifier).reasoning_effort;
        let active_gate_effort =
            configured_role_model_selection(&effective_plan, AgentRole::GateClassifier)
                .reasoning_effort;
        push(
            format!("{}-acceptance-gate", assignment.id),
            AgentRole::GateClassifier,
            requested_reasoning_effort,
            gate_fallback.as_deref(),
            active_gate_effort.as_deref(),
            0,
            ProcessObservation::NotProcessObservable,
            Some(
                "admission-only effort binding; the current acceptance-gate classifier is a deterministic local broker without provider reasoning-effort telemetry"
                    .to_string(),
            ),
        );
        for (lens_index, lens) in effective_plan.review_lenses.iter().enumerate() {
            let requested = {
                lens.backend
                    .reasoning_effort()
                    .and_then(ReasoningEffort::parse)
            };
            push(
                review_lens_auditor_id(assignment, lens_index),
                AgentRole::Auditor,
                requested,
                lens.backend.reasoning_effort(),
                lens.backend.reasoning_effort(),
                0,
                ProcessObservation::NotRetained,
                Some(
                    "admission-only review-auditor effort binding; retry-time active effort is recorded in selection_decisions, and commands_run contains launch evidence"
                        .to_string(),
                ),
            );
        }
    }
}

#[cfg(test)]
pub(super) fn assignment_policy_after_completed_settlement_for_test(
    automatic_selection_state: SupervisorAutomaticSelectionState,
    assignment: &OrchestratorAssignment,
    report: &RunBudgetReport,
    plan: &SupervisorPlan,
    catalog: &RuntimeModelCatalog,
    runtime: SupervisorRuntime,
) -> Result<AssignmentBudgetPolicy> {
    let assignment_metadata = AssignmentMetadata::new();
    BudgetDegradationController::new_with_selection_state(
        1,
        Some(automatic_selection_state),
        runtime,
    )?
    .assignment_policy(AssignmentBudgetPolicyRequest {
        assignment,
        requested_reasoning_effort: None,
        report,
        plan,
        requested_plan: plan,
        assignment_metadata: &assignment_metadata,
        catalog,
        runtime,
    })?
    .context("completed settlement unexpectedly stopped the next assignment admission")
}

#[cfg(test)]
pub(super) fn assignment_budget_policy_for_test(
    request: AssignmentBudgetPolicyRequest<'_>,
    max_concurrent_children: usize,
) -> Result<Option<(AssignmentBudgetPolicy, Vec<BudgetDegradationRecord>)>> {
    let mut controller = BudgetDegradationController::new_with_selection_state(
        max_concurrent_children,
        None,
        request.runtime,
    )?;
    let policy = controller.assignment_policy(request)?;
    Ok(policy.map(|policy| (policy, controller.records.clone())))
}

fn typed_direct_mechanical_worker_duty(
    assignment: &OrchestratorAssignment,
    assignment_metadata: &AssignmentMetadata,
) -> Option<MechanicalTerminalDuty> {
    // Direct Worker ModelTier is opt-in on the assignment itself. Nested
    // `worker_assignments` keep the existing all-or-nothing collect below.
    // `direct_worker_mechanical_duty` is role-only; do not copy that helper
    // here and grant planning, judgment, or delegating roles.
    if assignment.role != AgentRole::Worker
        || assignment.phase != AssignmentPhase::Execution
        || assignment.role_category != Some(RoleCategory::NonDelegatingTerminalWorker)
        || !assignment.worker_assignments.is_empty()
    {
        return None;
    }
    assignment_metadata.direct_mechanical_duty(&assignment.id)
}

fn assignment_mechanical_duties(
    assignment: &OrchestratorAssignment,
    assignment_metadata: &AssignmentMetadata,
) -> Option<Vec<MechanicalTerminalDuty>> {
    if assignment.worker_assignments.is_empty() {
        return typed_direct_mechanical_worker_duty(assignment, assignment_metadata)
            .map(|duty| vec![duty]);
    }
    assignment
        .worker_assignments
        .iter()
        .map(|worker| {
            (worker.role == AgentRole::Worker)
                .then_some(())
                .and_then(|()| assignment_metadata.get(&(assignment.id.clone(), worker.id.clone())))
                .and_then(|metadata| metadata.mechanical_duty)
        })
        .collect()
}

fn mechanical_worker_model_is_eligible(model: &str, duties: &[MechanicalTerminalDuty]) -> bool {
    let Some(capability) = trusted_model_capability(model) else {
        return false;
    };
    let measured_eligible = super::prior_input::current_measured_authority_eligibility(
        model,
        crate::selection::AuthorityRole::TerminalLeaf,
    )
    .is_ok_and(|eligibility| {
        !matches!(
            eligibility,
            crate::selection::MeasuredAuthorityEligibility::Ineligible { .. }
        )
    });
    measured_eligible
        && duties.iter().all(|duty| {
            validate_budget_model_degradation(
                AgentRole::Worker,
                OrchestrationPhase::MechanicalTerminal,
                Some(*duty),
                capability,
            )
            .is_ok()
        })
}

fn resolved_budget_role_binding(
    policy: &AssignmentBudgetPolicy,
    plan: &SupervisorPlan,
    role: AgentRole,
    catalog: &RuntimeModelCatalog,
    runtime: SupervisorRuntime,
) -> Result<BudgetDegradationRoleBinding> {
    let effective_plan = policy.apply(plan);
    let selection = effective_role_model_selection(&effective_plan, role);
    let resolved = catalog.resolve_role_model_selection(&selection, runtime)?;
    Ok(BudgetDegradationRoleBinding {
        model: resolved.selection.model,
        reasoning_effort: resolved.selection.reasoning_effort,
    })
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct AchievedConcurrency {
    started_assignment_count: usize,
    completed_assignment_count: usize,
    peak: usize,
    mean: Option<f64>,
}

#[derive(Clone)]
struct SchedulerConcurrencyTracker {
    state: Arc<Mutex<SchedulerConcurrencyState>>,
}

struct SchedulerConcurrencyState {
    last_transition: std::time::Instant,
    active_children: usize,
    peak: usize,
    started_assignment_count: usize,
    completed_assignment_count: usize,
    busy_seconds: f64,
    child_seconds: f64,
}

impl SchedulerConcurrencyTracker {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(SchedulerConcurrencyState {
                last_transition: std::time::Instant::now(),
                active_children: 0,
                peak: 0,
                started_assignment_count: 0,
                completed_assignment_count: 0,
                busy_seconds: 0.0,
                child_seconds: 0.0,
            })),
        }
    }

    fn record_elapsed(state: &mut SchedulerConcurrencyState) {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(state.last_transition).as_secs_f64();
        if state.active_children > 0 {
            state.busy_seconds += elapsed;
            state.child_seconds += elapsed * state.active_children as f64;
        }
        state.last_transition = now;
    }

    fn assignment_started(&self) -> ActiveAssignmentConcurrencyGuard {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::record_elapsed(&mut state);
        state.active_children = state.active_children.saturating_add(1);
        state.started_assignment_count = state.started_assignment_count.saturating_add(1);
        state.peak = state.peak.max(state.active_children);
        ActiveAssignmentConcurrencyGuard {
            tracker: self.clone(),
        }
    }

    fn assignment_completed(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::record_elapsed(&mut state);
        state.active_children = state.active_children.saturating_sub(1);
        state.completed_assignment_count = state.completed_assignment_count.saturating_add(1);
    }

    fn finish(&self) -> AchievedConcurrency {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::record_elapsed(&mut state);
        AchievedConcurrency {
            started_assignment_count: state.started_assignment_count,
            completed_assignment_count: state.completed_assignment_count,
            peak: state.peak,
            mean: (state.busy_seconds > 0.0).then(|| state.child_seconds / state.busy_seconds),
        }
    }
}

struct ActiveAssignmentConcurrencyGuard {
    tracker: SchedulerConcurrencyTracker,
}

impl Drop for ActiveAssignmentConcurrencyGuard {
    fn drop(&mut self) {
        self.tracker.assignment_completed();
    }
}

#[derive(Default)]
struct CollectedAssignmentOutcomes {
    acquired_claim_tokens: Vec<ClaimToken>,
    acquired_semantic_tokens: Vec<crate::semantic_coord::SemanticIntentToken>,
    quarantined_authority: QuarantinedAssignmentAuthority,
    created_worktree_incarnations: Vec<ManagedWorktreeIncarnationBinding>,
    concurrently_released_claims: Vec<PathClaim>,
    concurrent_release_errors: Vec<String>,
    concurrently_released_semantic_intents: Vec<SemanticIntent>,
    concurrent_semantic_release_errors: Vec<String>,
    command_records: Vec<CommandRunRecord>,
    usage_samples: Vec<RoleUsageSample>,
    usage_incomplete: bool,
    orchestrator_reports: Vec<OrchestratorReviewReport>,
    shard_coverage: Option<Box<super::sharded_exploration::ShardCoverage>>,
    escalation_ledger: super::escalation::RunEscalationLedger,
    plan_revisions: Vec<super::dynamic_replan::PlanRevision>,
    gate_denials: Vec<GateDenial>,
    pre_action_review_metrics: Vec<ReviewMetricSnapshot>,
    gate_correction_outcomes: Vec<GateCorrectionOutcomeRecord>,
    selection_decisions: Vec<SupervisorSelectionEvent>,
    preclaim_parked_assignment_ids: BTreeSet<String>,
    candidate_inspections: BTreeMap<String, SupervisorCandidateInspection>,
    findings: Vec<Finding>,
    assignment_execution_failed: bool,
    external_containment_failed: bool,
}

fn collect_indexed_assignment_outcomes(
    indexed_outcomes: Vec<Option<AssignmentExecutionOutcome>>,
    release_per_assignment: bool,
    collected: &mut CollectedAssignmentOutcomes,
) -> Vec<String> {
    let mut fatal_errors = Vec::new();
    for mut outcome in indexed_outcomes.into_iter().flatten() {
        // Apply quarantine before collecting any tokens for terminal release.
        outcome.quarantine_execution_authority();
        collected
            .quarantined_authority
            .claim_tokens
            .append(&mut outcome.quarantined_authority.claim_tokens);
        collected
            .quarantined_authority
            .semantic_tokens
            .append(&mut outcome.quarantined_authority.semantic_tokens);
        collected.external_containment_failed |= outcome.authority_requires_quarantine();
        if !outcome.assignment_failed && !outcome.authority_requires_quarantine() {
            collected
                .created_worktree_incarnations
                .extend(outcome.created_worktree_incarnations);
        }
        collected.command_records.extend(outcome.command_records);
        collected.usage_samples.extend(outcome.usage_samples);
        collected.usage_incomplete |= outcome.usage_incomplete;
        collected.findings.extend(outcome.findings);
        collected.gate_denials.extend(outcome.gate_denials);
        collected
            .pre_action_review_metrics
            .extend(outcome.pre_action_review_metrics);
        collected
            .gate_correction_outcomes
            .extend(outcome.gate_correction_outcomes);
        let mut selection_decisions = outcome.selection_decisions;
        selection_decisions.sort_by_key(|decision| (decision.attempt, decision.role));
        collected.selection_decisions.extend(selection_decisions);
        collected.assignment_execution_failed |= outcome.assignment_failed;
        // Per-assignment release drains both lists. A checkpoint failure can skip it.
        collected.acquired_claim_tokens.extend(outcome.claim_tokens);
        collected
            .acquired_semantic_tokens
            .extend(outcome.semantic_tokens);
        if release_per_assignment {
            collected
                .concurrently_released_claims
                .extend(outcome.released_claims);
            collected
                .concurrent_release_errors
                .extend(outcome.release_errors);
            collected
                .concurrently_released_semantic_intents
                .extend(outcome.released_semantic_intents);
            collected
                .concurrent_semantic_release_errors
                .extend(outcome.semantic_release_errors);
        }
        if let (Some(report), Some(inspection)) =
            (outcome.report.as_ref(), outcome.candidate_inspection)
        {
            collected
                .candidate_inspections
                .insert(report.id.clone(), inspection);
        }
        for proposal in outcome.escalation_proposals {
            if let Err(err) = collected.escalation_ledger.ingest_idempotent(proposal) {
                collected.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message: format!("invalid or conflicting escalation proposal: {err:#}"),
                    paths: Vec::new(),
                });
                collected.assignment_execution_failed = true;
            }
        }
        if let Some(report) = outcome.report {
            let report_proposals: Vec<_> = report
                .escalation_proposals
                .iter()
                .chain(
                    report
                        .worker_reports
                        .iter()
                        .flat_map(|w| w.escalation_proposals.iter()),
                )
                .chain(
                    report
                        .audit_reports
                        .iter()
                        .flat_map(|a| a.escalation_proposals.iter()),
                )
                .cloned()
                .collect();
            for proposal in report_proposals {
                if let Err(err) = collected.escalation_ledger.ingest_idempotent(proposal) {
                    collected.findings.push(Finding {
                        severity: FindingSeverity::Error,
                        message: format!("invalid or conflicting escalation proposal: {err:#}"),
                        paths: Vec::new(),
                    });
                    collected.assignment_execution_failed = true;
                }
            }
            collected.orchestrator_reports.push(report);
        }
        if let Some(error) = outcome.fatal_error {
            fatal_errors.push(error);
        }
    }
    fatal_errors
}

fn join_fatal_errors(fatal_errors: &[String]) -> Option<String> {
    if fatal_errors.is_empty() {
        None
    } else {
        Some(fatal_errors.join("; "))
    }
}

/// Appends O2-authorized dynamically expanded O1 assignments and their
/// recorded [`super::dynamic_replan::PlanRevision`] into an active run's
/// plan, schedule, outcomes, and pending queue.
fn apply_admitted_o1_plan_revision(
    plan: &mut SupervisorPlan,
    assignment_schedule: &mut Vec<AssignmentScheduleEntry>,
    progress: &mut SchedulerProgress,
    pending: &mut BTreeSet<usize>,
    admission: super::dynamic_replan::DynamicO1AdmissionOutcome,
) -> Result<Option<super::dynamic_replan::PlanRevision>> {
    match admission {
        super::dynamic_replan::DynamicO1AdmissionOutcome::RequiresHumanApproval { .. } => Ok(None),
        super::dynamic_replan::DynamicO1AdmissionOutcome::Admitted {
            revision,
            admitted_assignments,
        } => {
            for assignment in admitted_assignments {
                let index = plan.assignments.len();
                let entry = AssignmentScheduleEntry {
                    assignment_id: assignment.id.clone(),
                    parent_assignment_id: None,
                    depth: 1,
                    flattened_index: index,
                };
                progress
                    .budget_degradation
                    .register_dynamic_assignment(&assignment, entry.clone())?;
                assignment_schedule.push(entry);
                plan.assignments.push(assignment);
                progress.indexed_outcomes.push(None);
                pending.insert(index);
            }
            progress.plan_revisions.push(revision.clone());
            Ok(Some(revision))
        }
    }
}

fn conservative_model_cost_usd(
    tokens: usize,
    model: &str,
    plan: &SupervisorPlan,
    runtime: SupervisorRuntime,
    budget_ledger: &RunBudgetLedger,
) -> Option<f64> {
    let trimmed = model.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("automatic") {
        return None;
    }
    let pricing = if runtime == SupervisorRuntime::Fake {
        pricing_for_runtime(plan, trimmed, runtime)
    } else {
        budget_ledger
            .operator_pricing
            .as_ref()
            .filter(|view| view.matches_prices(&plan.model_pricing))
            .and_then(|view| view.price_for(runtime, trimmed))
    }?;
    const TOKENS_PER_MILLION: f64 = 1_000_000.0;
    let conservative_rate = pricing
        .input_usd_per_million_tokens
        .max(pricing.output_usd_per_million_tokens);
    let cost = tokens as f64 * conservative_rate / TOKENS_PER_MILLION;
    (cost.is_finite() && cost >= 0.0).then_some(cost)
}

#[derive(Debug, Clone, Copy)]
struct DynamicBudgetHeadroom {
    new_dispatch_allowed: bool,
    has_any_ceiling: bool,
    has_hard_cost_ceiling: bool,
    remaining_hard_tokens: Option<usize>,
    per_o1_estimated_tokens: Option<usize>,
    remaining_hard_cost_usd: Option<f64>,
    per_o1_estimated_cost_usd: Option<f64>,
}

/// Computes the worst-case conservative per-duty USD estimate for `role`,
/// using the explicit non-`"automatic"` model configured in `plan.role_models`
/// when present, or the maximum conservative cost across every matching
/// selector decision for `role` (failing closed if no selector decision exists
/// or if any chosen model lacks trustworthy pricing).
fn conservative_role_cost_usd(
    role: AgentRole,
    tokens: usize,
    plan: &SupervisorPlan,
    runtime: SupervisorRuntime,
    budget_ledger: &RunBudgetLedger,
    selector_decisions: &[SupervisorSelectionEvent],
    initial_selector_decisions: &[SupervisorSelectionEvent],
) -> Option<f64> {
    if let Some(explicit) = plan
        .role_models
        .get(&role)
        .and_then(|selection| selection.model.as_deref())
        .map(str::trim)
        .filter(|model| !model.is_empty() && !model.eq_ignore_ascii_case("automatic"))
    {
        let role_runtime = if runtime == SupervisorRuntime::Fake {
            SupervisorRuntime::Fake
        } else {
            selector_decisions
                .iter()
                .rev()
                .chain(initial_selector_decisions.iter().rev())
                .find(|event| event.role == role)
                .and_then(|event| event.provenance.choice.as_ref())
                .and_then(|choice| {
                    super::selection_bridge::runtime_from_name(&choice.candidate.runtime).ok()
                })
                .unwrap_or(runtime)
        };
        return conservative_model_cost_usd(tokens, explicit, plan, role_runtime, budget_ledger);
    }
    let mut matched = false;
    let mut max_cost = 0.0_f64;
    for event in selector_decisions
        .iter()
        .chain(initial_selector_decisions.iter())
        .filter(|event| event.role == role)
    {
        let Some(choice) = event.provenance.choice.as_ref() else {
            continue;
        };
        let model = choice.candidate.model.trim();
        if model.is_empty() || model.eq_ignore_ascii_case("automatic") {
            continue;
        }
        let decision_runtime = if runtime == SupervisorRuntime::Fake {
            SupervisorRuntime::Fake
        } else {
            super::selection_bridge::runtime_from_name(&choice.candidate.runtime).unwrap_or(runtime)
        };
        let cost =
            conservative_model_cost_usd(tokens, model, plan, decision_runtime, budget_ledger)?;
        matched = true;
        if cost > max_cost {
            max_cost = cost;
        }
    }
    matched.then_some(max_cost)
}

impl DynamicBudgetHeadroom {
    fn from_ledger_and_config(
        budget_ledger: &RunBudgetLedger,
        budget_config: &SupervisorBudgetConfig,
        plan: &SupervisorPlan,
        runtime: SupervisorRuntime,
        selector_decisions: &[SupervisorSelectionEvent],
        initial_selector_decisions: &[SupervisorSelectionEvent],
    ) -> Self {
        let effective_limits = budget_ledger.effective_limits();
        let has_any_ceiling = effective_limits.has_any_ceiling();
        let has_hard_cost_ceiling = effective_limits.hard_cost_usd.is_some();
        let review_lens_count = plan.review_lenses.len();
        let per_o1_estimated_tokens = budget_config
            .reservation_tokens(AgentRole::ChildOrchestrator)
            .and_then(|o1_tokens| {
                if review_lens_count == 0 {
                    Some(o1_tokens)
                } else {
                    let auditor_tokens = budget_config.reservation_tokens(AgentRole::Auditor)?;
                    let review_tokens = auditor_tokens.checked_mul(review_lens_count)?;
                    o1_tokens.checked_add(review_tokens)
                }
            });
        let per_o1_estimated_cost_usd = (|| -> Option<f64> {
            let o1_tokens = budget_config.reservation_tokens(AgentRole::ChildOrchestrator)?;
            let mut total = conservative_role_cost_usd(
                AgentRole::ChildOrchestrator,
                o1_tokens,
                plan,
                runtime,
                budget_ledger,
                selector_decisions,
                initial_selector_decisions,
            )?;
            if !plan.review_lenses.is_empty() {
                let auditor_tokens = budget_config.reservation_tokens(AgentRole::Auditor)?;
                let default_auditor_cost = conservative_role_cost_usd(
                    AgentRole::Auditor,
                    auditor_tokens,
                    plan,
                    runtime,
                    budget_ledger,
                    selector_decisions,
                    initial_selector_decisions,
                );
                let default_auditor_runtime = if runtime == SupervisorRuntime::Fake {
                    SupervisorRuntime::Fake
                } else {
                    selector_decisions
                        .iter()
                        .rev()
                        .chain(initial_selector_decisions.iter().rev())
                        .find(|event| event.role == AgentRole::Auditor)
                        .and_then(|event| event.provenance.choice.as_ref())
                        .and_then(|choice| {
                            super::selection_bridge::runtime_from_name(&choice.candidate.runtime)
                                .ok()
                        })
                        .unwrap_or(runtime)
                };
                for lens in &plan.review_lenses {
                    match &lens.backend {
                        ReviewLensBackendConfig::Model {
                            backend_id, model, ..
                        } => {
                            let lens_cost = if !model.trim().is_empty()
                                && !model.trim().eq_ignore_ascii_case("automatic")
                            {
                                let lens_runtime = if runtime == SupervisorRuntime::Fake {
                                    SupervisorRuntime::Fake
                                } else {
                                    super::selection_bridge::runtime_from_backend_id(
                                        backend_id.as_str(),
                                    )
                                    .unwrap_or(default_auditor_runtime)
                                };
                                conservative_model_cost_usd(
                                    auditor_tokens,
                                    model.as_str(),
                                    plan,
                                    lens_runtime,
                                    budget_ledger,
                                )?
                            } else {
                                default_auditor_cost?
                            };
                            total += lens_cost;
                        }
                        ReviewLensBackendConfig::Precomputed { .. } => {}
                    }
                }
            }
            (total.is_finite() && total >= 0.0).then_some(total)
        })();
        match budget_ledger.report() {
            Ok(report) => Self {
                new_dispatch_allowed: report.new_dispatch_allowed,
                has_any_ceiling,
                has_hard_cost_ceiling,
                remaining_hard_tokens: report.remaining.hard_tokens,
                per_o1_estimated_tokens,
                remaining_hard_cost_usd: report.remaining.hard_cost_usd,
                per_o1_estimated_cost_usd,
            },
            Err(_) => Self {
                new_dispatch_allowed: false,
                has_any_ceiling,
                has_hard_cost_ceiling,
                remaining_hard_tokens: Some(0),
                per_o1_estimated_tokens,
                remaining_hard_cost_usd: Some(0.0),
                per_o1_estimated_cost_usd,
            },
        }
    }

    #[cfg(test)]
    fn unbounded(allowed: bool) -> Self {
        Self {
            new_dispatch_allowed: allowed,
            has_any_ceiling: false,
            has_hard_cost_ceiling: false,
            remaining_hard_tokens: None,
            per_o1_estimated_tokens: None,
            remaining_hard_cost_usd: None,
            per_o1_estimated_cost_usd: None,
        }
    }

    fn allows_wave(&self, candidate_count: usize) -> bool {
        if !self.new_dispatch_allowed {
            return false;
        }
        if !self.has_any_ceiling {
            return true;
        }
        if self.remaining_hard_tokens.is_some() || !self.has_hard_cost_ceiling {
            let Some(per_o1) = self.per_o1_estimated_tokens else {
                return false;
            };
            let Some(needed) = per_o1.checked_mul(candidate_count) else {
                return false;
            };
            if self
                .remaining_hard_tokens
                .is_some_and(|remaining| remaining < needed)
            {
                return false;
            }
        }
        if self.has_hard_cost_ceiling || self.remaining_hard_cost_usd.is_some() {
            let Some(remaining_cost) = self.remaining_hard_cost_usd else {
                return false;
            };
            if !remaining_cost.is_finite() || remaining_cost <= 0.0 {
                return false;
            }
            let Some(per_o1_cost) = self.per_o1_estimated_cost_usd else {
                return false;
            };
            let needed_cost = per_o1_cost * (candidate_count as f64);
            if !needed_cost.is_finite() || needed_cost < 0.0 || remaining_cost < needed_cost {
                return false;
            }
        }
        true
    }
}

#[derive(Default)]
struct DynamicReplanWaveEvaluation {
    admitted_revision: Option<super::dynamic_replan::PlanRevision>,
    admitted_indices: BTreeSet<usize>,
    added_checkpoint_entries: Vec<DynamicAssignmentCheckpointEntry>,
    escalation_ingestion_failed: bool,
}

fn should_pause_for_human(
    failed: bool,
    contract: Option<&contract_first::ContractFirst>,
    contract_pause_safe: bool,
    ledger: &super::escalation::RunEscalationLedger,
) -> bool {
    ledger.has_awaiting_human()
        && (!failed
            || (contract_pause_safe
                && contract.is_some_and(|contract| {
                    ledger.records().iter().any(|record| {
                        matches!(
                            record.state,
                            super::escalation::EscalationDispositionState::AwaitingHuman { .. }
                        ) && record.proposal.requests_contract_revision(contract)
                    })
                })))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_live_o2_dynamic_replan_wave(
    completed_wave_indices: &BTreeSet<usize>,
    plan: &mut SupervisorPlan,
    requested_plan: &mut SupervisorPlan,
    assignment_schedule: &mut Vec<AssignmentScheduleEntry>,
    progress: &mut SchedulerProgress,
    controller: &mut super::dynamic_replan::DynamicO1ExpansionController,
    ledger: &mut super::escalation::RunEscalationLedger,
    allow_new_expansion: bool,
    budget_headroom: DynamicBudgetHeadroom,
    remaining_messaging_capacity: Option<usize>,
    primary_worktree_target: bool,
    evidence_only_reaudit: bool,
) -> Result<DynamicReplanWaveEvaluation> {
    let mut evaluation = DynamicReplanWaveEvaluation::default();
    let wave_had_scheduler_abort = completed_wave_indices.iter().any(|idx| {
        progress
            .indexed_outcomes
            .get(*idx)
            .and_then(Option::as_ref)
            .is_some_and(|outcome| outcome.requires_scheduler_abort())
    });

    // 1. Ingest escalation proposals emitted during the completed wave from
    //    non-aborted, non-quarantined outcomes. Invalid/conflicting proposals
    //    halt dynamic expansion fail-closed here and are reported once during
    //    terminal outcome collection.
    for &idx in completed_wave_indices {
        let Some(outcome) = progress.indexed_outcomes.get(idx).and_then(Option::as_ref) else {
            continue;
        };
        if outcome.requires_scheduler_abort() {
            continue;
        }
        for proposal in &outcome.escalation_proposals {
            if ledger.ingest_idempotent(proposal.clone()).is_err() {
                evaluation.escalation_ingestion_failed = true;
            }
        }
        if let Some(report) = outcome.report.as_ref() {
            for proposal in report
                .escalation_proposals
                .iter()
                .chain(
                    report
                        .worker_reports
                        .iter()
                        .flat_map(|w| w.escalation_proposals.iter()),
                )
                .chain(
                    report
                        .audit_reports
                        .iter()
                        .flat_map(|a| a.escalation_proposals.iter()),
                )
            {
                if ledger.ingest_idempotent(proposal.clone()).is_err() {
                    evaluation.escalation_ingestion_failed = true;
                }
            }
        }
    }

    // 2. Record assignment completions so verified dynamic O1s resolve ApprovedReplan proposals.
    for &idx in completed_wave_indices {
        let Some(outcome) = progress.indexed_outcomes.get(idx).and_then(Option::as_ref) else {
            continue;
        };
        let assignment_id = plan.assignments[idx].id.clone();
        let succeeded = assignment_outcome_succeeded(outcome);
        controller.record_assignment_completion(&assignment_id, succeeded, ledger)?;
    }

    if !allow_new_expansion || wave_had_scheduler_abort || evaluation.escalation_ingestion_failed {
        return Ok(evaluation);
    }

    // 3. Collect remaining Pending proposals for O2 evaluation.
    let pending_records: Vec<_> = ledger
        .records()
        .into_iter()
        .filter(|record| {
            matches!(
                record.state,
                super::escalation::EscalationDispositionState::Pending
            )
        })
        .collect();
    if pending_records.is_empty() {
        return Ok(evaluation);
    }

    // Track already-failed assignments so we fail closed to AwaitingHuman
    // before admitting any overlapping O1 candidate that prerequisite checks
    // would immediately suppress.
    let failed_assignment_ids: BTreeSet<String> = progress
        .indexed_outcomes
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            let outcome = slot.as_ref()?;
            (!assignment_outcome_succeeded(outcome))
                .then(|| plan.assignments.get(idx).map(|a| a.id.clone()))
                .flatten()
        })
        .collect();

    // 4. Pass 1: Partition Pending proposals and synthesize valid, non-failed-overlapping
    //    candidates; fail closed to AwaitingHuman when human judgment, protected paths,
    //    missing paths, failed-scope overlaps, primary-worktree target, or re-audit apply.
    let next_round = controller.next_revision_number()?;
    let mut known_ids = controller.tracked_assignment_ids();
    let mut candidates: Vec<(String, OrchestratorAssignment)> = Vec::new();
    let mut ordinal = 0usize;
    for record in pending_records {
        let proposal = &record.proposal;
        if let Some(contract) = progress.contract_first {
            if proposal.requests_contract_revision(contract) && controller.revisions().is_empty() {
                ledger.request_human_decision(
                    &proposal.proposal_id,
                    "a frozen contract change requires an authenticated approval and O2 plan revision".into(),
                )?;
            } else {
                ledger.reject(
                    &proposal.proposal_id,
                    "contract-first revisions are limited to frozen contract paths requested by implementation lanes; file other follow-up in a fresh run".into(),
                )?;
            }
            continue;
        }
        if primary_worktree_target {
            ledger.request_human_decision(
                &proposal.proposal_id,
                format!(
                    "dynamic O1 expansion for escalation '{}' cannot expand outside an explicit primary-worktree execution target without human approval",
                    proposal.proposal_id
                ),
            )?;
            continue;
        }
        if evidence_only_reaudit {
            ledger.request_human_decision(
                &proposal.proposal_id,
                format!(
                    "dynamic O1 expansion for escalation '{}' is disabled during evidence-only re-audit without human approval",
                    proposal.proposal_id
                ),
            )?;
            continue;
        }
        if proposal.kind == super::escalation::EscalationProposalKind::HumanDecisionRequired {
            ledger.request_human_decision(
                &proposal.proposal_id,
                format!(
                    "human decision required for escalation '{}': {}",
                    proposal.proposal_id,
                    proposal.summary.trim()
                ),
            )?;
            continue;
        }
        if proposal.suggested_paths.is_empty() {
            ledger.request_human_decision(
                &proposal.proposal_id,
                format!(
                    "escalation '{}' declared no suggested_paths; explicit human scope approval is required before dynamic O1 expansion",
                    proposal.proposal_id
                ),
            )?;
            continue;
        }
        ordinal = ordinal.saturating_add(1);
        match super::dynamic_replan::synthesize_dynamic_o1_assignment(
            next_round, ordinal, proposal, &known_ids,
        ) {
            Ok(assignment) => {
                let failed_overlaps: Vec<String> = controller
                    .overlapping_tracked_assignment_ids(&assignment)?
                    .into_iter()
                    .filter(|id| failed_assignment_ids.contains(id))
                    .collect();
                if !failed_overlaps.is_empty() {
                    ledger.request_human_decision(
                        &proposal.proposal_id,
                        format!(
                            "dynamic O1 candidate '{}' for escalation '{}' overlaps failed assignment(s) [{}]; explicit human approval is required before retrying overlapping scope",
                            assignment.id,
                            proposal.proposal_id,
                            failed_overlaps.join(", ")
                        ),
                    )?;
                    continue;
                }
                known_ids.insert(assignment.id.clone());
                candidates.push((proposal.proposal_id.clone(), assignment));
            }
            Err(err) => {
                ledger.request_human_decision(
                    &proposal.proposal_id,
                    format!(
                        "escalation '{}' suggested_paths could not be synthesized safely ({err}); human scope approval is required",
                        proposal.proposal_id
                    ),
                )?;
            }
        }
    }

    // Pass 2: Evaluate pre-claim viability against the complete prospective wave
    // (`requested_plan.assignments` + all surviving candidates), iterating to a
    // fixed point (bounded by `candidates.len()`) so pre-admission viability
    // matches post-admission `preclaim_assignment` 1-to-1.
    if let Some(evidence) = progress.prepared_preclaim_evidence.as_ref() {
        let max_passes = candidates.len().saturating_add(1);
        for _ in 0..max_passes {
            if candidates.is_empty() {
                break;
            }
            let mut full_prospective_requested =
                Vec::with_capacity(requested_plan.assignments.len() + candidates.len());
            full_prospective_requested.extend(requested_plan.assignments.iter().cloned());
            full_prospective_requested.extend(candidates.iter().map(|(_, a)| a.clone()));

            let mut next_candidates = Vec::with_capacity(candidates.len());
            let mut dropped_any = false;
            for (proposal_id, assignment) in candidates {
                let decision = evidence.evaluate(&assignment, &full_prospective_requested);
                if !decision.allows_path_claim() {
                    ledger.request_human_decision(
                        &proposal_id,
                        format!(
                            "dynamic O1 candidate '{}' for escalation '{}' failed pre-claim viability ({}); explicit human approval or narrower verifiable scope is required",
                            assignment.id, proposal_id, decision.reason
                        ),
                    )?;
                    dropped_any = true;
                } else {
                    next_candidates.push((proposal_id, assignment));
                }
            }
            candidates = next_candidates;
            if !dropped_any {
                break;
            }
        }
    }

    if candidates.is_empty() {
        return Ok(evaluation);
    }

    // Atomic pre-check for messaging credential capacity before checkpointing any
    // `PlanRevision` or mutating controller state.
    let required_messaging_identities = candidates
        .iter()
        .map(|(_, assignment)| 1usize.saturating_add(assignment.worker_assignments.len()))
        .fold(0usize, usize::saturating_add);
    if let Some(remaining_capacity) = remaining_messaging_capacity {
        if required_messaging_identities > remaining_capacity {
            for (proposal_id, _) in &candidates {
                ledger.request_human_decision(
                    proposal_id,
                    format!(
                        "dynamic O1 expansion wave requires {required_messaging_identities} messaging credential(s), exceeding remaining session capacity ({remaining_capacity}); explicit human approval is required"
                    ),
                )?;
            }
            return Ok(evaluation);
        }
    }

    let (trigger_proposal_ids, synthesized_assignments): (
        Vec<String>,
        Vec<OrchestratorAssignment>,
    ) = candidates.into_iter().unzip();

    // 5. Admit through the Single-O2 DynamicO1ExpansionController (enforcing policy,
    //    max_replan_rounds, max_child_assignments, remaining budget headroom for
    //    all synthesized candidates, and overlap edges).
    let remaining_budget_ok = budget_headroom.allows_wave(synthesized_assignments.len());
    let rationale = format!(
        "O2 supervisor dynamically expanded {} O1 department(s) in revision {} for escalation proposal(s): {}",
        synthesized_assignments.len(),
        next_round,
        trigger_proposal_ids.join(", ")
    );
    let admission = controller.admit_o1_expansion(
        AgentRole::Supervisor,
        trigger_proposal_ids,
        synthesized_assignments,
        rationale,
        ledger,
        remaining_budget_ok,
        None,
    )?;

    if let super::dynamic_replan::DynamicO1AdmissionOutcome::Admitted {
        revision,
        admitted_assignments,
    } = admission
    {
        let start_index = plan.assignments.len();
        let added_checkpoint_entries: Vec<DynamicAssignmentCheckpointEntry> = admitted_assignments
            .iter()
            .enumerate()
            .map(|(offset, assignment)| DynamicAssignmentCheckpointEntry {
                assignment_id: assignment.id.clone(),
                index: start_index + offset,
                claim_paths: assignment.assigned_paths.clone(),
            })
            .collect();
        let cloned_for_requested = admitted_assignments.clone();
        let applied = apply_admitted_o1_plan_revision(
            plan,
            assignment_schedule,
            progress,
            &mut evaluation.admitted_indices,
            super::dynamic_replan::DynamicO1AdmissionOutcome::Admitted {
                revision,
                admitted_assignments,
            },
        )?;
        requested_plan.assignments.extend(cloned_for_requested);
        evaluation.admitted_revision = applied;
        evaluation.added_checkpoint_entries = added_checkpoint_entries;
    }

    Ok(evaluation)
}

#[cfg(test)]
pub(super) fn select_ready_nonoverlapping_assignment<I>(
    pending: &BTreeSet<usize>,
    assignment_schedule: &[AssignmentScheduleEntry],
    indexed_outcomes: &[Option<AssignmentExecutionOutcome>],
    plan: &SupervisorPlan,
    active_indices: I,
) -> Result<Option<usize>>
where
    I: Iterator<Item = usize> + Clone,
{
    select_ready_nonoverlapping_assignment_with_revisions(
        pending,
        assignment_schedule,
        indexed_outcomes,
        plan,
        active_indices,
        &[],
    )
}

/// Selects the next ready, non-overlapping assignment while also enforcing
/// explicit `(dependent_id, prerequisite_id)` serialization edges recorded in
/// O2-authorized [`super::dynamic_replan::PlanRevision`]s.
pub(super) fn select_ready_nonoverlapping_assignment_with_revisions<I>(
    pending: &BTreeSet<usize>,
    assignment_schedule: &[AssignmentScheduleEntry],
    indexed_outcomes: &[Option<AssignmentExecutionOutcome>],
    plan: &SupervisorPlan,
    active_indices: I,
    plan_revisions: &[super::dynamic_replan::PlanRevision],
) -> Result<Option<usize>>
where
    I: Iterator<Item = usize> + Clone,
{
    for candidate in pending.iter().copied() {
        if assignment_admission_state_with_revisions(
            candidate,
            assignment_schedule,
            indexed_outcomes,
            plan_revisions,
        )? != AssignmentAdmissionState::Ready
        {
            continue;
        }
        if active_indices.clone().all(|active_index| {
            !assignments_overlap(
                &plan.assignments[candidate],
                &plan.assignments[active_index],
            )
        }) {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

fn schedule_preclaim_decision(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &SchedulerProgress,
    fallback_evidence: Option<&PreclaimRunEvidence>,
    index: usize,
) -> Result<PreclaimDecision> {
    if let Some(wave) = context.worktree_creation.contract_wave() {
        let assignment = &context.plan.assignments[index];
        wave.commands(&assignment.id)?;
        ensure!(
            !context.existing_ids.contains(&assignment.id),
            "contract wave assignment '{}' requires a fresh managed worktree",
            assignment.id
        );
        contract_first::enforce_read_only(
            &assignment.assigned_paths,
            wave.frozen_paths(&assignment.id),
        )?;
    }
    if let Some(decision) = progress.prepared_preclaim_decision(index)? {
        if decision.assignment_id != context.plan.assignments[index].id {
            bail!("prepared pre-claim decision assignment binding changed");
        }
        if decision.allows_path_claim() {
            if let Some(evidence) = progress.prepared_preclaim_evidence.as_ref() {
                evidence.revalidate_authored(
                    context.repo,
                    &context.plan.assignments[index],
                    &context.requested_plan.assignments,
                    context.assignment_metadata,
                )?;
            } else if context
                .assignment_metadata
                .authored_independent_checks
                .contains_key(&context.plan.assignments[index].id)
            {
                bail!("authored check receipts were not retained for scheduler admission");
            }
        }
        return Ok(decision);
    }
    let evidence = fallback_evidence.context(
        "scheduler has neither a prepared pre-claim decision nor fallback pre-claim evidence",
    )?;
    preclaim_assignment(
        context.artifacts,
        &context.plan.assignments[index],
        &context.requested_plan.assignments,
        evidence,
    )
}

fn scheduler_preclaim_evidence(
    context: &AssignmentSchedulerContext<'_, '_>,
) -> PreclaimRunEvidence {
    PreclaimRunEvidence::acquire(
        context.repo,
        context.options.runtime,
        preclaim_assessment_runtime(
            context.options.runtime,
            context.execution_runtime,
            context.worktree_creation,
        ),
    )
    .with_assignment_metadata(context.assignment_metadata)
}

pub(super) fn recheck_narrowed_assignment_preclaim(
    artifacts: &Mutex<SharedSupervisorArtifacts<'_>>,
    assignment: &OrchestratorAssignment,
    requested_assignments: &[OrchestratorAssignment],
    repo_and_metadata: (&Path, &AssignmentMetadata),
    runtime: SupervisorRuntime,
    execution_runtime: SupervisorExecutionRuntime,
    worktree_creation: SupervisorWorktreeCreation<'_>,
) -> Result<Option<AssignmentExecutionOutcome>> {
    let (repo, assignment_metadata) = repo_and_metadata;
    let evidence = PreclaimRunEvidence::acquire(
        repo,
        runtime,
        preclaim_assessment_runtime(runtime, execution_runtime, worktree_creation),
    )
    .with_assignment_metadata(assignment_metadata);
    let decision = preclaim_assignment(artifacts, assignment, requested_assignments, &evidence)?;
    if decision.allows_path_claim() {
        Ok(None)
    } else {
        Ok(Some(parked_preclaim_outcome(assignment, &decision)))
    }
}

fn suppress_failed_schedule_descendants(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &mut SchedulerProgress,
    pending: &mut BTreeSet<usize>,
) -> Result<()> {
    suppress_failed_descendants_and_retire_dispatch_owners(
        pending,
        &mut progress.indexed_outcomes,
        context.plan,
        context.assignment_schedule,
        &progress.plan_revisions,
        context.budget_ledger,
        |assignment, parent_assignment_id| {
            record_shared_orchestration_event(
                context.artifacts,
                &assignment.id,
                Some(parent_assignment_id),
                OrchestrationRole::Orchestrator,
                OrchestrationEventKind::Reject,
                json!({
                    "status": "suppressed",
                    "reason": "parent_assignment_failed",
                    "parent_assignment_id": parent_assignment_id,
                }),
            )
        },
    )
}

fn suppress_failed_descendants_and_retire_dispatch_owners(
    pending: &mut BTreeSet<usize>,
    outcomes: &mut [Option<AssignmentExecutionOutcome>],
    plan: &SupervisorPlan,
    schedule: &[AssignmentScheduleEntry],
    plan_revisions: &[super::dynamic_replan::PlanRevision],
    ledger: &RunBudgetLedger,
    record_suppression: impl FnMut(&OrchestratorAssignment, &str) -> Result<()>,
) -> Result<()> {
    let pending_before_suppress = pending.clone();
    let mut result = suppress_failed_descendants_with_revisions(
        pending,
        outcomes,
        plan,
        schedule,
        plan_revisions,
        record_suppression,
    );
    for &suppressed_index in pending_before_suppress.difference(pending) {
        let retirement =
            ledger.retire_planned_dispatch_owner(&plan.assignments[suppressed_index].id);
        result = result.and(retirement.map_err(Into::into));
    }
    result
}

fn finish_serial_assignment(
    indexed_outcome: &mut Option<AssignmentExecutionOutcome>,
    outcome: AssignmentExecutionOutcome,
    record_checkpoint: impl FnOnce(&AssignmentExecutionOutcome) -> Result<()>,
    release_assignment: impl FnOnce(&mut AssignmentExecutionOutcome),
) -> Result<&AssignmentExecutionOutcome> {
    // Terminal cleanup still owns the outcome if completion checkpointing fails.
    let stored = indexed_outcome.insert(outcome);
    record_checkpoint(stored)?;
    release_assignment(stored);
    Ok(stored)
}

#[cfg(test)]
fn run_serial_assignment_schedule(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &mut SchedulerProgress,
    cancellation: &ProcessCancellation,
    serial_semantic_warn_intents: &Mutex<Vec<(usize, SemanticIntent)>>,
) -> Result<()> {
    run_serial_assignment_schedule_for_pending(
        context,
        progress,
        cancellation,
        serial_semantic_warn_intents,
        (0..context.plan.assignments.len()).collect(),
    )
}

fn run_serial_assignment_schedule_for_pending(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &mut SchedulerProgress,
    cancellation: &ProcessCancellation,
    serial_semantic_warn_intents: &Mutex<Vec<(usize, SemanticIntent)>>,
    initial_pending: BTreeSet<usize>,
) -> Result<()> {
    let mut active_session = SchedulerActiveSessionGate::configured(context.artifacts);
    let result = run_serial_assignment_schedule_with_gate(
        context,
        progress,
        cancellation,
        serial_semantic_warn_intents,
        initial_pending,
        active_session.as_mut(),
    );
    finish_active_session_schedule(active_session.as_ref(), result)
}

fn run_serial_assignment_schedule_with_gate(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &mut SchedulerProgress,
    cancellation: &ProcessCancellation,
    serial_semantic_warn_intents: &Mutex<Vec<(usize, SemanticIntent)>>,
    mut pending: BTreeSet<usize>,
    mut active_session: Option<&mut SchedulerActiveSessionGate<'_, '_>>,
) -> Result<()> {
    let fallback_preclaim_evidence = progress
        .prepared_preclaim_decisions
        .is_none()
        .then(|| scheduler_preclaim_evidence(context));
    while !pending.is_empty() {
        suppress_failed_schedule_descendants(context, progress, &mut pending)?;
        progress.commit_completed_selection_prefix(context.options.runtime, context.run_dir)?;
        if pending.is_empty() {
            break;
        }
        if !progress.health_breaker.permits_admission() {
            progress.breaker_prevented_admission = true;
            break;
        }
        let budget_report = context
            .budget_ledger
            .report()
            .context("failed to inspect run budget before serial admission")?;
        if !budget_report.new_dispatch_allowed {
            progress.budget_prevented_dispatch = true;
            progress
                .budget_denied_assignment_indices
                .extend(pending.iter().copied());
            for index in &pending {
                progress
                    .budget_degradation
                    .record_halt(&context.plan.assignments[*index].id, &budget_report);
            }
            break;
        }
        let next = select_ready_nonoverlapping_assignment_with_revisions(
            &pending,
            context.assignment_schedule,
            &progress.indexed_outcomes,
            context.plan,
            std::iter::empty(),
            &progress.plan_revisions,
        )?;
        let Some(index) = next else {
            bail!("supervisor scheduler could not select a hierarchy-ready pending assignment");
        };
        if let Some(gate) = active_session.as_deref_mut() {
            if !gate.permits_dispatch(cancellation)? {
                gate.wait_for_next_check(cancellation)?;
                continue;
            }
        }
        let assignment = &context.plan.assignments[index];
        let preclaim = schedule_preclaim_decision(
            context,
            progress,
            fallback_preclaim_evidence.as_ref(),
            index,
        )?;
        if !preclaim.allows_path_claim() {
            pending.remove(&index);
            progress.indexed_outcomes[index] = Some(parked_preclaim_outcome(assignment, &preclaim));
            progress.commit_completed_selection_prefix(context.options.runtime, context.run_dir)?;
            continue;
        }
        let Some(budget_policy) = context.prepare_dispatch_selection(
            &mut progress.budget_degradation,
            assignment,
            &budget_report,
        )?
        else {
            progress.budget_prevented_dispatch = true;
            progress
                .budget_denied_assignment_indices
                .extend(pending.iter().copied());
            break;
        };
        let worker_gate = active_session.as_ref().map(|gate| gate.coordinator());
        let external_runner = bind_assignment_runner(context.external_runner, worker_gate);
        let active_field_guide = progress
            .active_field_guide_for_paths(context.field_guide, &assignment.assigned_paths)?;
        let execution = AssignmentExecutionContext {
            index,
            concurrent_mode: false,
            plan: context.plan,
            requested_plan: context.requested_plan,
            budget_config: context.budget_config,
            consultant: context.consultant,
            assignment_metadata: context.assignment_metadata,
            assignment,
            evidence_only_reaudit: context.evidence_only_reaudit,
            options: context.options,
            repo: context.repo,
            run_dir: context.run_dir,
            dirs: context.dirs,
            execution_runtime: context.execution_runtime,
            execution_target: context.execution_target,
            worktree_creation: context.worktree_creation,
            manager: context.manager,
            reused: context.existing_ids.contains(&assignment.id),
            sync_store: context.sync_store,
            semantic_store: context.semantic_store,
            prepared_semantic_token: context.prepared_semantic_assignments[index].token,
            prepared_semantic_findings: &context.prepared_semantic_assignments[index].findings,
            prepared_semantic_signals: &context.prepared_semantic_assignments[index].health_signals,
            prepared_semantic_failed: context.prepared_semantic_assignments[index]
                .assignment_failed,
            assignment_schedule: context.assignment_schedule,
            field_guide: &active_field_guide,
            serial_semantic_warn_intents: Some(serial_semantic_warn_intents),
            semantic_block_order: None,
            semantic_block_gate: None,
            artifacts: context.artifacts,
            budget_ledger: context.budget_ledger,
            budget_policy,
            admission_commit: None,
            runtime_model_catalog: context.runtime_model_catalog,
            cancellation: cancellation.child_scope(),
            external_runner: &external_runner,
        };
        let (outcome, monitor_result) = execute_with_serial_active_session_monitor(
            active_session.as_deref_mut(),
            cancellation,
            pending.len() > 1,
            || {
                pending.remove(&index);
                record_assignment_started_checkpoint(
                    context.artifacts,
                    assignment,
                    index,
                    context.budget_ledger,
                )?;
                let _concurrency_guard = progress.concurrency.assignment_started();
                Ok(execute_supervisor_assignment(execution))
            },
        )?;
        let stored = finish_serial_assignment(
            &mut progress.indexed_outcomes[index],
            outcome,
            |stored| record_completed_assignment_checkpoint(context, index, stored),
            |stored| {
                if context.release_per_assignment {
                    release_concurrent_assignment(
                        stored,
                        context.sync_store,
                        context.semantic_store,
                    );
                }
            },
        )?;
        if progress.circuit_breaker_trip.is_none() {
            if let Some(trip) = observe_assignment_health(&mut progress.health_breaker, stored) {
                record_breaker_trip(context.artifacts, &context.options.run_id, &trip)?;
                progress.circuit_breaker_trip = Some(trip);
            }
        }
        if let Some(trip) = observe_peer_advisory_chatter_health(
            context.run_dir,
            &context.options.run_id,
            context.artifacts,
            &mut progress.health_breaker,
        )? {
            if progress.circuit_breaker_trip.is_none() {
                record_breaker_trip(context.artifacts, &context.options.run_id, &trip)?;
                progress.circuit_breaker_trip = Some(trip);
            }
        }
        let abort = stored.requires_scheduler_abort();
        let budget_stopped = stored.budget_dispatch_stopped;
        let completed_succeeded = assignment_outcome_succeeded(stored);
        let completed_report = stored.report.clone();
        propagate_completed_assignment_field_guide(
            context,
            progress,
            completed_succeeded,
            completed_report.as_ref(),
        );
        progress.commit_completed_selection_prefix(context.options.runtime, context.run_dir)?;
        monitor_result?;
        if abort || budget_stopped {
            progress.budget_prevented_dispatch |= budget_stopped;
            if !pending.is_empty()
                && !context
                    .budget_ledger
                    .report()
                    .context("failed to inspect run budget after aborted serial dispatch")?
                    .new_dispatch_allowed
            {
                progress.budget_prevented_dispatch = true;
                progress
                    .budget_denied_assignment_indices
                    .extend(pending.iter().copied());
            }
            if budget_stopped {
                progress
                    .budget_denied_assignment_indices
                    .extend(pending.iter().copied());
            }
            break;
        }
        if !pending.is_empty()
            && !context
                .budget_ledger
                .report()
                .context("failed to inspect run budget after serial dispatch")?
                .new_dispatch_allowed
        {
            progress.budget_prevented_dispatch = true;
            progress
                .budget_denied_assignment_indices
                .extend(pending.iter().copied());
            break;
        }
    }
    Ok(())
}

// Preparation rendezvous in budget tests must also wake when a participant
// returns early or unwinds, before the scoped scheduler joins its workers.
#[cfg(test)]
struct BudgetAdmissionTestCompletion<'a> {
    run_id: &'a str,
    owner: &'a str,
    stage: &'static str,
}

#[cfg(test)]
impl Drop for BudgetAdmissionTestCompletion<'_> {
    fn drop(&mut self) {
        observe_budget_admission_for_test(self.run_id, self.stage, self.owner);
    }
}

fn retire_pending_dispatch_owners(
    ledger: &RunBudgetLedger,
    plan: &SupervisorPlan,
    pending: impl IntoIterator<Item = usize>,
) -> Result<()> {
    let mut result = Ok(());
    for index in pending {
        let retirement = ledger.retire_planned_dispatch_owner(&plan.assignments[index].id);
        result = result.and(retirement.map_err(Into::into));
    }
    result
}

struct ConcurrentOwnerCleanupGuard<'a> {
    armed: bool,
    ledger: &'a RunBudgetLedger,
    plan: &'a SupervisorPlan,
    cancellation: &'a ProcessCancellation,
}

impl<'a> ConcurrentOwnerCleanupGuard<'a> {
    fn new(
        ledger: &'a RunBudgetLedger,
        plan: &'a SupervisorPlan,
        cancellation: &'a ProcessCancellation,
    ) -> Self {
        Self {
            armed: true,
            ledger,
            plan,
            cancellation,
        }
    }
}

impl Drop for ConcurrentOwnerCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.cancellation.cancel();
            for assignment in &self.plan.assignments {
                let _ = self.ledger.retire_planned_dispatch_owner(&assignment.id);
            }
        }
    }
}

fn join_and_retire_dispatch_owner(
    ledger: &RunBudgetLedger,
    assignment_id: &str,
    handle: thread::ScopedJoinHandle<'_, AssignmentExecutionOutcome>,
) -> (AssignmentExecutionOutcome, Result<()>) {
    let outcome = match handle.join() {
        Ok(outcome) => outcome,
        Err(_) => AssignmentExecutionOutcome::fatal(format!(
            "supervisor assignment '{assignment_id}' thread panicked"
        )),
    };
    let retirement = ledger.retire_planned_dispatch_owner(assignment_id);
    (outcome, retirement.map_err(Into::into))
}

fn drain_concurrent_assignments(
    ledger: &RunBudgetLedger,
    plan: &SupervisorPlan,
    active: BTreeMap<usize, thread::ScopedJoinHandle<'_, AssignmentExecutionOutcome>>,
    mut result: Result<()>,
    mut finish: impl FnMut(usize, AssignmentExecutionOutcome) -> Result<()>,
) -> Result<()> {
    for (index, handle) in active {
        let (outcome, retirement) =
            join_and_retire_dispatch_owner(ledger, &plan.assignments[index].id, handle);
        result = result.and(retirement).and(finish(index, outcome));
    }
    result
}

fn finish_concurrent_assignment<'outcome>(
    indexed_outcome: &'outcome mut Option<AssignmentExecutionOutcome>,
    outcome: AssignmentExecutionOutcome,
    terminal_checkpoint_failed: &mut bool,
    record_checkpoint: impl FnOnce(&AssignmentExecutionOutcome) -> Result<()>,
    release_assignment: impl FnOnce(&mut AssignmentExecutionOutcome),
) -> Result<&'outcome AssignmentExecutionOutcome> {
    // Keep containment evidence even when terminal checkpointing or release is unavailable.
    let outcome = indexed_outcome.insert(outcome);
    if !*terminal_checkpoint_failed {
        if let Err(error) = record_checkpoint(outcome) {
            *terminal_checkpoint_failed = true;
            return Err(error);
        }
        release_assignment(outcome);
    }
    Ok(outcome)
}

#[cfg(test)]
fn assert_terminal_cleanup_releases_only_ordinary_tokens(
    schedule: impl FnOnce(
        [ClaimToken; 2],
        [crate::semantic_coord::SemanticIntentToken; 2],
    ) -> Result<Vec<Option<AssignmentExecutionOutcome>>>,
) -> Result<()> {
    #[cfg(unix)]
    let (sync_store, semantic_store, claims, intents, _temp) = {
        let temp = tempfile::tempdir()?;
        git2::Repository::init(temp.path())?;
        let sync_store = SyncStore::open(temp.path())?;
        let semantic_store = SemanticIntentStore::open(temp.path())?;
        let claim_resources = |id, path: &str| -> Result<_> {
            let claim = sync_store.claim_paths(id, [path])?;
            let mut request = SemanticIntentRequest::new(id);
            request.paths = vec![path.into()];
            let report = semantic_store.claim(request)?;
            assert!(report.persisted);
            Ok((claim, report.intent))
        };
        let (ordinary_claim, ordinary_intent) = claim_resources("ordinary", "ordinary.rs")?;
        let (quarantined_claim, quarantined_intent) =
            claim_resources("quarantined", "quarantined.rs")?;
        (
            sync_store,
            semantic_store,
            [ordinary_claim, quarantined_claim],
            [ordinary_intent, quarantined_intent],
            temp,
        )
    };
    #[cfg(unix)]
    let (claim_tokens, semantic_tokens) = (
        claims.each_ref().map(|claim| claim.token),
        intents.each_ref().map(|intent| intent.token),
    );
    // The authenticated stores require Unix safe-state directories. The
    // scheduler's checkpoint and collection logic can still run on Windows.
    #[cfg(not(unix))]
    let (claim_tokens, semantic_tokens) = (
        [1, 2].map(ClaimToken::from_u64),
        [1, 2].map(crate::semantic_coord::SemanticIntentToken::from_u64),
    );

    let indexed_outcomes = schedule(claim_tokens, semantic_tokens)?;
    let mut collected = CollectedAssignmentOutcomes::default();
    assert!(collect_indexed_assignment_outcomes(indexed_outcomes, true, &mut collected).is_empty());
    assert_eq!(collected.acquired_claim_tokens, [claim_tokens[0]]);
    assert_eq!(collected.acquired_semantic_tokens, [semantic_tokens[0]]);
    assert_eq!(
        collected.quarantined_authority.claim_tokens,
        [claim_tokens[1]]
    );
    assert_eq!(
        collected.quarantined_authority.semantic_tokens,
        [semantic_tokens[1]]
    );
    let resources = CollectedSchedulerResources::take_from(&mut collected);
    assert_eq!(resources.acquired_claim_tokens, [claim_tokens[0]]);
    assert_eq!(resources.acquired_semantic_tokens, [semantic_tokens[0]]);

    #[cfg(unix)]
    {
        let mut cleanup = SchedulerResourceCleanup {
            sync_store: Some(&sync_store),
            semantic_store: Some(&semantic_store),
            resources,
            release_skipped_per_assignment_on_error: true,
        };
        let planned = planned_collected_scheduler_resources(
            cleanup.sync_store,
            cleanup.semantic_store,
            &cleanup.resources,
        )?;
        assert_eq!(planned.released_claims, claims[..1]);
        assert_eq!(planned.released_semantic_intents, intents[..1]);
        assert_eq!(cleanup.release(), planned);
        assert!(cleanup.resources.acquired_claim_tokens.is_empty());
        assert!(cleanup.resources.acquired_semantic_tokens.is_empty());
        assert_eq!(sync_store.snapshot()?, claims[1..]);
        assert_eq!(semantic_store.snapshot()?, intents[1..]);
    }
    Ok(())
}

#[test]
fn serial_scheduler_error_after_completion_defers_resource_release() -> Result<()> {
    let plan = selection_policy_tests::depth_three_plan()?;
    let assignment_schedule = selection_policy_tests::depth_three_schedule(&plan);
    let max_concurrent_children = 1;
    assert!(release_assignment_resources_after_completion(
        &plan,
        &assignment_schedule,
        max_concurrent_children,
    ));
    assert_terminal_cleanup_releases_only_ordinary_tokens(|claim_tokens, semantic_tokens| {
        let mut progress = SchedulerProgress::new(plan.assignments.len(), max_concurrent_children);
        let outcome = AssignmentExecutionOutcome {
            claim_tokens: vec![claim_tokens[0]],
            semantic_tokens: vec![semantic_tokens[0]],
            quarantined_authority: QuarantinedAssignmentAuthority {
                claim_tokens: vec![claim_tokens[1]],
                semantic_tokens: vec![semantic_tokens[1]],
            },
            ..Default::default()
        };
        let error = finish_serial_assignment(
            &mut progress.indexed_outcomes[0],
            outcome,
            |_| bail!("injected serial completion checkpoint failure"),
            |_| panic!("release must wait for terminal cleanup"),
        )
        .err()
        .context("serial completion checkpoint failure must propagate")?;
        assert_eq!(
            error.to_string(),
            "injected serial completion checkpoint failure"
        );
        let stored = progress.indexed_outcomes[0]
            .as_ref()
            .context("completed serial assignment must remain indexed")?;
        assert_eq!(stored.claim_tokens, [claim_tokens[0]]);
        assert_eq!(stored.semantic_tokens, [semantic_tokens[0]]);
        assert_eq!(stored.quarantined_authority.claim_tokens, [claim_tokens[1]]);
        assert_eq!(
            stored.quarantined_authority.semantic_tokens,
            [semantic_tokens[1]]
        );
        Ok(progress.indexed_outcomes)
    })
}

#[test]
fn concurrent_assignment_terminal_checkpoint_failure_defers_resource_release() -> Result<()> {
    assert_terminal_cleanup_releases_only_ordinary_tokens(|claim_tokens, semantic_tokens| {
        let mut indexed_outcomes = vec![None, None];
        let mut terminal_checkpoint_failed = false;
        let outcome = |index: usize| AssignmentExecutionOutcome {
            claim_tokens: vec![claim_tokens[index]],
            semantic_tokens: vec![semantic_tokens[index]],
            external_containment_failed: index == 1,
            ..Default::default()
        };
        let error = finish_concurrent_assignment(
            &mut indexed_outcomes[0],
            outcome(0),
            &mut terminal_checkpoint_failed,
            |_| bail!("injected completion checkpoint failure"),
            |_| panic!("release must wait for terminal cleanup"),
        )
        .err()
        .context("completion checkpoint failure must propagate")?;
        assert_eq!(error.to_string(), "injected completion checkpoint failure");
        assert!(terminal_checkpoint_failed);
        finish_concurrent_assignment(
            &mut indexed_outcomes[1],
            outcome(1),
            &mut terminal_checkpoint_failed,
            |_| panic!("checkpointing must stop after the first failure"),
            |_| panic!("release must wait for terminal cleanup"),
        )?;
        Ok(indexed_outcomes)
    })
}

fn poll_concurrent_admission_commit(
    context: &AssignmentSchedulerContext<'_, '_>,
    pending_admission: &mut Option<(usize, mpsc::Receiver<()>)>,
    wait_for: Option<usize>,
) -> Result<()> {
    let Some((index, receiver)) = pending_admission.as_ref() else {
        return Ok(());
    };
    let assignment = &context.plan.assignments[*index];
    let result = if wait_for == Some(*index) {
        receiver
            .recv()
            .map_err(|_| mpsc::TryRecvError::Disconnected)
    } else {
        receiver.try_recv()
    };
    match result {
        Ok(()) => {}
        Err(mpsc::TryRecvError::Empty) => return Ok(()),
        Err(mpsc::TryRecvError::Disconnected) => {
            return Err(mpsc::RecvError).with_context(|| {
                format!(
                    "supervisor assignment '{}' ended before committing or declining budget admission",
                    assignment.id
                )
            });
        }
    }
    #[cfg(test)]
    observe_budget_admission_for_test(
        context.options.run_id.as_str(),
        "admission_committed",
        &assignment.id,
    );
    *pending_admission = None;
    Ok(())
}

#[cfg(test)]
fn run_concurrent_assignment_schedule(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &mut SchedulerProgress,
    cancellation: &ProcessCancellation,
    semantic_block_gate: &SemanticBlockGate,
) -> Result<()> {
    run_concurrent_assignment_schedule_for_pending(
        context,
        progress,
        cancellation,
        semantic_block_gate,
        (0..context.plan.assignments.len()).collect(),
    )
}

fn run_concurrent_assignment_schedule_for_pending(
    context: &AssignmentSchedulerContext<'_, '_>,
    progress: &mut SchedulerProgress,
    cancellation: &ProcessCancellation,
    semantic_block_gate: &SemanticBlockGate,
    initial_pending: BTreeSet<usize>,
) -> Result<()> {
    let mut active_session = SchedulerActiveSessionGate::configured(context.artifacts);
    // This guard stays armed through the scope's implicit joins on unwind.
    let mut post_join_cleanup =
        ConcurrentOwnerCleanupGuard::new(context.budget_ledger, context.plan, cancellation);
    let result = thread::scope(|scope| -> Result<()> {
        #[cfg(test)]
        let _test_completion = BudgetAdmissionTestCompletion {
            run_id: context.options.run_id.as_str(),
            owner: "scheduler",
            stage: "scheduler_finished",
        };
        // Unwinding this closure cancels and retires owners before the scope joins workers.
        let mut owner_cleanup =
            ConcurrentOwnerCleanupGuard::new(context.budget_ledger, context.plan, cancellation);
        let fallback_preclaim_evidence = progress
            .prepared_preclaim_decisions
            .is_none()
            .then(|| scheduler_preclaim_evidence(context));
        let (completion_sender, completion_receiver) = mpsc::channel::<usize>();
        let mut pending = initial_pending;
        let mut active = BTreeMap::new();
        let mut selected_unspawned = None;
        let mut pending_admission = None;
        let mut stop_scheduling = false;
        let mut terminal_checkpoint_failed = false;
        let mut next_semantic_block_order = 0usize;
        let release_assignment = |outcome: &mut AssignmentExecutionOutcome| {
            release_concurrent_assignment(outcome, context.sync_store, context.semantic_store);
        };

        let schedule_result = (|| 'schedule: loop {
            if pending.is_empty() && active.is_empty() {
                break Ok(());
            }
            if let Some(gate) = active_session.as_mut() {
                if !stop_scheduling {
                    SchedulerActiveSessionGate::ensure_not_cancelled(cancellation)?;
                }
                if !active.is_empty()
                    && !cancellation.is_cancelled()
                    && gate.time_until_check().is_zero()
                {
                    gate.observe(!stop_scheduling && !pending.is_empty(), &|| {
                        cancellation.is_cancelled()
                    })?;
                }
            }
            poll_concurrent_admission_commit(context, &mut pending_admission, None)?;
            let mut dispatch_held = false;
            if !stop_scheduling && pending_admission.is_none() {
                suppress_failed_schedule_descendants(context, progress, &mut pending)?;
                progress
                    .commit_completed_selection_prefix(context.options.runtime, context.run_dir)?;
                refresh_coordinator_dispatch_budget(
                    context,
                    progress,
                    &pending,
                    active.keys().copied(),
                )?;
                while active.len() < progress.budget_degradation.effective_fan_out {
                    if !progress.health_breaker.permits_admission() {
                        progress.breaker_prevented_admission |= !pending.is_empty();
                        stop_scheduling = true;
                        break;
                    }
                    let (budget_report, waiting_for_live_grant) = context
                        .budget_ledger
                        .concurrent_admission_report()
                        .context("failed to inspect run budget before concurrent admission")?;
                    if !budget_report.new_dispatch_allowed {
                        #[cfg(test)]
                        LIVE_GRANT_ADMISSION_OBSERVER.with(|observer| {
                            if let Some(sender) = observer.borrow_mut().take() {
                                let _ = sender.send(budget_report.reserved.tokens);
                            }
                        });
                        if waiting_for_live_grant && !active.is_empty() {
                            // The admission handshake already bound the active child's grant.
                            // Wait for its settlement to release unused capacity; do not deny
                            // pending work or cancel the ordinary running turn.
                            break;
                        }
                        progress.budget_prevented_dispatch |= !pending.is_empty();
                        progress
                            .budget_denied_assignment_indices
                            .extend(pending.iter().copied());
                        for index in &pending {
                            progress
                                .budget_degradation
                                .record_halt(&context.plan.assignments[*index].id, &budget_report);
                        }
                        stop_scheduling = true;
                        break;
                    }
                    let next = select_ready_nonoverlapping_assignment_with_revisions(
                        &pending,
                        context.assignment_schedule,
                        &progress.indexed_outcomes,
                        context.plan,
                        active.keys().copied(),
                        &progress.plan_revisions,
                    )?;
                    let Some(index) = next else {
                        break;
                    };
                    let assignment = &context.plan.assignments[index];
                    if active.len() >= progress.budget_degradation.effective_fan_out {
                        break;
                    }
                    if let Some(gate) = active_session.as_mut() {
                        if !gate.permits_dispatch(cancellation)? {
                            #[cfg(test)]
                            observe_budget_admission_for_test(
                                context.options.run_id.as_str(),
                                "active_session_dispatch_held",
                                &assignment.id,
                            );
                            dispatch_held = true;
                            break;
                        }
                    }
                    let preclaim = schedule_preclaim_decision(
                        context,
                        progress,
                        fallback_preclaim_evidence.as_ref(),
                        index,
                    )?;
                    if !preclaim.allows_path_claim() {
                        pending.remove(&index);
                        selected_unspawned = Some(index);
                        context
                            .budget_ledger
                            .retire_planned_dispatch_owner(&assignment.id)?;
                        selected_unspawned = None;
                        progress.indexed_outcomes[index] =
                            Some(parked_preclaim_outcome(assignment, &preclaim));
                        progress.commit_completed_selection_prefix(
                            context.options.runtime,
                            context.run_dir,
                        )?;
                        continue;
                    }
                    let Some(budget_policy) = context.prepare_dispatch_selection(
                        &mut progress.budget_degradation,
                        assignment,
                        &budget_report,
                    )?
                    else {
                        progress.budget_prevented_dispatch |= !pending.is_empty();
                        progress
                            .budget_denied_assignment_indices
                            .extend(pending.iter().copied());
                        stop_scheduling = true;
                        break;
                    };
                    pending.remove(&index);
                    selected_unspawned = Some(index);
                    refresh_coordinator_dispatch_budget(
                        context,
                        progress,
                        &pending,
                        active.keys().copied().chain([index]),
                    )?;
                    record_assignment_started_checkpoint(
                        context.artifacts,
                        assignment,
                        index,
                        context.budget_ledger,
                    )?;
                    let semantic_block_order = (context.plan.semantic_coordination
                        == SemanticCoordinationMode::Block)
                        .then(|| {
                            let order = next_semantic_block_order;
                            next_semantic_block_order = next_semantic_block_order.saturating_add(1);
                            order
                        });
                    let completion_sender = completion_sender.clone();
                    let assignment_cancellation = cancellation.child_scope();
                    let concurrency = progress.concurrency.clone();
                    let (admission_commit, admission_receiver) = AdmissionCommitSignal::new();
                    let prior_binding = super::prior_input::captured_binding();
                    let quota_binding = super::current_operator_quota_config_binding();
                    let owner_checks = super::owner_checks::captured_binding();
                    let routing_policy = crate::selection::routing_policy::current_routing_policy();
                    let selected_authorizations =
                        crate::selection::routing_policy::captured_selected_authorizations();
                    let runtime_binding = super::runtime_executables::captured_binding();
                    let worker_gate = active_session
                        .as_ref()
                        .map(SchedulerActiveSessionGate::coordinator);
                    let assignment_field_guide = progress.active_field_guide_for_paths(
                        context.field_guide,
                        &assignment.assigned_paths,
                    )?;
                    #[cfg(all(test, target_os = "linux"))]
                    let cam_observe_fixture = captured_cam_observe_test_harness();
                    let spawn_result = thread::Builder::new().spawn_scoped(scope, move || {
                        #[cfg(all(test, target_os = "linux"))]
                        let _cam_observe_guard =
                            install_captured_cam_observe_test_harness(cam_observe_fixture);
                        #[cfg(test)]
                        let _test_completion = BudgetAdmissionTestCompletion {
                            run_id: context.options.run_id.as_str(),
                            owner: &assignment.id,
                            stage: "assignment_finished",
                        };
                        let _prior_binding_guard =
                            super::prior_input::install_captured(prior_binding);
                        let _quota_binding_guard =
                            super::install_operator_quota_config_binding(quota_binding);
                        let _owner_checks_guard =
                            super::owner_checks::install_captured(owner_checks);
                        let _routing_policy_guard =
                            crate::selection::routing_policy::bind_routing_policy(routing_policy)
                                .expect("already validated frozen routing policy");
                        crate::selection::routing_policy::install_selected_authorizations(
                            selected_authorizations,
                        );
                        let _runtime_binding_guard =
                            super::runtime_executables::install_captured(runtime_binding);
                        let _worker_gate =
                            bind_worker_coordinator(worker_gate.clone(), &assignment_cancellation);
                        let external_runner =
                            bind_assignment_runner(context.external_runner, worker_gate);
                        let _completion = CompletionSignal {
                            index,
                            sender: completion_sender,
                        };
                        let _concurrency_guard = concurrency.assignment_started();
                        #[cfg(test)]
                        if take_abort_admission_commit_on_spawn(&context.options.run_id) {
                            panic!("injected admission-commit abort before notify");
                        }
                        #[cfg(test)]
                        observe_budget_admission_for_test(
                            context.options.run_id.as_str(),
                            "assignment_dispatching",
                            &assignment.id,
                        );
                        execute_supervisor_assignment(AssignmentExecutionContext {
                            index,
                            concurrent_mode: true,
                            plan: context.plan,
                            requested_plan: context.requested_plan,
                            budget_config: context.budget_config,
                            consultant: context.consultant,
                            assignment_metadata: context.assignment_metadata,
                            assignment,
                            evidence_only_reaudit: context.evidence_only_reaudit,
                            options: context.options,
                            repo: context.repo,
                            run_dir: context.run_dir,
                            dirs: context.dirs,
                            execution_runtime: context.execution_runtime,
                            execution_target: context.execution_target,
                            worktree_creation: context.worktree_creation,
                            manager: context.manager,
                            reused: context.existing_ids.contains(&assignment.id),
                            sync_store: context.sync_store,
                            semantic_store: context.semantic_store,
                            prepared_semantic_token: context.prepared_semantic_assignments[index]
                                .token,
                            prepared_semantic_findings: &context.prepared_semantic_assignments
                                [index]
                                .findings,
                            prepared_semantic_signals: &context.prepared_semantic_assignments
                                [index]
                                .health_signals,
                            prepared_semantic_failed: context.prepared_semantic_assignments[index]
                                .assignment_failed,
                            assignment_schedule: context.assignment_schedule,
                            field_guide: &assignment_field_guide,
                            serial_semantic_warn_intents: None,
                            semantic_block_order,
                            semantic_block_gate: semantic_block_order.map(|_| semantic_block_gate),
                            artifacts: context.artifacts,
                            budget_ledger: context.budget_ledger,
                            budget_policy,
                            admission_commit: Some(admission_commit),
                            runtime_model_catalog: context.runtime_model_catalog,
                            cancellation: assignment_cancellation,
                            external_runner: &external_runner,
                        })
                    });
                    match spawn_result {
                        Ok(handle) => {
                            active.insert(index, handle);
                            selected_unspawned = None;
                            pending_admission = Some((index, admission_receiver));
                            // Wait for the existing budget handshake before
                            // admitting another assignment. The gate may hold
                            // the preparing assignment, so leave the enabled
                            // event loop free to process other completions.
                            poll_concurrent_admission_commit(
                                context,
                                &mut pending_admission,
                                active_session.is_none().then_some(index),
                            )?;
                            if pending_admission.is_some() {
                                break;
                            }
                        }
                        Err(error) => {
                            #[cfg(test)]
                            observe_budget_admission_for_test(
                                context.options.run_id.as_str(),
                                "assignment_finished",
                                &assignment.id,
                            );
                            cancellation.cancel();
                            record_assignment_spawn_failure(
                                &mut progress.indexed_outcomes,
                                &mut stop_scheduling,
                                index,
                                &assignment.id,
                                &error,
                            )?;
                            context
                                .budget_ledger
                                .retire_planned_dispatch_owner(&assignment.id)?;
                            selected_unspawned = None;
                            let outcome = progress.indexed_outcomes[index]
                                .as_ref()
                                .context("spawn failure outcome disappeared")?;
                            if let Err(error) =
                                record_completed_assignment_checkpoint(context, index, outcome)
                            {
                                terminal_checkpoint_failed = true;
                                return Err(error);
                            }
                            progress.commit_completed_selection_prefix(
                                context.options.runtime,
                                context.run_dir,
                            )?;
                            break;
                        }
                    }
                }
                if stop_scheduling {
                    retire_pending_dispatch_owners(
                        context.budget_ledger,
                        context.plan,
                        pending.iter().copied(),
                    )?;
                }
            }

            if active.is_empty() {
                if pending.is_empty() || stop_scheduling {
                    break Ok(());
                }
                if let Some(gate) = active_session.as_ref().filter(|_| dispatch_held) {
                    gate.wait_for_next_check(cancellation)?;
                    continue;
                }
                break Err(anyhow::anyhow!(
                    "supervisor scheduler could not select a hierarchy-ready pending assignment"
                ));
            }

            #[cfg(test)]
            observe_budget_admission_for_test(
                context.options.run_id.as_str(),
                "scheduler_draining",
                "scheduler",
            );
            let completed_index = loop {
                let Some(gate) = active_session.as_ref() else {
                    break completion_receiver
                        .recv()
                        .context("supervisor assignment completion channel closed")?;
                };
                if cancellation.is_cancelled() {
                    if !stop_scheduling {
                        continue 'schedule;
                    }
                    break completion_receiver
                        .recv()
                        .context("supervisor assignment completion channel closed")?;
                }
                let poll_cap = if pending_admission.is_some() {
                    ACTIVE_SESSION_ADMISSION_POLL
                } else {
                    ACTIVE_SESSION_CANCELLATION_POLL
                };
                match completion_receiver.recv_timeout(gate.time_until_check().min(poll_cap)) {
                    Ok(index) => break index,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if gate.time_until_check().is_zero()
                            || cancellation.is_cancelled()
                            || (dispatch_held && gate.ready_after_acknowledgements()?)
                        {
                            continue 'schedule;
                        }
                        if pending_admission.is_some() {
                            poll_concurrent_admission_commit(
                                context,
                                &mut pending_admission,
                                None,
                            )?;
                            if pending_admission.is_none() {
                                continue 'schedule;
                            }
                        }
                    }
                    Err(error) => {
                        return Err(error)
                            .context("supervisor assignment completion channel closed")
                    }
                }
            };
            // A completing assignment has finished its preparation. Resolve
            // its handshake before using the outcome, including sender loss.
            if pending_admission.is_some() {
                poll_concurrent_admission_commit(
                    context,
                    &mut pending_admission,
                    Some(completed_index),
                )?;
            }
            let handle = active
                .remove(&completed_index)
                .context("supervisor completion referenced an inactive assignment")?;
            let (outcome, retirement) = join_and_retire_dispatch_owner(
                context.budget_ledger,
                &context.plan.assignments[completed_index].id,
                handle,
            );
            let outcome = retirement.and(finish_concurrent_assignment(
                &mut progress.indexed_outcomes[completed_index],
                outcome,
                &mut terminal_checkpoint_failed,
                |outcome| record_completed_assignment_checkpoint(context, completed_index, outcome),
                release_assignment,
            ))?;
            let completed_succeeded = assignment_outcome_succeeded(outcome);
            let completed_report = outcome.report.clone();
            let was_scheduling = !stop_scheduling;
            if cancel_aborted_concurrent_assignment(outcome, cancellation) {
                stop_scheduling = true;
            } else {
                if progress.circuit_breaker_trip.is_none() {
                    if let Some(trip) =
                        observe_assignment_health(&mut progress.health_breaker, outcome)
                    {
                        record_breaker_trip(context.artifacts, &context.options.run_id, &trip)?;
                        progress.circuit_breaker_trip = Some(trip);
                        // A breaker trip is a graceful scheduler stop: pending assignments are not
                        // admitted, while already-active children retain their cancellation tokens
                        // and are drained.
                        progress.breaker_prevented_admission |= !pending.is_empty();
                        stop_scheduling = true;
                    }
                }
                if let Some(trip) = observe_peer_advisory_chatter_health(
                    context.run_dir,
                    &context.options.run_id,
                    context.artifacts,
                    &mut progress.health_breaker,
                )? {
                    if progress.circuit_breaker_trip.is_none() {
                        record_breaker_trip(context.artifacts, &context.options.run_id, &trip)?;
                        progress.circuit_breaker_trip = Some(trip);
                        progress.breaker_prevented_admission |= !pending.is_empty();
                        stop_scheduling = true;
                    }
                }
                let (budget_report, waiting_for_live_grant) = context
                    .budget_ledger
                    .concurrent_admission_report()
                    .context("failed to inspect run budget after concurrent dispatch")?;
                // A partitioned Worker stop can leave other coordinators' budgets available.
                if !budget_report.new_dispatch_allowed
                    && (active.is_empty() || !waiting_for_live_grant)
                    && (outcome.budget_dispatch_stopped || !pending.is_empty())
                {
                    progress.budget_prevented_dispatch = true;
                    progress
                        .budget_denied_assignment_indices
                        .extend(pending.iter().copied());
                    stop_scheduling = true;
                }
            }
            propagate_completed_assignment_field_guide(
                context,
                progress,
                completed_succeeded,
                completed_report.as_ref(),
            );
            if was_scheduling && stop_scheduling {
                retire_pending_dispatch_owners(
                    context.budget_ledger,
                    context.plan,
                    pending.iter().copied(),
                )?;
            }
            progress.commit_completed_selection_prefix(context.options.runtime, context.run_dir)?;
        })();

        if schedule_result.is_err() {
            cancellation.cancel();
            let _ = retire_pending_dispatch_owners(
                context.budget_ledger,
                context.plan,
                pending.into_iter().chain(selected_unspawned),
            );
        }
        let result = drain_concurrent_assignments(
            context.budget_ledger,
            context.plan,
            active,
            schedule_result,
            |index, outcome| {
                finish_concurrent_assignment(
                    &mut progress.indexed_outcomes[index],
                    outcome,
                    &mut terminal_checkpoint_failed,
                    |outcome| record_completed_assignment_checkpoint(context, index, outcome),
                    release_assignment,
                )
                .map(|_| ())
            },
        );
        let prefix_result =
            progress.commit_completed_selection_prefix(context.options.runtime, context.run_dir);
        let result = result.and(prefix_result);
        if result.is_ok() {
            owner_cleanup.armed = false;
        }
        result
    });
    if result.is_ok() {
        post_join_cleanup.armed = false;
    }
    finish_active_session_schedule(active_session.as_ref(), result)
}

fn finish_active_session_schedule(
    gate: Option<&SchedulerActiveSessionGate<'_, '_>>,
    result: Result<()>,
) -> Result<()> {
    match gate {
        Some(gate) => {
            let receipts = gate.drain_events();
            result.and(receipts).and_then(|()| gate.verify_finished())
        }
        None => result,
    }
}

fn bind_assignment_runner<'a>(
    runner: &'a CancellableExternalRunner<'a>,
    gate: Option<Arc<ActiveSessionCoordinator>>,
) -> impl for<'review> Fn(
    &ExternalAgentCommand,
    &ProcessCancellation,
    Option<ExternalPreActionReviewRuntime<'review>>,
) -> ExternalAgentRun
       + Send
       + Sync
       + 'a {
    // Nested batches can invoke the runner on a different thread from the
    // assignment. Bind again at the runner boundary for those invocations.
    move |command, cancellation, review| {
        let _worker_gate = bind_worker_coordinator(gate.clone(), cancellation);
        runner(command, cancellation, review)
    }
}

pub(super) fn cancel_aborted_concurrent_assignment(
    outcome: &AssignmentExecutionOutcome,
    cancellation: &ProcessCancellation,
) -> bool {
    if !outcome.requires_scheduler_abort() {
        return false;
    }
    cancellation.cancel();
    #[cfg(test)]
    if !outcome.release_errors.is_empty() || !outcome.semantic_release_errors.is_empty() {
        CONCURRENT_RELEASE_ERROR_OBSERVER.with(|observer| {
            if let Some(sender) = observer.borrow_mut().take() {
                let _ = sender.send(());
            }
        });
    }
    true
}

fn record_completed_assignment_checkpoint(
    context: &AssignmentSchedulerContext<'_, '_>,
    index: usize,
    outcome: &AssignmentExecutionOutcome,
) -> Result<()> {
    let assignment = context
        .plan
        .assignments
        .get(index)
        .context("checkpoint completion index is outside the supervisor plan")?;
    let mut checkpoint_assignment = assignment.clone();
    if !outcome.claimed_paths.is_empty() {
        checkpoint_assignment.assigned_paths = outcome.claimed_paths.clone();
    }
    let worktrees = context.manager.list()?;
    let worktree = worktrees.iter().find(|record| record.name == assignment.id);
    let claim_tokens = outcome
        .claim_tokens
        .iter()
        .chain(outcome.quarantined_authority.claim_tokens.iter())
        .map(|token| token.get())
        .chain(
            outcome
                .released_claims
                .iter()
                .map(|claim| claim.token.get()),
        )
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    record_assignment_completed_checkpoint(
        context.artifacts,
        &checkpoint_assignment,
        index,
        context.budget_ledger,
        worktree,
        claim_tokens,
    )
}

struct SupervisorFinalReportConstruction<'context> {
    plan: &'context SupervisorPlan,
    runtime_model_catalog: Option<&'context RuntimeModelCatalog>,
    max_concurrent_children: usize,
    admission_policy_input: SupervisorAdmissionPolicyInput,
    achieved_concurrency: AchievedConcurrency,
    has_multiple_independent_assignment_scopes: bool,
    run_id: RunId,
    report_plan_file: PathBuf,
    report_run_dir: PathBuf,
    runtime: SupervisorRuntime,
    execution_runtime: SupervisorExecutionRuntime,
    success: bool,
    run_budget_report: Option<RunBudgetReport>,
    budget_degradations: Vec<BudgetDegradationRecord>,
    assignment_effort_bindings: Vec<AssignmentEffortBinding>,
    evidence_only_reaudit: Option<EvidenceOnlyReauditPlan>,
    primary_base_snapshot: Option<&'context crate::worktree::PrimaryBaseSnapshotRecord>,
    role_usage: BTreeMap<AgentRole, RoleUsageReport>,
    review_lens_usage: Vec<ReviewLensUsageReport>,
    review_lens_total_usage: Option<Usage>,
    review_lens_total_cost_usd: Option<f64>,
    total_usage: Option<Usage>,
    total_cost_usd: Option<f64>,
    usage_complete: bool,
    environment_failures: Vec<EnvironmentFailure>,
    sandbox_denials: Vec<SandboxDenialEvidence>,
    collected: CollectedAssignmentOutcomes,
    this_run_attempt_rows: Vec<ThisRunAttemptCostRow>,
    bloated_file_flags: Vec<BloatedFileFlag>,
    decomposition_candidates: Vec<DecompositionCompletion>,
    assignment_traceability: Vec<AssignmentTraceability>,
    coverage_gaps: Vec<SupervisorCoverageGap>,
    supervisor_breaker_trip: Option<SupervisorBreakerTrip>,
    autonomy_kpis: AutonomyKpiReport,
    released_claims: Vec<PathClaim>,
    release_errors: Vec<String>,
    released_semantic_intents: Vec<SemanticIntent>,
    semantic_release_errors: Vec<String>,
    external_containment_failed: bool,
    final_primary_integrity_failed: bool,
    budget_prevented_dispatch: bool,
    budget_accounting_failed: bool,
    breaker_tripped: bool,
    field_guide_mutation_failed: bool,
}

pub(super) fn nested_workers_lack_observed_usage(
    plan: &SupervisorPlan,
    budget: Option<&RunBudgetReport>,
    unbound: &[crate::supervise_budget::UnboundWorkerSettlement],
) -> bool {
    plan.assignments.iter().any(|parent| {
        parent.worker_assignments.iter().any(|worker| {
            !budget.is_some_and(|budget| {
                budget.dispatch_bindings.iter().any(|binding| {
                    binding.invocation.assignment_id == worker.id
                        && binding.invocation.parent_id.as_deref() == Some(parent.id.as_str())
                        && binding.state == crate::supervise_budget::BudgetDispatchState::Settled
                        && binding.invocation_verified
                        && binding.thread_id.is_some()
                        && binding.turn_id.is_some()
                        && binding.usage_complete == Some(true)
                        && budget.charges.iter().any(|charge| {
                            charge.reservation_id == binding.reservation_id
                                && charge.role == AgentRole::Worker
                                && charge.usage_complete
                                && Some(charge.tokens) == binding.charged_tokens
                        })
                }) || unbound.iter().any(|settlement| {
                    // A Worker launch without a live budget grant (for example
                    // Vibe) is identified by its parent-held settlement (#1058).
                    settlement.assignment_id == worker.id
                        && settlement.parent_id.as_deref() == Some(parent.id.as_str())
                        && !budget
                            .dispatch_bindings
                            .iter()
                            .any(|binding| binding.reservation_id == settlement.reservation_id)
                        && budget.charges.iter().any(|charge| {
                            charge.reservation_id == settlement.reservation_id
                                && charge.role == AgentRole::Worker
                                && charge.usage_complete
                        })
                })
            })
        })
    })
}

fn complete_role_usage_reports(
    mut reports: BTreeMap<AgentRole, RoleUsageReport>,
) -> BTreeMap<AgentRole, RoleUsageReport> {
    for role in [
        AgentRole::Supervisor,
        AgentRole::ChildOrchestrator,
        AgentRole::Worker,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ] {
        reports.entry(role).or_insert_with(|| RoleUsageReport {
            models: Vec::new(),
            usage: None,
            cost_usd: None,
            observation: RoleUsageObservation::NotProcessObservable,
            unavailable_reason: Some(format!(
                "no reliable process-observable usage sample was attributed to the {} role",
                role.as_str()
            )),
        });
    }
    reports
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn complete_role_usage_reports_for_test(
    reports: BTreeMap<AgentRole, RoleUsageReport>,
) -> BTreeMap<AgentRole, RoleUsageReport> {
    complete_role_usage_reports(reports)
}

fn resolved_role_execution_bindings(
    plan: &SupervisorPlan,
    runtime: SupervisorRuntime,
    runtime_model_catalog: Option<&RuntimeModelCatalog>,
    assignment_selection_ledger: &[AssignmentSelectionLedgerEntry],
    selection_decisions: &[SupervisorSelectionEvent],
) -> BTreeMap<AgentRole, ResolvedRoleExecutionBinding> {
    let assignment_specific_worker_binding = assignment_specific_worker_role_binding(
        plan,
        assignment_selection_ledger,
        selection_decisions,
    );
    [
        AgentRole::Supervisor,
        AgentRole::ChildOrchestrator,
        AgentRole::Worker,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ]
    .into_iter()
    .map(|role| {
        if role == AgentRole::Worker {
            if let Some(binding) = assignment_specific_worker_binding.as_ref() {
                return (role, binding.clone());
            }
        }
        let configured = configured_role_model_selection(plan, role);
        let mut effective = configured.clone();
        effective.reasoning_effort =
            enforce_role_reasoning_effort_floor(role, effective.reasoning_effort);
        let (
            resolved_model,
            resolved_reasoning_effort,
            observation,
            resolution_observation,
            configured_model_chain,
            resolved_candidate_index,
            unavailable_reason,
        ) =
            match runtime_model_catalog {
                None => (
                    None,
                    None,
                    RoleBindingObservation::CatalogUnavailable,
                    ModelResolutionObservation::NotResolved,
                    configured.configured_model_chain(),
                    None,
                    Some(
                        "runtime model catalog acquisition failed before role selection could be resolved"
                            .to_string(),
                    ),
                ),
                Some(catalog) if runtime == SupervisorRuntime::Fake => {
                    let resolution = catalog.resolve_role_model_selection(&effective, runtime);
                    let resolution_observation = resolution
                        .as_ref()
                        .map(|resolution| resolution.observation)
                        .unwrap_or(ModelResolutionObservation::NotResolved);
                    (
                        None,
                        None,
                        RoleBindingObservation::SyntheticFake,
                        resolution_observation,
                        effective.configured_model_chain(),
                        None,
                        Some(
                            "the deterministic fake runtime does not execute a provider model or reasoning effort"
                                .to_string(),
                        ),
                    )
                }
                Some(catalog) => {
                    let resolved = catalog.resolve_role_model_selection(&effective, runtime);
                    match resolved {
                        Ok(resolved) if resolved.selection.model.is_some() => (
                            resolved.selection.model,
                            resolved.selection.reasoning_effort,
                            RoleBindingObservation::RuntimeCatalogResolved,
                            resolved.observation,
                            resolved.configured_model_chain,
                            resolved.resolved_candidate_index,
                            None,
                        ),
                        Ok(resolved) => (
                            None,
                            resolved.selection.reasoning_effort,
                            RoleBindingObservation::RuntimeDefaultResolved,
                            resolved.observation,
                            resolved.configured_model_chain,
                            resolved.resolved_candidate_index,
                            Some(
                                "the runtime-default fallback was selected, so the concrete provider model slug is not process-observable"
                                    .to_string(),
                            ),
                        ),
                        Err(error) => (
                            None,
                            None,
                            RoleBindingObservation::ResolutionFailed,
                            ModelResolutionObservation::NotResolved,
                            configured.configured_model_chain(),
                            None,
                            Some(format!("role model resolution failed: {error:#}")),
                        ),
                    }
                }
            };
        (
            role,
            ResolvedRoleExecutionBinding {
                configured_model: configured.model,
                configured_reasoning_effort: configured.reasoning_effort,
                resolved_model,
                resolved_reasoning_effort,
                observation,
                resolution_observation,
                configured_model_chain,
                resolved_candidate_index,
                unavailable_reason,
            },
        )
    })
    .collect()
}

fn assignment_specific_worker_role_binding(
    plan: &SupervisorPlan,
    assignment_selection_ledger: &[AssignmentSelectionLedgerEntry],
    selection_decisions: &[SupervisorSelectionEvent],
) -> Option<ResolvedRoleExecutionBinding> {
    // This is a final-report projection only. Launch authorization and runtime binding have
    // already completed before the scheduler constructs this evidence aggregate.
    let binding_from_event =
        |event: &SupervisorSelectionEvent| -> Option<(String, String, String)> {
            if event.provenance.status != crate::selection::DecisionStatus::Selected {
                return None;
            }
            let choice = event.provenance.choice.as_ref()?;
            Some((
                choice.candidate.runtime.clone(),
                choice.candidate.model.clone(),
                super::selection_bridge::selector_effort_as_str(choice.candidate.effort)
                    .to_string(),
            ))
        };
    let mut observed = BTreeSet::new();
    for entry in assignment_selection_ledger
        .iter()
        .filter(|entry| entry.role == AgentRole::Worker)
    {
        if let Some((parent_id, worker_id)) =
            entry.assignment_id.split_once("::").filter(|(p, w)| {
                plan.assignments.iter().any(|assignment| {
                    assignment.id == *p
                        && assignment
                            .worker_assignments
                            .iter()
                            .any(|worker| worker.id == *w)
                })
            })
        {
            let latest_parent_cycle_start =
                super::selection_bridge::latest_parent_cycle_start_for_worker(
                    selection_decisions,
                    parent_id,
                );
            let matching_sibling_event = selection_decisions.iter().rev().any(|event| {
                if event.role != AgentRole::Worker
                    || event.attempt != entry.attempt
                    || event.provenance.status != crate::selection::DecisionStatus::Selected
                    || event.provenance.choice.is_none()
                {
                    return false;
                }
                match event.parent_assignment_id.as_deref() {
                    Some(event_parent) => {
                        event_parent == parent_id
                            && event.assignment_id.as_deref() == Some(worker_id)
                            && latest_parent_cycle_start
                                .is_none_or(|cycle_start| event.attempt >= cycle_start)
                    }
                    None => event
                        .assignment_id
                        .as_deref()
                        .is_none_or(|id| id == parent_id),
                }
            });
            if matching_sibling_event {
                if let (Some(runtime), Some(model), Some(effort)) = (
                    entry.selected_runtime.clone(),
                    entry.selected_model.clone(),
                    entry.selected_reasoning_effort.clone(),
                ) {
                    observed.insert((runtime, model, effort));
                }
            }
            continue;
        }
        let latest_parent_cycle_start =
            super::selection_bridge::latest_parent_cycle_start_for_worker(
                selection_decisions,
                &entry.assignment_id,
            );
        let matching_entry_exists = selection_decisions.iter().rev().any(|event| {
            event.role == AgentRole::Worker
                && super::selection_bridge::selection_event_matches_assignment_for_cycle(
                    event,
                    &entry.assignment_id,
                    latest_parent_cycle_start,
                )
                && event.attempt == entry.attempt
                && event.provenance.status == crate::selection::DecisionStatus::Selected
                && event.provenance.choice.is_some()
        });
        if !matching_entry_exists {
            continue;
        }
        let mut nested_worker_bindings = BTreeMap::<&str, (String, String, String)>::new();
        for event in selection_decisions.iter().rev() {
            if event.role == AgentRole::Worker
                && event.parent_assignment_id.as_deref() == Some(entry.assignment_id.as_str())
                && latest_parent_cycle_start.is_none_or(|cycle_start| event.attempt >= cycle_start)
            {
                if let (Some(worker_id), Some(binding)) =
                    (event.assignment_id.as_deref(), binding_from_event(event))
                {
                    nested_worker_bindings.entry(worker_id).or_insert(binding);
                }
            }
        }
        if nested_worker_bindings.is_empty() {
            if let (Some(runtime), Some(model), Some(effort)) = (
                entry.selected_runtime.clone(),
                entry.selected_model.clone(),
                entry.selected_reasoning_effort.clone(),
            ) {
                observed.insert((runtime, model, effort));
            }
            continue;
        }
        observed.extend(nested_worker_bindings.values().cloned());
        // If any authored sibling Worker in this delegating parent did not retry in the
        // current cycle, it executed at the parent's baseline root Worker binding; include
        // that baseline so mixed-effort siblings are never misreported as unanimous.
        let has_unretried_sibling = plan
            .assignments
            .iter()
            .find(|assignment| assignment.id == entry.assignment_id)
            .is_some_and(|assignment| {
                assignment.worker_assignments.iter().any(|worker| {
                    worker.role == AgentRole::Worker
                        && !nested_worker_bindings.contains_key(worker.id.as_str())
                })
            });
        if has_unretried_sibling {
            if let Some(baseline_binding) = selection_decisions
                .iter()
                .rev()
                .filter(|event| {
                    event.role == AgentRole::Worker
                        && event.parent_assignment_id.is_none()
                        && event
                            .assignment_id
                            .as_deref()
                            .is_none_or(|id| id == entry.assignment_id)
                })
                .find_map(binding_from_event)
            {
                observed.insert(baseline_binding);
            }
        }
    }
    let observed_count = observed.len();
    if observed_count == 0 {
        return None;
    }

    let configured = configured_role_model_selection(plan, AgentRole::Worker);
    let (resolved_model, resolved_reasoning_effort, unavailable_reason) = if observed_count == 1 {
        let (_, model, effort) = observed.into_iter().next()?;
        (Some(model), Some(effort), None)
    } else {
        (
            None,
            None,
            Some(format!(
                "retained Worker selections contain {observed_count} distinct runtime/model/reasoning-effort bindings, so no single aggregate Worker model or reasoning effort is truthful; inspect role_economics_profile.execution.assignment_selection_ledger for each assignment's selected_runtime, selected_model, and selected_reasoning_effort"
            )),
        )
    };
    let configured_model_chain = configured.configured_model_chain();
    Some(ResolvedRoleExecutionBinding {
        configured_model: configured.model,
        configured_reasoning_effort: configured.reasoning_effort,
        resolved_model,
        resolved_reasoning_effort,
        observation: RoleBindingObservation::AssignmentSpecific,
        resolution_observation: ModelResolutionObservation::NotResolved,
        configured_model_chain,
        resolved_candidate_index: None,
        unavailable_reason,
    })
}

fn execution_role_economics_profile(
    plan: &SupervisorPlan,
    runtime: SupervisorRuntime,
    runtime_model_catalog: Option<&RuntimeModelCatalog>,
) -> RoleEconomicsProfile {
    match runtime_model_catalog {
        Some(catalog) => plan.effective_role_economics_profile_for_runtime(catalog),
        None => {
            let mut profile = plan.effective_role_economics_profile();
            profile.model_catalog_observation = RuntimeModelCatalogObservation::ConsultationFailed;
            if runtime == SupervisorRuntime::Fake {
                profile.model_catalog_observation = RuntimeModelCatalogObservation::NotConsulted;
            }
            profile
        }
    }
}

fn supervisor_execution_usage_report(
    total_usage: Option<Usage>,
    total_cost_usd: Option<f64>,
    usage_complete: bool,
) -> SupervisorExecutionUsageReport {
    SupervisorExecutionUsageReport {
        total_usage,
        total_cost_usd,
        usage_complete,
        observation: if total_usage.is_some() {
            RoleUsageObservation::SupervisorAggregate
        } else {
            RoleUsageObservation::NotProcessObservable
        },
        unavailable_reason: if total_usage.is_none() {
            Some(
                "no reliable process-observable child-orchestrator or auditor usage sample was available"
                    .to_string(),
            )
        } else if !usage_complete {
            Some(
                "the aggregate contains observable usage, but one or more launched process samples were missing or unreliable"
                    .to_string(),
            )
        } else if total_cost_usd.is_none() {
            Some(
                "usage was process-observed, but total cost is unavailable because pricing was incomplete"
                    .to_string(),
            )
        } else {
            None
        },
    }
}

const THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ThisRunAttemptCostRow {
    assignment_id: String,
    attempt: usize,
    selection: Option<AttemptSelectionBinding>,
    parent_result: Option<OutcomeResult>,
    costs: AttemptAttributableCosts,
}

fn load_this_run_attempt_cost_rows(run_dir: &Path) -> Vec<ThisRunAttemptCostRow> {
    let attempts_dir = run_dir.join("selection-attempts");
    let entries = match std::fs::read_dir(&attempts_dir) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };
    let mut rows = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some((assignment, ordinal)) = name
            .strip_suffix(".json")
            .and_then(|name| name.rsplit_once(".attempt-"))
        else {
            continue;
        };
        let Ok(ordinal) = ordinal.parse::<usize>() else {
            continue;
        };
        let Ok(bytes) =
            read_bounded_regular_file_nofollow(&path, THIS_RUN_ATTEMPT_EVIDENCE_MAX_BYTES)
        else {
            continue;
        };
        let Ok(evidence) = serde_json::from_slice::<AttemptOutcomeEvidence>(&bytes) else {
            continue;
        };
        if evidence.attempt == 0
            || evidence.attempt != ordinal
            || evidence.assignment_id != assignment
        {
            continue;
        }
        rows.push(ThisRunAttemptCostRow {
            assignment_id: evidence.assignment_id,
            attempt: evidence.attempt,
            selection: evidence.selection,
            parent_result: evidence.parent_result,
            costs: evidence.costs,
        });
    }
    rows.sort_by(|left, right| {
        (&left.assignment_id, left.attempt).cmp(&(&right.assignment_id, right.attempt))
    });
    rows
}

fn resolve_this_run_terminal_result(
    row: &ThisRunAttemptCostRow,
    last_attempt: Option<usize>,
    reports: &[OrchestratorReviewReport],
) -> Option<OutcomeResult> {
    if let Some(result) = row.parent_result {
        return Some(result);
    }
    if last_attempt != Some(row.attempt) {
        return None;
    }
    let matches = reports
        .iter()
        .filter(|item| item.id == row.assignment_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return None;
    }
    matches.first().and_then(|item| {
        if item.accepted && !item.rejected {
            Some(OutcomeResult::Accepted)
        } else if item.rejected && !item.accepted {
            Some(OutcomeResult::Rejected)
        } else {
            None
        }
    })
}

fn this_run_attempt_cost_records(
    rows: &[ThisRunAttemptCostRow],
    reports: &[OrchestratorReviewReport],
) -> Vec<AttemptCostRecord> {
    let mut last_attempt = BTreeMap::<&str, usize>::new();
    for row in rows {
        last_attempt
            .entry(row.assignment_id.as_str())
            .and_modify(|last| *last = (*last).max(row.attempt))
            .or_insert(row.attempt);
    }
    rows.iter()
        .map(|row| {
            attempt_cost_record(
                row.selection.clone(),
                row.costs.clone(),
                resolve_this_run_terminal_result(
                    row,
                    last_attempt.get(row.assignment_id.as_str()).copied(),
                    reports,
                ),
            )
        })
        .collect()
}

fn this_run_accepted_task_cost(
    rows: &[ThisRunAttemptCostRow],
    reports: &[OrchestratorReviewReport],
) -> Option<AcceptedTaskCostRollup> {
    rollup_cost_per_accepted_task(&this_run_attempt_cost_records(rows, reports)).ok()
}

fn this_run_accepted_task_cost_cohorts(
    rows: &[ThisRunAttemptCostRow],
    reports: &[OrchestratorReviewReport],
) -> Option<AcceptedTaskCostCohorts> {
    rollup_selection_cost_cohorts(&this_run_attempt_cost_records(rows, reports)).ok()
}

fn build_supervisor_final_report(
    construction: SupervisorFinalReportConstruction<'_>,
) -> SupervisorFinalReport {
    let SupervisorFinalReportConstruction {
        plan,
        runtime_model_catalog,
        max_concurrent_children,
        admission_policy_input,
        achieved_concurrency,
        has_multiple_independent_assignment_scopes,
        run_id,
        report_plan_file,
        report_run_dir,
        runtime,
        execution_runtime,
        success,
        run_budget_report,
        budget_degradations,
        assignment_effort_bindings,
        evidence_only_reaudit,
        primary_base_snapshot,
        role_usage,
        review_lens_usage,
        review_lens_total_usage,
        review_lens_total_cost_usd,
        total_usage,
        total_cost_usd,
        usage_complete,
        environment_failures,
        sandbox_denials,
        mut collected,
        this_run_attempt_rows,
        bloated_file_flags,
        decomposition_candidates,
        assignment_traceability,
        coverage_gaps,
        supervisor_breaker_trip,
        autonomy_kpis,
        released_claims,
        release_errors,
        released_semantic_intents,
        semantic_release_errors,
        external_containment_failed,
        final_primary_integrity_failed,
        budget_prevented_dispatch,
        budget_accounting_failed,
        breaker_tripped,
        field_guide_mutation_failed,
    } = construction;
    let publishable = terminal_publishable(
        success,
        runtime,
        execution_runtime,
        plan,
        &collected.orchestrator_reports,
        &collected.candidate_inspections,
    );
    let selection_decisions = collected.selection_decisions.clone();
    let generated_follow_up_tasks = collected
        .orchestrator_reports
        .iter()
        .flat_map(|report| report.generated_follow_up_tasks.iter().cloned())
        .collect::<Vec<_>>();
    let generated_follow_up_task_count = generated_follow_up_tasks.len();
    let escalation_records =
        super::escalation::collect_escalation_records_from_orchestrator_reports(
            &collected.orchestrator_reports,
            Some(&collected.escalation_ledger),
        );
    let unresolved_escalations = super::escalation::unresolved_escalation_ids(&escalation_records);
    let mut success = success;
    let mut publishable = publishable;
    if !unresolved_escalations.is_empty() {
        success = false;
        publishable = false;
        collected.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!(
                "run-scoped closure invariant failed: unresolved escalation proposal(s) remain open ({})",
                unresolved_escalations.join(", ")
            ),
            paths: Vec::new(),
        });
    }
    let role_usage = complete_role_usage_reports(role_usage);
    let mut role_economics_profile =
        execution_role_economics_profile(plan, runtime, runtime_model_catalog);
    if max_concurrent_children > 1
        && has_multiple_independent_assignment_scopes
        && achieved_concurrency.peak == 1
    {
        collected.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message: format!(
                "supervisor fan-out collapsed to achieved width 1 across {} planned assignments with multiple independent scopes (admitted bound: {max_concurrent_children})",
                plan.assignments.len()
            ),
            paths: Vec::new(),
        });
    }
    let mut assignment_selection_ledger =
        build_assignment_selection_ledger(plan, &selection_decisions, runtime);
    apply_budget_degradations_to_selection_ledger(
        &mut assignment_selection_ledger,
        &budget_degradations,
    );
    let mut recorded_parked_assignments = BTreeSet::new();
    assignment_selection_ledger.retain(|entry| {
        !collected
            .preclaim_parked_assignment_ids
            .contains(&entry.assignment_id)
            || recorded_parked_assignments.insert(entry.assignment_id.clone())
    });
    for entry in &mut assignment_selection_ledger {
        if !collected
            .preclaim_parked_assignment_ids
            .contains(&entry.assignment_id)
        {
            continue;
        }
        entry.attempt = 0;
        entry.selected_runtime = None;
        entry.selected_model = None;
        entry.selected_reasoning_effort = None;
        entry.catalog_source = AssignmentCatalogSource::None;
        entry.catalog_snapshot_digest = None;
        entry.catalog_revisions.clear();
        entry.rejected_candidates.clear();
        entry.absent_lanes.clear();
        entry.quota_evidence = None;
        entry.evidence_gap = Some(
            "assignment parked by the pre-claim viability gate before model or effort selection"
                .to_string(),
        );
    }
    let mut role_bindings = resolved_role_execution_bindings(
        plan,
        runtime,
        runtime_model_catalog,
        &assignment_selection_ledger,
        &selection_decisions,
    );
    if budget_degradations.iter().any(|record| {
        matches!(
            record.change,
            BudgetDegradationChange::ReasoningEffort {
                role: AgentRole::Worker,
                ..
            } | BudgetDegradationChange::ModelTier {
                role: AgentRole::Worker,
                ..
            }
        )
    }) {
        if let Some(binding) = role_bindings
            .get_mut(&AgentRole::Worker)
            .filter(|binding| binding.observation != RoleBindingObservation::AssignmentSpecific)
        {
            binding.resolved_model = None;
            binding.resolved_reasoning_effort = None;
            binding.observation = RoleBindingObservation::AssignmentSpecific;
            binding.resolution_observation = ModelResolutionObservation::NotResolved;
            binding.resolved_candidate_index = None;
            binding.unavailable_reason = Some(
                "mechanical Worker degradation produced assignment-specific model or effort bindings; inspect budget_degradations for the typed trigger and resolved per-assignment policy"
                    .to_string(),
            );
        }
    }
    let (serialized_admission_policy_input, policy_input_unavailable_reason) =
        match serde_json::to_string(&admission_policy_input) {
            Ok(serialized) => (Some(serialized), None),
            Err(error) => (
                None,
                Some(format!(
                    "scheduler could not serialize the observed admission policy input: {error}"
                )),
            ),
        };
    role_economics_profile.execution = Some(SupervisorExecutionMetadata {
        assignment_count: plan.assignments.len(),
        started_assignment_count: achieved_concurrency.started_assignment_count,
        completed_assignment_count: achieved_concurrency.completed_assignment_count,
        concurrency: SupervisorConcurrencyReport {
            configured_max_concurrent_children: max_concurrent_children,
            policy_input_observation: ProcessObservation::SchedulerObserved,
            policy_input: serialized_admission_policy_input,
            policy_input_details: Some(admission_policy_input),
            policy_input_unavailable_reason,
            achieved_max_concurrent_children: achieved_concurrency.peak,
            achieved_mean_concurrent_children: achieved_concurrency.mean,
            achieved_mean_observation: if achieved_concurrency.mean.is_some() {
                ProcessObservation::SchedulerObserved
            } else {
                ProcessObservation::NotProcessObservable
            },
            achieved_mean_unavailable_reason: achieved_concurrency.mean.is_none().then(|| {
                "no assignment execution interval was observed by the scheduler".to_string()
            }),
        },
        role_bindings,
        assignment_effort_bindings,
        budget_degradations,
        selection_decisions: selection_decisions.clone(),
        assignment_selection_ledger,
        accepted_task_cost: this_run_accepted_task_cost(
            &this_run_attempt_rows,
            &collected.orchestrator_reports,
        ),
        accepted_task_cost_cohorts: this_run_accepted_task_cost_cohorts(
            &this_run_attempt_rows,
            &collected.orchestrator_reports,
        ),
        usage: supervisor_execution_usage_report(total_usage, total_cost_usd, usage_complete),
    });
    SupervisorFinalReport {
        version: SUPERVISOR_SCHEMA_VERSION,
        run_id,
        role: AgentRole::Supervisor,
        repo: PathBuf::from("."),
        plan_file: report_plan_file,
        run_dir: report_run_dir,
        runtime,
        publishable,
        success,
        accepted: publishable,
        rejected: !success,
        status: if success {
            ReviewStatus::Succeeded
        } else {
            ReviewStatus::Failed
        },
        run_lifecycle: SupervisorRunLifecycle::Finalized,
        evidence_only_reaudit: evidence_only_reaudit.map(|operation| EvidenceOnlyReauditRecord {
            source_run_id: operation.source_run_id,
            assignment_id: operation.assignment_id,
            attempt: operation.attempt,
            preserved_candidate_binding: operation.preserved_candidate_binding,
            accepted: success,
        }),
        primary_base_snapshot: primary_base_snapshot.map(PrimaryBaseSnapshotSummary::from),
        shard_coverage: collected.shard_coverage,
        assigned_paths: plan
            .assignments
            .iter()
            .flat_map(|assignment| assignment.assigned_paths.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        semantic_symbols: plan
            .assignments
            .iter()
            .flat_map(|assignment| assignment.semantic_symbols.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        semantic_modules: plan
            .assignments
            .iter()
            .flat_map(|assignment| assignment.semantic_modules.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        claim_tokens: released_claims
            .iter()
            .map(|claim| claim.token.get())
            .collect(),
        semantic_intent_tokens: released_semantic_intents
            .iter()
            .map(|intent| intent.token.get())
            .collect(),
        role_economics_profile: Some(role_economics_profile),
        run_budget: run_budget_report,
        role_usage,
        review_lens_usage,
        review_lens_total_usage,
        review_lens_total_cost_usd,
        total_usage,
        total_cost_usd,
        supervisor_own_usage: Some(SupervisorOwnUsage::process_observed_no_provider_client()),
        usage_complete,
        commands_run: collected.command_records,
        environment_failures: environment_failures.clone(),
        sandbox_denials,
        gate_denials: collected.gate_denials,
        pre_action_review_metrics: collected.pre_action_review_metrics,
        gate_correction_outcomes: collected.gate_correction_outcomes,
        autonomy_kpis,
        files_changed: collected
            .orchestrator_reports
            .iter()
            .flat_map(|report| report.files_changed.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        validation_results: collected
            .orchestrator_reports
            .iter()
            .flat_map(|report| report.validation_results.iter().cloned())
            .collect(),
        findings: collected.findings,
        bloated_file_flags,
        decomposition_candidates,
        generated_follow_up_tasks,
        escalation_records,
        plan_revisions: collected.plan_revisions,
        assignment_traceability,
        coverage_gaps: coverage_gaps.clone(),
        breaker_trip: supervisor_breaker_trip,
        orchestrator_reports: collected.orchestrator_reports,
        released_claims,
        release_errors,
        released_semantic_intents,
        semantic_release_errors,
        remaining_risk: if success && generated_follow_up_task_count > 0 && !publishable {
            format!(
                "{}; {generated_follow_up_task_count} generated dependent update task(s) remain deferred and must be regenerated by an accepted publishable run",
                nonpublishable_success_guidance(runtime).0
            )
        } else if success && generated_follow_up_task_count > 0 {
            format!(
                "the breaking assignments completed under accepted narrow licenses; {generated_follow_up_task_count} complete generated dependent update plan(s) are eligible for the authenticated command-level queue, whose separate cascade outcome determines whether dispatch occurred"
            )
        } else if success && !publishable {
            nonpublishable_success_guidance(runtime).0.to_string()
        } else if success && !coverage_gaps.is_empty() {
            format!(
                "all child reports passed, but {} spec-to-diff traceability coverage gap(s) remain; worker changes remain isolated in child worktrees",
                coverage_gaps.len()
            )
        } else if success {
            "no failed child orchestrator reports; worker changes remain isolated in child worktrees"
                .to_string()
        } else if !environment_failures.is_empty() {
            "the supervisor or one or more assignments were blocked by a structured environment failure"
                .to_string()
        } else if external_containment_failed {
            "one or more external agent process trees lacked verified-empty containment; delayed child activity cannot be ruled out"
                .to_string()
        } else if final_primary_integrity_failed {
            "primary worktree final integrity could not be established".to_string()
        } else if budget_prevented_dispatch || budget_accounting_failed {
            "run budget enforcement stopped new dispatch or could not prove reliable accounting; already-started work was drained and assignment resources were released"
                .to_string()
        } else if breaker_tripped {
            "the swarm-health circuit breaker stopped pending assignment admission after a repeated coordination failure"
                .to_string()
        } else if field_guide_mutation_failed {
            "field-guide mutation or strict journal provenance did not complete; planned evidence may require manual reconciliation"
                .to_string()
        } else if !unresolved_escalations.is_empty() {
            format!(
                "run-scoped closure blocked by {} unresolved escalation proposal(s) ({})",
                unresolved_escalations.len(),
                unresolved_escalations.join(", ")
            )
        } else {
            "one or more child or worker reports failed, were rejected, or were missing".to_string()
        },
        next_safe_action: if success && generated_follow_up_task_count > 0 && !publishable {
            nonpublishable_success_guidance(runtime).1.to_string()
        } else if success && generated_follow_up_task_count > 0 {
            "inspect the authenticated follow-up queue and cascade outcome; any admitted generated plan still passes ordinary claims, budget admission, checkpoints, child gates, and review lenses"
                .to_string()
        } else if success && !publishable {
            nonpublishable_success_guidance(runtime).1.to_string()
        } else if success && !coverage_gaps.is_empty() {
            "inspect traceability coverage_gaps and child worktree diffs before any separate merge preview or apply step"
                .to_string()
        } else if success {
            "review child worktree diffs before any separate merge preview or apply step"
                .to_string()
        } else if !environment_failures.is_empty() {
            "apply the structured environment remediation without auto-installing software, injecting secrets, enabling networking, or broadening confinement, then rerun the blocked preflight"
                .to_string()
        } else if external_containment_failed {
            "do not trust or merge child outputs; restore the primary worktree if needed, fix host containment support, and rerun supervise"
                .to_string()
        } else if final_primary_integrity_failed {
            "inspect and restore the primary worktree before rerunning supervise".to_string()
        } else if budget_prevented_dispatch || budget_accounting_failed {
            "inspect run_budget reasons and per-role attribution, then raise the configured ceiling, repair pricing/usage accounting, or explicitly narrow the next run"
                .to_string()
        } else if breaker_tripped {
            BREAKER_RECOVERY_GUIDANCE.to_string()
        } else if field_guide_mutation_failed {
            "inspect strict field-guide planned/committed journal evidence and authenticated state before any manual retry"
                .to_string()
        } else if !unresolved_escalations.is_empty() {
            "inspect unresolved escalation_records and resolve, reject, or replan every pending or awaiting-human proposal before closing the run"
                .to_string()
        } else {
            "inspect run reports and rerun failed child scopes after correcting the issue"
                .to_string()
        },
        executable: Some(crate::build_identity::ExecutableBuildIdentity::compiled()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReleasedSchedulerResources {
    released_claims: Vec<PathClaim>,
    release_errors: Vec<String>,
    released_semantic_intents: Vec<SemanticIntent>,
    semantic_release_errors: Vec<String>,
}

#[derive(Default)]
struct CollectedSchedulerResources {
    acquired_claim_tokens: Vec<ClaimToken>,
    acquired_semantic_tokens: Vec<crate::semantic_coord::SemanticIntentToken>,
    concurrently_released_claims: Vec<PathClaim>,
    concurrent_release_errors: Vec<String>,
    concurrently_released_semantic_intents: Vec<SemanticIntent>,
    concurrent_semantic_release_errors: Vec<String>,
}

impl CollectedSchedulerResources {
    fn take_from(collected: &mut CollectedAssignmentOutcomes) -> Self {
        // Quarantined authority stays in collected, outside both the planned
        // terminal release and its persistence/error cleanup paths. Store entries
        // remain reserved after this run; dropping token values cannot release.
        Self {
            acquired_claim_tokens: std::mem::take(&mut collected.acquired_claim_tokens),
            acquired_semantic_tokens: std::mem::take(&mut collected.acquired_semantic_tokens),
            concurrently_released_claims: std::mem::take(
                &mut collected.concurrently_released_claims,
            ),
            concurrent_release_errors: std::mem::take(&mut collected.concurrent_release_errors),
            concurrently_released_semantic_intents: std::mem::take(
                &mut collected.concurrently_released_semantic_intents,
            ),
            concurrent_semantic_release_errors: std::mem::take(
                &mut collected.concurrent_semantic_release_errors,
            ),
        }
    }
}

fn planned_collected_scheduler_resources(
    sync_store: Option<&SyncStore>,
    semantic_store: Option<&SemanticIntentStore>,
    collected: &CollectedSchedulerResources,
) -> Result<ReleasedSchedulerResources> {
    let mut released_claims = match sync_store {
        Some(store) => planned_claim_releases(store, &collected.acquired_claim_tokens)?,
        None if collected.acquired_claim_tokens.is_empty() => Vec::new(),
        None => bail!("supervisor sync store is unavailable for terminal claim cleanup"),
    };
    released_claims.extend(collected.concurrently_released_claims.iter().cloned());
    let mut released_semantic_intents = match semantic_store {
        Some(store) => {
            planned_semantic_intent_releases(store, &collected.acquired_semantic_tokens)?
        }
        None if collected.acquired_semantic_tokens.is_empty() => Vec::new(),
        None => bail!("supervisor semantic store is unavailable for terminal intent cleanup"),
    };
    released_semantic_intents.extend(
        collected
            .concurrently_released_semantic_intents
            .iter()
            .cloned(),
    );
    Ok(ReleasedSchedulerResources {
        released_claims,
        release_errors: collected.concurrent_release_errors.clone(),
        released_semantic_intents,
        semantic_release_errors: collected.concurrent_semantic_release_errors.clone(),
    })
}

fn release_collected_scheduler_resources(
    sync_store: Option<&SyncStore>,
    semantic_store: Option<&SemanticIntentStore>,
    collected: &mut CollectedSchedulerResources,
) -> ReleasedSchedulerResources {
    let (mut released_claims, mut release_errors) = match sync_store {
        Some(store) => release_claims(store, std::mem::take(&mut collected.acquired_claim_tokens)),
        None => (Vec::new(), Vec::new()),
    };
    released_claims.extend(std::mem::take(&mut collected.concurrently_released_claims));
    release_errors.extend(std::mem::take(&mut collected.concurrent_release_errors));
    let (mut released_semantic_intents, mut semantic_release_errors) = match semantic_store {
        Some(store) => release_semantic_intents(
            store,
            std::mem::take(&mut collected.acquired_semantic_tokens),
        ),
        None => (Vec::new(), Vec::new()),
    };
    released_semantic_intents.extend(std::mem::take(
        &mut collected.concurrently_released_semantic_intents,
    ));
    semantic_release_errors.extend(std::mem::take(
        &mut collected.concurrent_semantic_release_errors,
    ));
    ReleasedSchedulerResources {
        released_claims,
        release_errors,
        released_semantic_intents,
        semantic_release_errors,
    }
}

struct SchedulerResourceCleanup<'store> {
    sync_store: Option<&'store SyncStore>,
    semantic_store: Option<&'store SemanticIntentStore>,
    resources: CollectedSchedulerResources,
    release_skipped_per_assignment_on_error: bool,
}

impl SchedulerResourceCleanup<'_> {
    fn release(&mut self) -> ReleasedSchedulerResources {
        release_collected_scheduler_resources(
            self.sync_store,
            self.semantic_store,
            &mut self.resources,
        )
    }
}

impl Drop for SchedulerResourceCleanup<'_> {
    fn drop(&mut self) {
        // Only fall back for skipped per-assignment releases. Resources normally
        // held until finalization still follow the durable terminal release plan.
        if self.release_skipped_per_assignment_on_error
            && (!self.resources.acquired_claim_tokens.is_empty()
                || !self.resources.acquired_semantic_tokens.is_empty())
        {
            let released = self.release();
            if !released.release_errors.is_empty() || !released.semantic_release_errors.is_empty() {
                tracing::warn!(
                    claim_errors = ?released.release_errors,
                    semantic_errors = ?released.semantic_release_errors,
                    "failed to clean up deferred per-assignment scheduler resources"
                );
            }
        }
    }
}

fn supervisor_report_paths(
    repo: &Path,
    plan_file: &Path,
    run_dir: &Path,
    run_id: &RunId,
) -> (PathBuf, PathBuf) {
    let report_plan_file = plan_file
        .strip_prefix(repo)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| PathBuf::from("<external-plan>"));
    let report_run_dir = run_dir
        .strip_prefix(repo)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| {
            RunArtifactFamily::Supervise
                .run_root()
                .join(run_id.as_str())
        });
    (report_plan_file, report_run_dir)
}

fn require_live_supervisor_final_profile_and_scores(report: &SupervisorFinalReport) -> Result<()> {
    let profile = report
        .role_economics_profile
        .as_ref()
        .context("newly finalized supervisor reports require role_economics_profile")?;
    let resolved = profile
        .resolved_objective_profile
        .as_ref()
        .context("newly finalized supervisor reports require resolved_objective_profile")?;
    resolved
        .profile
        .validate()
        .context("newly finalized supervisor reports require a valid resolved_objective_profile")?;
    if let Some(execution) = profile.execution.as_ref() {
        for event in &execution.selection_decisions {
            event
                .provenance
                .resolved_objective_profile
                .profile
                .validate()
                .context(
                    "newly finalized supervisor reports require scored selector profile evidence",
                )?;
        }
    }
    Ok(())
}

#[cfg(test)]
fn persist_supervisor_final_report(
    final_report: SupervisorFinalReport,
    orchestration_journal: &mut Option<OrchestrationEventJournal>,
    artifact_writer: ArtifactRunWriter,
    checkpoint_writer: Option<&mut SupervisorCheckpointWriter>,
    invocation_scratch_quiescence: Option<crate::artifacts::ArtifactScratchQuiescence>,
    release_after_terminal_record: impl FnOnce() -> Result<()>,
) -> Result<SupervisorFinalReport> {
    persist_supervisor_final_report_with_post_retirement(
        final_report,
        orchestration_journal,
        artifact_writer,
        checkpoint_writer,
        invocation_scratch_quiescence,
        release_after_terminal_record,
        None,
        None,
    )
}

pub(super) fn retire_finalized_run_lanes_with_checkpoint(
    repo: &Path,
    final_report: &SupervisorFinalReport,
    incarnations: &[ManagedWorktreeIncarnationBinding],
    mut checkpoint: Option<&mut SupervisorCheckpointWriter>,
) {
    if !final_report.success
        || !final_report.accepted
        || final_report.rejected
        || !final_report.generated_follow_up_tasks.is_empty()
        || super::escalation::has_unresolved_escalations(&final_report.escalation_records)
        || incarnations.is_empty()
    {
        return;
    }
    let manager = WorktreeManager::new(repo);
    for incarnation in incarnations {
        let request = RunLaneRetirementRequest {
            incarnation: incarnation.clone(),
            integration_ref: None,
        };
        let settled = match manager.retire_run_lane(request) {
            Ok(outcome) => match outcome.status {
                crate::worktree::RunLaneRetirementStatus::Retired => true,
                crate::worktree::RunLaneRetirementStatus::Preserved => !matches!(
                    outcome.reason,
                    Some(
                        crate::worktree::RunLanePreservationReason::ActiveClaim
                            | crate::worktree::RunLanePreservationReason::ActiveLease
                            | crate::worktree::RunLanePreservationReason::TargetLiveOrUnknown
                            | crate::worktree::RunLanePreservationReason::ForeignWorktreeLock
                    )
                ),
            },
            Err(error) => {
                tracing::warn!(
                    lane = %incarnation.name,
                    error = %error,
                    "post-finalization run lane retirement failed; partial cleanup or pending durable recovery may remain"
                );
                false
            }
        };
        // Only persist terminal (`settled == true`) dispositions in the
        // checkpoint journal so repeated resumes of transiently deferred lanes
        // never exhaust the fixed 4,096-record checkpoint journal capacity.
        if settled {
            if let Some(cp) = checkpoint.as_deref_mut() {
                if let Err(record_err) =
                    cp.record_run_lane_retirement_disposition(incarnation, true)
                {
                    tracing::warn!(
                        lane = %incarnation.name,
                        error = %record_err,
                        "failed to record run lane retirement disposition in supervise checkpoint"
                    );
                }
            }
        }
    }
}

fn purge_expired_machine_global_retention_best_effort(
    binding: Option<&crate::machine_global::MachineGlobalRetentionBinding>,
) {
    let Some(binding) = binding else { return };
    let result =
        crate::machine_global::MachineGlobalStore::open_config(&binding.config).and_then(|store| {
            store.purge_expired_for_owner(&binding.owner, &binding.correction_correlation_id)
        });
    match result {
        Ok(summary) => {
            if summary.purged > 0 {
                tracing::info!(
                    purged = summary.purged,
                    "purged expired machine-global quarantines"
                );
            }
            if summary.denied > 0 || summary.failed > 0 {
                tracing::warn!(
                    denied = summary.denied,
                    failed = summary.failed,
                    "expired machine-global quarantine sweep incomplete"
                );
            }
        }
        Err(_) => tracing::warn!("could not sweep expired machine-global quarantines"),
    }
}

#[allow(clippy::too_many_arguments)]
fn persist_supervisor_final_report_with_post_retirement(
    mut final_report: SupervisorFinalReport,
    orchestration_journal: &mut Option<OrchestrationEventJournal>,
    mut artifact_writer: ArtifactRunWriter,
    checkpoint_writer: Option<&mut SupervisorCheckpointWriter>,
    invocation_scratch_quiescence: Option<crate::artifacts::ArtifactScratchQuiescence>,
    release_after_terminal_record: impl FnOnce() -> Result<()>,
    post_retirement: Option<(&Path, &[ManagedWorktreeIncarnationBinding])>,
    retention: Option<&crate::machine_global::MachineGlobalRetentionBinding>,
) -> Result<SupervisorFinalReport> {
    if let Some(quiescence) = invocation_scratch_quiescence {
        // Incoming/capture trees are identity-bound reservations counted by the
        // artifact writer, even when a post-reservation admission check returns
        // before the normal import/discard path. This terminal boundary receives
        // proof only after every invocation has joined (or no child launched), so
        // it can discard those run-owned trees without weakening the gate for
        // unverified or foreign scratch.
        artifact_writer
            .discard_supervisor_invocation_scratches_after_quiescence(quiescence)
            .context("failed to discard quiescent supervisor invocation scratches")?;
    }
    enforce_supervisor_final_environment_failure_outcome(&mut final_report);
    record_orchestration_event(
        orchestration_journal,
        &mut artifact_writer,
        final_report.run_id.as_str(),
        None,
        OrchestrationRole::Supervisor,
        OrchestrationEventKind::Gate,
        json!({
            "success": final_report.success,
            "publishable": final_report.publishable,
            "accepted": final_report.accepted,
            "rejected": final_report.rejected,
            "breaker_trip": final_report.breaker_trip,
            "run_budget": final_report.run_budget,
            "autonomy_kpis": final_report.autonomy_kpis,
        }),
    );
    record_orchestration_event(
        orchestration_journal,
        &mut artifact_writer,
        final_report.run_id.as_str(),
        None,
        OrchestrationRole::Supervisor,
        OrchestrationEventKind::Status,
        json!({
            "status": "final",
            "result": final_report.status,
            "success": final_report.success,
            "run_budget": final_report.run_budget,
            "autonomy_kpis": final_report.autonomy_kpis,
        }),
    );
    if !orchestration_journal_observable(orchestration_journal) {
        final_report.autonomy_kpis = AutonomyKpiReport::not_process_observable();
        if let Some(trip) = &mut final_report.breaker_trip {
            trip.autonomy_kpis = final_report.autonomy_kpis.clone();
        }
    }
    #[cfg(test)]
    run_before_supervisor_final_report_persist_hook(&mut final_report);
    require_live_supervisor_final_profile_and_scores(&final_report)?;
    crate::run_ops::append_run_heartbeat_best_effort(
        &mut artifact_writer,
        "finalizing",
        None,
        if final_report.success { "ok" } else { "failed" },
        None,
    );
    crate::run_ops::write_operator_summary(
        &mut artifact_writer,
        &render_supervisor_operator_summary(&final_report),
    )?;
    let report_bytes = encode_final_report(&final_report)?;
    let mut checkpoint_writer = checkpoint_writer;
    if let Some(checkpoint) = checkpoint_writer.as_deref_mut() {
        let artifact_binding = artifact_writer
            .resume_binding()
            .context("failed to establish a durable terminal supervisor report boundary")?;
        let planned_retirements = post_retirement
            .map(|(_, incarnations)| incarnations)
            .unwrap_or(&[]);
        checkpoint
            .final_report_planned_with_retirements(
                &final_report,
                &report_bytes,
                artifact_binding,
                planned_retirements,
            )
            .context("failed to persist the terminal supervisor report plan")?;
    }
    release_after_terminal_record()
        .context("failed to release scheduler resources after the durable terminal record")?;
    artifact_writer
        .write_bytes(
            RunArtifactFamily::Supervise.final_report_relative_path(),
            &report_bytes,
            ArtifactFileDisposition::PrivateEvidence,
        )
        .context("failed to write normalized supervisor final report")?;
    write_selection_ledger_from_report(&mut artifact_writer, &final_report)?;
    if let Some(checkpoint) = checkpoint_writer.as_deref_mut() {
        checkpoint.final_report_committed(
            &final_report,
            &report_bytes,
            artifact_writer.resume_binding()?,
        )?;
        checkpoint.finalization_started(&final_report, &report_bytes)?;
    }
    artifact_writer.finalize(
        RunArtifactFamily::Supervise.final_report_relative_path(),
        final_report.publishable,
    )?;
    let checkpoint_finalized = if let Some(checkpoint) = checkpoint_writer.as_deref_mut() {
        checkpoint.finalized(&final_report, &report_bytes)?;
        true
    } else {
        false
    };
    if checkpoint_finalized {
        if let Some((repo, incarnations)) = post_retirement {
            retire_finalized_run_lanes_with_checkpoint(
                repo,
                &final_report,
                incarnations,
                checkpoint_writer,
            );
        }
    }
    purge_expired_machine_global_retention_best_effort(retention);
    Ok(final_report)
}

struct SchedulerEvidenceInitialization<'context> {
    plan: &'context SupervisorPlan,
    consultant: &'context SupervisorConsultantPlan,
    assignment_metadata: &'context AssignmentMetadata,
    plan_metadata: &'context SupervisorPlanMetadata,
    options: &'context SupervisorRunOptions,
    repo: &'context Path,
    execution_runtime: SupervisorExecutionRuntime,
    execution_target: Option<&'context SupervisorExecutionTarget>,
    artifact_writer: &'context mut ArtifactRunWriter,
    field_guide_store_slot: &'context mut Option<FieldGuideStore>,
    field_guide_prompt_slot: &'context mut Option<SupervisorFieldGuidePrompt>,
    sync_store_slot: &'context mut Option<SyncStore>,
    semantic_store_slot: &'context mut Option<SemanticIntentStore>,
    orchestration_journal: &'context mut Option<OrchestrationEventJournal>,
    primary_run_baseline: &'context mut Option<PrimaryWorktreeSnapshot>,
}

fn initialize_scheduler_evidence(
    initialization: &mut SchedulerEvidenceInitialization<'_>,
) -> Result<()> {
    if initialization.execution_target.is_none() && !initialization.options.allow_dirty_primary {
        ensure_clean_primary(initialization.repo, initialization.execution_runtime)?;
    }
    write_scheduler_evidence(initialization)
}

fn write_scheduler_evidence(
    initialization: &mut SchedulerEvidenceInitialization<'_>,
) -> Result<()> {
    write_plan_snapshot(
        initialization.artifact_writer,
        Path::new("assignments/supervisor-plan.json"),
        initialization.plan,
        initialization.consultant,
        initialization.assignment_metadata,
        initialization.plan_metadata,
    )?;
    write_orchestrator_schema(
        initialization.artifact_writer,
        Path::new("schemas/orchestrator-review-report.schema.json"),
    )?;
    write_codex_orchestrator_schema(
        initialization.artifact_writer,
        Path::new("schemas/orchestrator-review-report.codex-output.schema.json"),
    )?;
    write_worker_schema(
        initialization.artifact_writer,
        Path::new("schemas/worker-report.schema.json"),
    )?;
    if initialization
        .plan
        .assignments
        .iter()
        .any(|assignment| assignment.role == AgentRole::Researcher)
    {
        write_researcher_schemas(initialization.artifact_writer)?;
    }
    if initialization
        .plan
        .assignments
        .iter()
        .any(|assignment| assignment.role == AgentRole::Auditor)
    {
        super::schema_artifacts::write_exploration_auditor_schemas(initialization.artifact_writer)?;
    }
    write_codex_worker_schema(
        initialization.artifact_writer,
        Path::new("schemas/worker-report.codex-output.schema.json"),
    )?;
    write_auditor_schema(
        initialization.artifact_writer,
        Path::new("schemas/auditor-report.schema.json"),
    )?;
    write_codex_auditor_schema(
        initialization.artifact_writer,
        Path::new("schemas/auditor-report.codex-output.schema.json"),
    )?;
    write_supervisor_final_schema(
        initialization.artifact_writer,
        Path::new("schemas/supervisor-final-report.schema.json"),
    )?;
    let field_guide_store = FieldGuideStore::open(initialization.repo, FieldGuideLimits::default())
        .context("failed to open authenticated field guide for supervise run")?;
    let field_guide_prompt = SupervisorFieldGuidePrompt::from_store(&field_guide_store)?;
    *initialization.field_guide_store_slot = Some(field_guide_store);
    *initialization.field_guide_prompt_slot = Some(field_guide_prompt);
    *initialization.sync_store_slot = Some(SyncStore::open(initialization.repo)?);
    *initialization.semantic_store_slot = Some(SemanticIntentStore::open(initialization.repo)?);
    *initialization.orchestration_journal = initialize_orchestration_event_journal(
        initialization.repo,
        &initialization.options.run_id,
        initialization.options.parent_node.as_deref(),
    );
    let run_id = initialization.options.run_id.as_str();
    let parent_node = initialization.options.parent_node.as_deref();
    let supervisor_spawn_payload = if let Some(parent) = parent_node {
        record_supervision_spawn_payload(
            run_id,
            parent,
            OrchestrationRole::Supervisor,
            AgentRole::Supervisor,
            Vec::new(),
            &run_scope_ref(run_id),
            json!({}),
        )?
    } else {
        json!({})
    };
    record_orchestration_event(
        initialization.orchestration_journal,
        initialization.artifact_writer,
        run_id,
        parent_node,
        OrchestrationRole::Supervisor,
        OrchestrationEventKind::Spawn,
        supervisor_spawn_payload,
    );
    record_gate_ownership(
        initialization.orchestration_journal,
        initialization.artifact_writer,
        run_id,
        parent_node,
        OrchestrationRole::Supervisor,
        &GateOwnershipRecord::assign(
            run_id,
            run_id,
            OrchestrationRole::Supervisor,
            "supervisor",
            "run_acceptance_gate",
        )?,
    );
    record_orchestration_event(
        initialization.orchestration_journal,
        initialization.artifact_writer,
        run_id,
        parent_node,
        OrchestrationRole::Supervisor,
        OrchestrationEventKind::Status,
        lifecycle_event_payload("running", None, None),
    );
    let run_directory = initialization.artifact_writer.run_dir().to_path_buf();
    super::sharded_exploration::provision_peer_advisory_wave(
        &run_directory,
        initialization.plan_metadata,
        run_id,
        initialization.orchestration_journal,
        initialization.artifact_writer,
    )?;

    let baseline = supervisor_primary_worktree_snapshot(
        initialization.repo,
        initialization.execution_runtime,
    )?;
    if let Some(error) = baseline.inspection_problem() {
        bail!(
            "refusing to launch supervised work without a complete primary integrity snapshot: {error}"
        );
    }
    *initialization.primary_run_baseline = Some(baseline);
    Ok(())
}

fn evaluate_supervisor_preclaims(
    plan: &SupervisorPlan,
    requested_plan: &SupervisorPlan,
    evidence: &PreclaimRunEvidence,
) -> Vec<PreclaimDecision> {
    plan.assignments
        .iter()
        .map(|assignment| evidence.evaluate(assignment, &requested_plan.assignments))
        .collect()
}

fn acquire_supervisor_preclaim_evidence(
    repo: &Path,
    runtime: SupervisorRuntime,
    execution_runtime: SupervisorExecutionRuntime,
    requested_plan: &SupervisorPlan,
    consultant: &SupervisorConsultantPlan,
    assignment_metadata: &AssignmentMetadata,
    plan_metadata: &SupervisorPlanMetadata,
) -> Result<PreclaimRunEvidence> {
    let mut evidence = supervisor_preclaim_run_evidence(repo, runtime, execution_runtime)
        .with_assignment_metadata(assignment_metadata);
    if !assignment_metadata.authored_independent_checks.is_empty() {
        let document = super::plan_api::supervisor_plan_value(
            requested_plan,
            consultant,
            assignment_metadata,
            plan_metadata,
        )?
        .to_string();
        evidence = evidence.with_authored_checks(
            repo,
            document,
            &requested_plan.assignments,
            assignment_metadata,
        );
    }
    Ok(evidence)
}

fn supervisor_preclaim_run_evidence(
    repo: &Path,
    runtime: SupervisorRuntime,
    execution_runtime: SupervisorExecutionRuntime,
) -> PreclaimRunEvidence {
    #[cfg(test)]
    if let Some(evidence) = take_supervisor_preclaim_run_evidence() {
        return evidence;
    }
    PreclaimRunEvidence::acquire(repo, runtime, execution_runtime)
}

fn supervisor_primary_worktree_snapshot(
    repo: &Path,
    execution_runtime: SupervisorExecutionRuntime,
) -> Result<PrimaryWorktreeSnapshot> {
    #[cfg(test)]
    if let Some(snapshot) = take_supervisor_primary_worktree_snapshot() {
        return Ok(snapshot);
    }
    primary_worktree_snapshot(repo, execution_runtime)
}

/// Derive viability-assessment runtime independently of effect containment.
///
/// Production plan-file and follow-up entry points always execute through
/// `Verified` + `Bound`, including `--runtime fake`. Fake never supplies
/// production map/risk verification evidence, so assessment uses the same
/// synthetic simulation path the scheduler family already uses. Codex +
/// `Verified` stays strict outside tests. Test `Bound`/`PrimaryWorktree`
/// fixtures inject runners to exercise containment, not production viability
/// evidence; `VerifiedTestOnly` remains the real pre-claim acceptance boundary.
fn preclaim_assessment_runtime(
    runtime: SupervisorRuntime,
    execution_runtime: SupervisorExecutionRuntime,
    worktree_creation: SupervisorWorktreeCreation<'_>,
) -> SupervisorExecutionRuntime {
    if runtime == SupervisorRuntime::Fake {
        return SupervisorExecutionRuntime::NonpublishableSimulation;
    }

    #[cfg(test)]
    if matches!(
        worktree_creation,
        SupervisorWorktreeCreation::Bound(_)
            | SupervisorWorktreeCreation::BoundSourceHead(_, _)
            | SupervisorWorktreeCreation::Snapshot(_, _)
            | SupervisorWorktreeCreation::PrimaryWorktree
    ) {
        return SupervisorExecutionRuntime::NonpublishableSimulation;
    }

    #[cfg(not(test))]
    let _ = worktree_creation;

    execution_runtime
}

fn persist_prepared_preclaim_decisions(
    repo: &Path,
    run_id: &RunId,
    parent_node: Option<&str>,
    artifact_writer: &mut ArtifactRunWriter,
    assignments: &[OrchestratorAssignment],
    decisions: &[PreclaimDecision],
) -> Result<()> {
    if assignments.len() != decisions.len() {
        bail!(
            "cannot persist {} pre-claim decisions for {} assignments",
            decisions.len(),
            assignments.len()
        );
    }
    let mut journal = initialize_orchestration_event_journal(repo, run_id, parent_node);
    let mut autonomy_kpis = AutonomyKpiCollector::default();
    let artifacts = Mutex::new(SharedSupervisorArtifacts {
        writer: artifact_writer,
        journal: &mut journal,
        autonomy_kpis: &mut autonomy_kpis,
        checkpoint: None,
    });
    for (assignment, decision) in assignments.iter().zip(decisions) {
        persist_preclaim_decision(&artifacts, assignment, decision)?;
    }
    Ok(())
}

fn resolve_preselection_objective_profile(
    repo: &Path,
    plan_metadata: &mut SupervisorPlanMetadata,
) -> Result<()> {
    if plan_metadata.resolved_objective_profile.is_none() {
        let requested_objective_profile = plan_metadata.objective_profile.clone();
        plan_metadata.resolved_objective_profile = Some(
            resolve_objective_profile(repo, requested_objective_profile.as_deref())
                .context("failed to resolve the supervisor objective profile")?,
        );
    }
    Ok(())
}

fn no_dispatch_selection_resolution(
    plan: &SupervisorPlan,
    runtime: SupervisorRuntime,
    execution_runtime: SupervisorExecutionRuntime,
) -> SupervisorSelectionResolution {
    let mode = if execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation {
        SupervisorSelectionMode::LegacyNonpublishableSimulation
    } else if runtime == SupervisorRuntime::Fake {
        SupervisorSelectionMode::LegacyFake
    } else if plan.role_models.is_empty() {
        SupervisorSelectionMode::Automatic
    } else {
        SupervisorSelectionMode::DebugOverride
    };
    SupervisorSelectionResolution {
        mode,
        decisions: Vec::new(),
        automatic_state: None,
        selection_preflight_failure: None,
    }
}

struct PreparedSupervisorRun {
    /// Selector-resolved execution plan. Only pre-claim-viable assignments may
    /// receive selector-bound assignment runtime state.
    plan: SupervisorPlan,
    /// Original caller plan used for artifact identity and follow-up inheritance.
    requested_plan: SupervisorPlan,
    consultant: SupervisorConsultantPlan,
    assignment_metadata: AssignmentMetadata,
    plan_metadata: SupervisorPlanMetadata,
    max_concurrent_children: usize,
    admission_policy_input: SupervisorAdmissionPolicyInput,
    runtime_model_catalog: RuntimeModelCatalogAcquisition,
    selection_mode: SupervisorSelectionMode,
    selection_decisions: Vec<SupervisorSelectionEvent>,
    selection_preflight_failure: Option<SupervisorSelectionPreflightFailure>,
    automatic_selection_state: Option<SupervisorAutomaticSelectionState>,
    preclaim_decisions: Vec<PreclaimDecision>,
    preclaim_evidence: PreclaimRunEvidence,
    budget_ledger: RunBudgetLedger,
    runtime: SupervisorRuntime,
    repo: PathBuf,
    assignment_schedule: Vec<AssignmentScheduleEntry>,
    evidence_only_reaudit: Option<EvidenceOnlyReauditSource>,
    artifact_writer: ArtifactRunWriter,
    checkpoint_writer: SupervisorCheckpointWriter,
    run_dir: PathBuf,
    dirs: RunDirs,
    manager: WorktreeManager,
    _process_registration: Option<crate::run_ops::SupervisorProcessGuard>,
}

fn prepare_supervisor_run(
    loaded: LoadedSupervisorPlan,
    options: &SupervisorRunOptions,
    max_concurrent_children: usize,
    execution_runtime: SupervisorExecutionRuntime,
    worktree_creation: SupervisorWorktreeCreation<'_>,
    runtime_model_catalog: RuntimeModelCatalogAcquisition,
) -> Result<PreparedSupervisorRun> {
    assignment_executor::validate_assignment_executors_pre_dispatch(&loaded.assignment_metadata)?;
    let planner_record = super::live_planner::record_for_run(
        &discover_repo_root(&options.repo)?,
        &options.run_id,
        &loaded,
    )?;
    let LoadedSupervisorPlan {
        mut plan,
        consultant,
        assignment_metadata,
        mut plan_metadata,
    } = loaded;
    validate_max_concurrent_children(max_concurrent_children)?;
    super::plan_validation::validate_effective_run_budget_reservations(
        &plan,
        &plan_metadata.run_budget,
        options.budget_overrides,
        execution_runtime == SupervisorExecutionRuntime::Verified
            && plan_metadata.execution_target.is_none()
            && plan_metadata.evidence_only_reaudit.is_none(),
    )?;
    validate_worktree_creation_contract(
        execution_runtime,
        worktree_creation,
        options.runtime,
        plan_metadata.execution_target.as_ref(),
    )?;
    if plan_metadata.contract_first.is_some() {
        ensure!(
            execution_runtime == SupervisorExecutionRuntime::Verified
                && matches!(worktree_creation, SupervisorWorktreeCreation::Bound(_))
                && !options.allow_dirty_primary,
            "contract_first requires a verified clean managed-worktree run"
        );
        ensure!(
            super::owner_checks::captured_binding().is_none()
                && assignment_metadata.parent_validation.is_none(),
            "contract_first uses its own candidate-bound checks"
        );
    }
    let runtime = options.runtime;
    let repo = discover_repo_root(&options.repo)?;
    super::sharded_exploration::validate_launch(
        &repo,
        &plan_metadata,
        options,
        execution_runtime == SupervisorExecutionRuntime::Verified,
    )?;
    super::prior_input::require_binding_repo(&repo)?;
    super::runtime_executables::require_binding_repo_run(&repo, &options.run_id)?;
    super::runtime_executables::validate_plan(&plan, options)?;
    super::owner_checks::require_supported_run(
        &repo,
        runtime,
        plan_metadata.execution_target.is_some(),
        options.allow_dirty_primary,
    )?;
    let requested_plan = plan.clone();
    let collision = crate::run_ops::refuse_live_run_collision(
        &repo,
        RunArtifactFamily::Supervise,
        &options.run_id,
        options.allow_live_run_collision,
    )?;
    let process_registration =
        crate::run_ops::register_current_supervisor_process(&repo, "supervise", &options.run_id)
            .ok()
            .flatten();
    let mut artifact_writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        options.run_id.clone(),
        "mars-supervise",
    )?;
    if plan_metadata.shard_manifest.is_some() && worktree_creation.primary_base_snapshot().is_some()
    {
        bail!("sharded exploration cannot use a primary worktree snapshot");
    }
    if let Some(record) = worktree_creation.primary_base_snapshot() {
        if record.run_id != options.run_id.as_str() || options.allow_dirty_primary {
            bail!("primary base snapshot requires its bound run and explicit snapshot admission");
        }
        write_primary_base_snapshot_artifact(&mut artifact_writer, record)?;
    }
    super::helper_inventory::persist_catalog(&mut artifact_writer, &runtime_model_catalog)?;
    let preflight_spec = crate::run_ops::LaunchPreflightSpec {
        family: RunArtifactFamily::Supervise,
        run_id: options.run_id.clone(),
        runtime: crate::runtime_adapter::AdapterId::from_runtime(options.runtime)
            .as_str()
            .to_string(),
        runtime_bin: Some(options.codex_bin.clone()),
        allow_dirty_primary: options.allow_dirty_primary,
        allow_live_run_collision: options.allow_live_run_collision,
    };
    crate::run_ops::persist_launch_preflight(
        &mut artifact_writer,
        &repo,
        &preflight_spec,
        &collision,
    )?;
    if let Some(head) = worktree_creation.expected_inbox_pr_source_head() {
        artifact_writer.write_json(
            INBOX_PR_SOURCE_HEAD_MARKER,
            &InboxPrSourceHeadMarker::new(&options.run_id, head),
            ArtifactFileDisposition::PrivateEvidence,
        )?;
    }
    crate::run_ops::append_run_heartbeat_best_effort(
        &mut artifact_writer,
        "initialized",
        None,
        "ok",
        None,
    );
    // The acceptance gate is evaluated from immutable assignment evidence before
    // selector, quota-ledger attachment, or assignment admission policy state can
    // affect the run. Persist every decision immediately after evaluation so any
    // later preparation failure still leaves durable gate evidence.
    let preclaim_runtime =
        preclaim_assessment_runtime(runtime, execution_runtime, worktree_creation);
    let preclaim_evidence = acquire_supervisor_preclaim_evidence(
        &repo,
        runtime,
        preclaim_runtime,
        &requested_plan,
        &consultant,
        &assignment_metadata,
        &plan_metadata,
    )?;
    let preclaim_decisions =
        evaluate_supervisor_preclaims(&plan, &requested_plan, &preclaim_evidence);
    persist_prepared_preclaim_decisions(
        &repo,
        &options.run_id,
        options.parent_node.as_deref(),
        &mut artifact_writer,
        &requested_plan.assignments,
        &preclaim_decisions,
    )?;
    super::prior_input::archive_current(&mut artifact_writer, &repo)?;
    super::runtime_executables::archive_current(&mut artifact_writer, &repo, &options.run_id)?;
    super::live_planner::archive(&mut artifact_writer, planner_record.as_deref())?;
    super::owner_checks::archive_current(&mut artifact_writer, &repo, &options.run_id)?;
    let mut budget_ledger = match super::live_planner::bound_budget(&repo, &options.run_id) {
        // Live planning already spent from this run's budget.
        Some(planner) => RunBudgetLedger::from_paused_report(
            plan_metadata.run_budget.limits,
            options.budget_overrides,
            plan_metadata.run_budget_max_duration_seconds,
            options.budget_max_duration_seconds,
            &planner,
        ),
        None => RunBudgetLedger::new_composed(
            plan_metadata.run_budget.limits,
            options.budget_overrides,
            plan_metadata.run_budget_max_duration_seconds,
            options.budget_max_duration_seconds,
        ),
    }
    .context("failed to initialize the supervise run budget ledger")?;
    super::depth_budget::configure_and_record(
        &mut artifact_writer,
        &budget_ledger,
        &plan,
        &plan_metadata,
    )
    .context("failed to apply or record the trusted goal/spec depth budget")?;
    budget_ledger.operator_pricing = plan_metadata
        .operator_pricing
        .as_ref()
        .map(|pricing| pricing.bind(options.run_id.as_str()))
        .transpose()?;
    plan_metadata.run_budget.limits = budget_ledger.effective_limits();
    if plan_metadata
        .dynamic_o1_expansion
        .as_ref()
        .is_some_and(|policy| policy.autonomous_within_budget)
        && plan_metadata.run_budget.limits.has_any_ceiling()
        && plan_metadata
            .run_budget
            .reservation_tokens(AgentRole::ChildOrchestrator)
            .is_none()
    {
        bail!(
            "dynamic_o1_expansion with autonomous_within_budget and effective run_budget ceilings requires a positive run_budget.role_token_reservations.child_orchestrator entry"
        );
    }
    super::grok_acp_qualification::archive_and_admit(
        &mut artifact_writer,
        &repo,
        options,
        &plan,
        &plan_metadata.run_budget,
    )?;
    super::deepseek_qualification::archive_and_admit(
        &mut artifact_writer,
        &repo,
        options,
        &plan,
        &plan_metadata.run_budget,
    )?;
    let quota_context = live_quota_context_for_run(&repo)?;
    if quota_context.is_some() && runtime == SupervisorRuntime::Fake {
        bail!("operator quota config is not valid for the nonpublishable Fake supervisor runtime");
    }
    if let Some(quota_context) = &quota_context {
        budget_ledger
            .attach_quota_config(&repo, options.run_id.as_str(), &quota_context.config)
            .context("failed to attach operator quota config to the run budget ledger")?;
    }
    let admission_policy_input = SupervisorAdmissionPolicyInput::resolve_with_quota(
        &repo,
        max_concurrent_children,
        plan_metadata.admission,
        options.admission_overrides,
        quota_context.as_ref(),
    )?;
    let max_concurrent_children = admission_policy_input.resolved_bound;
    resolve_preselection_objective_profile(&repo, &mut plan_metadata)?;
    let mut assignment_shapes = AssignmentSelectionShapes::validate(
        &plan,
        &validated_scheduler_assignment_schedule(&plan, &plan_metadata)?,
        plan_metadata.resolved_routing_policy.as_ref(),
    )?
    .with_researcher_source_inputs(&assignment_metadata.source_inputs);
    // Freeze launch authority for an approved O1 revision alongside the initial Worker roles.
    assignment_shapes.contract_revision = plan_metadata.contract_first.is_some()
        && plan.assignments.len() < plan.max_child_assignments;
    let mut selector_plan = plan.clone();
    selector_plan.assignments = selector_plan
        .assignments
        .into_iter()
        .zip(&preclaim_decisions)
        .filter_map(|(assignment, decision)| decision.allows_path_claim().then_some(assignment))
        .collect();
    let selection = if selector_plan.assignments.is_empty() {
        no_dispatch_selection_resolution(&plan, runtime, execution_runtime)
    } else {
        initialize_supervisor_selection_from_prepared_metadata(
            &mut selector_plan,
            &mut plan_metadata,
            PreparedSupervisorSelectionRequest {
                assignment_shapes: Some(&assignment_shapes),
                repo: &repo,
                current_run: Some(&options.run_id),
                codex_bin: (runtime == SupervisorRuntime::Codex)
                    .then_some(options.codex_bin.as_path()),
                runtime,
                execution_runtime,
                runtime_model_catalog: &runtime_model_catalog,
                admission_policy_input: &admission_policy_input,
                quota: SupervisorQuotaSelectionInput {
                    context: quota_context.as_ref(),
                    ledger: Some(&budget_ledger),
                },
            },
        )?
    };
    if selection.selection_preflight_failure.is_none() {
        if let Some(config) = super::decision_shadow::decision_provider_from_env()? {
            for record in super::decision_shadow::shadow_decision_records(
                &config,
                &plan.task,
                &selection.decisions,
            ) {
                artifact_writer.write_json(
                    super::decision_shadow::shadow_record_path(&record),
                    &record,
                    ArtifactFileDisposition::PrivateEvidence,
                )?;
            }
        }
    }
    if selection.selection_preflight_failure.is_none() && !selector_plan.assignments.is_empty() {
        plan.role_models = selector_plan.role_models;
        plan.review_lenses = selector_plan.review_lenses;
        let mut selected_viable_assignments = selector_plan.assignments.iter();
        for (assignment, decision) in plan.assignments.iter_mut().zip(&preclaim_decisions) {
            if !decision.allows_path_claim() {
                continue;
            }
            let selected = selected_viable_assignments.next().with_context(|| {
                format!(
                    "selector-resolved viable assignment list ended before assignment '{}'",
                    assignment.id
                )
            })?;
            if selected.id != assignment.id {
                bail!(
                    "selector-resolved viable assignment '{}' does not match original assignment '{}'",
                    selected.id,
                    assignment.id
                );
            }
            assignment.runtime = selected.runtime;
        }
        if selected_viable_assignments.next().is_some() {
            bail!("selector-resolved viable assignment list contains an unmatched assignment");
        }
    }
    let evidence_only_reaudit = plan_metadata
        .evidence_only_reaudit
        .as_ref()
        .map(|operation| {
            let assignment = plan
                .assignments
                .first()
                .context("evidence-only re-audit plan has no assignment")?;
            verify_evidence_only_reaudit_source(
                &repo,
                operation,
                assignment,
                plan_metadata.task_routing_assessment.as_ref(),
            )
        })
        .transpose()?;
    let assignment_schedule = validated_scheduler_assignment_schedule(&plan, &plan_metadata)?;
    let primary_base = current_head_oid(&repo)?;
    let normalized_plan_sha256 = normalized_supervisor_plan_sha256(
        &requested_plan,
        &consultant,
        &assignment_metadata,
        &plan_metadata,
    )?;
    let checkpoint_writer = SupervisorCheckpointWriter::create(
        &repo,
        SupervisorCheckpointPreparation::new(
            &options.run_id,
            &primary_base,
            normalized_plan_sha256,
            max_concurrent_children,
            &requested_plan,
            artifact_writer.resume_binding()?,
            budget_ledger.report()?,
        )
        .with_inbox_pr_source_head(worktree_creation.expected_inbox_pr_source_head()),
    )?;
    super::sharded_exploration::write_authenticated_manifest(
        &repo,
        &mut artifact_writer,
        &options.run_id,
        plan_metadata.shard_manifest.as_deref(),
    )?;
    let run_dir = artifact_writer.run_dir().to_path_buf();
    let dirs = RunDirs::for_writer(&artifact_writer);
    let manager = WorktreeManager::new(&repo);
    Ok(PreparedSupervisorRun {
        plan,
        requested_plan,
        consultant,
        assignment_metadata,
        plan_metadata,
        max_concurrent_children,
        admission_policy_input,
        runtime_model_catalog,
        selection_mode: selection.mode,
        selection_decisions: selection.decisions,
        selection_preflight_failure: selection.selection_preflight_failure,
        automatic_selection_state: selection.automatic_state,
        preclaim_decisions,
        preclaim_evidence,
        budget_ledger,
        runtime,
        repo,
        assignment_schedule,
        evidence_only_reaudit,
        artifact_writer,
        checkpoint_writer,
        run_dir,
        dirs,
        manager,
        _process_registration: process_registration,
    })
}

pub(super) struct PreparedSupervisorSelectionRequest<'a> {
    pub(super) assignment_shapes: Option<&'a AssignmentSelectionShapes>,
    pub(super) repo: &'a Path,
    pub(super) current_run: Option<&'a RunId>,
    pub(super) runtime: SupervisorRuntime,
    /// Primary Codex executable, if Codex is primary; secondary Codex uses its default.
    pub(super) codex_bin: Option<&'a Path>,
    pub(super) execution_runtime: SupervisorExecutionRuntime,
    pub(super) runtime_model_catalog: &'a RuntimeModelCatalogAcquisition,
    pub(super) admission_policy_input: &'a SupervisorAdmissionPolicyInput,
    pub(super) quota: SupervisorQuotaSelectionInput<'a>,
}

#[cfg(target_os = "linux")]
fn cam_provider_id_for_supervisor_runtime(runtime: SupervisorRuntime) -> Option<&'static str> {
    match runtime {
        SupervisorRuntime::Grok => Some("grok-cli"),
        SupervisorRuntime::Codex => Some("codex-cli"),
        SupervisorRuntime::GeminiCli => Some("gemini-cli"),
        SupervisorRuntime::ClaudeCode => Some("claude-code"),
        SupervisorRuntime::Cursor => Some("cursor"),
        SupervisorRuntime::Vibe => Some("vibe-cli"),
        SupervisorRuntime::Antigravity => Some("antigravity-cli"),
        SupervisorRuntime::DeepSeek | SupervisorRuntime::Fake => None,
    }
}

#[cfg(all(test, target_os = "linux"))]
const CAM_FIXTURE_CODEX_VERSION: &str = "0.179.0";

#[cfg(all(test, target_os = "linux"))]
pub(super) struct CamObserveTestHarness {
    trusted_codex_version: &'static str,
    registry: StoredAccountRegistry,
    adapter: Box<dyn coding_agent_manager_lib::providers::ProviderAdapter>,
    secondary_adapter: Option<Box<dyn coding_agent_manager_lib::providers::ProviderAdapter>>,
    advertised: Option<AdvertisedCatalogSet>,
    resolved_auditor: Option<SupervisorSelectionEvent>,
    _root: tempfile::TempDir,
}

#[cfg(all(test, target_os = "linux"))]
pub(super) struct CamObserveTestGuard {
    previous: Option<Arc<CamObserveTestHarness>>,
    _thread_affinity: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static CAM_OBSERVE_TEST_OVERRIDE: RefCell<Option<Arc<CamObserveTestHarness>>> =
        const { RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
fn activate_cam_observe_test_harness(harness: CamObserveTestHarness) -> CamObserveTestGuard {
    install_captured_cam_observe_test_harness(Some(Arc::new(harness)))
}

// Share fixture custody, not an observation snapshot: Core re-reads the same
// selected registry and invokes the same provider adapter on every observation.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn captured_cam_observe_test_harness() -> Option<Arc<CamObserveTestHarness>> {
    CAM_OBSERVE_TEST_OVERRIDE.with(|cell| cell.borrow().clone())
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn pricing_fixture_account() -> Result<Option<String>> {
    let binding = captured_cam_observe_test_harness()
        .map(|fixture| {
            fixture
                .registry
                .selected_binding("codex-cli")
                .map(|binding| binding.map(|binding| binding.account_id))
        })
        .transpose()?;
    Ok(binding.flatten())
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_captured_cam_observe_test_harness(
    harness: Option<Arc<CamObserveTestHarness>>,
) -> CamObserveTestGuard {
    let previous = CAM_OBSERVE_TEST_OVERRIDE.with(|cell| cell.replace(harness));
    CamObserveTestGuard {
        previous,
        _thread_affinity: std::marker::PhantomData,
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for CamObserveTestGuard {
    fn drop(&mut self) {
        CAM_OBSERVE_TEST_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = self.previous.take();
        });
    }
}

// Explicit nonlive account input for the positive injected Verified fixtures.
// Unknown access stays unknown; the ordinary policy and selector remain authoritative.
#[cfg(all(test, target_os = "linux"))]
pub(super) struct PositiveInjectedCamFixtureGuard<'a> {
    _cam: CamObserveTestGuard,
    _owner: &'a tempfile::TempDir,
    _same_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_positive_injected_cam_fixture<'a>(
    owner: &'a tempfile::TempDir,
    supplied: &RuntimeModelCatalog,
) -> Result<PositiveInjectedCamFixtureGuard<'a>> {
    use coding_agent_manager_lib::account_authority::{
        validate_observed_models, ModelAccessOutcome, ModelsObservation, ObservedModel,
    };
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};

    if CAM_OBSERVE_TEST_OVERRIDE.with(|slot| slot.borrow().is_some()) {
        bail!("positive injected CAM fixture must not replace an existing observation control");
    }
    let RuntimeModelCatalog::Codex(catalog) = supplied else {
        bail!("positive injected CAM fixture requires its supplied Codex catalog");
    };
    let priors = super::selection_bridge::selector_priors_with_terminal_worker_economics()?;
    let mut models = Vec::new();
    for prior in priors
        .models
        .iter()
        .filter(|prior| prior.runtime == "codex" && catalog.contains(&prior.model))
    {
        // The caller explicitly opts into this synthetic menu. Reuse its existing
        // fixture priors (including held overlays), never invent a vendor default.
        let supported = match catalog.effort_metadata(&prior.model) {
            Some(metadata) => metadata
                .supported
                .clone()
                .context("fixture catalog has unknown supported efforts")?,
            None => prior
                .class_fit
                .iter()
                .map(|fit| fit.effort.as_str().to_string())
                .chain(
                    prior
                        .authority_evidence
                        .iter()
                        .map(|evidence| evidence.effort.as_str().to_string()),
                )
                .chain(
                    prior
                        .strong_gate_fallback_efforts
                        .iter()
                        .map(|effort| effort.as_str().to_string()),
                )
                .collect::<BTreeSet<_>>(),
        };
        if supported.is_empty() {
            continue;
        }
        models.push(ObservedModel {
            model_id: prior.model.clone(),
            supported_efforts: Some(supported.into_iter().collect()),
            default_effort: catalog
                .effort_metadata(&prior.model)
                .and_then(|metadata| metadata.default.clone()),
            access: ModelAccessOutcome::UnknownAccess,
        });
    }
    let models = ModelsObservation {
        models,
        provenance: None,
    };
    validate_observed_models(&models).map_err(anyhow::Error::msg)?;

    let root = tempfile::tempdir_in(owner.path())?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&root.path().join("data")));
    registry.begin_add(
        "codex-cli",
        "synthetic-positive-injected",
        "Synthetic fixture only",
        AuthKind::OAuth,
        StoredAccountMaterial::VendorHome,
    )?;
    registry.complete_add("codex-cli", "synthetic-positive-injected")?;
    registry.select_complete_revision("codex-cli", "synthetic-positive-injected", None)?;
    let cam = activate_cam_observe_test_harness(CamObserveTestHarness {
        trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
        registry,
        secondary_adapter: None,
        adapter: Box::new(ConcurrentFixtureCodexObservation { models }),
        advertised: None,
        resolved_auditor: None,
        _root: root,
    });
    Ok(PositiveInjectedCamFixtureGuard {
        _cam: cam,
        _owner: owner,
        _same_thread: std::marker::PhantomData,
    })
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_positive_injected_mixed_runtime_fixture<'a>(
    owner: &'a tempfile::TempDir,
    catalog: &RuntimeModelCatalog,
) -> Result<PositiveInjectedCamFixtureGuard<'a>> {
    use crate::runtime_adapter::grok::{
        inject_grok_advertised_catalog, GrokModelCatalog, GrokModelCatalogEntry,
    };
    use coding_agent_manager_lib::{
        account_authority::{ModelAccessOutcome, ModelsObservation, ObservedModel},
        model::{AuthKind, StoredAccountMaterial},
    };
    let guard = install_positive_injected_cam_fixture(owner, catalog)?;
    CAM_OBSERVE_TEST_OVERRIDE.with(|slot| -> Result<()> {
        let mut slot = slot.borrow_mut();
        let harness = Arc::get_mut(slot.as_mut().context("installed fixture")?)
            .context("exclusive mixed fixture setup")?;
        harness.registry.begin_add(
            "grok-cli",
            "synthetic-worker",
            "Synthetic Worker",
            AuthKind::OAuth,
            StoredAccountMaterial::VendorHome,
        )?;
        harness
            .registry
            .complete_add("grok-cli", "synthetic-worker")?;
        harness
            .registry
            .select_complete_revision("grok-cli", "synthetic-worker", None)?;
        harness.secondary_adapter = Some(Box::new(GrokReviewFixtureObservation {
            models: ModelsObservation {
                models: vec![ObservedModel {
                    model_id: "grok-4.6".into(),
                    supported_efforts: Some(vec!["xhigh".into()]),
                    default_effort: Some("xhigh".into()),
                    access: ModelAccessOutcome::UnknownAccess,
                }],
                provenance: None,
            },
        }));
        let catalog = GrokModelCatalog::from_injected_entries([GrokModelCatalogEntry::new(
            "grok-4.6",
            "Synthetic Worker",
        )?])?;
        let advertised = inject_grok_advertised_catalog(
            catalog,
            Some(1_787_240_463_000),
            b"synthetic-mixed-executable-test-only",
        )?;
        harness.advertised = Some(AdvertisedCatalogSet::with_grok(advertised));
        Ok(())
    })?;
    Ok(guard)
}

// A repository-root loan for this one real libtest child. This is fixture custody,
// never an account, process-launch, selection or publication grant.
#[cfg(all(test, target_os = "linux"))]
const CONCURRENT_HOLDER_TEST: &str = "supervise::tests::scheduler::external_termination_named_conflict_release_and_reacquisition_form_one_recovery_sequence";
#[cfg(all(test, target_os = "linux"))]
const CONCURRENT_CUSTODY_WITNESS: &str = "concurrent-holder-custody.json";
#[cfg(all(test, target_os = "linux"))]
const CONCURRENT_CUSTODY_LOCK: &str = "concurrent-holder-custody.lock";
#[cfg(all(test, target_os = "linux"))]
const MAX_CONCURRENT_CUSTODY_BYTES: u64 = 64 * 1024;

#[cfg(all(test, target_os = "linux"))]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConcurrentCustodyWitness {
    version: u8,
    test: String,
    parent_pid: u32,
    parent_incarnation: String,
    root: PathBuf,
    root_identity: crate::safe_state::FileIdentity,
    repo: PathBuf,
    repo_identity: crate::safe_state::FileIdentity,
    // Readiness does not exist yet: bind its existing parent and future path only.
    ready: PathBuf,
    run: String,
    inputs: [String; 3],
    witness_identity: crate::safe_state::FileIdentity,
    lock_identity: crate::safe_state::FileIdentity,
}

#[cfg(all(test, target_os = "linux"))]
fn concurrent_custody_inputs(
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    assessment: &TaskRoutingAssessment,
) -> Result<[String; 3]> {
    assessment.validate_for_task(frozen, &plan.task)?;
    Ok([
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(plan)?),
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(frozen)?),
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(assessment)?),
    ])
}

#[cfg(all(test, target_os = "linux"))]
fn verify_concurrent_custody_root(root: &crate::safe_state::SafeRoot) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    root.verify()?;
    let metadata = std::fs::symlink_metadata(root.path())?;
    // SAFETY: geteuid reads only the calling process's effective UID.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || *root.identity()
            != (crate::safe_state::FileIdentity {
                device: metadata.dev(),
                file: metadata.ino(),
            })
    {
        bail!("inherited concurrent fixture root is not the pinned private directory");
    }
    root.verify()
}

#[cfg(all(test, target_os = "linux"))]
fn concurrent_custody_ready(root: &crate::safe_state::SafeRoot, ready: &Path) -> Result<PathBuf> {
    if ready.parent() != Some(root.path())
        || ready.file_name() != Some(std::ffi::OsStr::new("issue-51-supervise-holder-ready"))
    {
        bail!("inherited concurrent fixture readiness path differs");
    }
    root.direct_child("issue-51-supervise-holder-ready")
}

#[cfg(all(test, target_os = "linux"))]
pub(super) struct ParentConcurrentFixtureCustody<'a> {
    witness: PathBuf,
    _root: crate::safe_state::SafeRoot,
    _repo: crate::safe_state::SafeRoot,
    _lock: crate::safe_state::KernelStateLock,
    _policy: crate::selection::routing_policy::RoutingPolicyGuard,
    _owner: &'a tempfile::TempDir,
}

#[cfg(all(test, target_os = "linux"))]
impl<'a> ParentConcurrentFixtureCustody<'a> {
    pub(super) fn create(
        plan: &SupervisorPlan,
        options: &SupervisorRunOptions,
        metadata: &SupervisorPlanMetadata,
        owner: &'a tempfile::TempDir,
        ready: &Path,
        policy: crate::selection::routing_policy::RoutingPolicyGuard,
    ) -> Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let root = crate::safe_state::SafeRoot::open_existing(owner.path())?;
        verify_concurrent_custody_root(&root)?;
        let repo = crate::safe_state::SafeRoot::open_existing(&options.repo)?;
        if !repo.path().starts_with(root.path()) || options.runtime != SupervisorRuntime::Codex {
            bail!("parent concurrent fixture requires its original owned Codex repository");
        }
        let ready = concurrent_custody_ready(&root, ready)?;
        match std::fs::symlink_metadata(&ready) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => bail!("parent concurrent fixture readiness must still be absent"),
        }
        let frozen = metadata
            .resolved_routing_policy
            .as_ref()
            .context("fixture frozen policy")?;
        let assessment = metadata
            .task_routing_assessment
            .as_ref()
            .context("fixture assessment")?;
        if crate::selection::routing_policy::current_routing_policy().as_ref() != Some(frozen) {
            bail!("parent concurrent fixture requires its held frozen policy");
        }
        let parent_pid = std::process::id();
        let parent_incarnation = crate::agent_lifecycle::process_start_time(parent_pid)?;
        let lock =
            crate::safe_state::KernelStateLock::acquire_direct(&root, CONCURRENT_CUSTODY_LOCK)?;
        let witness = root.direct_child(CONCURRENT_CUSTODY_WITNESS)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&witness)?;
        let file_metadata = file.metadata()?;
        let data = ConcurrentCustodyWitness {
            version: 1,
            test: CONCURRENT_HOLDER_TEST.to_string(),
            parent_pid,
            parent_incarnation,
            root: root.path().to_path_buf(),
            root_identity: root.identity().clone(),
            repo: repo.path().to_path_buf(),
            repo_identity: repo.identity().clone(),
            ready,
            run: options.run_id.as_str().to_owned(),
            inputs: concurrent_custody_inputs(plan, frozen, assessment)?,
            witness_identity: crate::safe_state::FileIdentity {
                device: file_metadata.dev(),
                file: file_metadata.ino(),
            },
            lock_identity: lock.identity().clone(),
        };
        let bytes = serde_json::to_vec(&data)?;
        if bytes.len() as u64 > MAX_CONCURRENT_CUSTODY_BYTES {
            bail!("parent concurrent fixture custody witness exceeds its bound");
        }
        file.write_all(&bytes)?;
        file.sync_all()?;
        lock.verify_direct_binding(&root)?;
        repo.verify()?;
        verify_concurrent_custody_root(&root)?;
        Ok(Self {
            witness,
            _root: root,
            _repo: repo,
            _lock: lock,
            _policy: policy,
            _owner: owner,
        })
    }

    pub(super) fn witness_path(&self) -> &Path {
        &self.witness
    }
}

#[cfg(all(test, target_os = "linux"))]
#[derive(Clone)]
pub(super) struct InheritedConcurrentFixtureRoot {
    root: crate::safe_state::SafeRoot,
    repo: crate::safe_state::SafeRoot,
    witness_path: PathBuf,
    witness: ConcurrentCustodyWitness,
}

#[cfg(all(test, target_os = "linux"))]
impl InheritedConcurrentFixtureRoot {
    fn read_witness(path: &Path) -> Result<ConcurrentCustodyWitness> {
        use std::os::unix::fs::MetadataExt;
        let mut identity = None;
        let bytes = crate::safe_state::BoundedRegularReader::read_tree_no_follow_validated(
            path,
            MAX_CONCURRENT_CUSTODY_BYTES,
            |metadata| {
                // SAFETY: geteuid reads only the calling process's effective UID.
                if metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0
                    || metadata.nlink() != 1
                {
                    bail!("inherited concurrent fixture witness is not private single-link data");
                }
                let observed = crate::safe_state::FileIdentity {
                    device: metadata.dev(),
                    file: metadata.ino(),
                };
                if identity.as_ref().is_some_and(|prior| prior != &observed) {
                    bail!("inherited concurrent fixture witness identity changed");
                }
                identity = Some(observed);
                Ok(())
            },
        )?;
        let witness: ConcurrentCustodyWitness = serde_json::from_slice(&bytes)?;
        if identity.as_ref() != Some(&witness.witness_identity) {
            bail!("inherited concurrent fixture witness identity differs");
        }
        Ok(witness)
    }

    pub(super) fn open(
        plan: &SupervisorPlan,
        options: &SupervisorRunOptions,
        metadata: &SupervisorPlanMetadata,
        root: &Path,
        ready: &Path,
        witness_path: &Path,
    ) -> Result<Self> {
        let root = crate::safe_state::SafeRoot::open_existing(root)?;
        let repo = crate::safe_state::SafeRoot::open_existing(&options.repo)?;
        if witness_path != root.direct_child(CONCURRENT_CUSTODY_WITNESS)?
            || !repo.path().starts_with(root.path())
        {
            bail!("inherited concurrent fixture paths are outside parent custody");
        }
        let witness = Self::read_witness(witness_path)?;
        if witness.ready != concurrent_custody_ready(&root, ready)? {
            bail!("inherited concurrent fixture readiness binding differs");
        }
        let inherited = Self {
            root,
            repo,
            witness_path: witness_path.to_path_buf(),
            witness,
        };
        inherited.verify(
            plan,
            &options.run_id,
            &options.repo,
            metadata
                .resolved_routing_policy
                .as_ref()
                .context("fixture frozen policy")?,
            metadata
                .task_routing_assessment
                .as_ref()
                .context("fixture assessment")?,
        )?;
        Ok(inherited)
    }

    fn verify(
        &self,
        plan: &SupervisorPlan,
        run: &RunId,
        repo: &Path,
        frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
        assessment: &TaskRoutingAssessment,
    ) -> Result<()> {
        use crate::safe_state::{BoundedRegularReader, ExistingExclusiveLock, KernelStateLock};
        verify_concurrent_custody_root(&self.root)?;
        self.repo.verify()?;
        let witness = Self::read_witness(&self.witness_path)?;
        if witness != self.witness
            || witness.version != 1
            || witness.test != CONCURRENT_HOLDER_TEST
            || witness.root != self.root.path()
            || witness.root_identity != *self.root.identity()
            || witness.repo != self.repo.path()
            || witness.repo_identity != *self.repo.identity()
            || witness.repo != repo
            || witness.run != run.as_str()
            || witness.inputs != concurrent_custody_inputs(plan, frozen, assessment)?
        {
            bail!("inherited concurrent fixture input binding differs");
        }
        let lock_path = self.root.direct_child(CONCURRENT_CUSTODY_LOCK)?;
        if BoundedRegularReader::identity(&lock_path)? != witness.lock_identity {
            bail!("inherited concurrent fixture custody lock identity differs");
        }
        match KernelStateLock::try_acquire_existing_exclusive_direct(
            &self.root,
            CONCURRENT_CUSTODY_LOCK,
        )? {
            ExistingExclusiveLock::Busy => {}
            ExistingExclusiveLock::Missing | ExistingExclusiveLock::Acquired(_) => {
                bail!("inherited concurrent fixture custody is not held");
            }
        }
        if BoundedRegularReader::identity(&lock_path)? != witness.lock_identity {
            bail!("inherited concurrent fixture custody lock identity changed");
        }
        // Busy is contention, not a PID proof. Check actual parentage/incarnation too.
        // The parent-side borrowed owner and KillOnDrop/reap order hold the fixture loan.
        // SAFETY: getppid reads only the calling process's actual parent PID.
        let parent_pid = unsafe { libc::getppid() };
        if parent_pid <= 0
            || parent_pid as u32 != witness.parent_pid
            || !crate::agent_lifecycle::supported_process_start_time(
                witness.parent_pid,
                &witness.parent_incarnation,
            )
            || crate::agent_lifecycle::process_start_time(witness.parent_pid)?
                != witness.parent_incarnation
        {
            bail!("inherited concurrent fixture parent incarnation differs");
        }
        Ok(())
    }
}

// Explicit, nonlive selection evidence for an opted-in injected concurrency fixture.
// This does not grant process, account-login, worktree or publication authority.
#[cfg(all(test, target_os = "linux"))]
struct SelectedConcurrentFixture {
    run: RunId,
    repo: PathBuf,
    plan: SupervisorPlan,
    catalog: CodexRuntimeModelCatalog,
    assessment: TaskRoutingAssessment,
    frozen: crate::selection::routing_policy::FrozenRoutingPolicy,
    inherited: Option<InheritedConcurrentFixtureRoot>,
    budget_bootstrap: Option<ConcurrentBudgetBootstrap>,
}

#[cfg(all(test, target_os = "linux"))]
#[derive(Clone)]
struct ConcurrentBudgetBootstrap {
    model: String,
    effort: ReasoningEffort,
    concurrency: usize,
    prior: crate::selection::OperatorPriorDataProvenance,
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static SELECTED_CONCURRENT_FIXTURE: RefCell<Option<SelectedConcurrentFixture>> =
        const { RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(super) struct SelectedConcurrentFixtureGuard<'a> {
    #[cfg(target_os = "linux")]
    previous: Option<SelectedConcurrentFixture>,
    #[cfg(target_os = "linux")]
    _cam: CamObserveTestGuard,
    _policy: crate::selection::routing_policy::RoutingPolicyGuard,
    _owner: &'a tempfile::TempDir,
    _inherited: Option<&'a InheritedConcurrentFixtureRoot>,
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for SelectedConcurrentFixtureGuard<'_> {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        SELECTED_CONCURRENT_FIXTURE.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
struct ConcurrentFixtureCodexObservation {
    models: coding_agent_manager_lib::account_authority::ModelsObservation,
}

#[cfg(all(test, target_os = "linux"))]
impl coding_agent_manager_lib::providers::ProviderAdapter for ConcurrentFixtureCodexObservation {
    fn id(&self) -> &'static str {
        "codex-cli"
    }

    fn descriptor(&self) -> coding_agent_manager_lib::model::ProviderDescriptor {
        use coding_agent_manager_lib::model::{
            AuthKind, InstallState, Maturity, ProviderDescriptor,
        };
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "Synthetic concurrent fixture (not a live provider)".to_string(),
            vendor: "test".to_string(),
            auth_kinds: vec![AuthKind::OAuth],
            maturity: Maturity::Experimental,
            install_state: InstallState::Unknown,
            capabilities: Vec::new(),
        }
    }

    fn config_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn detect(&self) -> coding_agent_manager_lib::model::InstallState {
        coding_agent_manager_lib::model::InstallState::Unknown
    }

    fn list_accounts(
        &self,
    ) -> coding_agent_manager_lib::error::Result<Vec<coding_agent_manager_lib::model::Account>>
    {
        Ok(Vec::new())
    }

    fn activate_account(&self, _account: &str) -> coding_agent_manager_lib::error::Result<()> {
        Err(coding_agent_manager_lib::error::Error::NotImplemented(
            "synthetic concurrent fixture activation",
        ))
    }

    fn quota_for_account(
        &self,
        _account: &coding_agent_manager_lib::model::StoredAccountMetadata,
    ) -> coding_agent_manager_lib::error::Result<Vec<coding_agent_manager_lib::model::QuotaSnapshot>>
    {
        Ok(Vec::new())
    }

    fn observe_models_for_account(
        &self,
        _account: &coding_agent_manager_lib::model::StoredAccountMetadata,
    ) -> coding_agent_manager_lib::error::Result<
        coding_agent_manager_lib::account_authority::CategoryObservation<
            coding_agent_manager_lib::account_authority::ModelsObservation,
        >,
    > {
        Ok(
            coding_agent_manager_lib::account_authority::CategoryObservation::observed(
                self.models.clone(),
            ),
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
struct GrokReviewFixtureObservation {
    models: coding_agent_manager_lib::account_authority::ModelsObservation,
}

#[cfg(all(test, target_os = "linux"))]
impl coding_agent_manager_lib::providers::ProviderAdapter for GrokReviewFixtureObservation {
    fn id(&self) -> &'static str {
        "grok-cli"
    }

    fn descriptor(&self) -> coding_agent_manager_lib::model::ProviderDescriptor {
        use coding_agent_manager_lib::model::{
            AuthKind, InstallState, Maturity, ProviderDescriptor,
        };
        ProviderDescriptor {
            id: self.id().to_string(),
            display_name: "Synthetic Grok review-cost fixture (not a live provider)".to_string(),
            vendor: "test".to_string(),
            auth_kinds: vec![AuthKind::OAuth],
            maturity: Maturity::Experimental,
            install_state: InstallState::Unknown,
            capabilities: Vec::new(),
        }
    }

    fn config_paths(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    fn detect(&self) -> coding_agent_manager_lib::model::InstallState {
        coding_agent_manager_lib::model::InstallState::Unknown
    }

    fn list_accounts(
        &self,
    ) -> coding_agent_manager_lib::error::Result<Vec<coding_agent_manager_lib::model::Account>>
    {
        Ok(Vec::new())
    }

    fn activate_account(&self, _account: &str) -> coding_agent_manager_lib::error::Result<()> {
        Err(coding_agent_manager_lib::error::Error::NotImplemented(
            "synthetic Grok review-cost fixture activation",
        ))
    }

    fn quota_for_account(
        &self,
        _account: &coding_agent_manager_lib::model::StoredAccountMetadata,
    ) -> coding_agent_manager_lib::error::Result<Vec<coding_agent_manager_lib::model::QuotaSnapshot>>
    {
        Ok(Vec::new())
    }

    fn observe_models_for_account(
        &self,
        _account: &coding_agent_manager_lib::model::StoredAccountMetadata,
    ) -> coding_agent_manager_lib::error::Result<
        coding_agent_manager_lib::account_authority::CategoryObservation<
            coding_agent_manager_lib::account_authority::ModelsObservation,
        >,
    > {
        Ok(
            coding_agent_manager_lib::account_authority::CategoryObservation::observed(
                self.models.clone(),
            ),
        )
    }
}

// A known-access observation for a synthetic selected account, never a live
// Grok entitlement or billing claim. Normal observe/freeze and selector gates apply.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_selected_grok_review_fixture<'a>(
    owner: &'a tempfile::TempDir,
    fixture_model: &str,
    supported_efforts: &[ReasoningEffort],
) -> Result<PositiveInjectedCamFixtureGuard<'a>> {
    use coding_agent_manager_lib::account_authority::{
        ModelAccessBasis, ModelAccessOutcome, ModelCatalogProvenance, ModelCatalogSourceKind,
        ModelsObservation, ObservedModel,
    };
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};

    if CAM_OBSERVE_TEST_OVERRIDE.with(|slot| slot.borrow().is_some()) {
        bail!("Grok review fixture must not replace an existing CAM observation control");
    }
    let menu: BTreeSet<String> = supported_efforts
        .iter()
        .map(|effort| effort.as_str().to_string())
        .collect();
    if menu.is_empty() {
        bail!("synthetic Grok review fixture requires a nonempty supported-effort menu");
    }
    let default_effort = if menu.len() == 1 {
        menu.iter().next().cloned()
    } else {
        None
    };
    let root = tempfile::tempdir_in(owner.path())?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&root.path().join("data")));
    registry.begin_add(
        "grok-cli",
        "synthetic-review-cost",
        "Synthetic review-cost account only",
        AuthKind::OAuth,
        StoredAccountMaterial::VendorHome,
    )?;
    registry.complete_add("grok-cli", "synthetic-review-cost")?;
    registry.select_complete_revision("grok-cli", "synthetic-review-cost", None)?;
    let binding = registry
        .selected_binding("grok-cli")?
        .context("synthetic Grok review fixture selected account")?;
    let models = ModelsObservation {
        models: vec![ObservedModel {
            model_id: fixture_model.to_string(),
            default_effort,
            supported_efforts: Some(menu.into_iter().collect()),
            access: ModelAccessOutcome::Available,
        }],
        provenance: Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::AuthenticatedCatalog,
            fetched_at: Some("2026-09-19T00:00:00Z".to_string()),
            client_version: None,
            stale: false,
            principal_binding: Some(binding),
            access_basis: Some(ModelAccessBasis::ConfirmedModelEntitlement),
        }),
    };
    coding_agent_manager_lib::account_authority::validate_observed_models(&models)
        .map_err(anyhow::Error::msg)?;
    let cam = activate_cam_observe_test_harness(CamObserveTestHarness {
        trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
        registry,
        secondary_adapter: None,
        adapter: Box::new(GrokReviewFixtureObservation { models }),
        advertised: None,
        resolved_auditor: None,
        _root: root,
    });
    Ok(PositiveInjectedCamFixtureGuard {
        _cam: cam,
        _owner: owner,
        _same_thread: std::marker::PhantomData,
    })
}

// Associate the licensed scenario's already-held genuine account with the exact
// NonpublishableSimulation source run. No second CAM observer is installed.
#[cfg(all(test, target_os = "linux"))]
pub(super) struct SelectedLicensedSourceFixtureGuard<'scope, 'owner> {
    previous: Option<SelectedConcurrentFixture>,
    _parent_acceptance: &'scope super::InjectedSupervisorParentAcceptanceGuard<'owner>,
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for SelectedLicensedSourceFixtureGuard<'_, '_> {
    fn drop(&mut self) {
        SELECTED_CONCURRENT_FIXTURE.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn bind_selected_licensed_source_fixture<'scope, 'owner>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &RuntimeModelCatalog,
    metadata: SupervisorPlanMetadata,
    parent_acceptance: &'scope super::InjectedSupervisorParentAcceptanceGuard<'owner>,
) -> Result<SelectedLicensedSourceFixtureGuard<'scope, 'owner>> {
    let repo = options.repo.canonicalize()?;
    let [assignment] = plan.assignments.as_slice() else {
        bail!("licensed source fixture requires exactly one original child");
    };
    let [lens] = plan.review_lenses.as_slice() else {
        bail!("licensed source fixture requires its single parent-acceptance contract");
    };
    let RuntimeModelCatalog::Codex(catalog) = catalog else {
        bail!("licensed source fixture requires its actual Codex catalog");
    };
    if options.runtime != SupervisorRuntime::Codex
        || !repo.starts_with(parent_acceptance._account._owner.path().canonicalize()?)
        || !plan.role_models.is_empty()
        || assignment.role != AgentRole::ChildOrchestrator
        || assignment.phase != AssignmentPhase::Execution
        || assignment.effective_role_category() != RoleCategory::DelegatingCoordinator
        || assignment.assigned_paths.is_empty()
        || assignment
            .runtime
            .is_some_and(|runtime| runtime != SupervisorRuntime::Codex)
        || assignment.worker_assignments.iter().any(|worker| {
            worker.role != AgentRole::Worker
                || worker.effective_role_category() != RoleCategory::NonDelegatingTerminalWorker
                || worker.assigned_paths.is_empty()
                || worker
                    .assigned_paths
                    .iter()
                    .any(|path| !assignment.assigned_paths.contains(path))
        })
        || lens.id != "parent-acceptance"
        || lens.information_scope != ReviewInformationScope::FullChildTranscript
    {
        bail!(
            "licensed source fixture requires owned default-role Codex subjects and bounded workers"
        );
    }
    let ReviewLensBackendConfig::Model {
        model,
        reasoning_effort: Some(effort),
        ..
    } = &lens.backend
    else {
        bail!("licensed source fixture requires its normally selected executable lens");
    };
    if !catalog.contains(model)
        || ReasoningEffort::parse(effort).is_none()
        || super::test_runtime_model_catalog(plan, options.runtime)?
            != RuntimeModelCatalog::Codex(catalog.clone())
    {
        bail!("licensed source fixture must retain its complete actual catalog and lens effort");
    }
    let frozen = metadata
        .resolved_routing_policy
        .context("licensed source frozen policy")?;
    let assessment = metadata
        .task_routing_assessment
        .context("licensed source parsed assessment")?;
    assessment.validate_for_task(&frozen, &plan.task)?;
    if crate::selection::routing_policy::current_routing_policy().as_ref() != Some(&frozen)
        || !CAM_OBSERVE_TEST_OVERRIDE.with(|slot| slot.borrow().is_some())
    {
        bail!("licensed source fixture requires its held policy and selected-account observer");
    }
    let fixture = SelectedConcurrentFixture {
        run: options.run_id.clone(),
        repo,
        plan: plan.clone(),
        catalog: catalog.clone(),
        assessment,
        frozen,
        inherited: None,
        budget_bootstrap: None,
    };
    let previous = SELECTED_CONCURRENT_FIXTURE.with(|slot| slot.borrow_mut().replace(fixture));
    Ok(SelectedLicensedSourceFixtureGuard {
        previous,
        _parent_acceptance: parent_acceptance,
    })
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_selected_nested_review_fixture<'a>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &CodexRuntimeModelCatalog,
    metadata: SupervisorPlanMetadata,
    owner: &'a tempfile::TempDir,
    policy: crate::selection::routing_policy::RoutingPolicyGuard,
    effort: ReasoningEffort,
) -> Result<SelectedConcurrentFixtureGuard<'a>> {
    let repo = options.repo.canonicalize()?;
    let [assignment, pending @ ..] = plan.assignments.as_slice() else {
        bail!("nested review fixture requires an authored nested child");
    };
    // Single-lens budget lifecycle cases also retain one pending ordinary child.
    // The existing two/three-lens fixtures still require exactly one nested child.
    if !pending.is_empty()
        && (plan.review_lenses.len() != 1
            || pending.len() != 1
            || pending.iter().any(|child| {
                child.role != AgentRole::ChildOrchestrator
                    || child.phase != AssignmentPhase::Execution
                    || child.effective_role_category() != RoleCategory::DelegatingCoordinator
                    || child.assigned_paths.is_empty()
                    || !child.worker_assignments.is_empty()
                    || child
                        .runtime
                        .is_some_and(|runtime| runtime != SupervisorRuntime::Codex)
            }))
    {
        bail!("single-lens nested review fixture permits only one pending ordinary Codex child");
    }
    if !repo.starts_with(owner.path().canonicalize()?)
        || options.runtime != SupervisorRuntime::Codex
        || assignment.role != AgentRole::ChildOrchestrator
        || assignment.phase != AssignmentPhase::Execution
        || assignment.effective_role_category() != RoleCategory::DelegatingCoordinator
        || (assignment.worker_assignments.is_empty() && plan.review_lenses.len() != 1)
        || assignment
            .runtime
            .is_some_and(|runtime| runtime != SupervisorRuntime::Codex)
        || assignment.worker_assignments.iter().any(|worker| {
            worker.role != AgentRole::Worker
                || worker.effective_role_category() != RoleCategory::NonDelegatingTerminalWorker
                || worker.assigned_paths.is_empty()
                || worker
                    .assigned_paths
                    .iter()
                    .any(|path| !assignment.assigned_paths.contains(path))
        })
    {
        bail!("nested review fixture requires an owned Codex child with bounded terminal workers");
    }
    let frozen = metadata
        .resolved_routing_policy
        .context("nested review fixture frozen policy")?;
    let assessment = metadata
        .task_routing_assessment
        .context("nested review fixture parsed assessment")?;
    assessment.validate_for_task(&frozen, &plan.task)?;
    if crate::selection::routing_policy::current_routing_policy().as_ref() != Some(&frozen) {
        bail!("nested review fixture requires its held matching policy guard");
    }
    let model = plan
        .role_models
        .get(&AgentRole::ChildOrchestrator)
        .and_then(|selection| selection.model.as_ref())
        .context("nested review fixture authored child model")?;
    let mut models = BTreeSet::from([(model.clone(), effort.as_str().to_string())]);
    if !catalog.contains(model) || !matches!(plan.review_lenses.len(), 1..=3) {
        bail!("nested review fixture requires its actual child catalog and one to three lenses");
    }
    for lens in &plan.review_lenses {
        let ReviewLensBackendConfig::Model {
            model,
            reasoning_effort: Some(effort),
            ..
        } = &lens.backend
        else {
            bail!("nested review fixture requires unchanged executable review contracts");
        };
        if ReasoningEffort::parse(effort).is_none() {
            bail!("nested review fixture lens has an invalid authored effort");
        }
        // A missing authored lens is a negative selection control, never observed access.
        if catalog.contains(model) {
            models.insert((
                model.clone(),
                resolve_review_lens_reasoning_effort(lens, None).resolved,
            ));
        }
    }
    // Retain a separately selected generic Auditor profile as well as the child
    // and authored lenses. Equal-profile callers add the same existing set entry.
    if let Some(auditor) = plan.role_models.get(&AgentRole::Auditor) {
        if let Some(effort) = auditor.reasoning_effort.as_deref() {
            let model = auditor
                .model
                .as_ref()
                .context("nested review fixture resolved Auditor model")?;
            if !catalog.contains(model) || ReasoningEffort::parse(effort).is_none() {
                bail!(
                    "nested review fixture Auditor is absent from its supplied model/effort catalog"
                );
            }
            models.insert((
                model.clone(),
                enforce_role_reasoning_effort_floor(AgentRole::Auditor, Some(effort.to_string()))
                    .context("fixture Auditor effort floor")?,
            ));
        }
    }
    let uniform = models.len() == 1 && plan.review_lenses.len() == 3;
    super::prior_input::require_binding_repo(&repo)?;
    let prior = super::prior_input::current_provenance()
        .context("nested review fixture requires its bound synthetic prior")?;
    let cam = install_concurrent_fixture_observations(owner, models)?;
    Ok(bind_selected_concurrent_fixture_inputs(
        SelectedConcurrentFixture {
            run: options.run_id.clone(),
            repo,
            plan: plan.clone(),
            catalog: catalog.clone(),
            assessment,
            frozen,
            inherited: None,
            budget_bootstrap: uniform.then(|| ConcurrentBudgetBootstrap {
                model: model.clone(),
                effort,
                concurrency: 1,
                prior,
            }),
        },
        cam,
        policy,
        owner,
        None,
    ))
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_selected_concurrent_fixture<'a>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &CodexRuntimeModelCatalog,
    metadata: SupervisorPlanMetadata,
    owner: &'a tempfile::TempDir,
    policy: crate::selection::routing_policy::RoutingPolicyGuard,
) -> Result<SelectedConcurrentFixtureGuard<'a>> {
    install_selected_concurrent_fixture_with_custody(
        plan, options, catalog, metadata, owner, policy, None,
    )
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_selected_inherited_concurrent_fixture<'a>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &CodexRuntimeModelCatalog,
    metadata: SupervisorPlanMetadata,
    registry_owner: &'a tempfile::TempDir,
    policy: crate::selection::routing_policy::RoutingPolicyGuard,
    inherited: &'a InheritedConcurrentFixtureRoot,
) -> Result<SelectedConcurrentFixtureGuard<'a>> {
    install_selected_concurrent_fixture_with_custody(
        plan,
        options,
        catalog,
        metadata,
        registry_owner,
        policy,
        Some(inherited),
    )
}

#[cfg(all(test, target_os = "linux"))]
fn install_selected_concurrent_fixture_with_custody<'a>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &CodexRuntimeModelCatalog,
    metadata: SupervisorPlanMetadata,
    owner: &'a tempfile::TempDir,
    policy: crate::selection::routing_policy::RoutingPolicyGuard,
    inherited: Option<&'a InheritedConcurrentFixtureRoot>,
) -> Result<SelectedConcurrentFixtureGuard<'a>> {
    {
        let repo = options.repo.canonicalize()?;
        let repo_owned = match inherited {
            Some(custody) => {
                custody.verify(
                    plan,
                    &options.run_id,
                    &options.repo,
                    metadata
                        .resolved_routing_policy
                        .as_ref()
                        .context("fixture frozen policy")?,
                    metadata
                        .task_routing_assessment
                        .as_ref()
                        .context("fixture assessment")?,
                )?;
                repo == custody.repo.path()
            }
            None => repo.starts_with(owner.path().canonicalize()?),
        };
        if !repo_owned
            || options.runtime != SupervisorRuntime::Codex
            || plan.assignments.is_empty()
            || plan.assignments.iter().any(|assignment| {
                let nested_workers = !assignment.worker_assignments.is_empty();
                let runtime_ok = !assignment
                    .runtime
                    .is_some_and(|runtime| runtime != SupervisorRuntime::Codex);
                let ordinary_child = assignment.role == AgentRole::ChildOrchestrator
                    && assignment.phase == AssignmentPhase::Execution
                    && assignment.effective_role_category() == RoleCategory::DelegatingCoordinator
                    && !nested_workers
                    && runtime_ok;
                let terminal_worker = assignment.role == AgentRole::Worker
                    && assignment.phase == AssignmentPhase::Execution
                    && assignment.role_category == Some(RoleCategory::NonDelegatingTerminalWorker)
                    && !nested_workers
                    && runtime_ok;
                let researcher = assignment.role == AgentRole::Researcher
                    && assignment.phase == AssignmentPhase::Execution
                    && assignment.role_category == Some(RoleCategory::ReadOnlyResearcher)
                    && !nested_workers
                    && runtime_ok;
                !(ordinary_child || terminal_worker || researcher)
            })
        {
            bail!(
                "selected concurrent fixture requires owned workerless Codex ChildOrchestrators, explicit terminal Workers, or explicit read-only Researchers"
            );
        }
        let frozen = metadata
            .resolved_routing_policy
            .context("fixture frozen policy")?;
        let assessment = metadata
            .task_routing_assessment
            .context("fixture parsed assessment")?;
        assessment.validate_for_task(&frozen, &plan.task)?;
        if crate::selection::routing_policy::current_routing_policy().as_ref() != Some(&frozen) {
            bail!("selected concurrent fixture requires its held matching policy guard");
        }
        if CAM_OBSERVE_TEST_OVERRIDE.with(|slot| slot.borrow().is_some()) {
            bail!("selected concurrent fixture must not replace an existing CAM control fixture");
        }
        // Use the caller's unchanged authored review contract, not a new model/effort default.
        let mut lens_models = BTreeSet::new();
        for lens in &plan.review_lenses {
            let ReviewLensBackendConfig::Model {
                model,
                reasoning_effort,
                ..
            } = &lens.backend
            else {
                bail!("selected concurrent fixture requires an executable authored review lens");
            };
            let effort = reasoning_effort.as_ref().context("fixture review effort")?;
            if !catalog.contains(model) {
                bail!("fixture review model is absent from the actual supplied Codex catalog");
            }
            lens_models.insert((model.clone(), effort.clone()));
        }
        if lens_models.len() != 1 {
            bail!(
                "selected concurrent fixture requires one unchanged review model/effort contract"
            );
        }
        let cam = install_concurrent_fixture_observations(owner, lens_models)?;
        Ok(bind_selected_concurrent_fixture_inputs(
            SelectedConcurrentFixture {
                run: options.run_id.clone(),
                repo,
                plan: plan.clone(),
                catalog: catalog.clone(),
                assessment,
                frozen,
                inherited: inherited.cloned(),
                budget_bootstrap: None,
            },
            cam,
            policy,
            owner,
            inherited,
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
fn install_concurrent_fixture_observations(
    owner: &tempfile::TempDir,
    lens_models: BTreeSet<(String, String)>,
) -> Result<CamObserveTestGuard> {
    use coding_agent_manager_lib::account_authority::{
        ModelAccessBasis, ModelAccessOutcome, ModelCatalogProvenance, ModelCatalogSourceKind,
        ModelsObservation, ObservedModel,
    };
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};

    if CAM_OBSERVE_TEST_OVERRIDE.with(|slot| slot.borrow().is_some()) {
        bail!("selected concurrent fixture must not replace an existing CAM control fixture");
    }
    let root = tempfile::tempdir_in(owner.path())?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&root.path().join("data")));
    registry.begin_add(
        "codex-cli",
        "synthetic-concurrent",
        "Synthetic only",
        AuthKind::OAuth,
        StoredAccountMaterial::VendorHome,
    )?;
    registry.complete_add("codex-cli", "synthetic-concurrent")?;
    registry.select_complete_revision("codex-cli", "synthetic-concurrent", None)?;
    let binding = registry
        .selected_binding("codex-cli")?
        .context("fixture selected account")?;
    // These are deliberately synthetic, principal-bound fixture observations.
    // The unchanged selector still validates access, priors, prohibitions and authority roles.
    let models = ModelsObservation {
        models: lens_models
            .into_iter()
            .fold(
                BTreeMap::<String, BTreeSet<String>>::new(),
                |mut models, (model, effort)| {
                    models.entry(model).or_default().insert(effort);
                    models
                },
            )
            .into_iter()
            .map(|(model_id, efforts)| ObservedModel {
                model_id,
                default_effort: (efforts.len() == 1).then(|| efforts.first().unwrap().clone()),
                supported_efforts: Some(efforts.into_iter().collect()),
                access: ModelAccessOutcome::Available,
            })
            .collect(),
        provenance: Some(ModelCatalogProvenance {
            source_kind: ModelCatalogSourceKind::AuthenticatedCatalog,
            fetched_at: Some("2026-09-19T00:00:00Z".to_string()),
            client_version: None,
            stale: false,
            principal_binding: Some(binding),
            access_basis: Some(ModelAccessBasis::ConfirmedModelEntitlement),
        }),
    };
    coding_agent_manager_lib::account_authority::validate_observed_models(&models)
        .map_err(anyhow::Error::msg)?;
    let cam = activate_cam_observe_test_harness(CamObserveTestHarness {
        trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
        registry,
        secondary_adapter: None,
        adapter: Box::new(ConcurrentFixtureCodexObservation { models }),
        advertised: None,
        resolved_auditor: None,
        _root: root,
    });
    Ok(cam)
}

// A nonlive selected account held across the licensed source and generated runs.
// This supplies observations only; each real RunId must pass normal selection/freeze.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_licensed_autopilot_account_fixture<'a>(
    owner: &'a tempfile::TempDir,
    supplied: &RuntimeModelCatalog,
) -> Result<PositiveInjectedCamFixtureGuard<'a>> {
    let RuntimeModelCatalog::Codex(catalog) = supplied else {
        bail!("licensed Autopilot fixture requires its actual Codex catalog");
    };
    let priors = super::selection_bridge::selector_priors_with_terminal_worker_economics()?;
    let mut models = BTreeSet::new();
    for prior in priors
        .models
        .iter()
        .filter(|prior| prior.runtime == "codex" && catalog.contains(&prior.model))
    {
        let supported = match catalog.effort_metadata(&prior.model) {
            Some(metadata) => metadata
                .supported
                .clone()
                .context("licensed fixture catalog has unknown supported efforts")?,
            None => prior
                .class_fit
                .iter()
                .map(|fit| fit.effort.as_str().to_string())
                .chain(
                    prior
                        .authority_evidence
                        .iter()
                        .map(|evidence| evidence.effort.as_str().to_string()),
                )
                .chain(
                    prior
                        .strong_gate_fallback_efforts
                        .iter()
                        .map(|effort| effort.as_str().to_string()),
                )
                .collect(),
        };
        models.extend(
            supported
                .into_iter()
                .map(|effort| (prior.model.clone(), effort)),
        );
    }
    let cam = install_concurrent_fixture_observations(owner, models)?;
    Ok(PositiveInjectedCamFixtureGuard {
        _cam: cam,
        _owner: owner,
        _same_thread: std::marker::PhantomData,
    })
}

#[cfg(all(test, target_os = "linux"))]
fn bind_selected_concurrent_fixture_inputs<'a>(
    fixture: SelectedConcurrentFixture,
    cam: CamObserveTestGuard,
    policy: crate::selection::routing_policy::RoutingPolicyGuard,
    owner: &'a tempfile::TempDir,
    inherited: Option<&'a InheritedConcurrentFixtureRoot>,
) -> SelectedConcurrentFixtureGuard<'a> {
    let previous = SELECTED_CONCURRENT_FIXTURE.with(|slot| slot.borrow_mut().replace(fixture));
    SelectedConcurrentFixtureGuard {
        previous,
        _cam: cam,
        _policy: policy,
        _owner: owner,
        _inherited: inherited,
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_selected_child_budget_fixture<'a>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    owner: &'a tempfile::TempDir,
    profile: (&str, ReasoningEffort),
    concurrency: usize,
) -> Result<SelectedConcurrentFixtureGuard<'a>> {
    if plan.assignments.iter().any(|assignment| {
        assignment.role != AgentRole::ChildOrchestrator
            || assignment.effective_role_category() != RoleCategory::DelegatingCoordinator
    }) {
        bail!(
            "budget Child fixture requires only ChildOrchestrator/DelegatingCoordinator subjects"
        );
    }
    install_selected_budget_fixture(plan, options, owner, profile, concurrency)
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn install_selected_researcher_budget_fixture<'a>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    owner: &'a tempfile::TempDir,
    profile: (&str, ReasoningEffort),
    concurrency: usize,
) -> Result<SelectedConcurrentFixtureGuard<'a>> {
    if plan.assignments.iter().any(|assignment| {
        assignment.role != AgentRole::Researcher
            || assignment.effective_role_category() != RoleCategory::ReadOnlyResearcher
    }) {
        bail!("budget Researcher fixture requires only Researcher/ReadOnlyResearcher subjects");
    }
    install_selected_budget_fixture(plan, options, owner, profile, concurrency)
}

#[cfg(all(test, target_os = "linux"))]
fn install_selected_budget_fixture<'a>(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    owner: &'a tempfile::TempDir,
    profile: (&str, ReasoningEffort),
    concurrency: usize,
) -> Result<SelectedConcurrentFixtureGuard<'a>> {
    let repo = options.repo.canonicalize()?;
    if !repo.starts_with(owner.path().canonicalize()?)
        || options.runtime != SupervisorRuntime::Codex
        || plan.assignments.is_empty()
        || plan.assignments.iter().any(|assignment| {
            assignment.phase != AssignmentPhase::Execution
                || !assignment.worker_assignments.is_empty()
                || assignment
                    .runtime
                    .is_some_and(|runtime| runtime != SupervisorRuntime::Codex)
        })
    {
        bail!("budget fixture requires owned workerless Execution Codex subjects");
    }
    let RuntimeModelCatalog::Codex(catalog) =
        super::test_runtime_model_catalog(plan, options.runtime)?
    else {
        bail!("budget fixture requires its actual supplied Codex catalog");
    };
    if !catalog.contains(profile.0) {
        bail!("budget profile is absent from the actual supplied Codex catalog");
    }
    let mut metadata = SupervisorPlanMetadata::default();
    let policy = super::bind_assessed_injected_plan(plan, &repo, &mut metadata)?;
    let frozen = metadata
        .resolved_routing_policy
        .context("budget fixture frozen policy")?;
    let assessment = metadata
        .task_routing_assessment
        .context("budget fixture assessment")?;
    assessment.validate_for_task(&frozen, &plan.task)?;
    super::prior_input::require_binding_repo(&repo)?;
    let prior = super::prior_input::current_provenance()
        .context("budget fixture requires its bound synthetic prior")?;
    let cam = install_concurrent_fixture_observations(
        owner,
        [(profile.0.to_string(), profile.1.as_str().to_string())]
            .into_iter()
            .collect(),
    )?;
    Ok(bind_selected_concurrent_fixture_inputs(
        SelectedConcurrentFixture {
            run: options.run_id.clone(),
            repo,
            plan: plan.clone(),
            catalog,
            assessment,
            frozen,
            inherited: None,
            budget_bootstrap: Some(ConcurrentBudgetBootstrap {
                model: profile.0.to_string(),
                effort: profile.1,
                concurrency,
                prior,
            }),
        },
        cam,
        policy,
        owner,
        None,
    ))
}

// Complete only the opted-in budget fixture at the normal preparation boundary.
// Both bootstrap and final evaluation borrow the same resolved run inputs.
#[cfg(all(test, target_os = "linux"))]
fn complete_selected_budget_fixture(
    plan: &mut SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
    request: &PreparedSupervisorSelectionRequest<'_>,
    history: Option<&super::outcome_history::FrozenOutcomeHistory>,
    observations: &[(SupervisorRuntime, AccountObserveResult)],
) -> Result<()> {
    let pending = SELECTED_CONCURRENT_FIXTURE.with(|slot| {
        slot.borrow().as_ref().and_then(|fixture| {
            fixture.budget_bootstrap.as_ref().map(|bootstrap| {
                (
                    fixture.run.clone(),
                    fixture.plan.clone(),
                    fixture.assessment.clone(),
                    fixture.frozen.clone(),
                    bootstrap.clone(),
                )
            })
        })
    });
    let Some((run, mut completed, assessment, frozen, bootstrap)) = pending else {
        return Ok(());
    };
    if request.current_run != Some(&run)
        || serde_json::to_vec(plan)? != serde_json::to_vec(&completed)?
        || request.admission_policy_input.entrypoint_bound != bootstrap.concurrency
        || request.quota.context.is_some()
        || request
            .quota
            .ledger
            .is_some_and(|ledger| !ledger.has_no_quota_state())
        || history.is_some_and(|history| {
            history.provenance.projected_attempt_count != 0
                || !history.provenance.source_digests.is_empty()
                || !history.provenance.exclusions.is_empty()
        })
        || super::prior_input::current_provenance().as_ref() != Some(&bootstrap.prior)
        || observations.len() != 1
        || observations[0].0 != SupervisorRuntime::Codex
    {
        bail!("budget bootstrap requires its unchanged no-history/no-quota run inputs");
    }
    super::prior_input::require_binding_repo(request.repo)?;
    let objective = metadata
        .resolved_objective_profile
        .as_ref()
        .context("budget fixture resolved run objective")?;
    let features = super::selection_bridge::routing_features_with_assessment(
        &completed,
        Some(&assessment),
        Some(&frozen),
    )?;
    let priors = super::selection_bridge::selector_priors_with_terminal_worker_economics()?;
    let observation = &observations[0].1;
    let observation_digest =
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(observation)?);
    let subject_role = completed.assignments[0].role;
    let (subject_effort, auditor_effort) = {
        // Temporary review authorization is restored before the completed fixture
        // is stored; normal initialization must independently seal every role.
        let _bootstrap_policy =
            crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let (subject, subject_decision) =
            super::selection_bridge::select_normal_account_intake_with_assessment(
                &completed,
                &frozen,
                observations,
                request.admission_policy_input,
                objective,
                history,
                Some(&assessment),
            )?;
        let subject = subject.context("budget fixture subject selection refused")?;
        let (auditor, auditor_decision) =
            super::selection_bridge::select_account_review_auditor_with_assessment(
                &completed,
                &frozen,
                observations,
                request.admission_policy_input,
                objective,
                Some(&assessment),
            )?;
        let auditor = auditor.context("budget fixture auditor selection refused")?;
        for (role, selected, decision) in [
            (subject_role, &subject, &subject_decision),
            (AgentRole::Auditor, &auditor, &auditor_decision),
        ] {
            let receipt = decision
                .routing_policy
                .as_ref()
                .context("budget bootstrap policy receipt")?;
            let choice = decision
                .choice
                .as_ref()
                .context("budget bootstrap choice")?;
            let task = super::selection_bridge::task_profile_with_assessment(
                role,
                Some(&assessment),
                Some(&features),
                Some(&frozen),
            )?;
            selected.validate_binding(&crate::selection::routing_policy::AccountBinding::from(
                &observation.binding,
            ))?;
            if decision.status != crate::selection::DecisionStatus::Selected
                || selected.candidate() != &choice.candidate
                || selected.candidate().runtime != SupervisorRuntime::Codex.as_str()
                || selected.candidate().model != bootstrap.model
                || selected.candidate().effort.as_str() != bootstrap.effort.as_str()
                || receipt.frozen != frozen
                || receipt.role != role.as_str()
                || receipt.features != features
                || selected.policy_digest != frozen.sha256
                || selected.task_features != features
                || selected.catalog_digest != observation_digest
                || selected.catalog_revision
                    != format!("account-observe-sha256:{observation_digest}")
                || decision.normalized_input.task != task
                || decision.normalized_task != task
                || decision.normalized_input.resolved_objective_profile != *objective
                || decision.resolved_objective_profile != *objective
                || decision.normalized_input.priors.dataset_id != priors.dataset_id
                || decision.normalized_input.priors.revision != priors.revision
                || decision.normalized_input.priors.published_on != priors.published_on
                || decision.operator_prior_data.as_ref() != Some(&bootstrap.prior)
                || decision.normalized_input.debug_override.is_some()
                || decision.debug_override.is_some()
                || !decision.normalized_input.outcomes.is_empty()
                || !decision.candidate_set.iter().any(|evaluation| {
                    evaluation.candidate == choice.candidate
                        && evaluation.eligible
                        && evaluation.ineligibility_reasons.is_empty()
                })
            {
                bail!("budget bootstrap differs from its genuine role/account/policy decision");
            }
        }
        (subject.candidate().effort, auditor.candidate().effort)
    };
    for (role, effort) in [
        (subject_role, subject_effort),
        (AgentRole::Auditor, auditor_effort),
    ] {
        let configured = completed
            .role_models
            .get_mut(&role)
            .context("budget fixture requires its authored role preference")?;
        if configured.model.as_deref() != Some(bootstrap.model.as_str())
            || configured
                .reasoning_effort
                .as_deref()
                .is_some_and(|existing| existing != effort.as_str())
        {
            bail!("budget fixture selection conflicts with its authored role preference");
        }
        if configured.reasoning_effort.is_none() {
            configured.reasoning_effort = Some(effort.as_str().to_string());
        }
    }
    for lens in &mut completed.review_lenses {
        let ReviewLensBackendConfig::Model {
            model,
            reasoning_effort,
            ..
        } = &mut lens.backend
        else {
            bail!("budget fixture requires its authored executable review lenses");
        };
        if model.as_str() != bootstrap.model.as_str()
            || reasoning_effort
                .as_deref()
                .is_some_and(|existing| existing != auditor_effort.as_str())
        {
            bail!("budget fixture selection conflicts with its authored review lens");
        }
        if reasoning_effort.is_none() {
            *reasoning_effort = Some(auditor_effort.as_str().to_string());
        }
    }
    SELECTED_CONCURRENT_FIXTURE.with(|slot| -> Result<()> {
        let mut slot = slot.borrow_mut();
        let fixture = slot
            .as_mut()
            .context("budget fixture binding disappeared")?;
        if fixture.run != run || fixture.budget_bootstrap.is_none() {
            bail!("budget fixture binding changed during completion");
        }
        fixture.plan = completed.clone();
        fixture.budget_bootstrap = None;
        Ok(())
    })?;
    *plan = completed;
    if !selected_concurrent_fixture_matches(plan, metadata, request)? {
        bail!("completed budget fixture lost its exact binding");
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn carry_selected_concurrent_fixture_metadata(
    plan: &SupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &RuntimeModelCatalog,
    metadata: &mut SupervisorPlanMetadata,
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    let _ = (plan, options, catalog, metadata);
    #[cfg(target_os = "linux")]
    SELECTED_CONCURRENT_FIXTURE.with(|slot| -> Result<()> {
        let slot = slot.borrow();
        let Some(fixture) = slot
            .as_ref()
            .filter(|fixture| fixture.run == options.run_id)
        else {
            return Ok(());
        };
        if let Some(custody) = &fixture.inherited {
            custody.verify(
                &fixture.plan,
                &fixture.run,
                &fixture.repo,
                &fixture.frozen,
                &fixture.assessment,
            )?;
        }
        if options.repo.canonicalize()? != fixture.repo
            || options.runtime != SupervisorRuntime::Codex
            || serde_json::to_vec(plan)? != serde_json::to_vec(&fixture.plan)?
            || !matches!(catalog, RuntimeModelCatalog::Codex(actual) if actual == &fixture.catalog)
            || metadata.task_routing_assessment.is_some()
            || metadata.resolved_routing_policy.is_some()
        {
            bail!("selected concurrent fixture input differs from its explicit binding");
        }
        metadata.task_routing_assessment = Some(fixture.assessment.clone());
        metadata.resolved_routing_policy = Some(fixture.frozen.clone());
        Ok(())
    })?;
    Ok(())
}

// Evidence-only fixtures retain authenticated historical metadata separately
// from the assessment of the current task. No candidate-tree check belongs here.
#[cfg(all(test, target_os = "linux"))]
struct SelectedEvidenceOnlyReauditFixture {
    run: RunId,
    repo: PathBuf,
    plan: SupervisorPlan,
    catalog: CodexRuntimeModelCatalog,
    historical_metadata: SupervisorPlanMetadata,
    current_assessment: TaskRoutingAssessment,
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static SELECTED_EVIDENCE_ONLY_REAUDIT_FIXTURE: RefCell<Option<SelectedEvidenceOnlyReauditFixture>> =
        const { RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(super) struct SelectedEvidenceOnlyReauditFixtureGuard<'scope, 'owner> {
    previous: Option<SelectedEvidenceOnlyReauditFixture>,
    _parent_acceptance: &'scope super::InjectedSupervisorParentAcceptanceGuard<'owner>,
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for SelectedEvidenceOnlyReauditFixtureGuard<'_, '_> {
    fn drop(&mut self) {
        SELECTED_EVIDENCE_ONLY_REAUDIT_FIXTURE.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn bind_selected_evidence_only_reaudit_fixture<'scope, 'owner>(
    loaded: &LoadedSupervisorPlan,
    options: &SupervisorRunOptions,
    catalog: &RuntimeModelCatalog,
    current_assessment: TaskRoutingAssessment,
    parent_acceptance: &'scope super::InjectedSupervisorParentAcceptanceGuard<'owner>,
) -> Result<SelectedEvidenceOnlyReauditFixtureGuard<'scope, 'owner>> {
    let repo = options.repo.canonicalize()?;
    let [assignment] = loaded.plan.assignments.as_slice() else {
        bail!("selected evidence-only fixture requires exactly its historical subject");
    };
    let operation = loaded
        .plan_metadata
        .evidence_only_reaudit
        .as_ref()
        .context("selected evidence-only fixture operation")?;
    let frozen = loaded
        .plan_metadata
        .resolved_routing_policy
        .as_ref()
        .context("selected evidence-only fixture historical policy")?;
    let historical = loaded
        .plan_metadata
        .task_routing_assessment
        .as_ref()
        .context("selected evidence-only fixture historical assessment")?;
    let RuntimeModelCatalog::Codex(catalog) = catalog else {
        bail!("selected evidence-only fixture requires its actual Codex catalog");
    };
    if options.runtime != SupervisorRuntime::Codex
        || !repo.starts_with(parent_acceptance._account._owner.path().canonicalize()?)
        || options.run_id == operation.source_run_id
        || assignment.id != operation.assignment_id
        || loaded.plan_metadata.execution_target.is_some()
        || loaded.plan_metadata.normal_intake_selection.is_some()
        || loaded.plan_metadata.generated_follow_up.is_some()
        || crate::selection::routing_policy::current_routing_policy().as_ref() != Some(frozen)
        || !CAM_OBSERVE_TEST_OVERRIDE.with(|slot| slot.borrow().is_some())
        || SELECTED_CONCURRENT_FIXTURE.with(|slot| slot.borrow().is_some())
        || SELECTED_EVIDENCE_ONLY_REAUDIT_FIXTURE.with(|slot| slot.borrow().is_some())
        || super::test_runtime_model_catalog(&loaded.plan, options.runtime)?
            != RuntimeModelCatalog::Codex(catalog.clone())
    {
        bail!(
            "selected evidence-only fixture lost its owned run, catalog or held policy/account custody"
        );
    }
    historical.validate(frozen)?;
    current_assessment.validate_for_task(frozen, &loaded.plan.task)?;
    // This checks authenticated history and lineage only. It never reads or
    // validates the mutable preserved candidate tree, whose denial stays typed.
    verify_evidence_only_reaudit_source(&repo, operation, assignment, Some(historical))?;
    let fixture = SelectedEvidenceOnlyReauditFixture {
        run: options.run_id.clone(),
        repo,
        plan: loaded.plan.clone(),
        catalog: catalog.clone(),
        historical_metadata: loaded.plan_metadata.clone(),
        current_assessment,
    };
    let previous =
        SELECTED_EVIDENCE_ONLY_REAUDIT_FIXTURE.with(|slot| slot.borrow_mut().replace(fixture));
    Ok(SelectedEvidenceOnlyReauditFixtureGuard {
        previous,
        _parent_acceptance: parent_acceptance,
    })
}

#[cfg(all(test, target_os = "linux"))]
fn selected_evidence_only_reaudit_fixture_matches(
    fixture: &SelectedEvidenceOnlyReauditFixture,
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
    request: &PreparedSupervisorSelectionRequest<'_>,
) -> Result<bool> {
    // Preparation resolves a missing objective normally. Compare that resolved
    // copy without modifying the historical metadata retained by the caller.
    let mut expected_metadata = fixture.historical_metadata.clone();
    resolve_preselection_objective_profile(&fixture.repo, &mut expected_metadata)?;
    if request.current_run != Some(&fixture.run)
        || request.execution_runtime != SupervisorExecutionRuntime::NonpublishableSimulation
        || request.runtime != SupervisorRuntime::Codex
        || request.repo.canonicalize()? != fixture.repo
        || !matches!(request.runtime_model_catalog, Ok(RuntimeModelCatalog::Codex(actual)) if actual == &fixture.catalog)
        || plan != &fixture.plan
        || metadata != &expected_metadata
        || crate::selection::routing_policy::current_routing_policy().as_ref()
            != expected_metadata.resolved_routing_policy.as_ref()
    {
        bail!("selected evidence-only scheduler request differs from its exact fixture binding");
    }
    fixture.current_assessment.validate_for_task(
        expected_metadata
            .resolved_routing_policy
            .as_ref()
            .context("selected evidence-only fixture policy disappeared")?,
        &plan.task,
    )?;
    Ok(true)
}

#[cfg(all(test, target_os = "linux"))]
fn selected_concurrent_fixture_matches(
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
    request: &PreparedSupervisorSelectionRequest<'_>,
) -> Result<bool> {
    if let Some(matches) = SELECTED_EVIDENCE_ONLY_REAUDIT_FIXTURE.with(|slot| {
        slot.borrow().as_ref().map(|fixture| {
            selected_evidence_only_reaudit_fixture_matches(fixture, plan, metadata, request)
        })
    }) {
        return matches;
    }
    SELECTED_CONCURRENT_FIXTURE.with(|slot| {
        let slot = slot.borrow();
        let Some(fixture) = slot.as_ref().filter(|fixture| request.current_run == Some(&fixture.run)) else {
            return Ok(false);
        };
        if let Some(custody) = &fixture.inherited {
            custody.verify(&fixture.plan, &fixture.run, &fixture.repo, &fixture.frozen, &fixture.assessment)?;
        }
        let mut expected_plan = fixture.plan.clone();
        expected_plan.assignments = plan.assignments.clone();
        if request.execution_runtime != SupervisorExecutionRuntime::NonpublishableSimulation
            || request.runtime != SupervisorRuntime::Codex
            || request.repo.canonicalize()? != fixture.repo
            || !matches!(request.runtime_model_catalog, Ok(RuntimeModelCatalog::Codex(actual)) if actual == &fixture.catalog)
            || metadata.resolved_routing_policy.as_ref() != Some(&fixture.frozen)
            || serde_json::to_vec(&metadata.task_routing_assessment)? != serde_json::to_vec(&Some(&fixture.assessment))?
            || metadata.evidence_only_reaudit.is_some()
            || metadata.execution_target.is_some()
            || metadata.normal_intake_selection.is_some()
            || serde_json::to_vec(plan)? != serde_json::to_vec(&expected_plan)?
        {
            bail!("selected concurrent scheduler request differs from its fixture binding");
        }
        // Preclaim may remove blocked assignments. It must not add or alter any subject.
        for assignment in &plan.assignments {
            let expected = fixture.plan.assignments.iter().find(|item| item.id == assignment.id)
                .context("selected concurrent preclaim subject is outside its fixture")?;
            if serde_json::to_vec(assignment)? != serde_json::to_vec(expected)? {
                bail!("selected concurrent preclaim subject differs from its fixture");
            }
        }
        fixture.assessment.validate_for_task(&fixture.frozen, &plan.task)?;
        Ok(true)
    })
}

#[cfg(target_os = "linux")]
fn observe_selected_cam_binding(
    registry: &StoredAccountRegistry,
    adapter: &dyn coding_agent_manager_lib::providers::ProviderAdapter,
    provider_id: &str,
) -> Result<Option<AccountObserveResult>> {
    let binding = match registry.selected_binding(provider_id) {
        Ok(None) => return Ok(None),
        Ok(Some(binding)) => binding,
        Err(error) => {
            return Err(anyhow!(
                "failed to read Coding Agent Manager selection for `{provider_id}`: {error}"
            ));
        }
    };
    observe_selected_account(
        registry,
        adapter,
        AccountObserveRequest {
            binding,
            categories: vec![ObserveCategory::Models, ObserveCategory::Quota],
        },
        None,
    )
    .map(Some)
    .map_err(|error| {
        anyhow!(
            "failed to observe selected Coding Agent Manager account for `{provider_id}`: {error}"
        )
    })
}

pub(super) fn acquire_normal_intake_catalog(
    options: &SupervisorRunOptions,
    selected: &crate::selection::routing_policy::SelectedLaunchRequest,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
) -> RuntimeModelCatalogAcquisition {
    let acquired = (|| -> Result<RuntimeModelCatalog> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (options, selected, frozen);
            bail!("normal account catalog requires managed Linux");
        }
        #[cfg(target_os = "linux")]
        {
            use coding_agent_manager_lib::account_authority::ObservationOutcome;
            if options.runtime.as_str() != selected.candidate().runtime {
                bail!("normal intake runtime differs from the frozen selected account route");
            }
            let observation = account_observation_for_selected_launch(
                options.runtime,
                options.run_id.as_str(),
                selected,
            )?;
            selected.validate_binding(&(&observation.binding).into())?;
            let revalidated = super::selection_bridge::selected_launch_from_account_observation(
                selected.candidate().clone(),
                &observation,
                frozen,
                selected.task_features.clone(),
                selected.control_transport,
            )?;
            validate_vm_cam_intake_receipt(selected, &revalidated)?;
            let models = observation
                .models
                .as_ref()
                .filter(|category| category.outcome == ObservationOutcome::Observed)
                .and_then(|category| category.content.as_ref())
                .context("normal intake account model metadata is unknown")?;
            if options.runtime == SupervisorRuntime::Codex {
                Ok(RuntimeModelCatalog::Codex(
                    CodexRuntimeModelCatalog::from_observed_models(models)?,
                ))
            } else {
                Ok(RuntimeModelCatalog::OperatorDeclared)
            }
        }
    })();
    acquired.map_err(|error| {
        Box::new(EnvironmentFailure::runtime_model_catalog(format!(
            "account-bound normal catalog refused: {error:#}"
        )))
    })
}

// Keep the CLI configuration interface intact on hosts where normal intake refuses.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct NormalIntakeConfig<'a> {
    pub(crate) admission_overrides: SupervisorAdmissionConfig,
    pub(crate) max_concurrent_children: usize,
    pub(crate) objective_profile: Option<&'a str>,
    /// Effective Codex CLI binding: --runtime-bin takes precedence over --codex-bin.
    pub(crate) codex_bin: &'a Path,
    /// Explicit `--additional-runtime-bin` allowlist when supplied by the CLI.
    /// `None` enables Linux non-CAM secondary auto-discovery during whole-plan intake.
    pub(crate) explicit_additional_runtime_bins: Option<&'a [(SupervisorRuntime, PathBuf)]>,
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn qualify_normal_intake_runtime(
    repo: &Path,
    runtime: SupervisorRuntime,
    codex_bin: Option<&Path>,
) -> Result<PathBuf> {
    qualify_normal_intake_runtime_with_explicit(repo, runtime, codex_bin, &[])
}

#[cfg(target_os = "linux")]
pub(super) fn qualify_normal_intake_runtime_with_explicit(
    repo: &Path,
    runtime: SupervisorRuntime,
    codex_bin: Option<&Path>,
    explicit_additional_runtime_bins: &[(SupervisorRuntime, PathBuf)],
) -> Result<PathBuf> {
    crate::runtime_adapter::RuntimeAdapterConfig::try_from_environment(runtime)?;
    let explicit_program = explicit_additional_runtime_bins
        .iter()
        .find(|(candidate, _)| *candidate == runtime)
        .map(|(_, path)| path.clone());
    match super::runtime_executables::catalog_program(repo, runtime)? {
        Some(Some(program)) => {
            crate::external_agent::qualify_runtime_executable_for_selection(runtime, &program, repo)
        }
        Some(None) => bail!("runtime has no frozen executable binding"),
        None => match explicit_program {
            Some(program) => {
                super::runtime_executables::validate_executable(&program)?;
                crate::external_agent::qualify_runtime_executable_for_selection(
                    runtime, &program, repo,
                )
            }
            None => crate::cli::qualify_ambient_cam_runtime_executable(repo, runtime, codex_bin),
        },
    }
}

#[cfg(all(test, target_os = "linux"))]
fn discover_normal_intake_observations(
    repo: &Path,
    run_id: Option<&str>,
    codex_bin: Option<&Path>,
) -> Result<(Vec<(SupervisorRuntime, AccountObserveResult)>, String)> {
    discover_normal_intake_observations_filtered(repo, run_id, codex_bin, false, &[])
}

#[cfg(target_os = "linux")]
fn discover_normal_intake_observations_filtered(
    repo: &Path,
    run_id: Option<&str>,
    codex_bin: Option<&Path>,
    exclude_secondary_codex: bool,
    explicit_additional_runtime_bins: &[(SupervisorRuntime, PathBuf)],
) -> Result<(Vec<(SupervisorRuntime, AccountObserveResult)>, String)> {
    if let Some(catalog) = vm_cam_catalog_for_selection()? {
        let (runtime, observation) = vm_cam_observation_from_catalog(&catalog)?;
        // An explicit attachment is the entire candidate set. Qualification
        // failure must never reopen discovery of ambient guest accounts.
        return normal_intake_observations(
            [runtime],
            |runtime| {
                if !super::runtime_executables::runtime_allowed(runtime)
                    || (exclude_secondary_codex && runtime == SupervisorRuntime::Codex)
                {
                    bail!("attached VM CAM runtime is outside the frozen executable allowlist");
                }
                qualify_normal_intake_runtime_with_explicit(
                    repo,
                    runtime,
                    codex_bin,
                    explicit_additional_runtime_bins,
                )
            },
            |_| {
                record_observed_vm_cam_selection(&catalog, run_id);
                Ok(Some(observation.clone()))
            },
        );
    }
    let runtimes = coding_agent_manager_lib::providers::registry()
        .iter()
        .filter_map(|adapter| super::selection_bridge::runtime_for_account_provider(adapter.id()))
        .filter(|runtime| !exclude_secondary_codex || *runtime != SupervisorRuntime::Codex)
        .filter(|runtime| super::runtime_executables::runtime_allowed(*runtime))
        .collect::<Vec<_>>();
    normal_intake_account_observations(
        runtimes,
        |runtime| {
            qualify_normal_intake_runtime_with_explicit(
                repo,
                runtime,
                codex_bin,
                explicit_additional_runtime_bins,
            )
        },
        |runtime| account_observations_for_launch_runtime_all(runtime, run_id),
    )
}

/// Only launchable device candidates reach account/model scoring. Keep concrete
/// normalized reasons when all candidates are absent, unsafe or unselected.
#[cfg(target_os = "linux")]
pub(super) fn normal_intake_observations(
    runtimes: impl IntoIterator<Item = SupervisorRuntime>,
    qualify: impl FnMut(SupervisorRuntime) -> Result<PathBuf>,
    mut observe: impl FnMut(SupervisorRuntime) -> Result<Option<AccountObserveResult>>,
) -> Result<(Vec<(SupervisorRuntime, AccountObserveResult)>, String)> {
    normal_intake_account_observations(runtimes, qualify, |runtime| {
        Ok(observe(runtime)?.into_iter().collect())
    })
}

/// [`normal_intake_observations`] where one runtime may contribute several
/// registered accounts, each of which competes in selection.
#[cfg(target_os = "linux")]
pub(super) fn normal_intake_account_observations(
    runtimes: impl IntoIterator<Item = SupervisorRuntime>,
    mut qualify: impl FnMut(SupervisorRuntime) -> Result<PathBuf>,
    mut observe: impl FnMut(SupervisorRuntime) -> Result<Vec<AccountObserveResult>>,
) -> Result<(Vec<(SupervisorRuntime, AccountObserveResult)>, String)> {
    let mut observations = Vec::new();
    let mut reasons = Vec::new();
    for runtime in runtimes {
        let (reason, detail) = match qualify(runtime) {
            Ok(_) => match observe(runtime)? {
                accounts if !accounts.is_empty() => {
                    observations.extend(accounts.into_iter().map(|account| (runtime, account)));
                    continue;
                }
                _ => (
                    "no_selected_account",
                    "no selected complete account".to_string(),
                ),
            },
            Err(error) => {
                let missing = !error
                    .is::<crate::external_agent::RuntimeExecutableQualificationRefused>()
                    && error.chain().any(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                    });
                (
                    if missing {
                        "missing_executable"
                    } else {
                        "unsafe_selection"
                    },
                    format!("{error:#}"),
                )
            }
        };
        reasons.push(json!({"runtime": runtime.as_str(), "reason": reason, "detail": detail}));
    }
    let reasons = serde_json::to_string(&reasons)?;
    if observations.is_empty() {
        bail!("normal account-bound intake refused before dispatch: no launchable runtime with a selected account; runtime_reasons={reasons}");
    }
    Ok((observations, reasons))
}

pub(crate) fn select_normal_intake(
    repo: &Path,
    run_id: &RunId,
    plan: &SupervisorPlan,
    frozen: &crate::selection::routing_policy::FrozenRoutingPolicy,
    assessment: Option<&TaskRoutingAssessment>,
    document: &serde_json::Value,
    config: NormalIntakeConfig<'_>,
) -> Result<(
    SupervisorRuntime,
    crate::selection::routing_policy::SelectedLaunchRequest,
    crate::selection::SelectionProvenance,
)> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (repo, run_id, plan, frozen, assessment, document, config);
        bail!("automatic account-bound normal intake requires the managed Linux runtime");
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(relay) = crate::macos_vm_cam::active_relay() {
            relay.verify_ready()?;
        }
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let Some(assessment) = assessment else {
            bail!(
                "{}",
                super::plan_api::unassessed_task_routing_reason(plan, frozen, document)?
            );
        };
        assessment.validate_for_task(frozen, &plan.task)?;
        let quota_context = live_quota_context_for_run(repo)?;
        let quota_consumption = quota_context
            .as_ref()
            .map(|context| -> Result<crate::optimizer::quota_pools::ConsumptionLedger> {
                let workspace = crate::budget_ledger::WorkspaceBudgetLedger::open_or_create(repo)
                    .context(
                        "failed to open authenticated workspace budget ledger for quota-aware normal intake",
                    )?;
                workspace
                    .quota_consumption_ledger(&context.config, crate::budget_ledger::unix_now()?)
                    .context("failed to project authenticated quota consumption for normal intake")
            })
            .transpose()?;
        let (secondary_executables, explicit_secondary_allowlist) =
            if vm_cam_catalog_for_selection()?.is_some() {
                if config
                    .explicit_additional_runtime_bins
                    .is_some_and(|bins| !bins.is_empty())
                {
                    bail!("attached VM CAM intake refuses additional guest runtimes");
                }
                (Vec::new(), true)
            } else if let Some(explicit) = config.explicit_additional_runtime_bins {
                let mut seen = Vec::with_capacity(explicit.len());
                for (runtime, _) in explicit {
                    if seen.contains(runtime) {
                        bail!(
                            "held-out additional runtime binding for '{}' is duplicated",
                            runtime.as_str()
                        );
                    }
                    seen.push(*runtime);
                }
                (explicit.to_vec(), true)
            } else if super::runtime_executables::captured_binding().is_some() {
                (
                    super::selection_bridge::bound_non_cam_secondary_executables(),
                    false,
                )
            } else {
                let mut discovered = crate::cli::discover_installed_non_cam_secondary_runtimes(
                    repo,
                    run_id.as_str(),
                );
                if let Some(context) = quota_context.as_ref() {
                    let allowed: std::collections::BTreeSet<&str> = context
                        .config
                        .pools
                        .iter()
                        .map(|pool| pool.runtime.as_str())
                        .collect();
                    discovered.retain(|(runtime, _)| allowed.contains(runtime.as_str()));
                }
                (discovered, false)
            };
        let explicit_bins = config.explicit_additional_runtime_bins.unwrap_or(&[]);
        let admission = SupervisorAdmissionPolicyInput::resolve_with_quota(
            repo,
            config.max_concurrent_children,
            SupervisorAdmissionConfig::default(),
            config.admission_overrides,
            quota_context.as_ref(),
        )?;
        let objective = resolve_objective_profile(repo, config.objective_profile)?;
        let (observations, runtime_reasons) = discover_normal_intake_observations_filtered(
            repo,
            Some(run_id.as_str()),
            Some(config.codex_bin),
            false,
            explicit_bins,
        )?;
        let history = load_frozen_outcome_history(repo, run_id)?;
        let (selected, decision) =
            super::selection_bridge::select_normal_account_intake_with_assessment_and_context(
                plan,
                frozen,
                &observations,
                &admission,
                &objective,
                Some(&history),
                Some(assessment),
                quota_context.as_ref(),
                quota_consumption.as_ref(),
                &secondary_executables,
                explicit_secondary_allowlist,
            ).with_context(|| format!("normal intake selection refused before dispatch; runtime_reasons={runtime_reasons}"))?;
        let selected = selected.with_context(|| {
            format!(
                "normal account-bound intake refused before dispatch: {}{}; runtime_reasons={runtime_reasons}",
                decision.decision_reason,
                crate::selection::runtime_model_policy::missing_model_guidance(
                    &decision.normalized_input
                )
            )
        })?;
        let runtime = super::selection_bridge::runtime_from_name(&selected.candidate().runtime)?;
        qualify_normal_intake_runtime_with_explicit(
            repo,
            runtime,
            Some(config.codex_bin),
            explicit_bins,
        )
        .context("normal intake executable qualification changed before dispatch")?;
        // Check the complete live tuple again before handing this binding to the
        // ordinary supervisor. Execution still performs its own account checks.
        let provider = &selected.account_binding().provider_id;
        let live = if let Some(catalog) = vm_cam_catalog_for_selection()? {
            Some(catalog.binding)
        } else if let Some(socket) =
            crate::account_authority::cam_socket_for_run_selection(run_id.as_str(), provider)?
        {
            crate::account_authority::selected_binding_via_authority_socket(&socket, provider)?
                .map(|(_, binding)| binding)
        } else {
            let data_dir = project_dirs().context("account metadata directory is unavailable")?;
            StoredAccountRegistry::new(stored_accounts_path(data_dir.data_dir()))
                .selected_binding(provider)
                .map_err(|error| anyhow!("failed to revalidate normal intake selection: {error}"))?
        }
        .context("normal intake selected account disappeared");
        // A multi-account winner need not be the provider's currently selected
        // account: re-observe exactly the winning account and freeze it as the
        // run's launch binding. A legacy single-account route is unchanged.
        let live = match live {
            Ok(live)
                if selected.candidate().account_id.is_none()
                    && crate::selection::routing_policy::AccountBinding::from(&live)
                        == *selected.account_binding() =>
            {
                live
            }
            _ => winning_account_observation(runtime, run_id.as_str(), &selected)?.binding,
        };
        selected.validate_binding(&(&live).into())?;
        Ok((runtime, selected, decision))
    }
}

fn nonpublishable_success_guidance(runtime: SupervisorRuntime) -> (&'static str, &'static str) {
    if runtime == SupervisorRuntime::Fake {
        (
            "fake supervisor simulation succeeded but is not publishable or acceptable as real model evidence",
            "rerun with a verified runtime and complete candidate and configured review proof before acceptance, merge, publication, or follow-up dispatch",
        )
    } else {
        (
            "supervisor completed without a reported failure, but verified execution, exact assignment candidate evidence, or complete configured parent review proof is missing; the run is not publishable",
            "inspect the missing execution, assignment candidate, and configured parent review proof, then rerun the affected scopes before acceptance, merge, publication, or follow-up dispatch",
        )
    }
}

pub(crate) const SUPERVISOR_ASSIGNMENT_DEPTH_LIMIT: u8 = MAX_SUPERVISOR_DEPTH;

// The supervisor wire format permits recursive assignments. The loader flattens
// them in schedule order, and each scheduler slot contributes its own report
// and inspection, including read-only planning coordinators.
fn terminal_publishable(
    success: bool,
    runtime: SupervisorRuntime,
    execution_runtime: SupervisorExecutionRuntime,
    plan: &SupervisorPlan,
    reports: &[OrchestratorReviewReport],
    inspections: &BTreeMap<String, SupervisorCandidateInspection>,
) -> bool {
    if !success
        || runtime == SupervisorRuntime::Fake
        || execution_runtime != SupervisorExecutionRuntime::Verified
        || plan.assignments.is_empty()
        || validate_review_lens_set(&plan.review_lenses, plan.review_lens_correlation).is_err()
        || reports.len() != plan.assignments.len()
        || inspections.len() != plan.assignments.len()
    {
        return false;
    }
    let reports_by_id = reports
        .iter()
        .map(|report| (report.id.as_str(), report))
        .collect::<BTreeMap<_, _>>();
    if reports_by_id.len() != reports.len() {
        return false;
    }
    let mut assignment_ids = BTreeSet::new();
    plan.assignments.iter().all(|assignment| {
        let (Some(&report), Some(inspection)) = (
            reports_by_id.get(assignment.id.as_str()),
            inspections.get(&assignment.id),
        ) else {
            return false;
        };
        let Some(aggregate) = report.review_lens_aggregate.as_ref() else {
            return false;
        };
        assignment_ids.insert(assignment.id.as_str())
            && !report_failed(report)
            && report.role == assignment.role
            && report.assigned_paths == assignment.assigned_paths
            && report.semantic_symbols == assignment.semantic_symbols
            && report.semantic_modules == assignment.semantic_modules
            && inspection.binding.agent_id == assignment.id
            && inspection.binding.primary_head.is_some()
            && inspection.binding.agent_head.is_some()
            && inspection.binding.merge_base.is_some()
            && inspection.binding.clone().canonicalized().as_ref().ok() == Some(&inspection.binding)
            && normalize_paths(report.files_changed.clone()).ok().as_ref()
                == Some(&inspection.changed_paths)
            && inspection.changed_paths.iter().all(|path| {
                assignment.phase == AssignmentPhase::Execution
                    && !matches!(assignment.role, AgentRole::Researcher | AgentRole::Auditor)
                    && assignment
                        .assigned_paths
                        .iter()
                        .any(|claim| path_is_covered_by_claim(path, claim))
            })
            && terminal_worker_reports_match(assignment, report, &inspection.changed_paths)
            && terminal_review_matches(plan, assignment, report, aggregate)
    })
}

fn terminal_worker_reports_match(
    assignment: &OrchestratorAssignment,
    report: &OrchestratorReviewReport,
    changed_paths: &[PathBuf],
) -> bool {
    let mut workers = assignment
        .worker_assignments
        .iter()
        .map(|worker| {
            (
                worker.id.as_str(),
                (
                    &worker.assigned_paths,
                    &worker.semantic_symbols,
                    &worker.semantic_modules,
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    if workers.len() != assignment.worker_assignments.len() {
        return false;
    }
    if assignment.role == AgentRole::Worker {
        if !workers.is_empty() {
            return false;
        }
        workers.insert(
            assignment.id.as_str(),
            (
                &assignment.assigned_paths,
                &assignment.semantic_symbols,
                &assignment.semantic_modules,
            ),
        );
    }
    if workers.is_empty() {
        return report.worker_reports.is_empty();
    }
    let mut worker_changes = BTreeSet::new();
    for worker in &report.worker_reports {
        let Some((paths, symbols, modules)) = workers.remove(worker.id.as_str()) else {
            return false;
        };
        let Ok(changes) = normalize_paths(worker.files_changed.clone()) else {
            return false;
        };
        if worker.role != AgentRole::Worker
            || worker.no_further_delegation != Some(true)
            || &worker.assigned_paths != paths
            || &worker.semantic_symbols != symbols
            || &worker.semantic_modules != modules
            || (assignment.role == AgentRole::Worker
                && (worker.assignment_kind != AssignmentKind::Ordinary
                    || worker.target_path.is_some()
                    || worker.decomposition_completion.is_some()))
            || reviewed_worker_failed(report, worker)
            || changes.iter().any(|path| {
                !paths
                    .iter()
                    .any(|claim| path_is_covered_by_claim(path, claim))
            })
        {
            return false;
        }
        worker_changes.extend(changes);
    }
    workers.is_empty() && worker_changes.iter().eq(changed_paths)
}

fn terminal_review_matches(
    plan: &SupervisorPlan,
    assignment: &OrchestratorAssignment,
    report: &OrchestratorReviewReport,
    aggregate: &ReviewLensAggregate,
) -> bool {
    let required = supervisor_review_coverage_requirement(assignment, report);
    if aggregate.authority() != ReviewLensAggregateAuthority::ParentComputed
        || aggregate.decision != ReviewAggregationDecision::Accept
        || !planning_assignment_has_report_accepting_lens(assignment, aggregate)
        || aggregate.policy != plan.review_aggregation_policy
        || aggregate.required_coverage != required
        || aggregate.lens_verdicts.len() != plan.review_lenses.len()
        || report
            .audit_reports
            .iter()
            .filter(|auditor| is_parent_auditor_id(assignment, &auditor.id))
            .count()
            != plan.review_lenses.len()
    {
        return false;
    }
    let mut active_lenses = plan.review_lenses.clone();
    let mut reported_verdicts = Vec::with_capacity(active_lenses.len());
    for (index, (lens, verdict)) in active_lenses
        .iter_mut()
        .zip(&aggregate.lens_verdicts)
        .enumerate()
    {
        let Some(request_binding) = verdict.request_binding.clone() else {
            return false;
        };
        // The host selector can change model and effort for an assignment's
        // review dispatch. Keep the rest of the configured lens immutable and
        // validate the recorded evidence against the actual dispatched lens.
        if let ReviewLensBackendConfig::Model {
            model,
            reasoning_effort,
            ..
        } = &mut lens.backend
        {
            *model = verdict.lens.model.clone();
            *reasoning_effort = verdict.lens.reasoning_effort.clone();
        }
        let auditor_id = review_lens_auditor_id(assignment, index);
        let mut auditors = report
            .audit_reports
            .iter()
            .filter(|audit| audit.id == auditor_id);
        let Some(auditor) = auditors.next() else {
            return false;
        };
        if auditors.next().is_some()
            || auditor.role != AgentRole::Auditor
            || auditor.no_further_delegation != Some(true)
            || !auditor.read_only
            || !verdict.reported
            || !verdict.validation_errors.is_empty()
            || (verdict.effective_verdict == ReviewLensVerdictStatus::Accept
                && report_failed(auditor))
            || normalize_paths(auditor.reviewed_paths.clone())
                .ok()
                .as_ref()
                != Some(&verdict.coverage.paths)
            || !auditor
                .reviewed_worker_ids
                .iter()
                .map(|id| normalize_agent_id(id))
                .collect::<Result<BTreeSet<_>>>()
                .is_ok_and(|ids| ids.iter().eq(&verdict.coverage.worker_ids))
            || !required
                .worker_ids
                .iter()
                .all(|id| verdict.coverage.worker_ids.contains(id))
            || !required
                .paths
                .iter()
                .all(|path| verdict.coverage.paths.contains(path))
        {
            return false;
        }
        reported_verdicts.push(ReviewLensVerdict {
            lens_id: lens.id.clone(),
            lens: verdict.lens.clone(),
            request_binding,
            verdict: verdict.reported_verdict,
            coverage: verdict.coverage.clone(),
            evidence: verdict.evidence.clone(),
        });
    }
    // The original in-memory aggregate attests to the parent-built requests.
    // Re-aggregation checks retained descriptors, bindings and counts and
    // applies the plan's policy to procedural failures.
    crate::review::aggregate_review_lenses(
        &active_lenses,
        plan.review_aggregation_policy,
        required,
        reported_verdicts,
    )
    .as_ref()
    .ok()
        == Some(aggregate)
}

pub(crate) fn account_observations_for_selection(
    primary_runtime: SupervisorRuntime,
    run_id: Option<&str>,
) -> Result<Vec<(SupervisorRuntime, AccountObserveResult)>> {
    #[cfg(target_os = "linux")]
    if let Some(catalog) = vm_cam_catalog_for_selection()? {
        let (runtime, observation) = vm_cam_observation_from_catalog(&catalog)?;
        if primary_runtime != runtime || !super::runtime_executables::runtime_allowed(runtime) {
            bail!("selection runtime differs from the attached VM CAM runtime");
        }
        record_observed_vm_cam_selection(&catalog, run_id);
        return Ok(vec![(runtime, observation)]);
    }
    if primary_runtime == SupervisorRuntime::Fake {
        return Ok(Vec::new());
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (primary_runtime, run_id);
        Ok(Vec::new())
    }
    #[cfg(target_os = "linux")]
    {
        let mut observations = Vec::new();
        for adapter in coding_agent_manager_lib::providers::registry() {
            let Some(runtime) = super::selection_bridge::runtime_for_account_provider(adapter.id())
            else {
                continue;
            };
            // Secondary Codex cannot launch under an adapter primary because
            // `runtime_model_catalog_for_launch` requires an independently
            // acquired `RuntimeModelCatalog::Codex`.
            if runtime == SupervisorRuntime::Codex && primary_runtime != SupervisorRuntime::Codex {
                continue;
            }
            if !super::runtime_executables::runtime_allowed(runtime) {
                continue;
            }
            if let Some(observation) = account_observation_for_launch_runtime(runtime, run_id)? {
                observations.push((runtime, observation));
            }
        }
        Ok(observations)
    }
}

/// The run attachment supplies an immutable envelope after broker admission.
/// Check liveness once at normal intake and again at each actual launch; pure
/// selector reconstruction must keep using the exact admitted observation.
#[cfg(target_os = "linux")]
pub(crate) fn vm_cam_catalog_for_selection() -> Result<Option<crate::macos_vm_cam::VmCamCatalog>> {
    #[cfg(test)]
    if let Some((bound, catalog)) = TEST_VM_CAM_ATTACHMENT.with(|slot| slot.borrow().clone()) {
        return validate_vm_cam_selection_catalog(bound, catalog);
    }
    let relay = crate::macos_vm_cam::active_relay();
    validate_vm_cam_selection_catalog(relay.is_some(), crate::macos_vm_cam::active_catalog())
}

#[cfg(target_os = "linux")]
fn validate_vm_cam_selection_catalog(
    bound: bool,
    catalog: Option<crate::macos_vm_cam::VmCamCatalog>,
) -> Result<Option<crate::macos_vm_cam::VmCamCatalog>> {
    match (bound, catalog) {
        (false, None) => Ok(None),
        (true, Some(catalog)) => {
            vm_cam_observation_from_catalog(&catalog)?;
            Ok(Some(catalog))
        }
        _ => bail!("explicit VM CAM attachment has no live admitted broker catalog"),
    }
}

/// Shared with preflight capture: preserve the host source qualification and
/// exact effort metadata, without inventing guest authentication or quota.
#[cfg(target_os = "linux")]
pub(crate) fn vm_cam_observation_from_catalog(
    catalog: &crate::macos_vm_cam::VmCamCatalog,
) -> Result<(SupervisorRuntime, AccountObserveResult)> {
    catalog.validate(&catalog.authority_id, &catalog.binding)?;
    if catalog.binding.provider_id != crate::account_authority::CLAUDE_CODE_PROVIDER_ID {
        bail!("attached VM CAM intake requires a broker-capable Claude Code runtime");
    }
    Ok((
        SupervisorRuntime::ClaudeCode,
        AccountObserveResult {
            binding: catalog.binding.clone(),
            observed_at: catalog.observed_at.clone(),
            auth: None,
            models: Some(
                coding_agent_manager_lib::account_authority::CategoryObservation {
                    outcome:
                        coding_agent_manager_lib::account_authority::ObservationOutcome::Observed,
                    content: Some(catalog.models.clone()),
                },
            ),
            quota: None,
        },
    ))
}

#[cfg(target_os = "linux")]
fn record_observed_vm_cam_selection(
    catalog: &crate::macos_vm_cam::VmCamCatalog,
    run_id: Option<&str>,
) {
    record_observed_managed_selection(
        run_id,
        &catalog.binding.provider_id,
        Some(catalog.authority_id.clone()),
        Some(&catalog.binding),
        None,
    );
}

#[cfg(target_os = "linux")]
fn validate_vm_cam_intake_receipt(
    selected: &crate::selection::routing_policy::SelectedLaunchRequest,
    revalidated: &crate::selection::routing_policy::SelectedLaunchRequest,
) -> Result<()> {
    if vm_cam_catalog_for_selection()?.is_some()
        && (selected.catalog_digest != revalidated.catalog_digest
            || selected.catalog_revision != revalidated.catalog_revision)
    {
        bail!("normal intake receipt differs from the frozen VM CAM catalog");
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static TEST_VM_CAM_ATTACHMENT: RefCell<Option<(bool, Option<crate::macos_vm_cam::VmCamCatalog>)>> = const { RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
pub(super) struct TestVmCamAttachmentGuard;

#[cfg(all(test, target_os = "linux"))]
impl TestVmCamAttachmentGuard {
    pub(super) fn bind(catalog: Option<crate::macos_vm_cam::VmCamCatalog>) -> Self {
        TEST_VM_CAM_ATTACHMENT.with(|slot| {
            assert!(slot.borrow_mut().replace((true, catalog)).is_none());
        });
        Self
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Drop for TestVmCamAttachmentGuard {
    fn drop(&mut self) {
        TEST_VM_CAM_ATTACHMENT.with(|slot| slot.replace(None));
    }
}

#[cfg(target_os = "linux")]
pub(super) fn account_observation_for_launch_runtime(
    runtime: SupervisorRuntime,
    run_id: Option<&str>,
) -> Result<Option<AccountObserveResult>> {
    if let Some(catalog) = vm_cam_catalog_for_selection()? {
        let (bound_runtime, observation) = vm_cam_observation_from_catalog(&catalog)?;
        return if runtime == bound_runtime {
            record_observed_vm_cam_selection(&catalog, run_id);
            Ok(Some(observation))
        } else {
            Ok(None)
        };
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (runtime, run_id);
        Ok(None)
    }
    #[cfg(target_os = "linux")]
    {
        let Some(provider_id) = cam_provider_id_for_supervisor_runtime(runtime) else {
            return Ok(None);
        };
        let socket_path = match run_id {
            Some(run_id) => {
                crate::account_authority::cam_socket_for_run_selection(run_id, provider_id)?
            }
            None => crate::account_authority::configured_cam_authority_socket(),
        };
        #[cfg(test)]
        {
            if let Some(result) = CAM_OBSERVE_TEST_OVERRIDE.with(|cell| {
                cell.borrow().as_ref().map(|harness| {
                    let adapter = harness
                        .secondary_adapter
                        .as_deref()
                        .filter(|adapter| adapter.id() == provider_id)
                        .unwrap_or(harness.adapter.as_ref());
                    observe_selected_cam_binding(&harness.registry, adapter, provider_id).inspect(
                        |observation| {
                            freeze_observed_managed_selection_from_registry(
                                run_id,
                                provider_id,
                                &harness.registry,
                                observation.as_ref(),
                            );
                        },
                    )
                })
            }) {
                return result;
            }
        }
        if let Some(socket_path) = socket_path {
            let observed = crate::account_authority::observe_selected_authority_via_socket(
                &socket_path,
                provider_id,
            )?;
            return Ok(match observed {
                Some(observed) => {
                    record_observed_managed_selection(
                        run_id,
                        provider_id,
                        Some(observed.authority_id.clone()),
                        Some(&observed.observation.binding),
                        Some(&socket_path),
                    );
                    Some(observed.observation)
                }
                None => {
                    record_observed_managed_selection(
                        run_id,
                        provider_id,
                        None,
                        None,
                        Some(&socket_path),
                    );
                    None
                }
            });
        }
        let Some(data_dir) = project_dirs().map(|dirs| dirs.data_dir().to_path_buf()) else {
            if provider_id == crate::account_authority::CODEX_CLI_PROVIDER_ID {
                record_observed_managed_selection(run_id, provider_id, None, None, None);
            }
            return Ok(None);
        };
        let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
        let adapter = coding_agent_manager_lib::providers::find(provider_id).ok_or_else(|| {
            anyhow!("Coding Agent Manager provider `{provider_id}` is not registered")
        })?;
        let observation = observe_selected_cam_binding(&registry, adapter.as_ref(), provider_id)?;
        freeze_observed_managed_selection_from_registry(
            run_id,
            provider_id,
            &registry,
            observation.as_ref(),
        );
        Ok(observation)
    }
}

/// Every account of `runtime`'s provider that may compete for this run.
///
/// With the default `Auto` policy and at least two complete accounts each
/// complete account is observed (selected or not, under its own lease) so the
/// selector can choose the best `(runtime, account)` from live usage and reset
/// timing. A `Pinned` policy observes only the pinned account and refuses when
/// it is absent. With fewer than two complete accounts this is exactly the
/// legacy selected-account observation, ambient fallback included.
///
/// A single resulting observation is frozen for the run immediately (the legacy
/// contract). With several, nothing is frozen here: the winning account is
/// frozen by [`freeze_winning_account_selection`] once the selector chose it.
#[cfg(target_os = "linux")]
fn account_observations_for_launch_runtime_all(
    runtime: SupervisorRuntime,
    run_id: Option<&str>,
) -> Result<Vec<AccountObserveResult>> {
    use super::selection_bridge::{accounts_for_selection_policy, AccountPolicyScope};
    use coding_agent_manager_lib::account_selection::{AccountSelectionMode, SelectionPolicyStore};

    let legacy = || -> Result<Vec<AccountObserveResult>> {
        Ok(account_observation_for_launch_runtime(runtime, run_id)?
            .into_iter()
            .collect())
    };
    if vm_cam_catalog_for_selection()?.is_some() {
        return legacy();
    }
    #[cfg(test)]
    if CAM_OBSERVE_TEST_OVERRIDE.with(|cell| cell.borrow().is_some()) {
        return legacy();
    }
    let Some(provider_id) = cam_provider_id_for_supervisor_runtime(runtime) else {
        return Ok(Vec::new());
    };
    let Some(data_dir) = project_dirs().map(|dirs| dirs.data_dir().to_path_buf()) else {
        return legacy();
    };
    let policy = SelectionPolicyStore::load(&data_dir)
        .map_err(|error| anyhow!("failed to read account selection policy: {error}"))?
        .policy_for(provider_id);
    let scope = match (policy.mode, policy.pinned_account_id.as_deref()) {
        (AccountSelectionMode::Auto, _) => AccountPolicyScope::Auto,
        (AccountSelectionMode::Pinned, Some(account)) => AccountPolicyScope::Pinned(account),
        (AccountSelectionMode::Pinned, None) => {
            bail!("pinned account policy for `{provider_id}` names no account");
        }
    };
    let socket_path = match run_id {
        Some(run_id) => {
            crate::account_authority::cam_socket_for_run_selection(run_id, provider_id)?
        }
        None => crate::account_authority::configured_cam_authority_socket(),
    };
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
    let (authority_id, complete) = match socket_path.as_deref() {
        Some(socket) => {
            crate::account_authority::socket_client::list_complete_accounts_via_authority_socket(
                socket,
                provider_id,
            )?
        }
        None => (
            authority_id_for(registry.metadata_path()),
            registry
                .list_complete_accounts(provider_id)
                .map_err(|error| {
                    anyhow!("failed to list complete `{provider_id}` accounts: {error}")
                })?,
        ),
    };
    // Managed Vibe launches require an isolated vendor home; an API-key-only
    // account could win selection and then fail launch admission.
    let complete: Vec<_> = if provider_id == "vibe-cli" {
        complete
            .into_iter()
            .filter(|account| {
                account.material
                    == coding_agent_manager_lib::model::StoredAccountMaterial::VendorHome
            })
            .collect()
    } else {
        complete
    };
    if complete.len() < 2 && scope == AccountPolicyScope::Auto {
        return legacy();
    }
    let candidates = accounts_for_selection_policy(complete, |account| account.id.as_str(), scope)?;
    let adapter = coding_agent_manager_lib::providers::find(provider_id).ok_or_else(|| {
        anyhow!("Coding Agent Manager provider `{provider_id}` is not registered")
    })?;
    let categories = [ObserveCategory::Models, ObserveCategory::Quota];
    let mut observations = Vec::new();
    let mut failures = Vec::new();
    for account in &candidates {
        let observed = match socket_path.as_deref() {
            Some(socket) => {
                crate::account_authority::socket_client::observe_account_via_authority_socket(
                    socket,
                    &authority_id,
                    provider_id,
                    &account.id,
                    &account.account_incarnation,
                )
            }
            None => coding_agent_manager_lib::providers::observe::observe_account_with_deadline(
                &registry,
                adapter.as_ref(),
                &account.id,
                &account.account_incarnation,
                &categories,
                None,
                None,
            )
            .map_err(|error| anyhow!("{error}")),
        };
        // One account's failure never hides a healthy sibling.
        match observed {
            Ok(observation) => observations.push(observation),
            Err(error) => failures.push(format!("{}: {error:#}", account.id)),
        }
    }
    if observations.is_empty() {
        bail!(
            "failed to observe any complete `{provider_id}` account: {}",
            failures.join("; ")
        );
    }
    if let [only] = observations.as_slice() {
        record_observed_managed_selection(
            run_id,
            provider_id,
            Some(authority_id),
            Some(&only.binding),
            socket_path.as_deref(),
        );
    }
    Ok(observations)
}

/// Freeze the account the selector chose for `run_id` as the run's launch
/// binding. Observation deliberately froze nothing while several accounts of
/// the provider competed; the first recorded binding of a run is immutable.
#[cfg(target_os = "linux")]
fn freeze_winning_account_selection(
    run_id: &str,
    provider_id: &str,
    observation: &AccountObserveResult,
) -> Result<()> {
    if observation.binding.provider_id != provider_id {
        bail!("winning account observation belongs to a different provider");
    }
    let socket_path = crate::account_authority::cam_socket_for_run_selection(run_id, provider_id)?;
    let authority_id = match socket_path.as_deref() {
        Some(socket) => {
            crate::account_authority::socket_client::authority_id_via_authority_socket(socket)?
        }
        None => {
            let data_dir =
                project_dirs().context("Coding Agent Manager data directory is unavailable")?;
            authority_id_for(&stored_accounts_path(data_dir.data_dir()))
        }
    };
    record_observed_managed_selection(
        Some(run_id),
        provider_id,
        Some(authority_id),
        Some(&observation.binding),
        socket_path.as_deref(),
    );
    if crate::account_authority::is_managed_home_provider(provider_id)
        && crate::account_authority::managed_home_run_account_binding(provider_id, run_id)
            .is_none_or(|frozen| frozen.managed_home.is_none())
    {
        bail!(
            "winning `{provider_id}` account `{}` has no resolvable managed home; refusing the ambient home",
            observation.binding.account_id
        );
    }
    Ok(())
}

/// Re-observe exactly the account the selector chose and freeze it as the run's
/// launch binding. Used when the winner may differ from the provider's
/// currently selected account (multi-account `Auto`); a winner that is no longer
/// a complete, observable account refuses rather than falling back to a sibling.
#[cfg(target_os = "linux")]
fn winning_account_observation(
    runtime: SupervisorRuntime,
    run_id: &str,
    selected: &crate::selection::routing_policy::SelectedLaunchRequest,
) -> Result<AccountObserveResult> {
    let binding = selected.account_binding();
    let winner = account_observations_for_launch_runtime_all(runtime, Some(run_id))?
        .into_iter()
        .find(|observation| observation.binding.account_id == binding.account_id)
        .with_context(|| {
            format!(
                "winning account `{}` is no longer an observable complete `{}` account",
                binding.account_id, binding.provider_id
            )
        })?;
    freeze_winning_account_selection(run_id, &binding.provider_id, &winner)?;
    Ok(winner)
}

/// Observation backing a frozen selected launch: the provider's selected
/// account on the legacy single-account route, otherwise the winning account.
#[cfg(target_os = "linux")]
fn account_observation_for_selected_launch(
    runtime: SupervisorRuntime,
    run_id: &str,
    selected: &crate::selection::routing_policy::SelectedLaunchRequest,
) -> Result<AccountObserveResult> {
    if selected.candidate().account_id.is_none() {
        if let Some(observation) = account_observation_for_launch_runtime(runtime, Some(run_id))? {
            if observation.binding.account_id == selected.account_binding().account_id {
                return Ok(observation);
            }
        }
    }
    winning_account_observation(runtime, run_id, selected)
}

#[cfg(target_os = "linux")]
fn freeze_observed_managed_selection_from_registry(
    run_id: Option<&str>,
    provider_id: &str,
    registry: &StoredAccountRegistry,
    observation: Option<&AccountObserveResult>,
) {
    record_observed_managed_selection_in(
        run_id,
        provider_id,
        observation.map(|_| authority_id_for(registry.metadata_path())),
        observation.map(|observation| &observation.binding),
        None,
        registry.metadata_path().parent(),
    );
}

#[cfg(target_os = "linux")]
pub(super) fn freeze_selected_codex_launch_binding(run_id: Option<&str>) -> Result<()> {
    if vm_cam_catalog_for_selection()?.is_some() {
        return Ok(());
    }
    let Some(run_id) = run_id else { return Ok(()) };
    if crate::account_authority::codex_run_account_binding(run_id).is_some() {
        return Ok(());
    }
    // Parent, terminal roles and a nested Codex Worker share this initialized run.
    // Read selection metadata only; never acquire a model catalog or auth here.
    const PROVIDER: &str = crate::account_authority::CODEX_CLI_PROVIDER_ID;
    #[cfg(test)]
    if CAM_OBSERVE_TEST_OVERRIDE
        .with(|cell| {
            cell.borrow().as_ref().map(|harness| {
                let binding = harness.registry.selected_binding(PROVIDER)?;
                crate::account_authority::record_observed_codex_selection_from_source(
                    Some(run_id),
                    PROVIDER,
                    binding
                        .as_ref()
                        .map(|_| authority_id_for(harness.registry.metadata_path())),
                    binding.as_ref(),
                    None,
                );
                Ok::<(), coding_agent_manager_lib::error::Error>(())
            })
        })
        .transpose()?
        .is_some()
    {
        return Ok(());
    }
    if let Some(socket_path) = crate::account_authority::configured_cam_authority_socket() {
        let live = crate::account_authority::selected_binding_via_authority_socket(
            &socket_path,
            PROVIDER,
        )?;
        match live {
            Some((authority, binding)) => {
                crate::account_authority::record_observed_codex_selection_from_source(
                    Some(run_id),
                    PROVIDER,
                    Some(authority),
                    Some(&binding),
                    Some(&socket_path),
                )
            }
            None => crate::account_authority::record_observed_codex_selection_from_source(
                Some(run_id),
                PROVIDER,
                None,
                None,
                Some(&socket_path),
            ),
        }
        return Ok(());
    }
    let Some(data_dir) = project_dirs() else {
        crate::account_authority::record_observed_codex_selection_from_source(
            Some(run_id),
            PROVIDER,
            None,
            None,
            None,
        );
        return Ok(());
    };
    let registry = StoredAccountRegistry::new(stored_accounts_path(data_dir.data_dir()));
    let binding = registry
        .selected_binding(PROVIDER)
        .context("failed to read selected Coding Agent Manager Codex account")?;
    crate::account_authority::record_observed_codex_selection_from_source(
        Some(run_id),
        PROVIDER,
        binding
            .as_ref()
            .map(|_| authority_id_for(registry.metadata_path())),
        binding.as_ref(),
        None,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn freeze_selected_claude_launch_binding(run_id: Option<&str>) -> Result<()> {
    if let Some(catalog) = vm_cam_catalog_for_selection()? {
        record_observed_vm_cam_selection(&catalog, run_id);
        return Ok(());
    }
    const PROVIDER: &str = crate::account_authority::CLAUDE_CODE_PROVIDER_ID;
    let socket_path = match run_id {
        Some(run_id) => crate::account_authority::cam_socket_for_run_selection(run_id, PROVIDER)?,
        None => crate::account_authority::configured_cam_authority_socket(),
    };
    if let Some(socket_path) = socket_path {
        let selected = crate::account_authority::selected_binding_via_authority_socket(
            &socket_path,
            PROVIDER,
        )?;
        match selected {
            Some((authority_id, binding)) => {
                record_observed_managed_selection(
                    run_id,
                    PROVIDER,
                    Some(authority_id),
                    Some(&binding),
                    Some(&socket_path),
                );
            }
            None => {
                record_observed_managed_selection(run_id, PROVIDER, None, None, Some(&socket_path));
            }
        }
        return Ok(());
    }
    let data_dir = project_dirs()
        .map(|dirs| dirs.data_dir().to_path_buf())
        .context("Coding Agent Manager data directory is unavailable")?;
    let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
    let binding = registry
        .selected_binding(PROVIDER)
        .context("failed to read selected Coding Agent Manager Claude account")?;
    record_observed_managed_selection(
        run_id,
        PROVIDER,
        binding
            .as_ref()
            .map(|_| authority_id_for(registry.metadata_path())),
        binding.as_ref(),
        None,
    );
    Ok(())
}

#[cfg(target_os = "linux")]
fn record_observed_managed_selection(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
    authority_socket: Option<&Path>,
) {
    let data_dir = project_dirs().map(|dirs| dirs.data_dir().to_path_buf());
    record_observed_managed_selection_in(
        run_id,
        provider_id,
        authority_id,
        binding,
        authority_socket,
        data_dir.as_deref(),
    );
}

/// [`record_observed_managed_selection`] with the registry data directory the
/// observation came from; Vibe and Antigravity resolve their isolated managed
/// home from it.
#[cfg(target_os = "linux")]
fn record_observed_managed_selection_in(
    run_id: Option<&str>,
    provider_id: &str,
    authority_id: Option<String>,
    binding: Option<&coding_agent_manager_lib::account_authority::SelectedAccountBinding>,
    authority_socket: Option<&Path>,
    data_dir: Option<&Path>,
) {
    if provider_id == crate::account_authority::CODEX_CLI_PROVIDER_ID {
        crate::account_authority::record_observed_codex_selection_from_source(
            run_id,
            provider_id,
            authority_id,
            binding,
            authority_socket,
        );
    } else if provider_id == crate::account_authority::GROK_CLI_PROVIDER_ID {
        crate::account_authority::record_observed_grok_selection(
            run_id,
            provider_id,
            authority_id,
            binding,
            authority_socket,
        );
    } else if provider_id == crate::account_authority::CLAUDE_CODE_PROVIDER_ID {
        crate::account_authority::record_observed_claude_selection(
            run_id,
            provider_id,
            authority_id,
            binding,
            authority_socket,
        );
    } else if provider_id == crate::account_authority::GEMINI_CLI_PROVIDER_ID {
        crate::account_authority::record_observed_gemini_selection(
            run_id,
            provider_id,
            authority_id,
            binding,
            authority_socket,
        );
    } else if provider_id == crate::account_authority::CURSOR_PROVIDER_ID {
        crate::account_authority::record_observed_cursor_selection_from_source(
            run_id,
            provider_id,
            authority_id,
            binding,
            authority_socket,
        );
    } else if crate::account_authority::is_managed_home_provider(provider_id) {
        crate::account_authority::record_observed_managed_home_selection(
            run_id,
            provider_id,
            authority_id,
            binding,
            authority_socket,
            data_dir,
        );
    }
}

#[cfg(target_os = "linux")]
fn freeze_selected_secondary_managed_launch_bindings(
    plan: &SupervisorPlan,
    decisions: &[SupervisorSelectionEvent],
    primary_runtime: SupervisorRuntime,
    run_id: Option<&str>,
) -> Result<()> {
    if vm_cam_catalog_for_selection()?.is_some() {
        return Ok(());
    }
    let Some(run_id) = run_id else { return Ok(()) };
    let has_nested_workers = plan.assignments.iter().any(|assignment| {
        assignment.role == AgentRole::ChildOrchestrator && !assignment.worker_assignments.is_empty()
    });
    let resolved_runtime = |role| {
        decisions
            .iter()
            .rev()
            .find(|decision| decision.role == role)
            .and_then(|decision| decision.provenance.choice.as_ref())
            .map(|choice| runtime_from_name(&choice.candidate.runtime))
            .transpose()
    };
    let nested_runtime = if has_nested_workers {
        resolved_runtime(AgentRole::Worker)?
            .filter(|runtime| matches!(runtime, SupervisorRuntime::Codex | SupervisorRuntime::Grok))
    } else {
        None
    };
    // Parent review is not a top-level assignment: its model-backed lenses use
    // the resolved Auditor runtime. Any launched assignment can produce a
    // report requiring parent review; no empty plan or unused selector role
    // authorizes an additional account lookup.
    let auditor_runtime = if !plan.assignments.is_empty()
        && plan
            .review_lenses
            .iter()
            .any(|lens| matches!(&lens.backend, ReviewLensBackendConfig::Model { .. }))
    {
        resolved_runtime(AgentRole::Auditor)?
    } else {
        None
    };
    let child_runtime = resolved_runtime(AgentRole::ChildOrchestrator)?;
    for runtime in [
        SupervisorRuntime::Grok,
        SupervisorRuntime::GeminiCli,
        SupervisorRuntime::Cursor,
    ] {
        if runtime == primary_runtime
            || (!plan
                .assignments
                .iter()
                .any(|assignment| assignment.runtime == Some(runtime))
                && nested_runtime != Some(runtime)
                && auditor_runtime != Some(runtime)
                && child_runtime != Some(runtime))
        {
            continue;
        }
        let already_frozen = match runtime {
            SupervisorRuntime::Grok => {
                crate::account_authority::grok_run_account_binding(run_id).is_some()
            }
            SupervisorRuntime::GeminiCli => {
                crate::account_authority::gemini_run_account_binding(run_id).is_some()
            }
            SupervisorRuntime::Cursor => {
                crate::account_authority::cursor_run_account_binding(run_id).is_some()
            }
            _ => unreachable!(),
        };
        if already_frozen {
            continue;
        }
        let provider = cam_provider_id_for_supervisor_runtime(runtime)
            .context("selected secondary runtime has no Coding Agent Manager provider")?;
        // Selection metadata only: no secondary adapter/catalog/auth/provider observation.
        #[cfg(test)]
        let test_binding = CAM_OBSERVE_TEST_OVERRIDE
            .with(|cell| {
                cell.borrow().as_ref().map(|harness| {
                    harness.registry.selected_binding(provider).map(|binding| {
                        binding.map(|binding| {
                            (authority_id_for(harness.registry.metadata_path()), binding)
                        })
                    })
                })
            })
            .transpose()?;
        #[cfg(not(test))]
        let test_binding: Option<
            Option<(
                String,
                coding_agent_manager_lib::account_authority::SelectedAccountBinding,
            )>,
        > = None;
        let authority_socket = if test_binding.is_some() {
            None
        } else {
            crate::account_authority::cam_socket_for_run_selection(run_id, provider)?
        };
        let selected = if let Some(selected) = test_binding {
            selected
        } else if let Some(socket) = authority_socket.as_ref() {
            crate::account_authority::selected_binding_via_authority_socket(socket, provider)?
        } else {
            let dirs =
                project_dirs().context("Coding Agent Manager data directory is unavailable")?;
            let registry = StoredAccountRegistry::new(stored_accounts_path(dirs.data_dir()));
            registry
                .selected_binding(provider)
                .context("failed to read selected secondary Coding Agent Manager account")?
                .map(|binding| (authority_id_for(registry.metadata_path()), binding))
        };
        let Some((authority, binding)) = selected else {
            record_observed_managed_selection(
                Some(run_id),
                provider,
                None,
                None,
                authority_socket.as_deref(),
            );
            bail!(
                "no complete selected Coding Agent Manager account for secondary runtime '{provider}'"
            );
        };
        if binding.provider_id != provider {
            bail!("selected secondary Coding Agent Manager binding has a different provider");
        }
        record_observed_managed_selection(
            Some(run_id),
            provider,
            Some(authority),
            Some(&binding),
            authority_socket.as_deref(),
        );
    }
    Ok(())
}

pub(super) fn initialize_supervisor_selection_from_prepared_metadata(
    plan: &mut SupervisorPlan,
    plan_metadata: &mut SupervisorPlanMetadata,
    request: PreparedSupervisorSelectionRequest<'_>,
) -> Result<SupervisorSelectionResolution> {
    initialize_supervisor_selection_with_catalog_discovery(
        plan,
        plan_metadata,
        request,
        advertised_catalogs_for_launch,
    )
}

fn initialize_supervisor_selection_with_catalog_discovery(
    plan: &mut SupervisorPlan,
    plan_metadata: &mut SupervisorPlanMetadata,
    request: PreparedSupervisorSelectionRequest<'_>,
    discover_catalogs: impl FnOnce(&Path) -> Result<AdvertisedCatalogSet>,
) -> Result<SupervisorSelectionResolution> {
    #[cfg(all(test, target_os = "linux"))]
    let selected_concurrent_fixture =
        selected_concurrent_fixture_matches(plan, plan_metadata, &request)?;
    let PreparedSupervisorSelectionRequest {
        assignment_shapes,
        repo,
        current_run,
        runtime,
        codex_bin,
        execution_runtime,
        runtime_model_catalog,
        admission_policy_input,
        quota,
    } = request;
    #[cfg(not(target_os = "linux"))]
    let _ = codex_bin;
    if plan_metadata.resolved_routing_policy.is_none() {
        plan_metadata.resolved_routing_policy =
            Some(crate::selection::routing_policy::load_routing_policy(repo)?);
    }
    let _routing_policy_guard = crate::selection::routing_policy::bind_routing_policy(
        plan_metadata.resolved_routing_policy.clone(),
    )?;
    let validated_shapes;
    let assignment_shapes = match assignment_shapes {
        Some(shapes) => shapes,
        None => {
            validated_shapes = AssignmentSelectionShapes::validate(
                plan,
                &validated_scheduler_assignment_schedule(plan, plan_metadata)?,
                plan_metadata.resolved_routing_policy.as_ref(),
            )?;
            &validated_shapes
        }
    };
    if plan_metadata.resolved_objective_profile.is_none() {
        let requested_objective_profile = plan_metadata.objective_profile.clone();
        plan_metadata.resolved_objective_profile = Some(
            resolve_objective_profile(repo, requested_objective_profile.as_deref())
                .context("failed to resolve the supervisor objective profile")?,
        );
    }

    #[cfg(all(test, target_os = "linux"))]
    if selected_concurrent_fixture {
        // Explicit fixture evidence only; no ambient provider discovery or live-proof claim.
        let account_observations =
            account_observations_for_selection(runtime, current_run.map(RunId::as_str))?;
        let history = current_run
            .map(|run| load_frozen_outcome_history(repo, run))
            .transpose()?;
        let catalog = runtime_model_catalog
            .as_ref()
            .map_err(|_| anyhow!("selected fixture catalog failed"))?;
        complete_selected_budget_fixture(
            plan,
            plan_metadata,
            &PreparedSupervisorSelectionRequest {
                assignment_shapes: Some(assignment_shapes),
                repo,
                current_run,
                runtime,
                codex_bin,
                execution_runtime,
                runtime_model_catalog,
                admission_policy_input,
                quota,
            },
            history.as_ref(),
            &account_observations,
        )?;
        let current_reaudit_assessment = SELECTED_EVIDENCE_ONLY_REAUDIT_FIXTURE.with(|slot| {
            slot.borrow()
                .as_ref()
                .map(|fixture| fixture.current_assessment.clone())
        });
        let resolution = super::selection_bridge::initialize_supervisor_selection_with_shapes(
            plan,
            runtime,
            catalog,
            admission_policy_input,
            &AdvertisedCatalogSet::empty(),
            plan_metadata.resolved_objective_profile.as_ref(),
            quota,
            history.as_ref(),
            &account_observations,
            current_reaudit_assessment
                .as_ref()
                .or(plan_metadata.task_routing_assessment.as_ref()),
            assignment_shapes,
        )?;
        if resolution.selection_preflight_failure.is_none() {
            bind_selected_assignment_runtimes(plan, &resolution.decisions)?;
            freeze_selected_codex_launch_binding(current_run.map(RunId::as_str))?;
            freeze_selected_secondary_managed_launch_bindings(
                plan,
                &resolution.decisions,
                runtime,
                current_run.map(RunId::as_str),
            )?;
        }
        return Ok(resolution);
    }
    let legacy_nonpublishable_explicit_selection =
        uses_legacy_nonpublishable_explicit_selection(execution_runtime, plan);
    match runtime_model_catalog.as_ref() {
        Ok(_) if legacy_nonpublishable_explicit_selection => Ok(SupervisorSelectionResolution {
            mode: SupervisorSelectionMode::LegacyNonpublishableSimulation,
            decisions: Vec::new(),
            automatic_state: None,
            selection_preflight_failure: None,
        }),
        Ok(catalog) => {
            // Model labels do not select an executor. Only an acquired local
            // Fake catalog with no authored real executor can avoid discovery.
            let local_deterministic_fake = runtime == SupervisorRuntime::Fake
                && matches!(catalog, RuntimeModelCatalog::LocalDeterministicFake)
                && plan.assignments.iter().all(|assignment| {
                    assignment.runtime.is_none()
                        || assignment.runtime == Some(SupervisorRuntime::Fake)
                });
            // Normal intake already uses account-bound model observations.
            // Optional live catalog discovery cannot add authority to that
            // route, and must not launch an absent unrelated runtime.
            let advertised =
                if local_deterministic_fake || plan_metadata.normal_intake_selection.is_some() {
                    AdvertisedCatalogSet::empty()
                } else {
                    discover_catalogs(repo)?
                };
            #[cfg(all(test, target_os = "linux"))]
            let advertised = CAM_OBSERVE_TEST_OVERRIDE
                .with(|cell| {
                    cell.borrow()
                        .as_ref()
                        .and_then(|harness| harness.advertised.clone())
                })
                .unwrap_or(advertised);
            let frozen_history = current_run
                .map(|run| load_frozen_outcome_history(repo, run))
                .transpose()?;
            let account_observations = if plan_metadata.normal_intake_selection.is_some() {
                #[cfg(target_os = "linux")]
                {
                    discover_normal_intake_observations_filtered(
                        repo,
                        current_run.map(RunId::as_str),
                        codex_bin,
                        runtime != SupervisorRuntime::Codex,
                        &[],
                    )?
                    .0
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Vec::new()
                }
            } else {
                account_observations_for_selection(runtime, current_run.map(RunId::as_str))?
            };
            #[cfg(not(test))]
            let (advertised, account_observations) = {
                let mut advertised = advertised;
                let mut accounts = account_observations;
                admit_live_secondary_claude(
                    runtime,
                    plan.child_timeout_seconds,
                    &mut advertised,
                    &mut accounts,
                    #[cfg(target_os = "linux")]
                    crate::account_authority::claude::claude_launch_ready,
                    #[cfg(not(target_os = "linux"))]
                    |_| false,
                );
                (advertised, accounts)
            };
            #[cfg(target_os = "linux")]
            let account_observation = account_observations
                .iter()
                .filter(|(observed_runtime, _)| *observed_runtime == runtime)
                .map(|(_, observation)| observation)
                // Several accounts of one runtime may be observed; a frozen
                // normal-intake selection names the winning account.
                .find(|observation| {
                    plan_metadata
                        .normal_intake_selection
                        .as_ref()
                        .is_none_or(|selected| {
                            selected.account_binding().account_id == observation.binding.account_id
                        })
                });
            #[cfg(target_os = "linux")]
            if let Some(selected) = &plan_metadata.normal_intake_selection {
                let observed = account_observation
                    .context("normal intake account observation disappeared before selection")?;
                selected.validate_binding(&(&observed.binding).into())?;
                let revalidated =
                    super::selection_bridge::selected_launch_from_account_observation(
                        selected.candidate().clone(),
                        observed,
                        plan_metadata
                            .resolved_routing_policy
                            .as_ref()
                            .context("normal intake policy disappeared")?,
                        selected.task_features.clone(),
                        selected.control_transport,
                    )?;
                validate_vm_cam_intake_receipt(selected, &revalidated)?;
                // Persist current catalog qualification and uncertainty rather
                // than carrying an earlier advertisement as live access proof.
                plan_metadata.normal_intake_selection = Some(revalidated);
            }
            // The rewritten re-audit task never matches the source
            // declaration, so an evidence-only re-audit uses its copied
            // source assessment only after authenticating it against the
            // finalized source run.
            let resolution = match plan_metadata.evidence_only_reaudit.as_ref() {
                Some(operation) => {
                    super::selection_bridge::initialize_supervisor_selection_with_authenticated_reaudit(
                        plan,
                        runtime,
                        catalog,
                        admission_policy_input,
                        &advertised,
                        plan_metadata.resolved_objective_profile.as_ref(),
                        quota,
                        frozen_history.as_ref(),
                        &account_observations,
                        repo,
                        operation,
                        plan_metadata.task_routing_assessment.as_ref(),
                        assignment_shapes,
                    )?
                }
                None => super::selection_bridge::initialize_supervisor_selection_with_shapes(
                    plan,
                    runtime,
                    catalog,
                    admission_policy_input,
                    &advertised,
                    plan_metadata.resolved_objective_profile.as_ref(),
                    quota,
                    frozen_history.as_ref(),
                    &account_observations,
                    plan_metadata.task_routing_assessment.as_ref(),
                    assignment_shapes,
                )?,
            };
            #[cfg(all(test, target_os = "linux"))]
            let resolution = {
                let mut resolution = resolution;
                // A synthetic resolved role exercises the real initialization
                // and launch-binding boundary without account-slot seeding or
                // claiming a provider/model catalog observation.
                if resolution.selection_preflight_failure.is_none() {
                    let auditor = CAM_OBSERVE_TEST_OVERRIDE.with(|cell| {
                        cell.borrow()
                            .as_ref()
                            .and_then(|harness| harness.resolved_auditor.clone())
                    });
                    if let Some(mut auditor) = auditor {
                        let choice = auditor
                            .provenance
                            .choice
                            .as_ref()
                            .context("synthetic resolved Auditor choice")?;
                        let old_model = plan
                            .role_models
                            .get(&AgentRole::Auditor)
                            .and_then(|selection| selection.model.clone());
                        for lens in &mut plan.review_lenses {
                            if let ReviewLensBackendConfig::Model {
                                model,
                                reasoning_effort,
                                ..
                            } = &mut lens.backend
                            {
                                if Some(model.as_str()) == old_model.as_deref() {
                                    *model = choice.candidate.model.clone();
                                    *reasoning_effort = Some(
                                        selector_effort_as_str(choice.candidate.effort).to_string(),
                                    );
                                }
                            }
                        }
                        plan.role_models.insert(
                            AgentRole::Auditor,
                            RoleModelSelection {
                                model: Some(choice.candidate.model.clone()),
                                reasoning_effort: Some(
                                    selector_effort_as_str(choice.candidate.effort).to_string(),
                                ),
                                unavailable_model_fallback: UnavailableModelFallback::FailClosed,
                            },
                        );
                        auditor.assignment_id = Some(
                            plan.assignments
                                .iter()
                                .find(|assignment| assignment.role != AgentRole::Auditor)
                                .or_else(|| plan.assignments.first())
                                .map(|assignment| assignment.id.clone())
                                .unwrap_or_else(|| "synthetic-resolved-auditor".to_string()),
                        );
                        auditor.provenance.normalized_input.signals.previous_choice = resolution
                            .decisions
                            .iter()
                            .find(|decision| decision.role == AgentRole::Auditor)
                            .and_then(|decision| decision.provenance.choice.as_ref())
                            .map(|choice| choice.candidate.clone());
                        if let Some(state) = resolution.automatic_state.as_mut() {
                            state.commit_completed_selection_events(
                                runtime,
                                std::slice::from_ref(&auditor),
                            )?;
                        }
                        resolution
                            .decisions
                            .retain(|decision| decision.role != AgentRole::Auditor);
                        resolution.decisions.push(auditor);
                    }
                }
                resolution
            };
            if resolution.selection_preflight_failure.is_none() {
                bind_selected_assignment_runtimes(plan, &resolution.decisions)?;
                #[cfg(target_os = "linux")]
                // Automatic state supplies budget-selected Worker/Auditor
                // runtimes. Any such state or decision retains account binding.
                if !local_deterministic_fake
                    || resolution.automatic_state.is_some()
                    || !resolution.decisions.is_empty()
                {
                    freeze_selected_codex_launch_binding(current_run.map(RunId::as_str))?;
                    if plan
                        .assignments
                        .iter()
                        .any(|assignment| assignment.runtime == Some(SupervisorRuntime::ClaudeCode))
                    {
                        freeze_selected_claude_launch_binding(current_run.map(RunId::as_str))?;
                    }
                    freeze_selected_secondary_managed_launch_bindings(
                        plan,
                        &resolution.decisions,
                        runtime,
                        current_run.map(RunId::as_str),
                    )?;
                }
            }
            Ok(resolution)
        }
        Err(_) => Ok(SupervisorSelectionResolution {
            mode: SupervisorSelectionMode::LegacyFake,
            decisions: Vec::new(),
            automatic_state: None,
            selection_preflight_failure: None,
        }),
    }
}

struct PredispatchFailureFinalization<'context, 'checkpoint> {
    plan: &'context SupervisorPlan,
    plan_metadata: &'context SupervisorPlanMetadata,
    options: &'context SupervisorRunOptions,
    repo: &'context Path,
    budget_ledger: &'context RunBudgetLedger,
    artifact_writer: ArtifactRunWriter,
    checkpoint_writer: &'checkpoint mut SupervisorCheckpointWriter,
    run_dir: &'context Path,
    max_concurrent_children: usize,
    admission_policy_input: SupervisorAdmissionPolicyInput,
    has_multiple_independent_assignment_scopes: bool,
    runtime_model_catalog: Option<&'context RuntimeModelCatalog>,
    selection_decisions: Vec<SupervisorSelectionEvent>,
    preclaim_parked_assignment_ids: BTreeSet<String>,
    primary_base_snapshot: Option<&'context crate::worktree::PrimaryBaseSnapshotRecord>,
}

enum SupervisorPredispatchFailure {
    RuntimeModelCatalog(EnvironmentFailure),
    Selection(SupervisorSelectionPreflightFailure),
}

fn persist_supervisor_predispatch_failure(
    finalization: PredispatchFailureFinalization<'_, '_>,
    failure: SupervisorPredispatchFailure,
) -> Result<SupervisorFinalReport> {
    let PredispatchFailureFinalization {
        plan,
        plan_metadata,
        options,
        repo,
        budget_ledger,
        artifact_writer,
        checkpoint_writer,
        run_dir,
        max_concurrent_children,
        admission_policy_input,
        has_multiple_independent_assignment_scopes,
        runtime_model_catalog,
        selection_decisions,
        preclaim_parked_assignment_ids,
        primary_base_snapshot,
    } = finalization;
    let run_budget_report = budget_ledger.report()?;
    let (report_plan_file, report_run_dir) =
        supervisor_report_paths(repo, &options.plan_file, run_dir, &options.run_id);
    let mut collected = CollectedAssignmentOutcomes {
        selection_decisions,
        preclaim_parked_assignment_ids,
        ..CollectedAssignmentOutcomes::default()
    };
    if let Some(record) = primary_base_snapshot {
        collected
            .findings
            .push(primary_base_snapshot_evidence_finding(record));
    }
    let (finding_message, environment_failures) = match failure {
        SupervisorPredispatchFailure::RuntimeModelCatalog(failure) => (
            "runtime model catalog preflight blocked supervisor dispatch; inspect the typed environment_failures entry"
                .to_string(),
            vec![failure],
        ),
        SupervisorPredispatchFailure::Selection(failure) => {
            let runtime = collected
                .selection_decisions
                .iter()
                .find(|event| event.role == failure.role)
                .and_then(|event| event.provenance.normalized_input.quota_source.as_ref())
                .map_or_else(|| runtime_name(options.runtime), |source| source.runtime.as_str());
            if let Some(observed) = crate::budget_ledger::unix_now().ok().and_then(|now| {
                budget_ledger.shared_account.weekly_exhaustion(runtime, now)
            }) {
                collected.findings.push(account_quota::weekly_finding(
                    observed, runtime, failure.role.as_str(),
                    crate::account_admission::ExhaustionStage::PreLaunch, None, None,
                ));
            }
            (
                format!(
                    "selection preflight failed for role '{}' with typed state '{:?}': {}",
                    failure.role.as_str(), failure.kind, failure.message
                ),
                Vec::new(),
            )
        }
    };
    collected.findings.push(Finding {
        severity: FindingSeverity::Error,
        message: finding_message,
        paths: Vec::new(),
    });
    let mut success = false;
    super::sharded_exploration::record_shard_coverage(
        plan_metadata.shard_manifest.as_deref(),
        &mut collected.shard_coverage,
        &collected.orchestrator_reports,
        &collected.candidate_inspections,
        &mut collected.findings,
        &mut success,
    );
    let mut final_report = build_supervisor_final_report(SupervisorFinalReportConstruction {
        plan,
        runtime_model_catalog,
        max_concurrent_children,
        admission_policy_input,
        achieved_concurrency: AchievedConcurrency::default(),
        has_multiple_independent_assignment_scopes,
        run_id: options.run_id.clone(),
        report_plan_file,
        report_run_dir,
        runtime: options.runtime,
        execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
        success,
        run_budget_report: Some(run_budget_report.clone()),
        budget_degradations: Vec::new(),
        assignment_effort_bindings: Vec::new(),
        evidence_only_reaudit: plan_metadata.evidence_only_reaudit.clone(),
        primary_base_snapshot,
        role_usage: BTreeMap::new(),
        review_lens_usage: Vec::new(),
        review_lens_total_usage: None,
        review_lens_total_cost_usd: None,
        total_usage: None,
        total_cost_usd: None,
        usage_complete: true,
        environment_failures,
        sandbox_denials: Vec::new(),
        collected,
        this_run_attempt_rows: load_this_run_attempt_cost_rows(artifact_writer.run_dir()),
        bloated_file_flags: Vec::new(),
        decomposition_candidates: Vec::new(),
        assignment_traceability: Vec::new(),
        coverage_gaps: plan_metadata.coverage_gaps.clone(),
        supervisor_breaker_trip: None,
        autonomy_kpis: AutonomyKpiReport::default(),
        released_claims: Vec::new(),
        release_errors: Vec::new(),
        released_semantic_intents: Vec::new(),
        semantic_release_errors: Vec::new(),
        external_containment_failed: false,
        final_primary_integrity_failed: false,
        budget_prevented_dispatch: false,
        budget_accounting_failed: false,
        breaker_tripped: false,
        field_guide_mutation_failed: false,
    });
    if let Some(profile) = final_report.role_economics_profile.as_mut() {
        profile.resolved_objective_profile = plan_metadata.resolved_objective_profile.clone();
    }
    apply_execution_target_reporting(&mut final_report, plan_metadata.execution_target.as_ref());
    let binding = artifact_writer
        .resume_binding()
        .context("failed to establish predispatch failure report boundary")?;
    checkpoint_writer.scheduler_closed(binding, run_budget_report)?;
    let mut orchestration_journal = None;
    persist_supervisor_final_report_with_post_retirement(
        final_report,
        &mut orchestration_journal,
        artifact_writer,
        Some(checkpoint_writer),
        Some(crate::artifacts::ArtifactScratchQuiescence::Verified),
        || Ok(()),
        None,
        options.machine_global_retention.as_ref(),
    )
}

pub(super) fn seal_successful_preflight_decisions(
    decisions: &[SupervisorSelectionEvent],
    failure: Option<&SupervisorSelectionPreflightFailure>,
) -> Result<()> {
    if failure.is_none() {
        for decision in decisions {
            if decision.provenance.status == crate::selection::DecisionStatus::Selected {
                crate::selection::routing_policy::seal_selected_candidate(
                    decision.role.as_str(),
                    &decision.provenance,
                )?;
            }
        }
    }
    Ok(())
}

fn validate_worktree_creation_contract(
    execution_runtime: SupervisorExecutionRuntime,
    worktree_creation: SupervisorWorktreeCreation<'_>,
    runtime: SupervisorRuntime,
    execution_target: Option<&SupervisorExecutionTarget>,
) -> Result<()> {
    match worktree_creation {
        SupervisorWorktreeCreation::Bound(_)
        | SupervisorWorktreeCreation::BoundSourceHead(_, _)
        | SupervisorWorktreeCreation::Snapshot(_, _)
            if execution_runtime != SupervisorExecutionRuntime::Verified =>
        {
            bail!("verified worktree creation capability requires the verified supervisor runtime")
        }
        SupervisorWorktreeCreation::ExistingOnly
            if execution_runtime != SupervisorExecutionRuntime::Verified =>
        {
            bail!("existing-only worktree execution requires the verified supervisor runtime")
        }
        SupervisorWorktreeCreation::PrimaryWorktree
            if execution_runtime != SupervisorExecutionRuntime::Verified =>
        {
            bail!("primary-worktree execution requires the verified supervisor runtime")
        }
        SupervisorWorktreeCreation::NonpublishableSimulation
            if execution_runtime != SupervisorExecutionRuntime::NonpublishableSimulation =>
        {
            bail!(
                "nonpublishable-simulation worktree creation requires the simulation supervisor runtime"
            )
        }
        #[cfg(test)]
        SupervisorWorktreeCreation::TestOnly
            if execution_runtime != SupervisorExecutionRuntime::NonpublishableSimulation =>
        {
            bail!("test-only worktree creation requires the simulation supervisor runtime")
        }
        #[cfg(test)]
        SupervisorWorktreeCreation::VerifiedTestOnly
            if execution_runtime != SupervisorExecutionRuntime::Verified =>
        {
            bail!("verified test-only worktree creation requires the verified supervisor runtime")
        }
        _ => {}
    }
    if execution_runtime == SupervisorExecutionRuntime::NonpublishableSimulation
        && !worktree_creation.is_nonpublishable_simulation()
    {
        bail!("simulation supervisor runtime requires nonpublishable-simulation worktree creation");
    }
    match (worktree_creation, execution_target) {
        (
            SupervisorWorktreeCreation::PrimaryWorktree,
            Some(SupervisorExecutionTarget::PrimaryWorktree { .. }),
        ) => {}
        (SupervisorWorktreeCreation::PrimaryWorktree, None) => {
            bail!("primary-worktree execution requires its validated plan declaration")
        }
        (_, Some(SupervisorExecutionTarget::PrimaryWorktree { .. })) => {
            bail!("primary-worktree plan declaration cannot use managed-child execution")
        }
        (_, None) => {}
    }
    if matches!(
        worktree_creation,
        SupervisorWorktreeCreation::NonpublishableSimulation
    ) && runtime != SupervisorRuntime::Fake
    {
        bail!("nonpublishable-simulation worktree creation requires the Fake supervisor runtime");
    }
    if worktree_creation.primary_base_snapshot().is_some() && runtime == SupervisorRuntime::Fake {
        bail!("primary base snapshot requires an external supervisor runtime");
    }
    Ok(())
}

struct SupervisorRunStartGuards {
    cancellation: ProcessCancellation,
    _process_scope: crate::active_session_gate::coordinator::WorkerCoordinatorBinding,
    supervisor_worktree_root: Option<SafeRoot>,
    invocation_runtime: Option<SafeRoot>,
    #[cfg(target_os = "linux")]
    _catalog_guard: Option<crate::codex_catalog::RunCatalogGuard>,
}

#[cfg(target_os = "linux")]
fn acquire_supervisor_catalog_guard(
    options: &SupervisorRunOptions,
) -> Result<Option<crate::codex_catalog::RunCatalogGuard>> {
    if vm_cam_catalog_for_selection()?.is_some() {
        // The host owns catalog exclusion and account state for this run.
        return Ok(None);
    }
    #[cfg(test)]
    let fixture = captured_cam_observe_test_harness();
    #[cfg(test)]
    let test_data_dir = fixture
        .as_ref()
        .and_then(|harness| harness.registry.metadata_path().parent())
        .map(Path::to_path_buf);
    #[cfg(not(test))]
    let test_data_dir: Option<PathBuf> = None;
    let data_dir = test_data_dir
        .or_else(|| project_dirs().map(|dirs| dirs.data_dir().to_path_buf()))
        .context("catalog exclusion requires the managed account data directory")?;

    crate::codex_catalog::RunCatalogGuard::acquire(&data_dir, || {
        if options.runtime == SupervisorRuntime::Fake {
            return None;
        }
        #[cfg(test)]
        {
            fixture.map(|harness| harness.trusted_codex_version.to_string())
        }
        #[cfg(not(test))]
        {
            crate::codex_catalog::trusted_version(&options.repo)
        }
    })
    .map(Some)
}

fn establish_supervisor_run_start_guards(
    options: &SupervisorRunOptions,
    execution_runtime: SupervisorExecutionRuntime,
    writable: bool,
    has_execution_target: bool,
) -> Result<SupervisorRunStartGuards> {
    let cancellation = current_worker_cancellation()
        .map_or_else(ProcessCancellation::new, |caller| caller.child_scope());
    let _process_scope = bind_worker_coordinator(current_worker_coordinator(), &cancellation);
    // Before run preparation, provider reservation, or the external runner.
    let repository = crate::git_repository::discover(&options.repo)?;
    // The CLI pins explicit configuration before dispatch; subsequent APIs and
    // subprocesses recover that authority instead of inventing another domain.
    let selection = crate::repository_state::control_selection(repository.commondir())?;
    let supervisor_worktree_root = supervisor_worktree_root(&repository, selection.as_ref())?;
    super::plan_api::refuse_external_primary_target(selection.as_ref(), has_execution_target)?;
    crate::repository_state::inspect_supervisor_plan_selection(
        &repository,
        selection.as_ref(),
        writable,
        supervisor_worktree_root.as_ref(),
    )
    .context("repository state preflight refuses this supervisor plan")?;
    let state_context =
        crate::repository_state::establish_supervisor_state(&repository, selection.as_ref())?;
    let invocation_runtime = if execution_runtime == SupervisorExecutionRuntime::Verified {
        crate::repository_state::require_supervisor_runtime_binding(
            &state_context,
            options.machine_global_retention.as_ref(),
            supervisor_worktree_root.as_ref(),
        )?
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let _catalog_guard = acquire_supervisor_catalog_guard(options)?;
    // Launch still rechecks these conditions on the child workspace.
    // The evaluator opens without searching, so discover the worktree root the same way preparation does.
    if writable {
        let repo = discover_repo_root(&options.repo)?;
        super::plan_validation::refuse_writable_static_repository_conditions(&repo)?;
    }
    Ok(SupervisorRunStartGuards {
        cancellation,
        _process_scope,
        supervisor_worktree_root,
        invocation_runtime,
        #[cfg(target_os = "linux")]
        _catalog_guard,
    })
}

pub(super) fn run_supervisor_plan_with_runner_and_creation(
    loaded: LoadedSupervisorPlan,
    options: SupervisorRunOptions,
    max_concurrent_children: usize,
    execution_runtime: SupervisorExecutionRuntime,
    worktree_creation: SupervisorWorktreeCreation<'_>,
    runtime_model_catalog: RuntimeModelCatalogAcquisition,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorFinalReport> {
    let primary_base_snapshot = worktree_creation.primary_base_snapshot();
    let writable = super::plan_validation::plan_has_writable_worker_or_assignment(&loaded.plan);
    let SupervisorRunStartGuards {
        cancellation,
        _process_scope,
        supervisor_worktree_root,
        invocation_runtime,
        #[cfg(target_os = "linux")]
        _catalog_guard,
    } = establish_supervisor_run_start_guards(
        &options,
        execution_runtime,
        writable,
        loaded.plan_metadata.execution_target.is_some(),
    )?;
    let PreparedSupervisorRun {
        mut plan,
        mut requested_plan,
        consultant,
        assignment_metadata,
        mut plan_metadata,
        max_concurrent_children,
        admission_policy_input,
        runtime_model_catalog,
        selection_mode: _selection_mode,
        mut selection_decisions,
        selection_preflight_failure,
        automatic_selection_state,
        preclaim_decisions,
        preclaim_evidence,
        budget_ledger,
        runtime,
        repo,
        mut assignment_schedule,
        evidence_only_reaudit,
        mut artifact_writer,
        mut checkpoint_writer,
        run_dir,
        dirs,
        manager,
        _process_registration,
    } = prepare_supervisor_run(
        loaded,
        &options,
        max_concurrent_children,
        execution_runtime,
        worktree_creation,
        runtime_model_catalog,
    )?;
    if let Some(runtime) = invocation_runtime {
        artifact_writer.bind_supervisor_invocation_runtime(runtime)?;
    }
    let manager = manager.with_supervisor_root(supervisor_worktree_root);
    let _routing_policy_guard = crate::selection::routing_policy::bind_routing_policy(
        plan_metadata.resolved_routing_policy.clone(),
    )?;
    seal_successful_preflight_decisions(
        &selection_decisions,
        selection_preflight_failure.as_ref(),
    )?;
    let preclaim_parked_assignment_ids = preclaim_decisions
        .iter()
        .filter(|decision| !decision.allows_path_claim())
        .map(|decision| decision.assignment_id.clone())
        .collect::<BTreeSet<_>>();
    // Runtime catalog acquisition is the first dispatch-capable environment preflight. A typed
    // failure is finalized here and deliberately short-circuits every assignment environment
    // preflight, which can begin only inside `external_runner` below.
    let runtime_model_catalog = match runtime_model_catalog {
        Ok(catalog) => catalog,
        Err(failure) => {
            return persist_supervisor_predispatch_failure(
                PredispatchFailureFinalization {
                    plan: &plan,
                    plan_metadata: &plan_metadata,
                    options: &options,
                    repo: &repo,
                    budget_ledger: &budget_ledger,
                    artifact_writer,
                    checkpoint_writer: &mut checkpoint_writer,
                    run_dir: &run_dir,
                    max_concurrent_children,
                    admission_policy_input,
                    has_multiple_independent_assignment_scopes:
                        has_multiple_independent_assignment_scopes(
                            &assignment_schedule,
                            &plan_metadata,
                        ),
                    runtime_model_catalog: None,
                    selection_decisions,
                    preclaim_parked_assignment_ids,
                    primary_base_snapshot,
                },
                SupervisorPredispatchFailure::RuntimeModelCatalog(*failure),
            );
        }
    };
    if let Some(failure) = selection_preflight_failure {
        return persist_supervisor_predispatch_failure(
            PredispatchFailureFinalization {
                plan: &plan,
                plan_metadata: &plan_metadata,
                options: &options,
                repo: &repo,
                budget_ledger: &budget_ledger,
                artifact_writer,
                checkpoint_writer: &mut checkpoint_writer,
                run_dir: &run_dir,
                max_concurrent_children,
                admission_policy_input,
                has_multiple_independent_assignment_scopes:
                    has_multiple_independent_assignment_scopes(&assignment_schedule, &plan_metadata),
                runtime_model_catalog: Some(&runtime_model_catalog),
                selection_decisions,
                preclaim_parked_assignment_ids,
                primary_base_snapshot,
            },
            SupervisorPredispatchFailure::Selection(failure),
        );
    }
    let budget_config = &plan_metadata.run_budget;
    if execution_runtime == SupervisorExecutionRuntime::Verified
        && plan_metadata.execution_target.is_none()
        && evidence_only_reaudit.is_none()
    {
        configure_coordinator_dispatch_budget(
            &budget_ledger,
            budget_config,
            plan.assignments
                .iter()
                .filter(|assignment| !preclaim_parked_assignment_ids.contains(&assignment.id)),
            plan.review_lenses.len(),
            max_concurrent_children,
        )?;
    }
    let mut sync_store_slot = None;
    let mut semantic_store_slot = None;
    let mut field_guide_store_slot = None;
    let mut field_guide_prompt_slot = None;
    let mut orchestration_journal = None;
    let mut autonomy_kpi_collector = AutonomyKpiCollector::default();
    let mut collected = CollectedAssignmentOutcomes {
        preclaim_parked_assignment_ids,
        ..CollectedAssignmentOutcomes::default()
    };
    if let Some(record) = primary_base_snapshot {
        collected
            .findings
            .push(primary_base_snapshot_evidence_finding(record));
    }
    collected
        .selection_decisions
        .append(&mut selection_decisions);
    if runtime == SupervisorRuntime::Fake {
        collected.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message:
                "explicit fake supervisor runtime is simulation-only and cannot publish acceptance"
                    .to_string(),
            paths: Vec::new(),
        });
    }
    let mut primary_run_baseline = None;
    let mut budget_prevented_dispatch = false;
    let mut budget_denied_assignment_indices = BTreeSet::new();
    let mut budget_degradations = Vec::new();
    let mut assignment_effort_bindings = Vec::new();
    let mut circuit_breaker_trip = None;
    let mut breaker_prevented_admission = false;
    let mut achieved_concurrency = AchievedConcurrency::default();
    let mut field_guide_propagation = RunFieldGuidePropagationState::default();
    let mut field_guide_mutation_failed_mid_run = false;
    let mut field_guide_mutation_errors = Vec::new();
    let dynamic_expansion_eligible = plan_metadata.dynamic_o1_expansion.is_some()
        && plan_metadata.execution_target.is_none()
        && evidence_only_reaudit.is_none();
    let release_per_assignment = release_assignment_resources_after_completion(
        &plan,
        &assignment_schedule,
        max_concurrent_children,
    ) || dynamic_expansion_eligible;
    let run_result = (|| -> Result<()> {
        let mut evidence_initialization = SchedulerEvidenceInitialization {
            plan: &requested_plan,
            consultant: &consultant,
            assignment_metadata: &assignment_metadata,
            plan_metadata: &plan_metadata,
            options: &options,
            repo: &repo,
            execution_runtime,
            execution_target: plan_metadata.execution_target.as_ref(),
            artifact_writer: &mut artifact_writer,
            field_guide_store_slot: &mut field_guide_store_slot,
            field_guide_prompt_slot: &mut field_guide_prompt_slot,
            sync_store_slot: &mut sync_store_slot,
            semantic_store_slot: &mut semantic_store_slot,
            orchestration_journal: &mut orchestration_journal,
            primary_run_baseline: &mut primary_run_baseline,
        };
        if let Some(record) = primary_base_snapshot {
            crate::worktree::ensure_primary_snapshot_undiverged(&repo, record)
                .context("primary base snapshot diverged before supervisor dispatch")?;
            write_scheduler_evidence(&mut evidence_initialization)?;
        } else {
            initialize_scheduler_evidence(&mut evidence_initialization)?;
        }
        let sync_store = sync_store_slot
            .as_ref()
            .context("supervisor sync store was not initialized")?;
        let semantic_store = semantic_store_slot
            .as_ref()
            .context("supervisor semantic store was not initialized")?;
        let field_guide = field_guide_prompt_slot
            .as_ref()
            .context("supervisor field-guide prompt was not initialized")?;

        let existing_ids = manager
            .list()?
            .into_iter()
            .map(|record| record.name)
            .collect::<BTreeSet<_>>();
        let mut prepared_semantic_assignments = if max_concurrent_children > 1 {
            prepare_semantic_warn_assignments(semantic_store, &plan, &assignment_schedule)?
        } else {
            plan.assignments
                .iter()
                .map(|_| PreparedSemanticAssignment::default())
                .collect()
        };
        let mut dynamic_controller = plan_metadata
            .dynamic_o1_expansion
            .clone()
            .map(|policy| {
                super::dynamic_replan::DynamicO1ExpansionController::new(
                    policy,
                    plan.max_child_assignments,
                    plan.max_depth,
                    &plan.assignments,
                )
            })
            .transpose()?;
        let mut live_escalation_ledger = super::escalation::RunEscalationLedger::new();
        let mut dynamic_escalation_failed = false;
        let (scheduler_result, mut progress) = {
            let shared_artifacts = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut artifact_writer,
                journal: &mut orchestration_journal,
                autonomy_kpis: &mut autonomy_kpi_collector,
                checkpoint: Some(&mut checkpoint_writer),
            });
            let semantic_block_gate = SemanticBlockGate::default();
            let serial_semantic_warn_intents = Mutex::new(Vec::<(usize, SemanticIntent)>::new());
            let mut progress = SchedulerProgress::new_with_selection_state(
                plan.assignments.len(),
                max_concurrent_children,
                automatic_selection_state,
                options.runtime,
            )?;
            progress
                .budget_degradation
                .policy
                .initial_selector_decisions = collected.selection_decisions.clone();
            progress.budget_degradation.policy.this_run_run_dir = Some(run_dir.clone());
            progress.install_preclaim_decisions(preclaim_decisions)?;
            progress.prepared_preclaim_evidence = Some(preclaim_evidence);
            progress.contract_first = plan_metadata.contract_first.as_deref();
            progress.install_field_guide(field_guide_store_slot.clone(), field_guide.clone());
            let contract_index = plan_metadata
                .contract_first
                .as_ref()
                .map(|contract| {
                    plan.assignments
                        .iter()
                        .position(|assignment| assignment.id == contract.contract_wave)
                        .context("validated contract wave assignment is missing")
                })
                .transpose()?;
            let contract_cleanliness = if contract_index.is_some() {
                match worktree_creation {
                    SupervisorWorktreeCreation::Bound(cleanliness) => Some(cleanliness),
                    _ => bail!("contract wave requires a bound repository cleanliness capability"),
                }
            } else {
                None
            };
            let mut contract_wave = plan_metadata
                .contract_first
                .as_ref()
                .map(|contract| {
                    let primary_head = current_head_oid(&repo)?;
                    Ok::<_, anyhow::Error>(contract_first::WaveExecution {
                        base: primary_head,
                        primary_head,
                        plan: contract,
                        mode: contract_first::WaveMode::Freeze,
                    })
                })
                .transpose()?;
            let mut wave_pending: BTreeSet<usize> = contract_index.map_or_else(
                || (0..plan.assignments.len()).collect(),
                |index| BTreeSet::from([index]),
            );
            let mut scheduler_result = Ok(());
            loop {
                let completed_wave_indices = wave_pending.clone();
                let wave_result = {
                    let scheduler_context = AssignmentSchedulerContext {
                        plan: &plan,
                        requested_plan: &requested_plan,
                        budget_config,
                        consultant: &consultant,
                        assignment_metadata: &assignment_metadata,
                        evidence_only_reaudit: evidence_only_reaudit.as_ref(),
                        options: &options,
                        repo: &repo,
                        run_dir: &run_dir,
                        dirs: &dirs,
                        execution_runtime,
                        execution_target: plan_metadata.execution_target.as_ref(),
                        worktree_creation: match (contract_cleanliness, contract_wave.as_ref()) {
                            (Some(cleanliness), Some(wave)) => {
                                SupervisorWorktreeCreation::ContractWave(cleanliness, wave)
                            }
                            _ => worktree_creation,
                        },
                        manager: &manager,
                        existing_ids: &existing_ids,
                        sync_store,
                        semantic_store,
                        prepared_semantic_assignments: &prepared_semantic_assignments,
                        assignment_schedule: &assignment_schedule,
                        field_guide,
                        artifacts: &shared_artifacts,
                        budget_ledger: &budget_ledger,
                        runtime_model_catalog: &runtime_model_catalog,
                        external_runner,
                        release_per_assignment,
                    };
                    if max_concurrent_children == 1 {
                        run_serial_assignment_schedule_for_pending(
                            &scheduler_context,
                            &mut progress,
                            &cancellation,
                            &serial_semantic_warn_intents,
                            wave_pending,
                        )
                    } else {
                        run_concurrent_assignment_schedule_for_pending(
                            &scheduler_context,
                            &mut progress,
                            &cancellation,
                            &semantic_block_gate,
                            wave_pending,
                        )
                    }
                };
                if let Some((wave, index)) = contract_wave.as_mut().zip(contract_index) {
                    if wave.mode == contract_first::WaveMode::Freeze {
                        let next_base = wave_result.and_then(|()| {
                            let outcome = progress.indexed_outcomes[index].as_ref()
                                .filter(|outcome| assignment_outcome_succeeded(outcome))
                                .context("contract wave did not earn acceptance; implementation lanes were withheld")?;
                            ensure!(
                                outcome.escalation_proposals.is_empty()
                                    && outcome.report.as_ref().is_some_and(|report| report.escalation_proposals.is_empty()),
                                "contract wave raised an unresolved escalation"
                            );
                            contract_first::freeze(
                                &shared_artifacts, &repo, wave, &wave.plan.contract_wave,
                                "reports/contract-freeze.json", outcome,
                            )
                        });
                        match next_base {
                            Ok(base) => {
                                wave.base = base;
                                wave.mode = contract_first::WaveMode::Implementation;
                                wave_pending = (0..plan.assignments.len())
                                    .filter(|candidate| *candidate != index)
                                    .collect();
                                continue;
                            }
                            Err(error) => {
                                scheduler_result = Err(error);
                                break;
                            }
                        }
                    }
                }
                let Some(controller) = dynamic_controller.as_mut() else {
                    scheduler_result = wave_result;
                    break;
                };
                let wave_aborted = completed_wave_indices.iter().any(|idx| {
                    progress
                        .indexed_outcomes
                        .get(*idx)
                        .and_then(Option::as_ref)
                        .is_some_and(|outcome| outcome.requires_scheduler_abort())
                });
                let allow_new_expansion = wave_result.is_ok()
                    && !wave_aborted
                    && !progress.budget_prevented_dispatch
                    && !progress.breaker_prevented_admission
                    && !cancellation.is_cancelled();
                let budget_headroom = DynamicBudgetHeadroom::from_ledger_and_config(
                    &budget_ledger,
                    budget_config,
                    &plan,
                    options.runtime,
                    &progress.budget_degradation.policy.selector_decisions,
                    &progress
                        .budget_degradation
                        .policy
                        .initial_selector_decisions,
                );
                let remaining_messaging_capacity = if allow_new_expansion {
                    match super::messaging_bridge::remaining_messaging_credential_capacity(&run_dir)
                    {
                        Ok(capacity) => capacity,
                        Err(err) => {
                            scheduler_result = wave_result.and(Err(err));
                            break;
                        }
                    }
                } else {
                    None
                };
                let wave_eval = match evaluate_live_o2_dynamic_replan_wave(
                    &completed_wave_indices,
                    &mut plan,
                    &mut requested_plan,
                    &mut assignment_schedule,
                    &mut progress,
                    controller,
                    &mut live_escalation_ledger,
                    allow_new_expansion,
                    budget_headroom,
                    remaining_messaging_capacity,
                    plan_metadata.execution_target.is_some(),
                    evidence_only_reaudit.is_some(),
                ) {
                    Ok(eval) => eval,
                    Err(err) => {
                        scheduler_result = wave_result.and(Err(err));
                        break;
                    }
                };
                dynamic_escalation_failed |= wave_eval.escalation_ingestion_failed;
                if wave_result.is_err() {
                    scheduler_result = wave_result;
                    break;
                }
                let Some(revision) = wave_eval.admitted_revision else {
                    break;
                };
                let start_index = prepared_semantic_assignments.len();
                let prior_assignment_ids: BTreeSet<String> = plan.assignments[..start_index]
                    .iter()
                    .map(|assignment| assignment.id.clone())
                    .collect();
                let mut artifact_persisted = false;
                let admitted_guard_result: Result<()> = (|| {
                    {
                        let mut guard = shared_artifacts
                            .lock()
                            .map_err(|_| anyhow!("supervisor shared artifacts lock poisoned"))?;
                        super::dynamic_replan::persist_plan_revision_artifact(
                            guard.writer,
                            &revision,
                            &plan.assignments[start_index..],
                            &prior_assignment_ids,
                        )?;
                        artifact_persisted = true;
                        if let Some(checkpoint) = guard.checkpoint.as_deref_mut() {
                            checkpoint.plan_revision_admitted(
                                &revision,
                                &wave_eval.added_checkpoint_entries,
                            )?;
                        }
                    }
                    super::messaging_bridge::admit_dynamic_o1_messaging_identities(
                        &run_dir,
                        revision.revision,
                        &plan.assignments[start_index..],
                    )?;
                    record_shared_orchestration_event(
                        &shared_artifacts,
                        "supervisor",
                        None,
                        OrchestrationRole::Supervisor,
                        OrchestrationEventKind::Status,
                        json!({
                            "status": "plan_revision_admitted",
                            "revision": revision.revision,
                            "trigger_proposal_ids": revision.trigger_proposal_ids,
                            "added_o1_assignment_ids": revision.added_o1_assignment_ids,
                            "added_dependency_edges": revision.added_dependency_edges,
                        }),
                    )?;
                    if let Some(evidence) = progress.prepared_preclaim_evidence.as_ref() {
                        let mut new_decisions = Vec::new();
                        for index in start_index..plan.assignments.len() {
                            let decision = preclaim_assignment(
                                &shared_artifacts,
                                &plan.assignments[index],
                                &requested_plan.assignments,
                                evidence,
                            )?;
                            if !decision.allows_path_claim() {
                                collected
                                    .preclaim_parked_assignment_ids
                                    .insert(decision.assignment_id.clone());
                            }
                            new_decisions.push(decision);
                        }
                        for decision in new_decisions {
                            progress.push_preclaim_decision(decision);
                        }
                    }
                    if max_concurrent_children > 1 {
                        let new_semantic = prepare_semantic_warn_assignments_slice(
                            semantic_store,
                            &plan,
                            &assignment_schedule,
                            start_index,
                        )?;
                        prepared_semantic_assignments.extend(new_semantic);
                    } else {
                        for _ in start_index..plan.assignments.len() {
                            prepared_semantic_assignments
                                .push(PreparedSemanticAssignment::default());
                        }
                    }
                    let planned_dispatches_enabled = execution_runtime
                        == SupervisorExecutionRuntime::Verified
                        && plan_metadata.execution_target.is_none()
                        && evidence_only_reaudit.is_none()
                        && max_concurrent_children > 1
                        && budget_ledger.effective_limits().hard_tokens.is_some();
                    append_dynamic_o1_planned_dispatches(
                        &budget_ledger,
                        budget_config,
                        plan.assignments[start_index..].iter().filter(|assignment| {
                            !collected
                                .preclaim_parked_assignment_ids
                                .contains(&assignment.id)
                        }),
                        plan.review_lenses.len(),
                        planned_dispatches_enabled,
                    )?;
                    Ok(())
                })();
                if let Err(err) = admitted_guard_result {
                    if !artifact_persisted {
                        // Keep report `plan_revisions` and plan state consistent with the
                        // persisted authenticated revision artifacts on write failure.
                        progress.plan_revisions.pop();
                        plan.assignments.truncate(start_index);
                        requested_plan.assignments.truncate(start_index);
                        assignment_schedule.truncate(start_index);
                        progress.indexed_outcomes.truncate(start_index);
                    }
                    scheduler_result = Err(err);
                    break;
                }
                wave_pending = wave_eval.admitted_indices;
            }
            (scheduler_result, progress)
        };
        achieved_concurrency = progress.concurrency.finish();
        budget_prevented_dispatch |= progress.budget_prevented_dispatch;
        if let Ok(report) = budget_ledger.report() {
            if !report.new_dispatch_allowed {
                for index in &progress.budget_denied_assignment_indices {
                    progress
                        .budget_degradation
                        .record_halt(&plan.assignments[*index].id, &report);
                }
            }
        }
        budget_denied_assignment_indices.extend(progress.budget_denied_assignment_indices);
        budget_degradations.append(&mut progress.budget_degradation.records);
        assignment_effort_bindings
            .append(&mut progress.budget_degradation.assignment_effort_bindings);
        breaker_prevented_admission = progress.breaker_prevented_admission;
        circuit_breaker_trip = progress.circuit_breaker_trip;
        field_guide_propagation = progress.field_guide_propagation;
        field_guide_mutation_failed_mid_run = progress.field_guide_mutation_failed;
        field_guide_mutation_errors = progress.field_guide_mutation_errors;

        if dynamic_controller.is_some() {
            collected.escalation_ledger = live_escalation_ledger;
        }
        collected.assignment_execution_failed |= dynamic_escalation_failed;
        collected
            .plan_revisions
            .append(&mut progress.plan_revisions);
        let fatal_errors = collect_indexed_assignment_outcomes(
            progress.indexed_outcomes,
            release_per_assignment,
            &mut collected,
        );
        scheduler_result?;
        if let Some(combined) = join_fatal_errors(&fatal_errors) {
            bail!("{combined}");
        }
        Ok(())
    })();
    // Synchronize plan_metadata.assignment_schedule with any dynamically
    // admitted O1 assignments so traceability and reporting include them.
    plan_metadata.assignment_schedule = assignment_schedule.clone();

    if let Err(error) = &run_result {
        collected.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!("{error:#}"),
            paths: Vec::new(),
        });
    }
    let breaker_tripped = circuit_breaker_trip.is_some() && breaker_prevented_admission;
    let mut supervisor_breaker_trip = circuit_breaker_trip.map(|trip| SupervisorBreakerTrip {
        reason: trip.reason,
        window: trip.window,
        autonomy_kpis: AutonomyKpiReport::default(),
        recovery_guidance: BREAKER_RECOVERY_GUIDANCE.to_string(),
    });
    if let Some(trip) = &supervisor_breaker_trip {
        if breaker_tripped {
            collected.findings.push(Finding {
                severity: FindingSeverity::Error,
                message: format!(
                    "swarm-health circuit breaker opened and drained active assignments: {:?}",
                    trip.reason
                ),
                paths: Vec::new(),
            });
        } else {
            collected.findings.push(Finding {
                severity: FindingSeverity::Warning,
                message: format!(
                    "swarm-health circuit breaker opened after every planned assignment had been admitted, so no pending assignment was stopped: {:?}",
                    trip.reason
                ),
                paths: Vec::new(),
            });
        }
    }

    let mut resource_cleanup = SchedulerResourceCleanup {
        sync_store: sync_store_slot.as_ref(),
        semantic_store: semantic_store_slot.as_ref(),
        resources: CollectedSchedulerResources::take_from(&mut collected),
        release_skipped_per_assignment_on_error: release_per_assignment,
    };
    let planned_scheduler_resources = planned_collected_scheduler_resources(
        resource_cleanup.sync_store,
        resource_cleanup.semantic_store,
        &resource_cleanup.resources,
    )?;
    let ReleasedSchedulerResources {
        released_claims,
        release_errors,
        released_semantic_intents,
        semantic_release_errors,
    } = planned_scheduler_resources.clone();
    let final_primary_snapshot = primary_run_baseline.as_ref().map(|baseline| {
        // The bounded final integrity snapshot still needs to run after scheduler cancellation.
        let _integrity_scope =
            bind_worker_coordinator(current_worker_coordinator(), &ProcessCancellation::new());
        (
            baseline,
            supervisor_primary_worktree_snapshot(&repo, execution_runtime),
        )
    });
    let snapshot_divergence = primary_base_snapshot.and_then(|record| {
        let _integrity_scope =
            bind_worker_coordinator(current_worker_coordinator(), &ProcessCancellation::new());
        primary_base_snapshot_divergence_finding(&repo, record)
    });
    let snapshot_diverged = snapshot_divergence.is_some();
    collected.findings.extend(snapshot_divergence);
    let final_primary_integrity_failed = match final_primary_snapshot {
        Some((baseline, snapshot)) => match snapshot {
            Ok(final_snapshot) => {
                if let Some(error) = final_snapshot.inspection_problem() {
                    collected.findings.push(Finding {
                        severity: FindingSeverity::Error,
                        message: format!(
                            "primary worktree final integrity snapshot was incomplete: {error}"
                        ),
                        paths: Vec::new(),
                    });
                    true
                } else {
                    let changes = primary_integrity_changes(baseline, &final_snapshot);
                    let changes = match plan_metadata.execution_target.as_ref() {
                        Some(target) => {
                            primary_integrity_changes_outside_scope(&changes, target.claim_paths())
                        }
                        None => changes,
                    };
                    let integrity_failed = !changes.is_empty();
                    if integrity_failed {
                        collected.findings.push(Finding {
                            severity: FindingSeverity::Error,
                            message: format!(
                                "primary worktree integrity differed from the supervise-run baseline during final acceptance: {}",
                                changes.details.join("; ")
                            ),
                            paths: changes.paths,
                        });
                    }
                    integrity_failed
                }
            }
            Err(error) => {
                collected.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message: format!("primary worktree final integrity check failed: {error}"),
                    paths: Vec::new(),
                });
                true
            }
        },
        None => true,
    } || snapshot_diverged;
    let (run_budget_report, budget_accounting_failed) = match budget_ledger.report() {
        Ok(report) => (Some(report), false),
        Err(error) => {
            collected.findings.push(Finding {
                severity: FindingSeverity::Error,
                message: format!("run budget accounting could not be finalized: {error}"),
                paths: Vec::new(),
            });
            (None, true)
        }
    };
    let unbound_worker_settlements = budget_ledger
        .unbound_worker_settlements()
        .unwrap_or_default();
    if nested_workers_lack_observed_usage(
        &plan,
        run_budget_report.as_ref(),
        &unbound_worker_settlements,
    ) {
        collected.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message: "separate process usage is unavailable for one or more authored Workers (unlaunched or without verified complete settlements); observed Worker settlements remain included in totals".into(),
            paths: Vec::new(),
        });
    }
    collected.usage_incomplete |= budget_accounting_failed
        || run_budget_report
            .as_ref()
            .is_some_and(|report| !report.usage_complete);
    if collected.usage_incomplete {
        collected.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message: "process usage is incomplete because at least one runtime's native usage evidence was missing, truncated, or malformed, or conservatively reconciled because usage was observed but unreliable after its run failed, timed out, or lacked verified completion or containment"
                .to_string(),
            paths: Vec::new(),
        });
    }
    if budget_prevented_dispatch {
        for index in &budget_denied_assignment_indices {
            let assignment = plan
                .assignments
                .get(*index)
                .context("budget denial referenced an assignment outside the plan")?;
            collected.gate_denials.push(
                GateDenial::new(
                    gate_correlation_id(&assignment.id, 1),
                    GateDenialReason::BudgetAdmission {
                        denial: BudgetAdmissionDenial::NewDispatchStopped,
                    },
                    VerifiedGateContext::new(
                        &assignment.id,
                        GateCheckSource::BudgetAdmission,
                        &assignment.assigned_paths,
                    )?,
                )
                .context("failed to construct scheduler budget-admission gate denial")?,
            );
        }
        collected.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: "run budget stopped one or more new dispatches and drained already-started work; inspect typed gate_denials and the structured run_budget report"
                .to_string(),
            paths: Vec::new(),
        });
    }
    for message in field_guide_mutation_errors {
        collected.findings.push(Finding {
            severity: FindingSeverity::Error,
            message,
            paths: Vec::new(),
        });
    }
    let field_guide_mutation_failed = if field_guide_mutation_failed_mid_run {
        true
    } else {
        match append_accepted_field_guide_drafts_incremental(
            &plan,
            &collected.orchestrator_reports,
            &mut field_guide_propagation,
            &options.run_id,
            field_guide_store_slot.as_ref(),
            &mut orchestration_journal,
            &mut artifact_writer,
        ) {
            Ok(_) => false,
            Err(error) => {
                collected.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message: format!(
                        "accepted field-guide suggestions were not fully persisted: {error:#}; do not retry blindly when planned mutation evidence exists"
                    ),
                    paths: Vec::new(),
                });
                true
            }
        }
    };
    if let Err(error) = record_peer_advisory_run_summary(
        &run_dir,
        &options.run_id,
        &mut orchestration_journal,
        &mut artifact_writer,
        &mut collected.findings,
    ) {
        collected.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message: format!("peer-advisory run summary reporting failed: {error:#}"),
            paths: Vec::new(),
        });
    }
    let autonomy_kpis =
        autonomy_kpi_collector.report(orchestration_journal_observable(&orchestration_journal));
    if let Some(trip) = &mut supervisor_breaker_trip {
        trip.autonomy_kpis = autonomy_kpis.clone();
    }
    let environment_failures =
        aggregate_environment_failures(&collected.command_records, &collected.orchestrator_reports);
    let mut success = !(run_result.is_err()
        || !release_errors.is_empty()
        || !semantic_release_errors.is_empty()
        || collected.assignment_execution_failed
        || budget_prevented_dispatch
        || budget_accounting_failed
        || collected.external_containment_failed
        || final_primary_integrity_failed
        || breaker_tripped
        || field_guide_mutation_failed
        || !environment_failures.is_empty()
        || collected.orchestrator_reports.iter().any(report_failed));
    super::sharded_exploration::record_shard_coverage(
        plan_metadata.shard_manifest.as_deref(),
        &mut collected.shard_coverage,
        &collected.orchestrator_reports,
        &collected.candidate_inspections,
        &mut collected.findings,
        &mut success,
    );
    let (report_plan_file, report_run_dir) =
        supervisor_report_paths(&repo, &options.plan_file, &run_dir, &options.run_id);
    let usage_complete = !collected.usage_incomplete;
    let contract_pause_safe = run_result.is_ok()
        && release_errors.is_empty()
        && semantic_release_errors.is_empty()
        && !budget_prevented_dispatch
        && !budget_accounting_failed
        && !collected.external_containment_failed
        && !final_primary_integrity_failed
        && !breaker_tripped
        && !field_guide_mutation_failed
        && environment_failures.is_empty();
    let awaiting_human = should_pause_for_human(
        !success,
        plan_metadata.contract_first.as_deref(),
        contract_pause_safe,
        &collected.escalation_ledger,
    );
    // Same-run continuation requires the ordinary clean primary base. End a
    // snapshot run at this boundary so new work must bind a new capture.
    let pause_eligible = awaiting_human && primary_base_snapshot.is_none();
    let pause_snapshot_inputs = pause_eligible.then(|| {
        (
            collected.usage_samples.clone(),
            collected.candidate_inspections.clone(),
            collected.command_records.clone(),
            collected.preclaim_parked_assignment_ids.clone(),
            collected.findings.clone(),
            collected.gate_denials.clone(),
            collected.gate_correction_outcomes.clone(),
            collected.pre_action_review_metrics.clone(),
            budget_degradations.clone(),
            assignment_effort_bindings.clone(),
            admission_policy_input.clone(),
        )
    });
    let RoleUsageAggregation {
        reports: mut role_usage,
        lens_reports: review_lens_usage,
        total_usage,
        total_cost_usd: observed_total_cost_usd,
        lens_total_usage: review_lens_total_usage,
        lens_total_cost_usd: observed_review_lens_total_cost_usd,
        // The validated plan remains the immutable authority for lens/backend identity and
        // pricing. Each usage sample carries its actual active-attempt model; aggregation must
        // retain that model rather than re-impose the original configured selection.
    } = role_usage_report(&plan, std::mem::take(&mut collected.usage_samples))?;
    let total_cost_usd =
        finalize_supervisor_cost(usage_complete, &mut role_usage, observed_total_cost_usd);
    let review_lens_total_cost_usd = usage_complete
        .then_some(observed_review_lens_total_cost_usd)
        .flatten();
    let bloated_file_flags = accepted_bloated_file_flags(&collected.orchestrator_reports);
    let decomposition_candidates =
        accepted_decomposition_candidates(&collected.orchestrator_reports);
    let (assignment_traceability, runtime_coverage_gaps) = supervisor_assignment_traceability(
        &plan,
        &plan_metadata,
        &collected.orchestrator_reports,
        &collected.candidate_inspections,
    );
    let mut coverage_gaps = plan_metadata.coverage_gaps.clone();
    coverage_gaps.extend(runtime_coverage_gaps);
    let sandbox_denials = aggregate_sandbox_denials(&collected.command_records);
    let external_containment_failed = collected.external_containment_failed;
    let created_worktree_incarnations =
        std::mem::take(&mut collected.created_worktree_incarnations);
    let mut final_report = build_supervisor_final_report(SupervisorFinalReportConstruction {
        plan: &plan,
        runtime_model_catalog: Some(&runtime_model_catalog),
        max_concurrent_children,
        admission_policy_input,
        achieved_concurrency,
        has_multiple_independent_assignment_scopes: has_multiple_independent_assignment_scopes(
            &assignment_schedule,
            &plan_metadata,
        ),
        run_id: options.run_id,
        report_plan_file,
        report_run_dir,
        runtime,
        execution_runtime,
        success,
        run_budget_report,
        budget_degradations,
        assignment_effort_bindings,
        evidence_only_reaudit: plan_metadata.evidence_only_reaudit.clone(),
        primary_base_snapshot,
        role_usage,
        review_lens_usage,
        review_lens_total_usage,
        review_lens_total_cost_usd,
        total_usage,
        total_cost_usd,
        usage_complete,
        environment_failures,
        sandbox_denials,
        collected,
        this_run_attempt_rows: load_this_run_attempt_cost_rows(artifact_writer.run_dir()),
        bloated_file_flags,
        decomposition_candidates,
        assignment_traceability,
        coverage_gaps,
        supervisor_breaker_trip,
        autonomy_kpis,
        released_claims,
        release_errors,
        released_semantic_intents,
        semantic_release_errors,
        external_containment_failed,
        final_primary_integrity_failed,
        budget_prevented_dispatch,
        budget_accounting_failed,
        breaker_tripped,
        field_guide_mutation_failed,
    });
    if let Some(profile) = final_report.role_economics_profile.as_mut() {
        profile.resolved_objective_profile = plan_metadata.resolved_objective_profile.clone();
    }
    apply_execution_target_reporting(&mut final_report, plan_metadata.execution_target.as_ref());
    if awaiting_human && primary_base_snapshot.is_some() {
        final_report.next_safe_action = "review the unresolved escalation proposals and use a fresh snapshot run for any authorized replan".to_string();
    }
    let resume_binding = artifact_writer.resume_binding();
    #[cfg(test)]
    let resume_binding = if take_force_degraded_checkpoint_finalization() {
        Err(anyhow!(
            "artifact run is not at a resumable manifest boundary"
        ))
    } else {
        resume_binding
    };
    if pause_eligible
        && super::escalation::has_awaiting_human(&final_report.escalation_records)
        && resume_binding.is_ok()
    {
        if let Some((
            paused_usage_samples,
            paused_candidate_inspections,
            paused_command_records,
            paused_preclaim_parked_assignment_ids,
            paused_prior_findings,
            paused_prior_gate_denials,
            paused_prior_gate_correction_outcomes,
            paused_prior_pre_action_review_metrics,
            paused_budget_degradations,
            paused_assignment_effort_bindings,
            paused_admission_policy_input,
        )) = pause_snapshot_inputs
        {
            let released = resource_cleanup.release();
            if released != planned_scheduler_resources {
                bail!(
                    "awaiting-human pause resource cleanup differed from its durable plan: planned={planned_scheduler_resources:?}, observed={released:?}"
                );
            }
            let awaiting_ids =
                super::escalation::awaiting_human_proposal_ids(&final_report.escalation_records);
            final_report.run_lifecycle = SupervisorRunLifecycle::Resumable;
            final_report.next_safe_action = format!(
                "record authenticated human decisions for awaiting-human escalation(s) [{}] with `mars supervise resolve-escalation --run-id {} --proposal-id <ID> --decision approve|reject ...` and then continue with `mars supervise resume {} --continue-approved --machine-global-config <PATH> --machine-global-runtime-root-id <ID>` (or `mars supervise resume {}` if all decisions are rejections)",
                awaiting_ids.join(", "),
                final_report.run_id.as_str(),
                final_report.run_id.as_str(),
                final_report.run_id.as_str(),
            );
            let effective_max_duration_seconds = final_report
                .run_budget
                .as_ref()
                .and_then(|budget| budget.max_duration_seconds)
                .or(plan_metadata.run_budget_max_duration_seconds);
            let mut paused_state = PausedAwaitingHumanRunState {
                schema_version: PAUSED_AWAITING_HUMAN_STATE_VERSION,
                run_id: final_report.run_id.as_str().to_string(),
                plan: plan.clone(),
                requested_plan: requested_plan.clone(),
                dynamic_o1_expansion: plan_metadata
                    .dynamic_o1_expansion
                    .clone()
                    .unwrap_or_default(),
                run_budget_config: plan_metadata.run_budget.clone(),
                run_budget_max_duration_seconds: plan_metadata.run_budget_max_duration_seconds,
                effective_max_duration_seconds,
                operator_pricing: plan_metadata.operator_pricing.clone(),
                assignment_schedule: assignment_schedule.clone(),
                runtime,
                execution_runtime,
                max_concurrent_children,
                admission_policy_input: paused_admission_policy_input,
                resolved_routing_policy: plan_metadata.resolved_routing_policy.clone(),
                plan_coverage_gaps: plan_metadata.coverage_gaps.clone(),
                paused_report: final_report.clone(),
                usage_samples: paused_usage_samples,
                candidate_inspections: paused_candidate_inspections,
                command_records: paused_command_records,
                selection_decisions: Vec::new(),
                prior_findings: paused_prior_findings,
                prior_gate_denials: paused_prior_gate_denials,
                prior_gate_correction_outcomes: paused_prior_gate_correction_outcomes,
                prior_pre_action_review_metrics: paused_prior_pre_action_review_metrics,
                budget_degradations: paused_budget_degradations,
                assignment_effort_bindings: paused_assignment_effort_bindings,
                created_worktree_incarnations: created_worktree_incarnations.clone(),
                preclaim_parked_assignment_ids: paused_preclaim_parked_assignment_ids,
            };
            let rel_path = paused_awaiting_human_state_path(final_report.plan_revisions.len());
            let paused_bytes = paused_state.encode_checkpoint(&rel_path)?;
            let paused_state_sha256 = crate::artifacts::state_auth::sha256_hex(&paused_bytes);
            artifact_writer.write_bytes(
                &rel_path,
                &paused_bytes,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            if let Some(journal) = orchestration_journal.as_mut() {
                let _ = journal.append(
                    &mut artifact_writer,
                    "supervisor",
                    None,
                    OrchestrationRole::Supervisor,
                    OrchestrationEventKind::Status,
                    json!({
                        "status": "awaiting_human",
                        "awaiting_human_proposal_ids": awaiting_ids,
                        "paused_state_sha256": paused_state_sha256,
                    }),
                );
            }
            let post_pause_binding = artifact_writer.resume_binding()?;
            checkpoint_writer.awaiting_human_paused(
                post_pause_binding,
                final_report
                    .run_budget
                    .clone()
                    .context("run budget accounting missing for awaiting-human pause checkpoint")?,
                &final_report.escalation_records,
                paused_state_sha256,
            )?;
            // Leave `artifact_writer` unfinalized so the same Run can be resumed and finalized
            // once authenticated human decisions are recorded for every AwaitingHuman proposal.
            return Ok(final_report);
        }
    }
    let checkpoint_finalization = match resume_binding {
        Ok(binding) => {
            // Bind the same snapshot already sealed into the final report.
            // A second budget_ledger.report() can cross a 1-second boundary and
            // diverge on elapsed_seconds / remaining.max_duration_seconds,
            // making resume refuse a still-valid interrupted finalization.
            checkpoint_writer.scheduler_closed(
                binding,
                final_report.run_budget.clone().context(
                    "run budget accounting could not be finalized for the scheduler-closed checkpoint",
                )?,
            )?;
            true
        }
        Err(error)
            if error
                .to_string()
                .contains("not at a resumable manifest boundary") =>
        {
            // Keep the planned terminal release in the report. Persist still
            // runs release_after_terminal_record even without a checkpoint.
            false
        }
        Err(error) => {
            return Err(error).context("failed to write normalized supervisor final report");
        }
    };
    persist_supervisor_final_report_with_post_retirement(
        final_report,
        &mut orchestration_journal,
        artifact_writer,
        checkpoint_finalization.then_some(&mut checkpoint_writer),
        (!external_containment_failed)
            .then_some(crate::artifacts::ArtifactScratchQuiescence::Verified),
        || {
            let released = resource_cleanup.release();
            if released != planned_scheduler_resources {
                bail!(
                    "terminal scheduler cleanup differed from its durable final-report plan: planned={planned_scheduler_resources:?}, observed={released:?}"
                );
            }
            Ok(())
        },
        Some((&repo, &created_worktree_incarnations)),
        options.machine_global_retention.as_ref(),
    )
}

const PAUSED_AWAITING_HUMAN_STATE_VERSION: u32 = 1;

pub(super) fn paused_awaiting_human_state_path(revisions_count: usize) -> PathBuf {
    PathBuf::from(format!(
        "pause/awaiting-human-state-r{revisions_count}.json"
    ))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PausedAwaitingHumanRunState {
    pub(super) schema_version: u32,
    pub(super) run_id: String,
    pub(super) plan: SupervisorPlan,
    pub(super) requested_plan: SupervisorPlan,
    pub(super) dynamic_o1_expansion: super::dynamic_replan::DynamicO1ExpansionPolicy,
    pub(super) run_budget_config: SupervisorBudgetConfig,
    pub(super) run_budget_max_duration_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) effective_max_duration_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) operator_pricing: Option<super::operator_pricing::FrozenOperatorPricing>,
    pub(super) assignment_schedule: Vec<AssignmentScheduleEntry>,
    pub(super) runtime: SupervisorRuntime,
    pub(super) execution_runtime: SupervisorExecutionRuntime,
    pub(super) max_concurrent_children: usize,
    pub(super) admission_policy_input: SupervisorAdmissionPolicyInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) resolved_routing_policy:
        Option<crate::selection::routing_policy::FrozenRoutingPolicy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) plan_coverage_gaps: Vec<SupervisorCoverageGap>,
    pub(super) paused_report: SupervisorFinalReport,
    pub(super) usage_samples: Vec<RoleUsageSample>,
    pub(super) candidate_inspections: BTreeMap<String, SupervisorCandidateInspection>,
    pub(super) command_records: Vec<CommandRunRecord>,
    pub(super) selection_decisions: Vec<SupervisorSelectionEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) prior_findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) prior_gate_denials: Vec<GateDenial>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) prior_gate_correction_outcomes: Vec<GateCorrectionOutcomeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) prior_pre_action_review_metrics: Vec<ReviewMetricSnapshot>,
    pub(super) budget_degradations: Vec<BudgetDegradationRecord>,
    pub(super) assignment_effort_bindings: Vec<AssignmentEffortBinding>,
    pub(super) created_worktree_incarnations:
        Vec<crate::worktree::ManagedWorktreeIncarnationBinding>,
    pub(super) preclaim_parked_assignment_ids: BTreeSet<String>,
}

impl PausedAwaitingHumanRunState {
    fn encode_checkpoint(&mut self, path: &Path) -> Result<Vec<u8>> {
        // Every selector event includes its full normalized input. Store the
        // replay history once, at the top level of the authenticated pause.
        if let Some(execution) = self
            .paused_report
            .role_economics_profile
            .as_mut()
            .and_then(|profile| profile.execution.as_mut())
            .filter(|execution| !execution.selection_decisions.is_empty())
        {
            ensure!(
                self.selection_decisions.is_empty()
                    || self.selection_decisions == execution.selection_decisions,
                "paused report selector history disagrees with resume state"
            );
            self.selection_decisions = std::mem::take(&mut execution.selection_decisions);
        }
        let mut bytes =
            serde_json::to_vec(self).context("serialize paused awaiting-human run state")?;
        bytes.push(b'\n');
        ensure!(
            bytes.len() <= MAX_SUPERVISOR_REPORT_BYTES,
            "paused awaiting-human state {} exceeds {} byte limit",
            path.display(),
            MAX_SUPERVISOR_REPORT_BYTES
        );
        Ok(bytes)
    }

    fn restore_report_selection_history(&mut self) {
        if let Some(execution) = self
            .paused_report
            .role_economics_profile
            .as_mut()
            .and_then(|profile| profile.execution.as_mut())
        {
            // Older pauses already carry a complete embedded report.
            if execution.selection_decisions.is_empty() {
                execution.selection_decisions = std::mem::take(&mut self.selection_decisions);
            }
        }
    }
}

pub(super) fn inspect_paused_awaiting_human_runtime(
    repo: &Path,
    run_id: &RunId,
) -> Result<SupervisorRuntime> {
    let snapshot = super::checkpoint::read_supervisor_checkpoint(repo, run_id)?;
    let pause = snapshot.awaiting_human_pause.as_ref().with_context(|| {
        format!(
            "run '{}' is not currently paused in AwaitingHuman",
            run_id.as_str()
        )
    })?;
    let artifact_writer = ArtifactRunWriter::reopen_unfinalized(repo, &pause.artifact)?;
    let paused_state = load_verified_paused_awaiting_human_state(
        &artifact_writer,
        run_id,
        pause,
        snapshot.plan_revisions.len(),
    )?;
    Ok(paused_state.runtime)
}

fn load_verified_paused_awaiting_human_state(
    artifact_writer: &ArtifactRunWriter,
    run_id: &RunId,
    pause: &AwaitingHumanPauseSnapshot,
    revisions_count: usize,
) -> Result<PausedAwaitingHumanRunState> {
    let rel_path = paused_awaiting_human_state_path(revisions_count);
    let raw = artifact_writer
        .read_optional_authenticated(&rel_path, MAX_SUPERVISOR_REPORT_BYTES)?
        .with_context(|| {
            format!(
                "authenticated paused awaiting-human state {} is missing for run '{}'",
                rel_path.display(),
                run_id.as_str()
            )
        })?;
    let observed_sha = crate::artifacts::state_auth::sha256_hex(&raw);
    if observed_sha != pause.paused_state_sha256 {
        bail!(
            "paused awaiting-human state {} SHA-256 mismatch (expected {}, observed {})",
            rel_path.display(),
            pause.paused_state_sha256,
            observed_sha
        );
    }
    let state: PausedAwaitingHumanRunState =
        serde_json::from_slice(&raw).context("parse paused awaiting-human run state")?;
    if state.schema_version != PAUSED_AWAITING_HUMAN_STATE_VERSION {
        bail!(
            "unsupported paused awaiting-human state schema_version {}",
            state.schema_version
        );
    }
    if state.run_id != run_id.as_str() {
        bail!(
            "paused awaiting-human state run_id '{}' does not match target run '{}'",
            state.run_id,
            run_id.as_str()
        );
    }
    if state.paused_report.escalation_records != pause.escalation_records {
        bail!(
            "paused awaiting-human state escalation_records disagree with authenticated checkpoint"
        );
    }
    Ok(state)
}

/// Finalizes a paused `AwaitingHuman` Run when every awaiting-human escalation
/// proposal has an authenticated `Reject` decision and no new O1 dispatch is needed.
pub(super) fn finalize_paused_run_from_rejections(
    repo: &Path,
    run_id: &RunId,
    checkpoint: &mut SupervisorCheckpointWriter,
    snapshot: &SupervisorCheckpointSnapshot,
) -> Result<SupervisorFinalReport> {
    finalize_paused_run_from_rejections_with_retention(repo, run_id, checkpoint, snapshot, None)
}

fn finalize_paused_run_from_rejections_with_retention(
    repo: &Path,
    run_id: &RunId,
    checkpoint: &mut SupervisorCheckpointWriter,
    snapshot: &SupervisorCheckpointSnapshot,
    retention: Option<&crate::machine_global::MachineGlobalRetentionBinding>,
) -> Result<SupervisorFinalReport> {
    let pause = snapshot
        .awaiting_human_pause
        .as_ref()
        .context("run is not paused in AwaitingHuman")?;
    let awaiting_ids = super::escalation::awaiting_human_proposal_ids(&pause.escalation_records);
    let missing: Vec<String> = awaiting_ids
        .iter()
        .filter(|id| !pause.recorded_decisions.contains_key(*id))
        .cloned()
        .collect();
    if !missing.is_empty() {
        bail!(
            "cannot finalize paused run '{}': awaiting-human escalation(s) still lack recorded operator decisions: {}",
            run_id.as_str(),
            missing.join(", ")
        );
    }
    let mut artifact_writer = ArtifactRunWriter::reopen_unfinalized(repo, &pause.artifact)?;
    let mut paused_state = load_verified_paused_awaiting_human_state(
        &artifact_writer,
        run_id,
        pause,
        snapshot.plan_revisions.len(),
    )?;
    let mut ledger =
        super::escalation::RunEscalationLedger::from_records(pause.escalation_records.clone())?;
    for proposal_id in &awaiting_ids {
        let decision = pause
            .recorded_decisions
            .get(proposal_id)
            .with_context(|| format!("missing decision for '{proposal_id}'"))?;
        match &decision.action {
            super::escalation::OperatorEscalationAction::Reject { rationale } => {
                ledger.reject(proposal_id, rationale.clone())?;
            }
            super::escalation::OperatorEscalationAction::ApproveReplan { .. } => {
                bail!(
                    "proposal '{proposal_id}' has an ApproveReplan decision and requires runner-backed same-run continuation"
                );
            }
        }
    }
    if ledger.has_unresolved() {
        bail!(
            "cannot finalize paused run '{}': unresolved escalation(s) remain ({})",
            run_id.as_str(),
            ledger.unresolved_proposal_ids().join(", ")
        );
    }

    paused_state.restore_report_selection_history();
    let mut report = paused_state.paused_report;
    report.escalation_records = ledger.records();
    report.findings = paused_state.prior_findings;
    let manifest = super::sharded_exploration::read_paused_manifest(
        repo,
        &artifact_writer,
        &paused_state.plan,
        &report,
    )?;
    apply_paused_rejection_outcome(
        manifest.as_deref(),
        &mut report,
        &paused_state.plan,
        paused_state.execution_runtime,
        &paused_state.candidate_inspections,
    );

    let mut orchestration_journal = initialize_orchestration_event_journal(repo, run_id, None);
    if let Some(journal) = orchestration_journal.as_mut() {
        let _ = journal.append(
            &mut artifact_writer,
            "supervisor",
            None,
            OrchestrationRole::Supervisor,
            OrchestrationEventKind::Status,
            json!({
                "status": "awaiting_human_resolved",
                "resolved_via": "operator_rejections",
                "rejected_proposal_ids": awaiting_ids,
            }),
        );
    }
    let binding = artifact_writer.resume_binding()?;
    checkpoint.scheduler_closed(
        binding,
        report
            .run_budget
            .clone()
            .unwrap_or_else(|| snapshot.run_budget.clone()),
    )?;
    persist_supervisor_final_report_with_post_retirement(
        report,
        &mut orchestration_journal,
        artifact_writer,
        Some(checkpoint),
        Some(crate::artifacts::ArtifactScratchQuiescence::Verified),
        || Ok(()),
        Some((repo, &paused_state.created_worktree_incarnations)),
        retention,
    )
}

pub(super) fn apply_paused_rejection_outcome(
    manifest: Option<&crate::sharding::ShardManifest>,
    report: &mut SupervisorFinalReport,
    plan: &SupervisorPlan,
    execution_runtime: SupervisorExecutionRuntime,
    inspections: &BTreeMap<String, SupervisorCandidateInspection>,
) {
    let mut success = true;
    super::sharded_exploration::record_shard_coverage(
        manifest,
        &mut report.shard_coverage,
        &report.orchestrator_reports,
        inspections,
        &mut report.findings,
        &mut success,
    );
    let publishable = terminal_publishable(
        success,
        report.runtime,
        execution_runtime,
        plan,
        &report.orchestrator_reports,
        inspections,
    ) && report.release_errors.is_empty()
        && report.semantic_release_errors.is_empty()
        && report.environment_failures.is_empty()
        && report.breaker_trip.is_none();
    report.success = success;
    report.publishable = publishable;
    report.accepted = publishable;
    report.rejected = !success;
    report.status = if success {
        ReviewStatus::Succeeded
    } else {
        ReviewStatus::Failed
    };
    report.run_lifecycle = SupervisorRunLifecycle::Finalized;
    let (risk, action) = if publishable {
        (
            "none",
            "review the finalized run report and merge approved worktrees",
        )
    } else if success {
        nonpublishable_success_guidance(report.runtime)
    } else {
        (
            "sharded exploration coverage is incomplete",
            "inspect shard_coverage and rerun the exploration with complete shard evidence",
        )
    };
    report.remaining_risk = risk.to_string();
    report.next_safe_action = action.to_string();
}

/// Resumes a paused `AwaitingHuman` Run in the exact same Run after authenticated
/// operator decisions have been recorded, admitting and executing only the
/// newly human-approved dynamic O1 department(s) (never re-running completed
/// earlier waves) and finalizing the same Run cleanly.
#[allow(clippy::too_many_arguments)]
pub(super) fn resume_supervisor_run_with_runner_and_creation(
    repo: &Path,
    run_id: RunId,
    mut options: SupervisorRunOptions,
    execution_runtime: SupervisorExecutionRuntime,
    worktree_creation: SupervisorWorktreeCreation<'_>,
    runtime_model_catalog: RuntimeModelCatalogAcquisition,
    external_runner: &CancellableExternalRunner<'_>,
) -> Result<SupervisorFinalReport> {
    if options.run_id != run_id {
        bail!(
            "resume options run_id '{}' does not match target run '{}'",
            options.run_id.as_str(),
            run_id.as_str()
        );
    }
    let repo = discover_repo_root(repo)?;
    let options_repo = discover_repo_root(&options.repo)?;
    if options_repo != repo {
        bail!(
            "resume options repository '{}' does not match target repository '{}'",
            options_repo.display(),
            repo.display()
        );
    }
    let (mut checkpoint_writer, snapshot) = open_supervisor_checkpoint_for_resume(&repo, &run_id)?;
    let pause = snapshot.awaiting_human_pause.clone().with_context(|| {
        format!(
            "run '{}' is not currently paused in AwaitingHuman",
            run_id.as_str()
        )
    })?;
    let awaiting_ids = super::escalation::awaiting_human_proposal_ids(&pause.escalation_records);
    let missing: Vec<String> = awaiting_ids
        .iter()
        .filter(|id| !pause.recorded_decisions.contains_key(*id))
        .cloned()
        .collect();
    if !missing.is_empty() {
        bail!(
            "cannot resume paused run '{}': awaiting-human escalation(s) still lack recorded operator decisions: {}",
            run_id.as_str(),
            missing.join(", ")
        );
    }

    let has_any_approve = awaiting_ids.iter().any(|id| {
        matches!(
            pause.recorded_decisions.get(id).map(|d| &d.action),
            Some(super::escalation::OperatorEscalationAction::ApproveReplan { .. })
        )
    });
    if !has_any_approve {
        let manager = WorktreeManager::new(&repo);
        let _primary_cleanliness = snapshot.verify_primary_binding(&repo, &manager)?;
        snapshot.verify_completed_worktrees(&manager)?;
        return finalize_paused_run_from_rejections_with_retention(
            &repo,
            &run_id,
            &mut checkpoint_writer,
            &snapshot,
            options.machine_global_retention.as_ref(),
        );
    }

    let mut artifact_writer = ArtifactRunWriter::reopen_unfinalized(&repo, &pause.artifact)?;
    let paused_state = load_verified_paused_awaiting_human_state(
        &artifact_writer,
        &run_id,
        &pause,
        snapshot.plan_revisions.len(),
    )?;
    if options.runtime != paused_state.runtime {
        bail!(
            "resume options runtime '{}' does not match paused run runtime '{}'",
            options.runtime.as_str(),
            paused_state.runtime.as_str()
        );
    }
    if execution_runtime != paused_state.execution_runtime {
        bail!(
            "resume execution_runtime {:?} does not match paused run execution_runtime {:?}",
            execution_runtime,
            paused_state.execution_runtime
        );
    }
    validate_worktree_creation_contract(
        execution_runtime,
        worktree_creation,
        options.runtime,
        None,
    )?;
    // Re-bind the paused run's archived operator prior data and frozen runtime executable
    // allowlist from its authenticated unfinalized artifacts before running start guards.
    let _restored_prior_guard =
        super::prior_input::restore_for_paused_run(&artifact_writer, &repo)?;
    let _restored_executable_guard = match super::runtime_executables::restore_for_paused_run(
        &artifact_writer,
        &repo,
        &run_id,
        options.runtime,
        &options.codex_bin,
    )? {
        Some((guard, pinned_primary)) => {
            options.codex_bin = pinned_primary;
            guard
        }
        None => None,
    };
    super::owner_checks::require_continued_from_writer(&artifact_writer, &repo, &run_id)?;
    super::owner_checks::require_supported_run(
        &repo,
        options.runtime,
        false,
        options.allow_dirty_primary,
    )?;
    // Re-establish the full run-start guard chain (cancellation scope, repository state,
    // runtime binding, catalog exclusion, writable static repository conditions, executable
    // & prior bindings, live collision check, process registration, and qualification gates)
    // before admitting or dispatching any dynamic O1 wave.
    let SupervisorRunStartGuards {
        cancellation,
        _process_scope,
        supervisor_worktree_root,
        invocation_runtime,
        #[cfg(target_os = "linux")]
        _catalog_guard,
    } = establish_supervisor_run_start_guards(&options, execution_runtime, true, false)?;
    if let Some(invocation_root) = invocation_runtime {
        artifact_writer.bind_supervisor_invocation_runtime(invocation_root)?;
    }
    let manager = WorktreeManager::new(&repo).with_supervisor_root(supervisor_worktree_root);
    let primary_cleanliness = snapshot.verify_primary_binding(&repo, &manager)?;
    snapshot.verify_completed_worktrees(&manager)?;
    super::prior_input::require_binding_repo(&repo)?;
    super::runtime_executables::require_binding_repo_run(&repo, &run_id)?;
    let _collision = crate::run_ops::refuse_live_run_collision(
        &repo,
        RunArtifactFamily::Supervise,
        &run_id,
        options.allow_live_run_collision,
    )?;
    let _process_registration =
        crate::run_ops::register_current_supervisor_process(&repo, "supervise", &run_id)
            .ok()
            .flatten();

    let _routing_policy_guard = crate::selection::routing_policy::bind_routing_policy(
        paused_state.resolved_routing_policy.clone(),
    )?;
    seal_successful_preflight_decisions(&paused_state.selection_decisions, None)?;
    let run_dir = artifact_writer.run_dir().to_path_buf();
    let dirs = RunDirs::for_writer(&artifact_writer);
    super::messaging_bridge::recover_supervisor_messaging_session(&run_dir)
        .context("supervisor messaging recovery failed on awaiting-human resume")?;

    let runtime_model_catalog = runtime_model_catalog
        .map_err(|failure| anyhow!("runtime model catalog unavailable on resume: {failure:?}"))?;

    let archived_plan: Value = serde_json::from_slice(&artifact_writer.read_authenticated(
        Path::new("assignments/supervisor-plan.json"),
        MAX_SUPERVISOR_REPORT_BYTES,
    )?)?;
    let contract = archived_plan
        .get("contract_first")
        .cloned()
        .map(serde_json::from_value::<Box<contract_first::ContractFirst>>)
        .transpose()?;
    let mut plan = paused_state.plan.clone();
    let mut requested_plan = paused_state.requested_plan.clone();
    let mut assignment_schedule = paused_state.assignment_schedule.clone();
    let max_concurrent_children = paused_state.max_concurrent_children;
    let runtime = paused_state.runtime;
    let budget_config = paused_state.run_budget_config.clone();
    let paused_budget_report = paused_state
        .paused_report
        .run_budget
        .clone()
        .unwrap_or_else(|| snapshot.run_budget.clone());
    let mut budget_ledger = RunBudgetLedger::from_paused_report(
        budget_config.limits,
        options.budget_overrides,
        paused_state
            .effective_max_duration_seconds
            .or(paused_state.run_budget_max_duration_seconds),
        options.budget_max_duration_seconds,
        &paused_budget_report,
    )
    .context("failed to restore cumulative run budget ledger from paused report")?;
    if let Some(pricing) = paused_state.operator_pricing.as_ref() {
        pricing.require_current()?;
    }
    budget_ledger.operator_pricing = paused_state
        .operator_pricing
        .as_ref()
        .map(|pricing| pricing.bind(run_id.as_str()))
        .transpose()?;
    let restored_pricing_provenance = budget_ledger.report()?.pricing_contract;
    if restored_pricing_provenance != paused_budget_report.pricing_contract {
        bail!("restored operator pricing contract provenance does not match paused run report");
    }
    let mut live_escalation_ledger =
        super::escalation::RunEscalationLedger::from_records(pause.escalation_records.clone())?;
    let completed_set: BTreeSet<String> = snapshot.completed_assignments.iter().cloned().collect();
    let mut dynamic_controller =
        super::dynamic_replan::DynamicO1ExpansionController::from_resumed_state(
            paused_state.dynamic_o1_expansion.clone(),
            plan.max_child_assignments,
            plan.max_depth,
            &plan.assignments,
            snapshot.plan_revisions.clone(),
            completed_set,
        )?;

    let mut plan_metadata = SupervisorPlanMetadata {
        run_budget: budget_config.clone(),
        run_budget_max_duration_seconds: paused_state.run_budget_max_duration_seconds,
        operator_pricing: paused_state.operator_pricing.clone(),
        resolved_routing_policy: paused_state.resolved_routing_policy.clone(),
        coverage_gaps: paused_state.plan_coverage_gaps.clone(),
        assignment_schedule: assignment_schedule.clone(),
        dynamic_o1_expansion: Some(paused_state.dynamic_o1_expansion.clone()),
        shard_manifest: super::sharded_exploration::read_paused_manifest(
            &repo,
            &artifact_writer,
            &plan,
            &paused_state.paused_report,
        )?,
        ..SupervisorPlanMetadata::default()
    };

    let sync_store = SyncStore::open(&repo)?;
    let semantic_store = SemanticIntentStore::open(&repo)?;
    let field_guide_store = FieldGuideStore::open(&repo, FieldGuideLimits::default())
        .context("failed to open authenticated field guide for resumed supervise run")?;
    let field_guide = SupervisorFieldGuidePrompt::from_store(&field_guide_store)?;
    let mut orchestration_journal =
        initialize_orchestration_event_journal(&repo, &run_id, options.parent_node.as_deref());
    let primary_run_baseline = Some(supervisor_primary_worktree_snapshot(
        &repo,
        execution_runtime,
    )?);
    let existing_ids = manager
        .list()?
        .into_iter()
        .map(|record| record.name)
        .collect::<BTreeSet<_>>();
    let assessment_runtime =
        preclaim_assessment_runtime(runtime, execution_runtime, worktree_creation);
    let mut assignment_metadata = AssignmentMetadata::new();

    // Apply all authenticated operator decisions for AwaitingHuman proposals.
    let mut approved_triggers = Vec::new();
    let mut approved_assignments = Vec::new();
    let mut approval_tokens = Vec::new();
    let mut approved_contract_runtime = None;
    let next_round = dynamic_controller.next_revision_number()?;
    let mut known_ids = dynamic_controller.tracked_assignment_ids();
    let mut ordinal = 0usize;
    for proposal_id in &awaiting_ids {
        let decision = pause
            .recorded_decisions
            .get(proposal_id)
            .with_context(|| format!("missing decision for '{proposal_id}'"))?;
        let record = live_escalation_ledger
            .get(proposal_id)
            .with_context(|| format!("missing ledger record for '{proposal_id}'"))?
            .clone();
        decision.validate_for(run_id.as_str(), &record)?;
        match &decision.action {
            super::escalation::OperatorEscalationAction::Reject { rationale } => {
                live_escalation_ledger.reject(proposal_id, rationale.clone())?;
            }
            super::escalation::OperatorEscalationAction::ApproveReplan { .. } => {
                ordinal = ordinal.saturating_add(1);
                let synthesized = super::dynamic_replan::synthesize_human_approved_o1_assignment(
                    next_round,
                    ordinal,
                    &record.proposal,
                    decision,
                    &known_ids,
                )?;
                if let Some(contract) = &contract {
                    ensure!(
                        record.proposal.requests_contract_revision(contract)
                            && approved_assignments.is_empty(),
                        "approve exactly one frozen contract revision at a time"
                    );
                    dynamic_replan::validate_contract_revision_scope(
                        &synthesized.assigned_paths,
                        &contract.frozen_contract_paths,
                    )?;
                    let choice = paused_state
                        .selection_decisions
                        .iter()
                        .find(|event| {
                            event.assignment_id.is_none() && event.role == synthesized.role
                        })
                        .and_then(|event| event.provenance.choice.as_ref())
                        .context("approved contract revision has no frozen launch selection")?;
                    approved_contract_runtime = Some(runtime_from_name(&choice.candidate.runtime)?);
                    assignment_metadata
                        .contract_check_assignments
                        .insert(synthesized.id.clone());
                }
                known_ids.insert(synthesized.id.clone());
                approval_tokens.push(decision.approval_evidence_token());
                approved_triggers.push(proposal_id.clone());
                approved_assignments.push(synthesized);
            }
        }
    }

    // Validate the post-expansion plan against executable bindings & qualification gates.
    let mut candidate_plan = plan.clone();
    candidate_plan
        .assignments
        .extend(approved_assignments.iter().cloned().map(|mut assignment| {
            // The frozen selector choice binds execution only. The revision ledger
            // records the canonical synthesized assignment.
            if let Some(runtime) = approved_contract_runtime {
                assignment.runtime = Some(runtime);
            }
            assignment
        }));
    super::runtime_executables::validate_plan(&candidate_plan, &options)?;
    super::grok_acp_qualification::archive_and_admit(
        &mut artifact_writer,
        &repo,
        &options,
        &candidate_plan,
        &budget_config,
    )?;
    super::deepseek_qualification::archive_and_admit(
        &mut artifact_writer,
        &repo,
        &options,
        &candidate_plan,
        &budget_config,
    )?;

    // Verify messaging capacity & cumulative budget headroom before admitting human-approved wave.
    let required_messaging_identities = approved_assignments
        .iter()
        .map(|assignment| 1usize.saturating_add(assignment.worker_assignments.len()))
        .fold(0usize, usize::saturating_add);
    if let Some(remaining_capacity) =
        super::messaging_bridge::remaining_messaging_credential_capacity(&run_dir)?
    {
        if required_messaging_identities > remaining_capacity {
            bail!(
                "human-approved O1 wave requires {required_messaging_identities} messaging credential(s), exceeding remaining session capacity ({remaining_capacity})"
            );
        }
    }
    let budget_headroom = DynamicBudgetHeadroom::from_ledger_and_config(
        &budget_ledger,
        &budget_config,
        &plan,
        runtime,
        &[],
        &paused_state.selection_decisions,
    );
    let remaining_budget_ok = budget_headroom.allows_wave(approved_assignments.len());
    let combined_evidence = approval_tokens.join("; ");
    let rationale = format!(
        "O2 supervisor admitted {} human-approved O1 department(s) in revision {} upon same-run resume ({})",
        approved_assignments.len(),
        next_round,
        combined_evidence,
    );
    let admission = dynamic_controller.admit_o1_expansion(
        AgentRole::Supervisor,
        approved_triggers,
        approved_assignments,
        rationale,
        &mut live_escalation_ledger,
        remaining_budget_ok,
        Some(&combined_evidence),
    )?;
    let (admitted_revision, admitted_assignments) = match admission {
        super::dynamic_replan::DynamicO1AdmissionOutcome::Admitted {
            revision,
            admitted_assignments,
        } => (revision, admitted_assignments),
        super::dynamic_replan::DynamicO1AdmissionOutcome::RequiresHumanApproval { reason } => {
            bail!("human-approved O1 expansion could not be admitted on resume: {reason}");
        }
    };

    let approved_contract_revision_id = if contract.is_some() {
        let [approved] = admitted_assignments.as_slice() else {
            bail!("contract resume requires exactly one approved revision assignment");
        };
        Some(approved.id.clone())
    } else {
        None
    };
    let revision_wave = contract
        .as_ref()
        .zip(approved_contract_revision_id.as_deref())
        .map(|(contract, approved)| {
            contract_first::resume_revision(&artifact_writer, &repo, contract, approved)
        })
        .transpose()?;
    let worktree_creation = match revision_wave.as_ref() {
        Some(wave) => SupervisorWorktreeCreation::ContractWave(&primary_cleanliness, wave),
        None => worktree_creation,
    };

    let start_index = plan.assignments.len();
    let added_checkpoint_entries: Vec<DynamicAssignmentCheckpointEntry> = admitted_assignments
        .iter()
        .enumerate()
        .map(|(offset, assignment)| DynamicAssignmentCheckpointEntry {
            assignment_id: assignment.id.clone(),
            index: start_index + offset,
            claim_paths: assignment.assigned_paths.clone(),
        })
        .collect();

    let mut progress = SchedulerProgress::new_with_selection_state(
        plan.assignments.len(),
        max_concurrent_children,
        None,
        runtime,
    )?;
    progress
        .budget_degradation
        .policy
        .initial_selector_decisions = paused_state.selection_decisions.clone();
    progress.budget_degradation.policy.this_run_run_dir = Some(run_dir.clone());
    progress.prepared_preclaim_evidence = Some(
        supervisor_preclaim_run_evidence(&repo, runtime, assessment_runtime)
            .with_assignment_metadata(&assignment_metadata),
    );
    progress.contract_first = contract.as_deref();
    progress.install_field_guide(Some(field_guide_store.clone()), field_guide.clone());
    // Mark prior completed Wave 0 assignments as already completed so dependency
    // edges referencing Wave 0 prerequisites evaluate as Ready without re-running them.
    let prior_reports_by_id: BTreeMap<&str, &OrchestratorReviewReport> = paused_state
        .paused_report
        .orchestrator_reports
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    for (idx, assignment) in plan.assignments.iter().enumerate() {
        if let Some(prior) = prior_reports_by_id.get(assignment.id.as_str()) {
            progress.indexed_outcomes[idx] = Some(AssignmentExecutionOutcome {
                report: Some((*prior).clone()),
                ..AssignmentExecutionOutcome::default()
            });
            progress
                .field_guide_propagation
                .restore_prior_assignment(assignment, prior)?;
        }
    }
    let prior_assignment_ids: BTreeSet<String> = plan
        .assignments
        .iter()
        .map(|assignment| assignment.id.clone())
        .collect();
    super::dynamic_replan::persist_plan_revision_artifact(
        &mut artifact_writer,
        &admitted_revision,
        &admitted_assignments,
        &prior_assignment_ids,
    )?;
    let mut wave_pending = BTreeSet::new();
    let execution_assignments = candidate_plan.assignments.split_off(start_index);
    let applied_revision = apply_admitted_o1_plan_revision(
        &mut plan,
        &mut assignment_schedule,
        &mut progress,
        &mut wave_pending,
        super::dynamic_replan::DynamicO1AdmissionOutcome::Admitted {
            revision: admitted_revision,
            admitted_assignments: execution_assignments,
        },
    )?
    .context("admitted human-approved revision missing after apply")?;
    requested_plan.assignments.extend(admitted_assignments);

    checkpoint_writer.plan_revision_admitted(&applied_revision, &added_checkpoint_entries)?;
    super::messaging_bridge::admit_dynamic_o1_messaging_identities(
        &run_dir,
        applied_revision.revision,
        &plan.assignments[start_index..],
    )?;

    let mut prepared_semantic_assignments: Vec<PreparedSemanticAssignment> = plan
        .assignments
        .iter()
        .map(|_| PreparedSemanticAssignment::default())
        .collect();
    if max_concurrent_children > 1 {
        let new_semantic = prepare_semantic_warn_assignments_slice(
            &semantic_store,
            &plan,
            &assignment_schedule,
            start_index,
        )?;
        for (slot, val) in prepared_semantic_assignments[start_index..]
            .iter_mut()
            .zip(new_semantic)
        {
            *slot = val;
        }
    }

    let mut autonomy_kpi_collector = AutonomyKpiCollector::default();
    let mut collected = CollectedAssignmentOutcomes {
        preclaim_parked_assignment_ids: paused_state.preclaim_parked_assignment_ids.clone(),
        ..CollectedAssignmentOutcomes::default()
    };
    collected
        .selection_decisions
        .extend(paused_state.selection_decisions.clone());
    collected
        .usage_samples
        .extend(paused_state.usage_samples.clone());
    collected
        .candidate_inspections
        .extend(paused_state.candidate_inspections.clone());
    collected
        .command_records
        .extend(paused_state.command_records.clone());
    collected
        .findings
        .extend(paused_state.prior_findings.clone());
    collected
        .gate_denials
        .extend(paused_state.prior_gate_denials.clone());
    collected
        .gate_correction_outcomes
        .extend(paused_state.prior_gate_correction_outcomes.clone());
    collected
        .pre_action_review_metrics
        .extend(paused_state.prior_pre_action_review_metrics.clone());
    collected
        .created_worktree_incarnations
        .extend(paused_state.created_worktree_incarnations.clone());
    collected.plan_revisions = snapshot.plan_revisions.clone();

    let consultant = SupervisorConsultantPlan::default();
    let mut dynamic_escalation_failed = false;

    let scheduler_result = {
        let shared_artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut artifact_writer,
            journal: &mut orchestration_journal,
            autonomy_kpis: &mut autonomy_kpi_collector,
            checkpoint: Some(&mut checkpoint_writer),
        });
        record_shared_orchestration_event(
            &shared_artifacts,
            "supervisor",
            None,
            OrchestrationRole::Supervisor,
            OrchestrationEventKind::Status,
            json!({
                "status": "awaiting_human_resumed",
                "revision": applied_revision.revision,
                "trigger_proposal_ids": applied_revision.trigger_proposal_ids,
                "added_o1_assignment_ids": applied_revision.added_o1_assignment_ids,
            }),
        )?;
        record_shared_orchestration_event(
            &shared_artifacts,
            "supervisor",
            None,
            OrchestrationRole::Supervisor,
            OrchestrationEventKind::Status,
            json!({
                "status": "plan_revision_admitted",
                "revision": applied_revision.revision,
                "trigger_proposal_ids": applied_revision.trigger_proposal_ids,
                "added_o1_assignment_ids": applied_revision.added_o1_assignment_ids,
                "added_dependency_edges": applied_revision.added_dependency_edges,
            }),
        )?;
        if let Some(evidence) = progress.prepared_preclaim_evidence.as_ref() {
            let mut new_decisions = Vec::new();
            for index in start_index..plan.assignments.len() {
                let decision = preclaim_assignment(
                    &shared_artifacts,
                    &plan.assignments[index],
                    &requested_plan.assignments,
                    evidence,
                )?;
                if !decision.allows_path_claim() {
                    collected
                        .preclaim_parked_assignment_ids
                        .insert(decision.assignment_id.clone());
                }
                new_decisions.push(decision);
            }
            for decision in new_decisions {
                progress.push_preclaim_decision(decision);
            }
        }
        let semantic_block_gate = SemanticBlockGate::default();
        let serial_semantic_warn_intents = Mutex::new(Vec::<(usize, SemanticIntent)>::new());
        let mut scheduler_result = Ok(());
        loop {
            let completed_wave_indices = wave_pending.clone();
            let wave_result = {
                let scheduler_context = AssignmentSchedulerContext {
                    plan: &plan,
                    requested_plan: &requested_plan,
                    budget_config: &budget_config,
                    consultant: &consultant,
                    assignment_metadata: &assignment_metadata,
                    evidence_only_reaudit: None,
                    options: &options,
                    repo: &repo,
                    run_dir: &run_dir,
                    dirs: &dirs,
                    execution_runtime,
                    execution_target: None,
                    worktree_creation,
                    manager: &manager,
                    existing_ids: &existing_ids,
                    sync_store: &sync_store,
                    semantic_store: &semantic_store,
                    prepared_semantic_assignments: &prepared_semantic_assignments,
                    assignment_schedule: &assignment_schedule,
                    field_guide: &field_guide,
                    artifacts: &shared_artifacts,
                    budget_ledger: &budget_ledger,
                    runtime_model_catalog: &runtime_model_catalog,
                    external_runner,
                    release_per_assignment: true,
                };
                if max_concurrent_children == 1 {
                    run_serial_assignment_schedule_for_pending(
                        &scheduler_context,
                        &mut progress,
                        &cancellation,
                        &serial_semantic_warn_intents,
                        wave_pending,
                    )
                } else {
                    run_concurrent_assignment_schedule_for_pending(
                        &scheduler_context,
                        &mut progress,
                        &cancellation,
                        &semantic_block_gate,
                        wave_pending,
                    )
                }
            };
            if let Some((wave, approved)) = revision_wave
                .as_ref()
                .zip(approved_contract_revision_id.as_deref())
                .filter(|_| wave_result.is_ok())
            {
                let revision_outcome = completed_wave_indices
                    .iter()
                    .find(|&&index| plan.assignments[index].id == approved)
                    .and_then(|&index| progress.indexed_outcomes[index].as_ref())
                    .filter(|outcome| assignment_outcome_succeeded(outcome));
                if let Some(outcome) = revision_outcome {
                    let refreeze_result = contract_first::freeze(
                        &shared_artifacts,
                        &repo,
                        wave,
                        approved,
                        &format!(
                            "reports/contract-refreeze-{}.json",
                            applied_revision.revision
                        ),
                        outcome,
                    )
                    .and_then(|_| manager.supersede_frozen_contract(run_id.as_str(), wave.base));
                    if let Err(error) = refreeze_result {
                        scheduler_result = Err(error);
                        break;
                    }
                }
            }
            let wave_aborted = completed_wave_indices.iter().any(|idx| {
                progress
                    .indexed_outcomes
                    .get(*idx)
                    .and_then(Option::as_ref)
                    .is_some_and(|outcome| outcome.requires_scheduler_abort())
            });
            let allow_new_expansion = wave_result.is_ok()
                && !wave_aborted
                && !progress.budget_prevented_dispatch
                && !progress.breaker_prevented_admission
                && !cancellation.is_cancelled();
            let headroom = DynamicBudgetHeadroom::from_ledger_and_config(
                &budget_ledger,
                &budget_config,
                &plan,
                runtime,
                &progress.budget_degradation.policy.selector_decisions,
                &progress
                    .budget_degradation
                    .policy
                    .initial_selector_decisions,
            );
            let remaining_capacity = if allow_new_expansion {
                super::messaging_bridge::remaining_messaging_credential_capacity(&run_dir)?
            } else {
                None
            };
            let wave_eval = evaluate_live_o2_dynamic_replan_wave(
                &completed_wave_indices,
                &mut plan,
                &mut requested_plan,
                &mut assignment_schedule,
                &mut progress,
                &mut dynamic_controller,
                &mut live_escalation_ledger,
                allow_new_expansion,
                headroom,
                remaining_capacity,
                false,
                false,
            )?;
            dynamic_escalation_failed |= wave_eval.escalation_ingestion_failed;
            if wave_result.is_err() {
                scheduler_result = wave_result;
                break;
            }
            let Some(next_rev) = wave_eval.admitted_revision else {
                break;
            };
            let next_start = prepared_semantic_assignments.len();
            let prior_assignment_ids: BTreeSet<String> = plan.assignments[..next_start]
                .iter()
                .map(|assignment| assignment.id.clone())
                .collect();
            let mut artifact_persisted = false;
            let admitted_guard_result: Result<()> = (|| {
                {
                    let mut guard = shared_artifacts
                        .lock()
                        .map_err(|_| anyhow!("supervisor shared artifacts lock poisoned"))?;
                    super::dynamic_replan::persist_plan_revision_artifact(
                        guard.writer,
                        &next_rev,
                        &plan.assignments[next_start..],
                        &prior_assignment_ids,
                    )?;
                    artifact_persisted = true;
                    if let Some(checkpoint) = guard.checkpoint.as_deref_mut() {
                        checkpoint.plan_revision_admitted(
                            &next_rev,
                            &wave_eval.added_checkpoint_entries,
                        )?;
                    }
                }
                super::messaging_bridge::admit_dynamic_o1_messaging_identities(
                    &run_dir,
                    next_rev.revision,
                    &plan.assignments[next_start..],
                )?;
                record_shared_orchestration_event(
                    &shared_artifacts,
                    "supervisor",
                    None,
                    OrchestrationRole::Supervisor,
                    OrchestrationEventKind::Status,
                    json!({
                        "status": "plan_revision_admitted",
                        "revision": next_rev.revision,
                        "trigger_proposal_ids": next_rev.trigger_proposal_ids,
                        "added_o1_assignment_ids": next_rev.added_o1_assignment_ids,
                        "added_dependency_edges": next_rev.added_dependency_edges,
                    }),
                )?;
                Ok(())
            })();
            if let Err(err) = admitted_guard_result {
                if !artifact_persisted {
                    progress.plan_revisions.pop();
                    plan.assignments.truncate(next_start);
                    requested_plan.assignments.truncate(next_start);
                    assignment_schedule.truncate(next_start);
                    progress.indexed_outcomes.truncate(next_start);
                }
                scheduler_result = Err(err);
                break;
            }
            for _ in next_start..plan.assignments.len() {
                prepared_semantic_assignments.push(PreparedSemanticAssignment::default());
            }
            wave_pending = wave_eval.admitted_indices;
        }
        scheduler_result
    };

    let achieved_concurrency = progress.concurrency.finish();
    let budget_prevented_dispatch = progress.budget_prevented_dispatch;
    let mut budget_degradations = paused_state.budget_degradations;
    budget_degradations.append(&mut progress.budget_degradation.records);
    let mut assignment_effort_bindings = paused_state.assignment_effort_bindings;
    assignment_effort_bindings.append(&mut progress.budget_degradation.assignment_effort_bindings);
    let breaker_prevented_admission = progress.breaker_prevented_admission;
    let circuit_breaker_trip = progress.circuit_breaker_trip;
    collected.escalation_ledger = live_escalation_ledger;
    collected.assignment_execution_failed |= dynamic_escalation_failed;
    collected
        .plan_revisions
        .append(&mut progress.plan_revisions);

    // Collect Wave 0 + Wave 1+ outcomes without losing prior Wave 0 reports.
    let fatal_errors =
        collect_indexed_assignment_outcomes(progress.indexed_outcomes, true, &mut collected);
    let mut run_result = scheduler_result;
    if run_result.is_ok() {
        if let Some(combined) = join_fatal_errors(&fatal_errors) {
            run_result = Err(anyhow!("{combined}"));
        }
    }
    plan_metadata.assignment_schedule = assignment_schedule.clone();
    if let Err(error) = &run_result {
        collected.findings.push(Finding {
            severity: FindingSeverity::Error,
            message: format!("{error:#}"),
            paths: Vec::new(),
        });
    }
    let mut resource_cleanup = SchedulerResourceCleanup {
        sync_store: Some(&sync_store),
        semantic_store: Some(&semantic_store),
        resources: CollectedSchedulerResources::take_from(&mut collected),
        release_skipped_per_assignment_on_error: true,
    };
    let planned_scheduler_resources = planned_collected_scheduler_resources(
        resource_cleanup.sync_store,
        resource_cleanup.semantic_store,
        &resource_cleanup.resources,
    )?;
    let ReleasedSchedulerResources {
        released_claims,
        release_errors,
        released_semantic_intents,
        semantic_release_errors,
    } = planned_scheduler_resources.clone();
    let final_primary_integrity_failed = match primary_run_baseline.as_ref() {
        Some(baseline) => match supervisor_primary_worktree_snapshot(&repo, execution_runtime) {
            Ok(final_snap) => {
                if final_snap.inspection_problem().is_some() {
                    true
                } else {
                    !primary_integrity_changes(baseline, &final_snap).is_empty()
                }
            }
            Err(_) => true,
        },
        None => true,
    };
    let (run_budget_report, budget_accounting_failed) = match budget_ledger.report() {
        Ok(report) => (Some(report), false),
        Err(_) => (None, true),
    };
    collected.usage_incomplete |= budget_accounting_failed
        || run_budget_report
            .as_ref()
            .is_some_and(|report| !report.usage_complete);
    let autonomy_kpis =
        autonomy_kpi_collector.report(orchestration_journal_observable(&orchestration_journal));
    let breaker_tripped = circuit_breaker_trip.is_some() && breaker_prevented_admission;
    let supervisor_breaker_trip = circuit_breaker_trip.map(|trip| SupervisorBreakerTrip {
        reason: trip.reason,
        window: trip.window,
        autonomy_kpis: autonomy_kpis.clone(),
        recovery_guidance: BREAKER_RECOVERY_GUIDANCE.to_string(),
    });
    for message in progress.field_guide_mutation_errors {
        collected.findings.push(Finding {
            severity: FindingSeverity::Error,
            message,
            paths: Vec::new(),
        });
    }
    let field_guide_mutation_failed = if progress.field_guide_mutation_failed {
        true
    } else {
        match append_accepted_field_guide_drafts_incremental(
            &plan,
            &collected.orchestrator_reports,
            &mut progress.field_guide_propagation,
            &run_id,
            Some(&field_guide_store),
            &mut orchestration_journal,
            &mut artifact_writer,
        ) {
            Ok(_) => false,
            Err(error) => {
                collected.findings.push(Finding {
                    severity: FindingSeverity::Error,
                    message: format!(
                        "accepted field-guide suggestions were not fully persisted: {error:#}; do not retry blindly when planned mutation evidence exists"
                    ),
                    paths: Vec::new(),
                });
                true
            }
        }
    };
    if let Err(error) = record_peer_advisory_run_summary(
        &run_dir,
        &run_id,
        &mut orchestration_journal,
        &mut artifact_writer,
        &mut collected.findings,
    ) {
        collected.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message: format!("peer-advisory run summary reporting failed: {error:#}"),
            paths: Vec::new(),
        });
    }
    let environment_failures =
        aggregate_environment_failures(&collected.command_records, &collected.orchestrator_reports);
    let mut wave_success = !(run_result.is_err()
        || !release_errors.is_empty()
        || !semantic_release_errors.is_empty()
        || collected.assignment_execution_failed
        || budget_prevented_dispatch
        || budget_accounting_failed
        || collected.external_containment_failed
        || final_primary_integrity_failed
        || breaker_tripped
        || field_guide_mutation_failed
        || !environment_failures.is_empty()
        || collected.orchestrator_reports.iter().any(report_failed));
    if revision_wave.is_some() {
        collected.findings.push(Finding {
            severity: FindingSeverity::Warning,
            message: "The reviewed contract revision requires a fresh implementation run. Earlier lanes were checked against the previous freeze.".into(),
            paths: Vec::new(),
        });
    }
    super::sharded_exploration::record_shard_coverage(
        plan_metadata.shard_manifest.as_deref(),
        &mut collected.shard_coverage,
        &collected.orchestrator_reports,
        &collected.candidate_inspections,
        &mut collected.findings,
        &mut wave_success,
    );
    let usage_complete = !collected.usage_incomplete;
    let success = wave_success && revision_wave.is_none();
    let pause_again = wave_success && collected.escalation_ledger.has_awaiting_human();
    let pause_again_inputs = pause_again.then(|| {
        (
            collected.usage_samples.clone(),
            collected.candidate_inspections.clone(),
            collected.command_records.clone(),
            collected.preclaim_parked_assignment_ids.clone(),
            collected.findings.clone(),
            collected.gate_denials.clone(),
            collected.gate_correction_outcomes.clone(),
            collected.pre_action_review_metrics.clone(),
            budget_degradations.clone(),
            assignment_effort_bindings.clone(),
        )
    });
    let RoleUsageAggregation {
        reports: mut role_usage,
        lens_reports: review_lens_usage,
        total_usage,
        total_cost_usd: observed_total_cost_usd,
        lens_total_usage: review_lens_total_usage,
        lens_total_cost_usd: observed_review_lens_total_cost_usd,
    } = role_usage_report(&plan, std::mem::take(&mut collected.usage_samples))?;
    let total_cost_usd =
        finalize_supervisor_cost(usage_complete, &mut role_usage, observed_total_cost_usd);
    let review_lens_total_cost_usd = usage_complete
        .then_some(observed_review_lens_total_cost_usd)
        .flatten();
    let bloated_file_flags = accepted_bloated_file_flags(&collected.orchestrator_reports);
    let decomposition_candidates =
        accepted_decomposition_candidates(&collected.orchestrator_reports);
    let (assignment_traceability, runtime_coverage_gaps) = supervisor_assignment_traceability(
        &plan,
        &plan_metadata,
        &collected.orchestrator_reports,
        &collected.candidate_inspections,
    );
    let mut coverage_gaps = plan_metadata.coverage_gaps.clone();
    coverage_gaps.extend(runtime_coverage_gaps);
    let sandbox_denials = aggregate_sandbox_denials(&collected.command_records);
    let external_containment_failed = collected.external_containment_failed;
    let created_worktree_incarnations =
        std::mem::take(&mut collected.created_worktree_incarnations);
    let mut final_report = build_supervisor_final_report(SupervisorFinalReportConstruction {
        plan: &plan,
        runtime_model_catalog: Some(&runtime_model_catalog),
        max_concurrent_children,
        admission_policy_input: paused_state.admission_policy_input.clone(),
        achieved_concurrency,
        has_multiple_independent_assignment_scopes: has_multiple_independent_assignment_scopes(
            &assignment_schedule,
            &plan_metadata,
        ),
        run_id: run_id.clone(),
        report_plan_file: paused_state.paused_report.plan_file.clone(),
        report_run_dir: paused_state.paused_report.run_dir.clone(),
        runtime,
        execution_runtime,
        success,
        run_budget_report,
        budget_degradations,
        assignment_effort_bindings,
        evidence_only_reaudit: None,
        primary_base_snapshot: None,
        role_usage,
        review_lens_usage,
        review_lens_total_usage,
        review_lens_total_cost_usd,
        total_usage,
        total_cost_usd,
        usage_complete,
        environment_failures,
        sandbox_denials,
        collected,
        this_run_attempt_rows: load_this_run_attempt_cost_rows(artifact_writer.run_dir()),
        bloated_file_flags,
        decomposition_candidates,
        assignment_traceability,
        coverage_gaps,
        supervisor_breaker_trip,
        autonomy_kpis,
        released_claims,
        release_errors,
        released_semantic_intents,
        semantic_release_errors,
        external_containment_failed,
        final_primary_integrity_failed,
        budget_prevented_dispatch,
        budget_accounting_failed,
        breaker_tripped,
        field_guide_mutation_failed,
    });
    if let Some(profile) = final_report.role_economics_profile.as_mut() {
        profile.resolved_objective_profile = paused_state
            .paused_report
            .role_economics_profile
            .as_ref()
            .and_then(|prior| prior.resolved_objective_profile.clone());
    }
    if pause_again && super::escalation::has_awaiting_human(&final_report.escalation_records) {
        if let Some((
            paused_usage_samples,
            paused_candidate_inspections,
            paused_command_records,
            paused_preclaim_parked_assignment_ids,
            paused_prior_findings,
            paused_prior_gate_denials,
            paused_prior_gate_correction_outcomes,
            paused_prior_pre_action_review_metrics,
            paused_budget_degradations,
            paused_assignment_effort_bindings,
        )) = pause_again_inputs
        {
            let released = resource_cleanup.release();
            if released != planned_scheduler_resources {
                bail!(
                    "awaiting-human re-pause cleanup differed from planned resources: planned={planned_scheduler_resources:?}, observed={released:?}"
                );
            }
            let awaiting =
                super::escalation::awaiting_human_proposal_ids(&final_report.escalation_records);
            final_report.run_lifecycle = SupervisorRunLifecycle::Resumable;
            final_report.next_safe_action = format!(
                "record authenticated human decisions for awaiting-human escalation(s) [{}] with `mars supervise resolve-escalation --run-id {} --proposal-id <ID> --decision approve|reject ...` and then continue with `mars supervise resume {} --continue-approved --machine-global-config <PATH> --machine-global-runtime-root-id <ID>` (or `mars supervise resume {}` if all decisions are rejections)",
                awaiting.join(", "),
                final_report.run_id.as_str(),
                final_report.run_id.as_str(),
                final_report.run_id.as_str(),
            );
            let effective_max_duration_seconds = final_report
                .run_budget
                .as_ref()
                .and_then(|budget| budget.max_duration_seconds)
                .or(paused_state.effective_max_duration_seconds);
            let mut next_paused = PausedAwaitingHumanRunState {
                schema_version: PAUSED_AWAITING_HUMAN_STATE_VERSION,
                run_id: final_report.run_id.as_str().to_string(),
                plan,
                requested_plan,
                dynamic_o1_expansion: paused_state.dynamic_o1_expansion,
                run_budget_config: budget_config,
                run_budget_max_duration_seconds: paused_state.run_budget_max_duration_seconds,
                effective_max_duration_seconds,
                operator_pricing: paused_state.operator_pricing,
                assignment_schedule,
                runtime,
                execution_runtime,
                max_concurrent_children,
                admission_policy_input: paused_state.admission_policy_input,
                resolved_routing_policy: paused_state.resolved_routing_policy,
                plan_coverage_gaps: paused_state.plan_coverage_gaps,
                paused_report: final_report.clone(),
                usage_samples: paused_usage_samples,
                candidate_inspections: paused_candidate_inspections,
                command_records: paused_command_records,
                selection_decisions: Vec::new(),
                prior_findings: paused_prior_findings,
                prior_gate_denials: paused_prior_gate_denials,
                prior_gate_correction_outcomes: paused_prior_gate_correction_outcomes,
                prior_pre_action_review_metrics: paused_prior_pre_action_review_metrics,
                budget_degradations: paused_budget_degradations,
                assignment_effort_bindings: paused_assignment_effort_bindings,
                created_worktree_incarnations,
                preclaim_parked_assignment_ids: paused_preclaim_parked_assignment_ids,
            };
            let rel_path = paused_awaiting_human_state_path(final_report.plan_revisions.len());
            let bytes = next_paused.encode_checkpoint(&rel_path)?;
            let sha = crate::artifacts::state_auth::sha256_hex(&bytes);
            artifact_writer.write_bytes(
                &rel_path,
                &bytes,
                ArtifactFileDisposition::PrivateEvidence,
            )?;
            if let Some(journal) = orchestration_journal.as_mut() {
                let _ = journal.append(
                    &mut artifact_writer,
                    "supervisor",
                    None,
                    OrchestrationRole::Supervisor,
                    OrchestrationEventKind::Status,
                    json!({
                        "status": "awaiting_human",
                        "awaiting_human_proposal_ids": awaiting,
                        "paused_state_sha256": sha,
                    }),
                );
            }
            let post_binding = artifact_writer.resume_binding()?;
            checkpoint_writer.awaiting_human_paused(
                post_binding,
                final_report
                    .run_budget
                    .clone()
                    .context("missing budget report on re-pause")?,
                &final_report.escalation_records,
                sha,
            )?;
            return Ok(final_report);
        }
    }

    let binding = artifact_writer.resume_binding()?;
    checkpoint_writer.scheduler_closed(
        binding,
        final_report
            .run_budget
            .clone()
            .context("run budget accounting missing at resumed scheduler close")?,
    )?;
    persist_supervisor_final_report_with_post_retirement(
        final_report,
        &mut orchestration_journal,
        artifact_writer,
        Some(&mut checkpoint_writer),
        (!external_containment_failed)
            .then_some(crate::artifacts::ArtifactScratchQuiescence::Verified),
        || {
            let released = resource_cleanup.release();
            if released != planned_scheduler_resources {
                bail!(
                    "resumed scheduler cleanup differed from planned resources: planned={planned_scheduler_resources:?}, observed={released:?}"
                );
            }
            Ok(())
        },
        Some((&repo, &created_worktree_incarnations)),
        options.machine_global_retention.as_ref(),
    )
}

#[cfg(test)]
mod selection_policy_tests {
    use super::super::tests::single_parent_acceptance_review_lenses;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SELECTOR_TEST_TARGET: &str = "tests/selector.rs";

    fn accepted_review_report(assignment_id: &str) -> OrchestratorReviewReport {
        OrchestratorReviewReport {
            escalation_proposals: Vec::new(),
            id: assignment_id.to_string(),
            role: AgentRole::Worker,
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
        }
    }

    fn publication_proof_fixture() -> Result<(
        SupervisorPlan,
        Vec<OrchestratorReviewReport>,
        BTreeMap<String, SupervisorCandidateInspection>,
    )> {
        let mut plan = test_plan();
        plan.assignments = vec![
            terminal_worker_assignment("worker-a"),
            terminal_worker_assignment("worker-b"),
        ];
        plan.assignments[1].assigned_paths = vec![PathBuf::from("tests/selector-two.rs")];
        publication_proof_for_plan(plan)
    }

    pub(super) fn publication_proof_for_plan(
        plan: SupervisorPlan,
    ) -> Result<(
        SupervisorPlan,
        Vec<OrchestratorReviewReport>,
        BTreeMap<String, SupervisorCandidateInspection>,
    )> {
        publication_proof_with_procedural_lens(plan, None)
    }

    fn publication_proof_with_procedural_lens(
        plan: SupervisorPlan,
        procedural_lens: Option<usize>,
    ) -> Result<(
        SupervisorPlan,
        Vec<OrchestratorReviewReport>,
        BTreeMap<String, SupervisorCandidateInspection>,
    )> {
        let mut reports = Vec::new();
        let mut inspections = BTreeMap::new();
        for assignment in &plan.assignments {
            let (mut report, candidate) = publication_candidate_for_assignment(assignment)?;
            let required = supervisor_review_coverage_requirement(assignment, &report);
            let coverage = ReviewLensCoverage {
                worker_ids: required.worker_ids.clone(),
                paths: required.paths.clone(),
            };
            let child_transcript = format!(
                "Synthetic publication fixture transcript for {}.",
                assignment.id
            );
            let diff = format!("Synthetic candidate paths: {:?}", report.files_changed);
            let output_report = serde_json::to_string(&report)?;
            let requests = plan
                .review_lenses
                .iter()
                .map(|lens| {
                    crate::review::build_review_lens_request(
                        lens,
                        crate::review::ReviewLensRequestSources {
                            child_transcript: &child_transcript,
                            diff: &diff,
                            output_report: &output_report,
                        },
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let verdicts = plan
                .review_lenses
                .iter()
                .zip(&requests)
                .enumerate()
                .map(|(index, (lens, request))| {
                    if Some(index) == procedural_lens {
                        return ReviewLensVerdict::for_lens(
                            lens,
                            request.request_binding.clone(),
                            ReviewLensVerdictStatus::ProceduralFailure,
                            coverage.clone(),
                            Vec::new(),
                        );
                    }
                    let evidence_content = serde_json::to_string(&serde_json::json!({
                        "fixture": "publication-proof",
                        "request": request,
                        "coverage": &coverage,
                        "verdict": "accept",
                    }))?;
                    ReviewLensVerdict::for_lens(
                        lens,
                        request.request_binding.clone(),
                        ReviewLensVerdictStatus::Accept,
                        coverage.clone(),
                        vec![(
                            crate::review::ReviewLensDescriptor::from(lens).expected_evidence_kind,
                            evidence_content,
                        )],
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            if parent_auditor_required(assignment, &report) {
                for lens_index in 0..plan.review_lenses.len() {
                    report.audit_reports.push(serde_json::from_value(json!({
                        "id": review_lens_auditor_id(assignment, lens_index),
                        "role": AgentRole::Auditor,
                        "reviewed_worker_ids": coverage.worker_ids,
                        "reviewed_paths": coverage.paths,
                        "no_further_delegation": true,
                        "read_only": true,
                        "accepted": true,
                        "rejected": false,
                        "status": "succeeded",
                    }))?);
                }
                report.review_lens_aggregate =
                    Some(crate::review::aggregate_review_lenses_against_requests(
                        &plan.review_lenses,
                        &requests,
                        plan.review_aggregation_policy,
                        required,
                        verdicts,
                    )?);
            }
            inspections.insert(assignment.id.clone(), candidate);
            reports.push(report);
        }
        Ok((plan, reports, inspections))
    }

    pub(super) fn publication_candidate_for_assignment(
        assignment: &OrchestratorAssignment,
    ) -> Result<(OrchestratorReviewReport, SupervisorCandidateInspection)> {
        let mut report = accepted_review_report(&assignment.id);
        report.role = assignment.role;
        report.assigned_paths = assignment.assigned_paths.clone();
        report.semantic_symbols = assignment.semantic_symbols.clone();
        report.semantic_modules = assignment.semantic_modules.clone();
        if assignment.phase == AssignmentPhase::Execution
            && assignment.role != AgentRole::Researcher
        {
            report.files_changed = assignment.assigned_paths.clone();
        }
        if assignment.role == AgentRole::Worker {
            report.worker_reports.push(serde_json::from_value(json!({
                "id": assignment.id,
                "role": AgentRole::Worker,
                "assigned_paths": assignment.assigned_paths,
                "semantic_symbols": assignment.semantic_symbols,
                "semantic_modules": assignment.semantic_modules,
                "files_changed": report.files_changed,
                "no_further_delegation": true,
                "accepted": true,
                "rejected": false,
                "status": "succeeded",
            }))?);
        }
        for worker in &assignment.worker_assignments {
            report.worker_reports.push(serde_json::from_value(json!({
                "id": worker.id,
                "role": worker.role,
                "assigned_paths": worker.assigned_paths,
                "semantic_symbols": worker.semantic_symbols,
                "semantic_modules": worker.semantic_modules,
                "files_changed": worker.assigned_paths,
                "no_further_delegation": true,
                "accepted": true,
                "rejected": false,
                "status": "succeeded",
            }))?);
        }
        let candidate = SupervisorCandidateInspection {
            binding: CandidateValidationBinding {
                version: VALIDATION_BINDING_VERSION,
                agent_id: assignment.id.clone(),
                primary_head: Some("1".repeat(40)),
                agent_head: Some("2".repeat(40)),
                merge_base: Some("1".repeat(40)),
                diff_oid: "3".repeat(40),
            },
            changed_paths: report.files_changed.clone(),
        };
        Ok((report, candidate))
    }

    pub(super) fn depth_three_plan() -> Result<SupervisorPlan> {
        let mut plan = test_plan();
        plan.max_depth = 4;
        plan.max_child_assignments = 7;
        let mut planning = terminal_worker_assignment("coordinated-planning");
        planning.role = AgentRole::ChildOrchestrator;
        planning.role_category = Some(RoleCategory::DelegatingCoordinator);
        planning.phase = AssignmentPhase::Planning;
        planning.assigned_paths.clear();
        for group in 1..=2 {
            let mut coordinator =
                terminal_worker_assignment(&format!("coordinated-execution-{group}"));
            coordinator.role = AgentRole::ChildOrchestrator;
            coordinator.role_category = Some(RoleCategory::DelegatingCoordinator);
            coordinator.assigned_paths.clear();
            for ordinal in (group * 2 - 1)..=(group * 2) {
                let path = PathBuf::from(format!("scope-{ordinal}.rs"));
                coordinator
                    .worker_assignments
                    .push(serde_json::from_value(json!({
                        "id": format!("assignment-{ordinal:03}"),
                        "role": AgentRole::Worker,
                        "role_category": RoleCategory::NonDelegatingTerminalWorker,
                        "assigned_paths": [&path],
                    }))?);
                coordinator.assigned_paths.push(path.clone());
                planning.assigned_paths.push(path);
            }
            plan.assignments.push(coordinator);
        }
        plan.assignments.insert(0, planning);
        Ok(plan)
    }

    pub(super) fn depth_three_schedule(plan: &SupervisorPlan) -> Vec<AssignmentScheduleEntry> {
        plan.assignments
            .iter()
            .enumerate()
            .map(|(index, assignment)| AssignmentScheduleEntry {
                assignment_id: assignment.id.clone(),
                parent_assignment_id: (index > 0).then(|| plan.assignments[0].id.clone()),
                depth: MIN_SUPERVISOR_DEPTH + u8::from(index > 0),
                flattened_index: index,
            })
            .collect()
    }

    fn coordinator_test_budget(hard_tokens: usize) -> SupervisorBudgetConfig {
        SupervisorBudgetConfig {
            limits: RunBudgetLimits {
                hard_tokens: Some(hard_tokens),
                ..Default::default()
            },
            role_token_reservations: BTreeMap::from([
                (AgentRole::ChildOrchestrator, 100_000),
                (AgentRole::Worker, 16_384),
                (AgentRole::Auditor, 16_384),
            ]),
            ..Default::default()
        }
    }

    fn coordinator_test_command(subject: &str, parent: &str) -> ExternalAgentCommand {
        ExternalAgentCommand::codex("unused", ".", "prompt", "log", "output", Duration::ZERO)
            .with_agent_lifecycle(".", "fixture", "budget-test", subject)
            .with_agent_parent(parent)
    }

    fn start_coordinator_test_dispatch<'a>(
        plan: &SupervisorPlan,
        budget: &SupervisorBudgetConfig,
        ledger: &'a RunBudgetLedger,
        role: AgentRole,
        subject: &str,
        parent: &str,
    ) -> Result<(
        DispatchBudgetReservation<'a>,
        crate::supervise_budget::LiveTokenGrant,
    )> {
        let admission = reserve_dispatch_budget(
            plan,
            budget,
            ledger,
            (role, SupervisorRuntime::Codex),
            &coordinator_test_command(subject, parent),
        )?;
        let DispatchBudgetAdmission::Admitted(mut reservation) = admission else {
            bail!("dispatch {subject} was refused");
        };
        let grant = ledger
            .live_token_grant(reservation.reservation.id)?
            .unwrap();
        assert!(!grant.stopped());
        reservation.mark_invoked()?;
        Ok((reservation, grant))
    }

    fn settle_coordinator_test_dispatch(
        (mut dispatch, grant): (
            DispatchBudgetReservation<'_>,
            crate::supervise_budget::LiveTokenGrant,
        ),
        tokens: usize,
    ) -> Result<()> {
        let settlement = dispatch.ledger.reconcile(
            dispatch.reservation.id,
            UsageMeasurement::Reliable {
                tokens,
                cost_usd: None,
            },
        )?;
        dispatch.state = DispatchBudgetReservationState::Settled;
        assert_eq!(settlement.charged.tokens, tokens);
        assert!(grant.stopped());
        Ok(())
    }

    #[test]
    fn width_one_coordinator_uses_remaining_budget_until_actual_exhaustion() -> Result<()> {
        let hard_tokens = 3_500_000;
        let plan = depth_three_plan()?;
        let budget = coordinator_test_budget(hard_tokens);
        let planning = &plan.assignments[0];
        let coordinator = &plan.assignments[1];
        let worker = &coordinator.worker_assignments[0];
        for reaches_hard_ceiling in [false, true] {
            let ledger = RunBudgetLedger::new(budget.limits)?;
            configure_coordinator_dispatch_budget(
                &ledger,
                &budget,
                plan.assignments.iter(),
                plan.review_lenses.len(),
                1,
            )?;
            let start = |role, subject: &str, parent: &str| {
                start_coordinator_test_dispatch(&plan, &budget, &ledger, role, subject, parent)
            };
            settle_coordinator_test_dispatch(start(planning.role, &planning.id, "root")?, 100_000)?;
            settle_coordinator_test_dispatch(
                start(coordinator.role, &coordinator.id, &planning.id)?,
                100_000,
            )?;
            let first_worker = start(worker.role, &worker.id, &coordinator.id)?;
            assert_eq!(first_worker.1.tokens(), 3_300_000);
            settle_coordinator_test_dispatch(first_worker, 300_000)?;
            let report = ledger.report()?;
            assert_eq!(report.consumed.tokens, 500_000);
            assert_eq!(report.reserved.tokens, 0);
            assert!(report.new_dispatch_allowed);

            let continuation = start(coordinator.role, &coordinator.id, &planning.id)?;
            assert_eq!(continuation.1.tokens(), 3_000_000);
            let expected_refusal = if reaches_hard_ceiling {
                continuation.1.exhaust();
                assert!(continuation.1.stopped());
                assert!(ledger.dispatch_stopped());
                settle_coordinator_test_dispatch(continuation, 3_000_000)?;
                BudgetAdmissionRefusal::NewDispatchStopped
            } else {
                settle_coordinator_test_dispatch(continuation, 2_990_000)?;
                assert!(ledger.report()?.new_dispatch_allowed);
                BudgetAdmissionRefusal::HardTokenCeiling {
                    limit: hard_tokens,
                    committed: 3_490_000,
                    requested: 16_384,
                }
            };
            let admission = reserve_dispatch_budget(
                &plan,
                &budget,
                &ledger,
                (worker.role, SupervisorRuntime::Codex),
                &coordinator_test_command(&coordinator.worker_assignments[1].id, &coordinator.id),
            )?;
            assert!(
                matches!(admission, DispatchBudgetAdmission::Refused(refusal) if refusal == expected_refusal)
            );
            let report = ledger.report()?;
            assert!(ledger.dispatch_stopped());
            assert!(!report.new_dispatch_allowed);
            assert!(report
                .reasons
                .contains(&BudgetReason::HardTokenCeilingReached));
            assert_eq!(report.reserved.tokens, 0);
        }
        Ok(())
    }

    #[test]
    fn concurrent_coordinator_grants_cover_pending_sibling_workers_and_auditors() -> Result<()> {
        let mut plan = depth_three_plan()?;
        // This third ready coordinator cannot start at width two.
        let mut later = plan.assignments[2].clone();
        later.id = "later-coordinator".to_string();
        later.assigned_paths.clear();
        for (index, worker) in later.worker_assignments.iter_mut().enumerate() {
            let path = PathBuf::from(format!("later-{index}.rs"));
            worker.id = format!("later-worker-{index}");
            worker.assigned_paths = vec![path.clone()];
            later.assigned_paths.push(path.clone());
            plan.assignments[0].assigned_paths.push(path);
        }
        plan.max_child_assignments += 3;
        plan.assignments.push(later);
        let schedule = depth_three_schedule(&plan);
        let planning = &plan.assignments[0];
        let mut planning_report = accepted_review_report(&planning.id);
        planning_report.role = planning.role;
        let outcomes = [
            Some(AssignmentExecutionOutcome {
                report: Some(planning_report),
                ..Default::default()
            }),
            None,
            None,
            None,
        ];
        for hard_tokens in [3_500_000, 20_000_000] {
            for first in [1, 2] {
                let second = 3 - first;
                let budget = coordinator_test_budget(hard_tokens);
                let ledger = RunBudgetLedger::new(budget.limits)?;
                configure_coordinator_dispatch_budget(
                    &ledger,
                    &budget,
                    plan.assignments.iter(),
                    plan.review_lenses.len(),
                    2,
                )?;
                let start = |role, subject: &str, parent: &str| {
                    start_coordinator_test_dispatch(&plan, &budget, &ledger, role, subject, parent)
                };
                settle_coordinator_test_dispatch(
                    start(planning.role, &planning.id, "root")?,
                    100_000,
                )?;
                protect_concurrent_coordinator_dispatches(
                    &ledger,
                    &plan,
                    &schedule,
                    &outcomes,
                    BTreeSet::from([second, 3]),
                    vec![first],
                    2,
                )?;
                let first = &plan.assignments[first];
                let second = &plan.assignments[second];
                settle_coordinator_test_dispatch(
                    start(first.role, &first.id, &planning.id)?,
                    100_000,
                )?;
                let register_worker_batch = |coordinator: &OrchestratorAssignment| {
                    ledger.set_concurrent_worker_batch(
                        &coordinator.id,
                        coordinator.worker_assignments.iter().map(|worker| {
                            (
                                worker.id.as_str(),
                                budget.reservation_tokens(AgentRole::Worker).unwrap(),
                            )
                        }),
                    )
                };
                register_worker_batch(first)?;
                let worker = &first.worker_assignments[0];
                let first_worker = start(worker.role, &worker.id, &first.id)?;
                let subtree_estimate = 200_000 + (2 + plan.review_lenses.len()) * 16_384;
                assert_eq!(
                    first_worker.1.tokens() as usize,
                    16_384 + (hard_tokens - 100_000 - 2 * subtree_estimate) / 3,
                );
                assert!(first_worker.1.tokens() > 300_000);

                // The first Worker still holds its full immutable grant when the sibling starts.
                let second_source = start(second.role, &second.id, &planning.id)?;
                assert!(second_source.1.tokens() > 100_000);
                let held = ledger.report()?;
                assert_eq!(held.active_reservations, 2);
                assert!(held.consumed.tokens + held.reserved.tokens <= hard_tokens);
                settle_coordinator_test_dispatch(second_source, 60_000)?;

                register_worker_batch(second)?;
                let mut workers = vec![first_worker];
                for (coordinator, started) in [(second, 0), (first, 1)] {
                    for worker in &coordinator.worker_assignments[started..] {
                        let dispatch = start(worker.role, &worker.id, &coordinator.id)?;
                        assert!(dispatch.1.tokens() > 300_000);
                        workers.push(dispatch);
                    }
                }
                let held = ledger.report()?;
                assert_eq!(held.active_reservations, 4);
                assert!(held.consumed.tokens + held.reserved.tokens <= hard_tokens);
                for worker in workers {
                    settle_coordinator_test_dispatch(worker, 300_000)?;
                }

                for coordinator in [first, second] {
                    ledger.set_concurrent_worker_batch(&coordinator.id, std::iter::empty())?;
                    settle_coordinator_test_dispatch(
                        start(coordinator.role, &coordinator.id, &planning.id)?,
                        100_000,
                    )?;
                }
                for index in 0..plan.review_lenses.len() {
                    let mut audits = Vec::new();
                    for coordinator in [first, second] {
                        let auditor = review_lens_auditor_id(coordinator, index);
                        let dispatch = start(AgentRole::Auditor, &auditor, &coordinator.id)?;
                        assert!(dispatch.1.tokens() > 50_000);
                        audits.push(dispatch);
                    }
                    for dispatch in audits {
                        settle_coordinator_test_dispatch(dispatch, 50_000)?;
                    }
                }
                for coordinator in [first, second] {
                    ledger.retire_planned_dispatch_owner(&coordinator.id)?;
                }
                let report = ledger.report()?;
                assert_eq!(
                    report.consumed.tokens,
                    1_660_000 + 100_000 * plan.review_lenses.len()
                );
                assert_eq!(report.active_reservations, 0);
                assert_eq!(report.reserved.tokens, 0);
                assert!(report.new_dispatch_allowed);

                protect_concurrent_coordinator_dispatches(
                    &ledger,
                    &plan,
                    &schedule,
                    &outcomes,
                    BTreeSet::new(),
                    vec![3],
                    2,
                )?;
                let later = &plan.assignments[3];
                let dispatch = start(later.role, &later.id, &planning.id)?;
                assert_eq!(
                    dispatch.1.tokens() as usize,
                    hard_tokens - report.consumed.tokens
                );
                settle_coordinator_test_dispatch(dispatch, 100_000)?;
            }
        }
        Ok(())
    }

    #[test]
    fn direct_worker_preserves_ready_coordinator_headroom_at_width_two() -> Result<()> {
        let mut plan = depth_three_plan()?;
        let mut direct_worker = terminal_worker_assignment("direct-worker");
        direct_worker.assigned_paths = vec![plan.assignments[1].assigned_paths[0].clone()];
        plan.assignments[1] = direct_worker;
        let coordinator = &mut plan.assignments[2];
        coordinator.worker_assignments.truncate(1);
        coordinator.assigned_paths = coordinator.worker_assignments[0].assigned_paths.clone();
        let [planning, worker, coordinator] = plan.assignments.as_slice() else {
            unreachable!("expected a planning coordinator, direct Worker and managed coordinator");
        };
        let mut report = accepted_review_report(&planning.id);
        report.role = planning.role;
        let outcomes = [
            Some(AssignmentExecutionOutcome {
                report: Some(report),
                ..Default::default()
            }),
            None,
            None,
        ];
        let budget = coordinator_test_budget(500_000);
        let ledger = RunBudgetLedger::new(budget.limits)?;
        configure_coordinator_dispatch_budget(&ledger, &budget, plan.assignments.iter(), 0, 2)?;
        protect_concurrent_coordinator_dispatches(
            &ledger,
            &plan,
            &depth_three_schedule(&plan),
            &outcomes,
            BTreeSet::from([1, 2]),
            Vec::new(),
            2,
        )?;

        let start = |assignment: &OrchestratorAssignment| {
            start_coordinator_test_dispatch(
                &plan,
                &budget,
                &ledger,
                assignment.role,
                &assignment.id,
                &planning.id,
            )
        };
        let worker = start(worker)?;
        let report = ledger.report()?;
        let coordinator_estimate = 2 * 100_000 + 16_384;
        assert!(report.remaining.hard_tokens.unwrap() >= coordinator_estimate);
        let coordinator = start(coordinator)?;
        assert!(!worker.1.stopped());
        assert!(!coordinator.1.stopped());
        assert_eq!(ledger.report()?.active_reservations, 2);
        settle_coordinator_test_dispatch(worker, 16_384)?;
        settle_coordinator_test_dispatch(coordinator, 100_000)?;
        Ok(())
    }

    #[test]
    fn direct_worker_preserves_ready_researcher_headroom_at_width_two() -> Result<()> {
        let mut plan = test_plan();
        let worker = terminal_worker_assignment("direct-worker");
        let mut researcher = terminal_worker_assignment("direct-researcher");
        researcher.role = AgentRole::Researcher;
        researcher.assigned_paths.clear();
        plan.assignments = vec![worker, researcher];
        let schedule = plan
            .assignments
            .iter()
            .enumerate()
            .map(|(index, assignment)| AssignmentScheduleEntry {
                assignment_id: assignment.id.clone(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
                flattened_index: index,
            })
            .collect::<Vec<_>>();
        let budget = SupervisorBudgetConfig {
            limits: RunBudgetLimits {
                hard_tokens: Some(300),
                ..Default::default()
            },
            role_token_reservations: BTreeMap::from([
                (AgentRole::Worker, 20),
                (AgentRole::Researcher, 220),
            ]),
            ..Default::default()
        };
        let ledger = RunBudgetLedger::new(budget.limits)?;
        configure_coordinator_dispatch_budget(&ledger, &budget, plan.assignments.iter(), 0, 2)?;
        protect_concurrent_coordinator_dispatches(
            &ledger,
            &plan,
            &schedule,
            &[None, None],
            BTreeSet::from([0, 1]),
            Vec::new(),
            2,
        )?;
        let start = |assignment: &OrchestratorAssignment| {
            start_coordinator_test_dispatch(
                &plan,
                &budget,
                &ledger,
                assignment.role,
                &assignment.id,
                "root",
            )
        };

        let worker = start(&plan.assignments[0])?;
        assert!(ledger.report()?.remaining.hard_tokens.unwrap() >= 220);
        let researcher = start(&plan.assignments[1])?;
        assert!(researcher.1.tokens() >= 220);
        assert_eq!(ledger.report()?.active_reservations, 2);
        settle_coordinator_test_dispatch(worker, 20)?;
        settle_coordinator_test_dispatch(researcher, 220)?;
        Ok(())
    }

    #[test]
    fn researcher_split_grant_exhaustion_preserves_funded_direct_worker() -> Result<()> {
        let mut plan = test_plan();
        let mut researcher = terminal_worker_assignment("direct-researcher");
        researcher.role = AgentRole::Researcher;
        researcher.assigned_paths.clear();
        let worker = terminal_worker_assignment("direct-worker");
        plan.assignments = vec![researcher, worker];
        let budget = SupervisorBudgetConfig {
            limits: RunBudgetLimits {
                hard_tokens: Some(300),
                ..Default::default()
            },
            role_token_reservations: BTreeMap::from([
                (AgentRole::Researcher, 20),
                (AgentRole::Worker, 100),
            ]),
            ..Default::default()
        };
        let ledger = RunBudgetLedger::new(budget.limits)?;
        configure_coordinator_dispatch_budget(&ledger, &budget, plan.assignments.iter(), 0, 2)?;
        ledger.protect_concurrent_dispatch_owners(
            plan.assignments
                .iter()
                .map(|assignment| assignment.id.clone()),
        )?;
        let start = |assignment: &OrchestratorAssignment| {
            start_coordinator_test_dispatch(
                &plan,
                &budget,
                &ledger,
                assignment.role,
                &assignment.id,
                "root",
            )
        };
        let researcher = start(&plan.assignments[0])?;
        assert_eq!(researcher.1.tokens(), 160);
        let worker = start(&plan.assignments[1])?;
        assert_eq!(worker.0.reservation.tokens, 100);
        assert_eq!(worker.1.tokens(), 140);

        researcher.1.exhaust_with_observed(160);
        assert!(researcher.1.stopped());
        assert!(!ledger.dispatch_stopped());
        assert!(!worker.1.stopped());
        settle_coordinator_test_dispatch(researcher, 160)?;
        assert!(!worker.1.stopped());
        settle_coordinator_test_dispatch(worker, 100)?;
        ledger.protect_concurrent_dispatch_owners(std::iter::empty())?;
        assert!(!ledger.has_planned_dispatches()?);
        let report = ledger.report()?;
        assert_eq!(report.consumed.tokens, 260);
        assert_eq!(report.active_reservations, 0);
        assert!(report.new_dispatch_allowed);
        Ok(())
    }

    #[test]
    fn exhausting_partitioned_worker_grant_preserves_sibling_dispatch() -> Result<()> {
        let plan = depth_three_plan()?;
        let [planning, first, second] = plan.assignments.as_slice() else {
            unreachable!("expected a planning coordinator and two execution coordinators");
        };
        let budget = coordinator_test_budget(3_500_000);
        let ledger = RunBudgetLedger::new(budget.limits)?;
        configure_coordinator_dispatch_budget(
            &ledger,
            &budget,
            plan.assignments.iter(),
            plan.review_lenses.len(),
            2,
        )?;
        let start = |role, subject: &str, parent: &str| {
            start_coordinator_test_dispatch(&plan, &budget, &ledger, role, subject, parent)
        };
        settle_coordinator_test_dispatch(start(planning.role, &planning.id, "root")?, 100_000)?;
        let outcomes = [
            Some(AssignmentExecutionOutcome {
                report: Some(accepted_review_report(&planning.id)),
                ..Default::default()
            }),
            None,
            None,
        ];
        protect_concurrent_coordinator_dispatches(
            &ledger,
            &plan,
            &depth_three_schedule(&plan),
            &outcomes,
            BTreeSet::from([2]),
            vec![1],
            2,
        )?;
        settle_coordinator_test_dispatch(start(first.role, &first.id, &planning.id)?, 100_000)?;
        ledger.set_concurrent_worker_batch(
            &first.id,
            first.worker_assignments.iter().map(|worker| {
                (
                    worker.id.as_str(),
                    budget.reservation_tokens(AgentRole::Worker).unwrap(),
                )
            }),
        )?;
        let worker = &first.worker_assignments[0];
        let dispatch = start(worker.role, &worker.id, &first.id)?;
        let worker_grant = &dispatch.1;
        assert_eq!(worker_grant.tokens(), 961_770);
        worker_grant.exhaust();
        assert!(worker_grant.stopped());
        assert!(!ledger.dispatch_stopped());

        let report = ledger.report()?;
        assert_eq!(report.remaining.hard_tokens, Some(2_338_230));
        assert!(report
            .reasons
            .contains(&BudgetReason::LiveTokenGrantExhausted));
        let sibling = start(second.role, &second.id, &planning.id)?;
        assert!(sibling.1.tokens() > 0);
        assert!(!sibling.1.stopped());
        assert!(!ledger
            .report()?
            .reasons
            .contains(&BudgetReason::HardTokenCeilingReached));
        settle_coordinator_test_dispatch(dispatch, 961_770)?;
        settle_coordinator_test_dispatch(sibling, 100_000)?;
        Ok(())
    }

    #[test]
    fn depth_three_publication_requires_reviewed_planning_and_every_authored_worker() -> Result<()>
    {
        let mut document = serde_json::to_value(depth_three_plan()?)?;
        let roots = document["assignments"]
            .as_array_mut()
            .context("assignment array")?;
        let children = roots.split_off(1);
        roots[0]["child_assignments"] = Value::Array(children);
        let loaded = super::super::plan_api::parse_supervisor_plan_with_consultant(
            &serde_json::to_string(&document)?,
        )?;
        let schedule =
            validated_scheduler_assignment_schedule(&loaded.plan, &loaded.plan_metadata)?;
        let (plan, reports, inspections) = publication_proof_for_plan(loaded.plan)?;
        assert_eq!(schedule, depth_three_schedule(&plan));
        let planning = &plan.assignments[0];
        let mut unreviewed = reports[0].clone();
        unreviewed.audit_reports.clear();
        unreviewed.review_lens_aggregate = None;
        assert!(unreviewed.files_changed.is_empty() && unreviewed.worker_reports.is_empty());
        let candidate = inspections.get(&planning.id);
        assert!(should_dispatch_parent_review(
            planning,
            &unreviewed,
            candidate,
            true,
            false
        ));
        assert!(!should_dispatch_parent_review(
            planning,
            &unreviewed,
            None,
            true,
            false
        ));
        assert!(!should_dispatch_parent_review(
            planning,
            &unreviewed,
            candidate,
            false,
            false
        ));
        assert!(!should_dispatch_parent_review(
            planning,
            &unreviewed,
            candidate,
            true,
            true
        ));

        let pending = BTreeSet::from([1, 2]);
        let mut outcomes = [None, None, None];
        let next_serial_assignment = |outcomes: &[_]| {
            select_ready_nonoverlapping_assignment(
                &pending,
                &schedule,
                outcomes,
                &plan,
                std::iter::empty(),
            )
        };
        assert_eq!(next_serial_assignment(&outcomes)?, None);
        validate_auditor_reports(planning, Path::new("planning.json"), &mut unreviewed);
        assert!(report_failed(&unreviewed));
        outcomes[0] = Some(AssignmentExecutionOutcome {
            report: Some(unreviewed),
            ..Default::default()
        });
        assert_eq!(next_serial_assignment(&outcomes)?, None);
        outcomes[0].as_mut().unwrap().report = Some(reports[0].clone());
        assert_eq!(next_serial_assignment(&outcomes)?, Some(1));

        let run_id = RunId::new("depth-three-publication")?;
        let final_report = |reports: Vec<OrchestratorReviewReport>, success, admitted_width| {
            let mut construction =
                super::decomposition_tests::test_report_construction(&plan, run_id.clone());
            construction.runtime = SupervisorRuntime::Codex;
            construction.execution_runtime = SupervisorExecutionRuntime::Verified;
            construction.max_concurrent_children = admitted_width;
            construction.success = success;
            construction.external_containment_failed = !success;
            construction.achieved_concurrency = AchievedConcurrency {
                peak: 1,
                started_assignment_count: 3,
                completed_assignment_count: 3,
                mean: Some(1.0),
            };
            construction.has_multiple_independent_assignment_scopes = true;
            let indexed_outcomes = reports
                .into_iter()
                .map(|report| {
                    Some(AssignmentExecutionOutcome {
                        candidate_inspection: inspections.get(&report.id).cloned(),
                        report: Some(report),
                        ..Default::default()
                    })
                })
                .collect();
            assert!(collect_indexed_assignment_outcomes(
                indexed_outcomes,
                false,
                &mut construction.collected
            )
            .is_empty());
            build_supervisor_final_report(construction)
        };
        for admitted_width in [1, 2] {
            let completed = final_report(reports.clone(), true, admitted_width);
            assert!(completed.accepted && completed.publishable);
            let warning = completed
                .findings
                .iter()
                .find(|finding| finding.message.contains("fan-out collapsed"));
            if admitted_width == 1 {
                assert!(warning.is_none());
            } else {
                let warning = warning.context("fan-out warning for admitted width above one")?;
                assert_eq!(warning.severity, FindingSeverity::Warning);
                assert!(warning.message.contains("admitted bound: 2"));
            }
        }
        assert_eq!(
            reports[0]
                .review_lens_aggregate
                .as_ref()
                .unwrap()
                .required_coverage
                .worker_ids,
            ["coordinated-planning"]
        );
        assert_eq!(
            reports
                .iter()
                .map(|report| report.worker_reports.len())
                .sum::<usize>(),
            4
        );
        for defect in [
            "unreviewed-planning",
            "missing-coordinator",
            "missing-coordinator-auditor",
            "missing-worker",
            "duplicate-worker",
            "wrong-worker-scope",
            "rejected-worker",
            "missing-lens",
            "unsafe-execution",
        ] {
            let mut invalid = reports.clone();
            match defect {
                "unreviewed-planning" => invalid[0].review_lens_aggregate = None,
                "missing-coordinator" => {
                    invalid.pop();
                }
                "missing-coordinator-auditor" => {
                    invalid[2].audit_reports.pop();
                }
                "missing-worker" => {
                    invalid[1].worker_reports.pop();
                }
                "duplicate-worker" => {
                    invalid[1].worker_reports[1] = invalid[1].worker_reports[0].clone()
                }
                "wrong-worker-scope" => invalid[1].worker_reports[0].assigned_paths.clear(),
                "rejected-worker" => invalid[1].worker_reports[0].rejected = true,
                "missing-lens" => {
                    invalid[1]
                        .review_lens_aggregate
                        .as_mut()
                        .unwrap()
                        .lens_verdicts
                        .pop();
                }
                "unsafe-execution" => {}
                _ => unreachable!(),
            }
            let rejected = final_report(invalid, defect != "unsafe-execution", 1);
            assert!(!rejected.accepted && !rejected.publishable, "{defect}");
        }
        Ok(())
    }

    #[test]
    fn depth_two_execution_coordinator_requires_its_exact_worker_candidate() -> Result<()> {
        let mut plan = depth_three_plan()?;
        plan.assignments = vec![plan.assignments.remove(1)];
        plan.max_depth = MIN_SUPERVISOR_DEPTH;
        let (plan, mut reports, inspections) = publication_proof_for_plan(plan)?;
        let publishable = |reports: &[OrchestratorReviewReport]| {
            terminal_publishable(
                true,
                SupervisorRuntime::Codex,
                SupervisorExecutionRuntime::Verified,
                &plan,
                reports,
                &inspections,
            )
        };
        assert!(publishable(&reports));
        reports[0].worker_reports[0].files_changed.clear();
        assert!(!publishable(&reports));
        Ok(())
    }

    #[test]
    fn goal_generated_depth_three_tree_is_publishable_with_complete_parent_proof() -> Result<()> {
        use super::super::plan_api::supervisor_plan_and_consultant_from_goal_spec_proposal;
        use crate::selection::routing_policy::{load_routing_policy, ROUTING_POLICY_FILE};

        let repo = tempfile::tempdir()?;
        git2::Repository::init(repo.path())?;
        let mut policy = load_routing_policy(repo.path())?.policy;
        policy.tree.max_workers_per_coordinator = Some(2);
        fs::write(
            repo.path().join(ROUTING_POLICY_FILE),
            serde_json::to_vec(&policy)?,
        )?;
        let mut fragments = Vec::new();
        let mut assignments = Vec::new();
        for index in 1..=4 {
            let id = format!("workstream-{index}");
            let path = format!("src/unit-{index}.rs");
            let task = format!("Update the test fixture in {path}.");
            fragments.push(json!({"id": id, "text": task}));
            assignments.push(json!({
                "id": id,
                "task": task,
                "fragment_ids": [id],
                "assigned_paths": [path],
                "semantic_symbols": [],
                "semantic_modules": [],
            }));
        }
        let loaded = supervisor_plan_and_consultant_from_goal_spec_proposal(
            "Update the four independent test fixtures",
            "Validate each workstream within its assigned file",
            None,
            serde_json::from_value(json!({
                "fragments": fragments,
                "assignments": assignments,
                "diagnostics": {"degraded": false, "notes": []},
                "disjointness": {"disjoint": true, "conflicts": []},
            }))?,
            Some(repo.path()),
        )?;
        assert_eq!(loaded.plan.max_gate_corrections, 2);
        assert_eq!(loaded.plan.max_child_retries, 0);
        let schedule =
            validated_scheduler_assignment_schedule(&loaded.plan, &loaded.plan_metadata)?;
        assert_eq!(schedule.iter().map(|entry| entry.depth).max(), Some(3));
        assert!(has_multiple_independent_assignment_scopes(
            &schedule,
            &loaded.plan_metadata,
        ));
        let (plan, reports, inspections) = publication_proof_for_plan(loaded.plan)?;
        let [planning, first, second] = plan.assignments.as_slice() else {
            bail!("expected one planning and two execution coordinators");
        };
        assert_eq!(planning.phase, AssignmentPhase::Planning);
        for coordinator in [first, second] {
            assert!(is_managed_execution_coordinator(coordinator));
            assert_eq!(coordinator.worker_assignments.len(), 2);
        }
        assert!(terminal_publishable(
            true,
            SupervisorRuntime::Codex,
            SupervisorExecutionRuntime::Verified,
            &plan,
            &reports,
            &inspections,
        ));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn goal_generated_scheduler_retries_rejected_diff_and_materializes_correction() -> Result<()> {
        use super::super::plan_api::supervisor_plan_and_consultant_from_goal_spec_proposal;
        use super::super::selection_bridge::bind_test_selector_triple_catalog;
        use super::super::tests::{
            injected_repository, injected_verified_run, write_injected_json,
        };
        use crate::external_agent::CapturedOutput;
        use crate::orchestration_event::{OrchestrationEvent, ORCHESTRATION_EVENT_PATH};
        use crate::process_runner::CapturedBytes;
        use crate::review::ReviewLensScopedInformation;

        const TASK: &str =
            "Append one final line that reads exactly `corrected candidate` to README.md. \
                            Do not change any other file.";
        const PATH: &str = "README.md";
        const DEFECT: &str = "README.md contains the wrong appended line";
        let (owner, repo) = injected_repository();
        let proposal = serde_json::from_value(json!({
            "fragments": [{"id": "fragment", "text": TASK}],
            "assignments": [{
                "id": "update-readme", "task": TASK, "fragment_ids": ["fragment"],
                "assigned_paths": [PATH], "semantic_symbols": [], "semantic_modules": [],
            }],
            "diagnostics": {"notes": [crate::planning::AUTHORITATIVE_LITERAL_FILE_EDIT_DIAGNOSTIC]},
            "disjointness": {"disjoint": true},
        }))?;
        let loaded = supervisor_plan_and_consultant_from_goal_spec_proposal(
            "",
            TASK,
            None,
            proposal,
            Some(&repo),
        )?;
        assert_eq!(loaded.plan.max_gate_corrections, 2);
        assert_eq!(loaded.plan.max_child_retries, 0);
        let [worker] = loaded.plan.assignments.as_slice() else {
            bail!("expected a single goal-generated terminal Worker");
        };
        assert_eq!(worker.role, AgentRole::Worker);
        assert!(assignment_requires_file_change(worker));
        let worker = worker.clone();
        let lenses = loaded.plan.review_lenses.clone();

        let (_selector, catalog) = bind_test_selector_triple_catalog()?;
        let _cam = install_positive_injected_cam_fixture(&owner, &catalog)?;
        let mut options = predispatch_options(&repo, owner.path(), "generated-diff-correction");
        options.machine_global_retention =
            Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: owner.path().join("unused-machine-global.json"),
                root_id: "runtime".into(),
                owner: "supervisor-test".into(),
                correction_correlation_id: "generated-diff-correction".into(),
            });
        let run_id = options.run_id.clone();
        let worker_calls = AtomicUsize::new(0);
        let review_calls = AtomicUsize::new(0);
        // The injected transport returns fixture reports. The scheduler computes
        // and binds each verdict from the read-only review dispatch separately.
        let runner = |command: &ExternalAgentCommand,
                      _: &ProcessCancellation,
                      _: Option<ExternalPreActionReviewRuntime<'_>>| {
            let identity = command
                .agent_lifecycle
                .as_ref()
                .expect("bound fixture launch");
            let prompt = fs::read_to_string(&command.prompt).expect("read fixture prompt");
            let candidate = if identity.role == "auditor" {
                review_calls.fetch_add(1, Ordering::SeqCst);
                let (_, request_json) = prompt
                    .split_once("\nREVIEW_LENS_REQUEST_JSON:\n")
                    .expect("auditor must receive a parent-built review request");
                let request: ReviewLensRequest =
                    serde_json::from_str(request_json).expect("decode bounded review request");
                let lens_index = lenses
                    .iter()
                    .position(|lens| lens.id == request.lens_id)
                    .expect("review must use a generated lens");
                assert_eq!(
                    request.information.scope(),
                    lenses[lens_index].information_scope
                );
                let rejected = match request.information {
                    ReviewLensScopedInformation::DiffOnly { diff } => {
                        let wrong = diff.lines().any(|line| line == "+wrong candidate");
                        let corrected = diff.lines().any(|line| line == "+corrected candidate");
                        assert_ne!(
                            wrong, corrected,
                            "audit must inspect exactly one candidate edit"
                        );
                        wrong
                    }
                    ReviewLensScopedInformation::OutputReportOnly { output_report }
                    | ReviewLensScopedInformation::BoundedFullChildTranscript {
                        output_report,
                        ..
                    } => {
                        let report: OrchestratorReviewReport = serde_json::from_str(&output_report)
                            .expect("audit received the scheduler-collected Worker report");
                        assert_eq!(report.id, worker.id);
                        assert_eq!(report.files_changed, worker.assigned_paths);
                        false
                    }
                    _ => panic!("expected a bounded scheduler review scope"),
                };
                write_injected_json(
                    &command.output_last_message,
                    &json!({
                        "id": review_lens_auditor_id(&worker, lens_index), "role": AgentRole::Auditor,
                        "reviewed_worker_ids": [&worker.id], "reviewed_paths": [PATH],
                        "no_further_delegation": true, "read_only": true,
                        "validation_results": [{"name": "inspect supplied review evidence", "status": "succeeded"}],
                        "findings": if rejected { vec![Finding {
                            severity: FindingSeverity::Error, message: DEFECT.into(), paths: vec![PATH.into()],
                        }] } else { Vec::new() },
                        "rejection_kind": rejected.then_some(AuditorRejectionKind::ImplementationDefect),
                        "accepted": !rejected, "rejected": rejected,
                        "status": if rejected { ReviewStatus::Rejected } else { ReviewStatus::Succeeded },
                        "remaining_risk": if rejected { DEFECT } else { "none" },
                        "next_safe_action": if rejected { "correct the appended line" } else { "review complete" },
                    }),
                );
                None
            } else {
                assert_eq!(identity.role, "worker");
                assert_eq!(identity.task_id, worker.id);
                let content = match worker_calls.fetch_add(1, Ordering::SeqCst) {
                    0 => "baseline\nwrong candidate\n",
                    1 => {
                        assert!(prompt.contains("Reason: auditor implementation repair"));
                        assert!(prompt.contains(DEFECT));
                        "baseline\ncorrected candidate\n"
                    }
                    _ => panic!("only one corrective Worker attempt is expected"),
                };
                write_injected_json(
                    &command.output_last_message,
                    &json!({
                        "id": &worker.id, "role": AgentRole::Worker, "assigned_paths": [PATH],
                        "files_changed": [PATH], "no_further_delegation": true,
                        "commands_run": [{
                            "command": ["injected-worker-edit", PATH], "cwd": &command.cwd,
                            "exit_code": 0, "status": ReviewStatus::Succeeded,
                            "timeout_seconds": 1, "duration_ms": 1, "timed_out": false,
                        }],
                        "validation_results": [{"name": "fixture candidate edit", "status": "succeeded"}],
                        "accepted": true, "rejected": false, "status": ReviewStatus::Succeeded,
                        "remaining_risk": "none", "next_safe_action": "review the candidate",
                    }),
                );
                Some(content)
            };
            let mut run = injected_verified_run(command);
            let journals = run.worker_journal_artifacts().to_vec();
            run.stdout = CapturedOutput::from_captured_bytes_for_test(
                &CapturedBytes::from_bytes_for_test(
                    b"{\"type\":\"turn.completed\",\"usage\":{\"input_tokens\":8,\"output_tokens\":3}}\n".to_vec(),
                ),
            );
            run.replace_worker_journal_artifacts(journals);
            run.stdout.target_launch_attempted = true;
            run.retain_live_budget_invocation_for_test(command);
            // Leave native edits uncommitted for the production materializer.
            if let Some(content) = candidate {
                fs::write(command.cwd.join(PATH), content)
                    .expect("write isolated fixture candidate");
            }
            run
        };
        let report = run_supervisor_plan_with_runner_and_creation(
            loaded,
            options,
            1,
            SupervisorExecutionRuntime::Verified,
            SupervisorWorktreeCreation::VerifiedTestOnly,
            Ok(catalog),
            &runner,
        )?;
        assert!(
            report.success && report.accepted && report.publishable,
            "{report:#?}"
        );
        assert_eq!(worker_calls.load(Ordering::SeqCst), 2);
        assert_eq!(review_calls.load(Ordering::SeqCst), 2 * lenses.len());
        let [correction] = report.gate_correction_outcomes.as_slice() else {
            bail!("expected one collected correction outcome");
        };
        assert_eq!(correction.correction_attempts, 1);
        assert_eq!(
            correction.terminal_class,
            GateCorrectionTerminalClass::SelfCorrected
        );
        let [completed] = report.orchestrator_reports.as_slice() else {
            bail!("expected one collected assignment report");
        };
        let accepted_aggregate = completed
            .review_lens_aggregate
            .as_ref()
            .context("collected assignment is missing its final review")?;
        assert_eq!(
            accepted_aggregate.authority(),
            ReviewLensAggregateAuthority::ParentComputed
        );
        assert!(completed
            .findings
            .iter()
            .any(|finding| { finding.message.contains("verified managed child commit") }));
        let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)?;
        let journal = reader.read(ORCHESTRATION_EVENT_PATH)?;
        let mut cycles = Vec::new();
        for line in std::str::from_utf8(&journal)?.lines() {
            let event: OrchestrationEvent = serde_json::from_str(line)?;
            if let Some(aggregate) = event.payload.get("review_lens_aggregate") {
                cycles.push(serde_json::from_value::<ReviewLensAggregate>(
                    aggregate.clone(),
                )?);
            }
        }
        let [rejected, accepted] = cycles.as_slice() else {
            bail!("expected a rejected review cycle and an accepted re-review cycle");
        };
        assert_eq!(rejected.decision, ReviewAggregationDecision::Reject);
        assert_eq!(accepted.decision, ReviewAggregationDecision::Accept);
        let diff_index = lenses
            .iter()
            .position(|lens| lens.id == "diff-only")
            .context("generated diff-only lens")?;
        let rejected_diff = &rejected.lens_verdicts[diff_index];
        let accepted_diff = &accepted.lens_verdicts[diff_index];
        assert_eq!(
            rejected_diff.effective_verdict,
            ReviewLensVerdictStatus::Reject
        );
        assert_eq!(
            accepted_diff.effective_verdict,
            ReviewLensVerdictStatus::Accept
        );
        assert_ne!(rejected_diff.request_binding, accepted_diff.request_binding);
        let patch = reader.read(format!("reports/{}.candidate.patch", worker.id))?;
        let patch = std::str::from_utf8(&patch)?;
        assert!(patch.lines().any(|line| line == "+corrected candidate"));
        assert!(!patch.lines().any(|line| line == "+wrong candidate"));
        assert_eq!(fs::read_to_string(repo.join(PATH))?, "baseline\n");
        Ok(())
    }

    #[test]
    fn publication_proof_fixture_uses_content_bound_review_requests() -> Result<()> {
        let (plan, reports, _) = publication_proof_fixture()?;
        for report in &reports {
            let aggregate = report
                .review_lens_aggregate
                .as_ref()
                .context("fixture review aggregate")?;
            let mut source_report = report.clone();
            source_report.review_lens_aggregate = None;
            source_report.audit_reports.clear();
            let child_transcript = format!(
                "Synthetic publication fixture transcript for {}.",
                report.id
            );
            let diff = format!("Synthetic candidate paths: {:?}", report.files_changed);
            let output_report = serde_json::to_string(&source_report)?;
            let changed_transcript = format!("{child_transcript}\nChanged fixture transcript.");
            let changed_diff = format!("{diff}\nChanged fixture diff.");
            let changed_output = format!("{output_report}\nChanged fixture output.");
            assert_eq!(aggregate.lens_verdicts.len(), plan.review_lenses.len());
            for (lens, verdict) in plan.review_lenses.iter().zip(&aggregate.lens_verdicts) {
                let request = crate::review::build_review_lens_request(
                    lens,
                    crate::review::ReviewLensRequestSources {
                        child_transcript: &child_transcript,
                        diff: &diff,
                        output_report: &output_report,
                    },
                )?;
                assert_eq!(
                    verdict.request_binding.as_deref(),
                    Some(request.request_binding.as_str())
                );
                assert_eq!(request.request_binding.len(), 64);
                assert!(request
                    .request_binding
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
                let changed = crate::review::build_review_lens_request(
                    lens,
                    crate::review::ReviewLensRequestSources {
                        child_transcript: &changed_transcript,
                        diff: &changed_diff,
                        output_report: &changed_output,
                    },
                )?;
                assert_ne!(request.request_binding, changed.request_binding);
            }
        }
        Ok(())
    }

    #[test]
    fn terminal_publication_is_provider_neutral_and_keeps_unknown_economics_separate() -> Result<()>
    {
        let (plan, reports, inspections) = publication_proof_fixture()?;
        assert!(plan.model_pricing.is_empty());
        for runtime in [
            SupervisorRuntime::Codex,
            SupervisorRuntime::Grok,
            SupervisorRuntime::Cursor,
            SupervisorRuntime::ClaudeCode,
            SupervisorRuntime::GeminiCli,
            SupervisorRuntime::DeepSeek,
        ] {
            assert!(terminal_publishable(
                true,
                runtime,
                SupervisorExecutionRuntime::Verified,
                &plan,
                &reports,
                &inspections,
            ));
            assert!(!terminal_publishable(
                false,
                runtime,
                SupervisorExecutionRuntime::Verified,
                &plan,
                &reports,
                &inspections,
            ));
            assert!(!terminal_publishable(
                true,
                runtime,
                SupervisorExecutionRuntime::NonpublishableSimulation,
                &plan,
                &reports,
                &inspections,
            ));
        }
        assert!(!terminal_publishable(
            true,
            SupervisorRuntime::Fake,
            SupervisorExecutionRuntime::Verified,
            &plan,
            &reports,
            &inspections,
        ));
        Ok(())
    }

    #[test]
    fn terminal_publication_applies_review_quorum_to_a_procedural_verdict() -> Result<()> {
        let procedural_lens = 1;
        for (policy, expected_decision) in [
            (
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 2 },
                ReviewAggregationDecision::Accept,
            ),
            (
                ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 3 },
                ReviewAggregationDecision::ProceduralFailure,
            ),
            (
                ReviewAggregationPolicy::AllMustAccept,
                ReviewAggregationDecision::ProceduralFailure,
            ),
        ] {
            let mut plan = test_plan();
            plan.assignments = vec![terminal_worker_assignment("worker-a")];
            plan.review_aggregation_policy = policy;
            // The auditor reported full coverage, but its process failed.
            let (plan, mut reports, inspections) =
                publication_proof_with_procedural_lens(plan, Some(procedural_lens))?;
            let aggregate = reports[0].review_lens_aggregate.as_ref().unwrap();
            assert_eq!(aggregate.decision, expected_decision);
            assert_eq!(aggregate.procedural_failures, 1);
            assert!(aggregate.lens_verdicts[procedural_lens]
                .validation_errors
                .is_empty());

            let publishable = |reports: &[OrchestratorReviewReport]| {
                terminal_publishable(
                    true,
                    SupervisorRuntime::Grok,
                    SupervisorExecutionRuntime::Verified,
                    &plan,
                    reports,
                    &inspections,
                )
            };
            let accepted = expected_decision == ReviewAggregationDecision::Accept;
            assert_eq!(publishable(&reports), accepted, "{policy:?}");
            if accepted {
                reports[0].audit_reports[procedural_lens]
                    .reviewed_paths
                    .clear();
                reports[0]
                    .review_lens_aggregate
                    .as_mut()
                    .unwrap()
                    .lens_verdicts[procedural_lens]
                    .coverage
                    .paths
                    .clear();
                assert!(!publishable(&reports));
            }
        }
        Ok(())
    }

    #[test]
    fn terminal_publication_requires_exact_accepted_assignment_candidates() -> Result<()> {
        for defect in [
            "missing-report",
            "duplicate-report",
            "foreign-report",
            "missing-inspection",
            "foreign-inspection",
            "foreign-candidate",
            "invalid-candidate",
            "missing-candidate-base",
            "changed-paths",
            "out-of-scope-candidate",
            "missing-direct-worker",
            "direct-worker-delegation",
            "role",
            "scope",
            "failed-report",
            "empty-plan",
        ] {
            let (mut plan, mut reports, mut inspections) = publication_proof_fixture()?;
            match defect {
                "missing-report" => {
                    reports.pop();
                }
                "duplicate-report" => reports[1] = reports[0].clone(),
                "foreign-report" => reports[0].id = "foreign".to_string(),
                "missing-inspection" => {
                    inspections.remove("worker-a");
                }
                "foreign-inspection" => {
                    let inspection = inspections.remove("worker-a").unwrap();
                    inspections.insert("foreign".to_string(), inspection);
                }
                "foreign-candidate" => {
                    inspections.get_mut("worker-a").unwrap().binding.agent_id =
                        "foreign".to_string();
                }
                "invalid-candidate" => {
                    inspections.get_mut("worker-a").unwrap().binding.diff_oid = String::new();
                }
                "missing-candidate-base" => {
                    inspections.get_mut("worker-a").unwrap().binding.merge_base = None;
                }
                "changed-paths" => inspections
                    .get_mut("worker-a")
                    .unwrap()
                    .changed_paths
                    .clear(),
                "out-of-scope-candidate" => {
                    let path = PathBuf::from("unclaimed.rs");
                    reports[0].files_changed = vec![path.clone()];
                    reports[0].worker_reports[0].files_changed = vec![path.clone()];
                    inspections.get_mut("worker-a").unwrap().changed_paths = vec![path];
                }
                "missing-direct-worker" => reports[0].worker_reports.clear(),
                "direct-worker-delegation" => {
                    reports[0].worker_reports[0].no_further_delegation = Some(false)
                }
                "role" => reports[0].role = AgentRole::ChildOrchestrator,
                "scope" => reports[0].assigned_paths.clear(),
                "failed-report" => reports[0].accepted = false,
                "empty-plan" => {
                    plan.assignments.clear();
                    reports.clear();
                    inspections.clear();
                }
                _ => unreachable!(),
            }
            assert!(
                !terminal_publishable(
                    true,
                    SupervisorRuntime::Grok,
                    SupervisorExecutionRuntime::Verified,
                    &plan,
                    &reports,
                    &inspections,
                ),
                "publication accepted {defect}"
            );
        }
        Ok(())
    }

    #[test]
    fn terminal_publication_requires_parent_review_authority_and_configured_lens_coverage(
    ) -> Result<()> {
        for defect in [
            "missing-aggregate",
            "deserialized-authority",
            "policy",
            "missing-lens",
            "foreign-lens",
            "duplicate-lens",
            "scope",
            "required-coverage",
            "worker-coverage",
            "path-coverage",
            "unreported-lens",
            "validation-error",
            "missing-request-binding",
            "foreign-evidence-binding",
            "wrong-accept-count",
            "rejected-review",
            "unconfigured-reviews",
            "duplicate-configured-lens",
        ] {
            let (mut plan, mut reports, inspections) = publication_proof_fixture()?;
            if defect == "missing-aggregate" {
                reports[0].review_lens_aggregate = None;
            } else if defect == "deserialized-authority" {
                let bytes = serde_json::to_vec(reports[0].review_lens_aggregate.as_ref().unwrap())?;
                reports[0].review_lens_aggregate = Some(serde_json::from_slice(&bytes)?);
            } else {
                let aggregate = reports[0].review_lens_aggregate.as_mut().unwrap();
                match defect {
                    "policy" => {
                        aggregate.policy =
                            ReviewAggregationPolicy::ValidatedQuorum { minimum_accepts: 1 };
                    }
                    "missing-lens" => {
                        aggregate.lens_verdicts.pop();
                    }
                    "foreign-lens" => aggregate.lens_verdicts[0].lens.id = "foreign".to_string(),
                    "duplicate-lens" => {
                        aggregate.lens_verdicts[1] = aggregate.lens_verdicts[0].clone();
                    }
                    "scope" => {
                        aggregate.lens_verdicts[0].lens.information_scope =
                            ReviewInformationScope::OutputReportOnly;
                    }
                    "required-coverage" => aggregate.required_coverage.worker_ids.clear(),
                    "worker-coverage" => aggregate.lens_verdicts[0].coverage.worker_ids.clear(),
                    "path-coverage" => aggregate.lens_verdicts[0].coverage.paths.clear(),
                    "unreported-lens" => aggregate.lens_verdicts[0].reported = false,
                    "validation-error" => {
                        aggregate.lens_verdicts[0]
                            .validation_errors
                            .push("invalid".to_string());
                    }
                    "missing-request-binding" => aggregate.lens_verdicts[0].request_binding = None,
                    "foreign-evidence-binding" => {
                        aggregate.lens_verdicts[0].evidence[0].request_binding =
                            format!("sha256:{}", "f".repeat(64));
                    }
                    "wrong-accept-count" => aggregate.validated_accepts += 1,
                    "rejected-review" => aggregate.decision = ReviewAggregationDecision::Reject,
                    "unconfigured-reviews" => plan.review_lenses.clear(),
                    "duplicate-configured-lens" => {
                        plan.review_lenses[1] = plan.review_lenses[0].clone();
                    }
                    _ => unreachable!(),
                }
            }
            assert!(
                !terminal_publishable(
                    true,
                    SupervisorRuntime::Grok,
                    SupervisorExecutionRuntime::Verified,
                    &plan,
                    &reports,
                    &inspections,
                ),
                "publication accepted {defect}"
            );
        }
        Ok(())
    }

    #[test]
    fn nonpublishable_real_success_reports_missing_proof_without_codex_only_guidance() {
        let (simulation_risk, _) = nonpublishable_success_guidance(SupervisorRuntime::Fake);
        assert!(simulation_risk.contains("fake supervisor simulation"));
        for runtime in [SupervisorRuntime::Codex, SupervisorRuntime::Grok] {
            let (risk, action) = nonpublishable_success_guidance(runtime);
            assert!(risk.contains("proof is missing"));
            assert!(!risk.contains("fake"));
            assert!(!action.contains("Codex"));
        }
    }

    fn complete_attempt_costs() -> AttemptAttributableCosts {
        AttemptAttributableCosts {
            execution_cost_microunits: Some(10),
            review_cost_microunits: Some(2),
            rework_cost_microunits: Some(0),
            rereview_cost_microunits: Some(0),
            environment_cost_microunits: Some(0),
        }
    }

    fn test_plan() -> SupervisorPlan {
        SupervisorPlan {
            version: SUPERVISOR_SCHEMA_VERSION,
            task: "selector scheduler policy fixture".to_string(),
            task_file: None,
            max_depth: MIN_SUPERVISOR_DEPTH,
            max_child_assignments: 1,
            max_child_retries: 0,
            max_gate_corrections: 0,
            child_timeout_seconds: DEFAULT_CHILD_TIMEOUT_SECONDS,
            semantic_coordination: SemanticCoordinationMode::Off,
            role_models: BTreeMap::new(),
            model_pricing: BTreeMap::new(),
            review_lenses: default_supervisor_review_lenses(),
            review_lens_correlation: Default::default(),
            review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
            assignments: Vec::new(),
        }
    }

    fn role_selection(model: &str, effort: &str) -> RoleModelSelection {
        RoleModelSelection {
            model: Some(model.to_string()),
            reasoning_effort: Some(effort.to_string()),
            unavailable_model_fallback: UnavailableModelFallback::FailClosed,
        }
    }

    fn default_resolved_objective_profile() -> Result<ResolvedObjectiveProfile> {
        Ok(ResolvedObjectiveProfile {
            profile: crate::objective_profile::default_objective_profile().binding()?,
            source: crate::objective_profile::ObjectiveProfileSource::BuiltIn,
        })
    }

    fn assessed_selection_fixture() -> Result<(
        SupervisorPlan,
        TaskRoutingAssessment,
        crate::selection::routing_policy::FrozenRoutingPolicy,
    )> {
        use crate::selection::routing_policy::{FrozenRoutingPolicy, LoadedRoutingPolicy};

        let policy: LoadedRoutingPolicy =
            serde_json::from_str(include_str!("../selection/data/routing-policy.json"))?;
        policy.validate()?;
        let frozen = FrozenRoutingPolicy {
            sha256: crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&policy)?),
            policy,
            source: "public-scheduler-selection-fixture".to_string(),
        };
        let mut plan = test_plan();
        plan.task = format!("Create {SELECTOR_TEST_TARGET} with one line: ready");
        plan.assignments = vec![serde_json::from_value(serde_json::json!({
            "id":"selector-parent", "phase":"execution", "role":"child_orchestrator",
            "task": &plan.task, "assigned_paths":["tests"], "worker_assignments":[
                {"id":"selector-worker", "role":"worker", "task": &plan.task,
                    "assigned_paths":[SELECTOR_TEST_TARGET]}
            ]
        }))?];
        let proposal: crate::planning::TaskDecompositionProposal =
            serde_json::from_value(serde_json::json!({
                "fragments":[{"id":"selector", "text": &plan.task}],
                "assignments":[{"id":"selector-worker", "task": &plan.task,
                    "fragment_ids":["selector"], "assigned_paths":[SELECTOR_TEST_TARGET],
                    "semantic_symbols":[], "semantic_modules":[]}],
                "diagnostics":{"degraded":false, "notes":[]},
                "disjointness":{"disjoint":true, "conflicts":[]}
            }))?;
        let assessment =
            super::super::task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
        Ok((plan, assessment, frozen))
    }

    fn automatic_selection_fixture() -> Result<(
        RuntimeModelCatalog,
        SupervisorAutomaticSelectionState,
        Vec<SupervisorSelectionEvent>,
        SupervisorPlan,
        crate::selection::routing_policy::FrozenRoutingPolicy,
    )> {
        let priors = crate::selection::built_in_prior_dataset()?;
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(
            priors
                .models
                .iter()
                .filter(|prior| prior.runtime == "codex")
                .filter(|prior| {
                    crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(&prior.model)
                })
                .map(|prior| prior.model.clone()),
        )?);
        let admission = SupervisorAdmissionPolicyInput {
            entrypoint_bound: 1,
            plan: SupervisorAdmissionConfig::default(),
            cli: SupervisorAdmissionConfig::default(),
            effective: SupervisorAdmissionConfig::default(),
            provider_inflight_bound: 1,
            provider_inflight_source: AdmissionInputSource::ConservativeDefault,
            quota_inflight_bound: None,
            quota_inflight_source: None,
            quota_config_path: None,
            host: SupervisorHostResourcePolicyInput {
                memory_available_mib: None,
                memory_available_source: AdmissionInputSource::ConservativeDefault,
                memory_per_child_mib: DEFAULT_HOST_MEMORY_PER_CHILD_MIB,
                memory_bound: None,
                fd_available: None,
                fd_available_source: AdmissionInputSource::ConservativeDefault,
                fds_per_child: DEFAULT_HOST_FDS_PER_CHILD,
                fd_bound: None,
                disk_available_mib: None,
                disk_available_source: AdmissionInputSource::ConservativeDefault,
                disk_per_child_mib: DEFAULT_HOST_DISK_PER_CHILD_MIB,
                disk_bound: None,
                fallback_children: DEFAULT_HOST_FALLBACK_CHILDREN,
                resolved_bound: 1,
            },
            resolved_bound: 1,
        };
        let (mut plan, assessment, frozen) = assessed_selection_fixture()?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let resolved_objective_profile = default_resolved_objective_profile()?;
        let resolution =
            super::super::selection_bridge::initialize_supervisor_selection_with_assessment(
                &mut plan,
                SupervisorRuntime::Codex,
                &catalog,
                &admission,
                &AdvertisedCatalogSet::empty(),
                Some(&resolved_objective_profile),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&assessment),
            )?;
        Ok((
            catalog,
            resolution
                .automatic_state
                .context("automatic selector same-run state")?,
            resolution.decisions,
            plan,
            frozen,
        ))
    }

    #[test]
    fn contract_first_pause_checkpoint_stays_well_below_the_size_limit() -> Result<()> {
        use super::super::escalation::{EscalationProposalKind, RunEscalationLedger};

        let loaded = plan_api::parse_supervisor_plan_with_consultant(
            &json!({
                "task": "Freeze the shared interface and implement both consumers",
                "max_child_assignments": 4,
                "assignments": [
                    {"id": "freeze", "phase": "execution", "role": "worker",
                     "role_category": "non_delegating_terminal_worker", "assigned_paths": ["api"]},
                    {"id": "left", "phase": "execution", "role": "worker",
                     "role_category": "non_delegating_terminal_worker", "assigned_paths": ["left"]},
                    {"id": "right", "phase": "execution", "role": "worker",
                     "role_category": "non_delegating_terminal_worker", "assigned_paths": ["right"]}
                ],
                "contract_first": {
                    "contract_wave": "freeze",
                    "frozen_contract_paths": ["api"],
                    "contract_checks": [["true"]],
                    "parallel_impl_wave": {"left": [["true"]], "right": [["true"]]}
                }
            })
            .to_string(),
        )?;
        let (catalog, _, mut decisions, _, policy) = automatic_selection_fixture()?;
        // Model a freeze and two implementation lanes, with the failing lane
        // stopped before review. Retain real selector input and score evidence.
        for (role, ids) in [
            (AgentRole::Worker, &["freeze", "left", "right"][..]),
            (AgentRole::Auditor, &["freeze", "left"][..]),
        ] {
            let template = decisions
                .iter()
                .find(|event| event.role == role)
                .context("missing selector fixture for role")?
                .clone();
            decisions.extend(ids.iter().map(|id| SupervisorSelectionEvent {
                assignment_id: Some((*id).into()),
                ..template.clone()
            }));
        }
        let run_id = RunId::new("contract-first-pause-size")?;
        let mut escalation = RunEscalationLedger::new();
        escalation.ingest_idempotent(EscalationProposal {
            proposal_id: "revise-api".into(),
            origin_assignment_id: "left".into(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::ArchitectureConflict,
            summary: "The shared API needs a recoverable error".into(),
            evidence: vec!["The right lane failed its contract check".into()],
            suggested_paths: vec!["api".into()],
            blocking: true,
        })?;
        escalation.request_human_decision("revise-api", "Approve the API revision?".into())?;
        let runtime = SupervisorRuntime::Codex;
        let directory = tempfile::tempdir()?;
        let admission = SupervisorAdmissionPolicyInput::resolve(
            directory.path(),
            2,
            SupervisorAdmissionConfig::default(),
            SupervisorAdmissionConfig::default(),
        )?;
        let mut construction =
            super::decomposition_tests::test_report_construction(&loaded.plan, run_id.clone());
        construction.runtime = runtime;
        construction.execution_runtime = SupervisorExecutionRuntime::Verified;
        construction.runtime_model_catalog = Some(&catalog);
        construction.max_concurrent_children = 2;
        construction.admission_policy_input = admission.clone();
        construction.success = false;
        construction.run_budget_report =
            Some(RunBudgetLedger::new(RunBudgetLimits::default())?.report()?);
        construction.collected.escalation_ledger = escalation;
        construction.collected.selection_decisions = decisions.clone();
        construction.collected.orchestrator_reports = ["freeze", "left", "right"]
            .into_iter()
            .map(accepted_review_report)
            .collect();
        let reports = &mut construction.collected.orchestrator_reports;
        reports[1].escalation_proposals = construction
            .collected
            .escalation_ledger
            .records()
            .into_iter()
            .map(|record| record.proposal)
            .collect();
        reports[2].status = ReviewStatus::Failed;
        reports[2].accepted = false;
        let mut report = build_supervisor_final_report(construction);
        report.run_lifecycle = SupervisorRunLifecycle::Resumable;
        assert_eq!(report.escalation_records.len(), 1);
        let mut state = PausedAwaitingHumanRunState {
            schema_version: PAUSED_AWAITING_HUMAN_STATE_VERSION,
            run_id: run_id.as_str().into(),
            requested_plan: loaded.plan.clone(),
            plan: loaded.plan,
            dynamic_o1_expansion: Default::default(),
            run_budget_config: Default::default(),
            run_budget_max_duration_seconds: None,
            effective_max_duration_seconds: None,
            operator_pricing: None,
            assignment_schedule: loaded.plan_metadata.assignment_schedule,
            runtime,
            execution_runtime: SupervisorExecutionRuntime::Verified,
            max_concurrent_children: 2,
            admission_policy_input: admission,
            resolved_routing_policy: Some(policy),
            plan_coverage_gaps: Vec::new(),
            paused_report: report.clone(),
            usage_samples: Vec::new(),
            candidate_inspections: BTreeMap::new(),
            command_records: Vec::new(),
            selection_decisions: Vec::new(),
            prior_findings: Vec::new(),
            prior_gate_denials: Vec::new(),
            prior_gate_correction_outcomes: Vec::new(),
            prior_pre_action_review_metrics: Vec::new(),
            budget_degradations: Vec::new(),
            assignment_effort_bindings: Vec::new(),
            created_worktree_incarnations: Vec::new(),
            preclaim_parked_assignment_ids: BTreeSet::new(),
        };
        let path = paused_awaiting_human_state_path(0);
        let legacy = serde_json::to_vec_pretty(&PausedAwaitingHumanRunState {
            selection_decisions: decisions.clone(),
            ..state.clone()
        })?;
        let bytes = state.encode_checkpoint(&path)?;
        eprintln!(
            "contract-first pause size: {} bytes (previous encoding: {} bytes)",
            bytes.len(),
            legacy.len(),
        );
        assert!(
            bytes.len() < MAX_SUPERVISOR_REPORT_BYTES / 2,
            "contract-first pause is {} bytes (previous encoding: {} bytes)",
            bytes.len(),
            legacy.len(),
        );
        let mut decoded: PausedAwaitingHumanRunState = serde_json::from_slice(&bytes)?;
        assert_eq!(decoded.selection_decisions, decisions);
        decoded.restore_report_selection_history();
        assert!(decoded.paused_report == report);
        let mut old: PausedAwaitingHumanRunState = serde_json::from_slice(&legacy)?;
        old.restore_report_selection_history();
        assert!(old.paused_report == report);
        Ok(())
    }

    pub(super) fn automatic_provenance() -> Result<crate::selection::SelectionProvenance> {
        automatic_selection_fixture()?
            .2
            .into_iter()
            .next()
            .map(|event| event.provenance)
            .context("initial selector provenance")
    }

    fn terminal_worker_assignment(id: &str) -> OrchestratorAssignment {
        OrchestratorAssignment {
            assignment_shape: None,
            id: id.to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::Worker,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from(SELECTOR_TEST_TARGET)],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }
    }

    fn selected_worker_event(
        mut provenance: crate::selection::SelectionProvenance,
        assignment_id: &str,
        runtime: &str,
        model: &str,
        effort: crate::selection::ReasoningEffort,
    ) -> SupervisorSelectionEvent {
        let choice = provenance
            .choice
            .as_mut()
            .expect("automatic selection provenance has a selected choice");
        choice.candidate.runtime = runtime.to_string();
        choice.candidate.model = model.to_string();
        choice.candidate.effort = effort;
        SupervisorSelectionEvent {
            assignment_id: Some(assignment_id.to_string()),
            parent_assignment_id: None,
            attempt: 1,
            role: AgentRole::Worker,
            primary_cause: SupervisorSelectionEventCause::Initial,
            provenance,
        }
    }

    #[test]
    fn worker_role_binding_uses_unanimous_cross_runtime_assignment_evidence() -> Result<()> {
        let (catalog, _, initial_events, mut plan, _) = automatic_selection_fixture()?;
        plan.assignments = vec![
            terminal_worker_assignment("worker-a"),
            terminal_worker_assignment("worker-b"),
        ];
        plan.role_models
            .insert(AgentRole::Worker, role_selection("grok-4.6", "xhigh"));

        let legacy = resolved_role_execution_bindings(
            &plan,
            SupervisorRuntime::Codex,
            Some(&catalog),
            &[],
            &[],
        );
        let legacy_worker = legacy
            .get(&AgentRole::Worker)
            .context("legacy Worker role binding")?;
        assert_eq!(
            legacy_worker.observation,
            RoleBindingObservation::ResolutionFailed
        );
        assert!(legacy_worker
            .unavailable_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("grok-4.6")));

        let provenance = initial_events
            .into_iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("initial Worker selection provenance")?
            .provenance;
        let decisions = vec![
            selected_worker_event(
                provenance.clone(),
                "worker-a",
                "grok",
                "grok-4.6",
                crate::selection::ReasoningEffort::Xhigh,
            ),
            selected_worker_event(
                provenance,
                "worker-b",
                "grok",
                "grok-4.6",
                crate::selection::ReasoningEffort::Xhigh,
            ),
        ];
        let ledger = build_assignment_selection_ledger(&plan, &decisions, SupervisorRuntime::Codex);
        let worker_rows = ledger
            .iter()
            .filter(|entry| entry.role == AgentRole::Worker)
            .collect::<Vec<_>>();
        assert_eq!(worker_rows.len(), 2);
        assert!(worker_rows.iter().all(|entry| {
            entry.selected_runtime.as_deref() == Some("grok")
                && entry.selected_model.as_deref() == Some("grok-4.6")
                && entry.selected_reasoning_effort.as_deref() == Some("xhigh")
                && entry.catalog_source == AssignmentCatalogSource::RuntimeAdvertised
        }));

        let bindings = resolved_role_execution_bindings(
            &plan,
            SupervisorRuntime::Codex,
            Some(&catalog),
            &ledger,
            &decisions,
        );
        let worker = bindings
            .get(&AgentRole::Worker)
            .context("assignment-specific Worker role binding")?;
        assert_eq!(
            worker.observation,
            RoleBindingObservation::AssignmentSpecific
        );
        assert_eq!(worker.resolved_model.as_deref(), Some("grok-4.6"));
        assert_eq!(worker.resolved_reasoning_effort.as_deref(), Some("xhigh"));
        assert_eq!(
            worker.resolution_observation,
            ModelResolutionObservation::NotResolved
        );
        assert!(worker.unavailable_reason.is_none());
        Ok(())
    }

    #[test]
    fn worker_role_binding_keeps_heterogeneous_assignments_explicit() -> Result<()> {
        let (catalog, _, initial_events, mut plan, _) = automatic_selection_fixture()?;
        plan.assignments = vec![
            terminal_worker_assignment("worker-a"),
            terminal_worker_assignment("worker-b"),
        ];
        let provenance = initial_events
            .into_iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("initial Worker selection provenance")?
            .provenance;
        let decisions = vec![
            selected_worker_event(
                provenance.clone(),
                "worker-a",
                "grok",
                "grok-4.6",
                crate::selection::ReasoningEffort::Xhigh,
            ),
            selected_worker_event(
                provenance,
                "worker-b",
                "codex",
                "gpt-6.1-sol",
                crate::selection::ReasoningEffort::High,
            ),
        ];
        let ledger = build_assignment_selection_ledger(&plan, &decisions, SupervisorRuntime::Codex);

        let bindings = resolved_role_execution_bindings(
            &plan,
            SupervisorRuntime::Codex,
            Some(&catalog),
            &ledger,
            &decisions,
        );
        let worker = bindings
            .get(&AgentRole::Worker)
            .context("heterogeneous Worker role binding")?;
        assert_eq!(
            worker.observation,
            RoleBindingObservation::AssignmentSpecific
        );
        assert!(worker.resolved_model.is_none());
        assert!(worker.resolved_reasoning_effort.is_none());
        let reason = worker
            .unavailable_reason
            .as_deref()
            .context("heterogeneous Worker explanation")?;
        assert!(reason.contains("2 distinct runtime/model/reasoning-effort bindings"));
        assert!(reason.contains("assignment_selection_ledger"));
        assert!(reason.contains("selected_runtime"));
        assert!(reason.contains("selected_model"));
        assert!(reason.contains("selected_reasoning_effort"));
        Ok(())
    }

    fn initialized_repository() -> (tempfile::TempDir, PathBuf) {
        let temporary = tempfile::tempdir().expect("temporary selector repository");
        let repo_path = temporary.path().join("repo");
        let repository = git2::Repository::init(&repo_path).expect("initialize repository");
        let mut local = git2::Config::open(&repository.path().join("config"))
            .expect("open selector fixture config");
        local
            .set_str("user.name", "mars test")
            .expect("set selector fixture user.name");
        local
            .set_str("user.email", "mars-test@example.invalid")
            .expect("set selector fixture user.email");
        fs::write(repo_path.join("README.md"), "baseline\n").expect("write baseline");
        fs::create_dir(repo_path.join("tests")).expect("create selector test directory");
        fs::write(
            repo_path.join(SELECTOR_TEST_TARGET),
            "#[test]\nfn selector_fixture() {}\n",
        )
        .expect("write selector test target");
        let mut index = repository.index().expect("repository index");
        index
            .add_path(Path::new("README.md"))
            .expect("stage baseline");
        index
            .add_path(Path::new(SELECTOR_TEST_TARGET))
            .expect("stage selector test target");
        index.write().expect("write index");
        let tree_id = index.write_tree().expect("write tree");
        let tree = repository.find_tree(tree_id).expect("find tree");
        let signature =
            git2::Signature::now("mars test", "mars-test@example.invalid").expect("test signature");
        repository
            .commit(Some("HEAD"), &signature, &signature, "baseline", &tree, &[])
            .expect("commit baseline");
        drop(tree);
        drop(repository);
        (temporary, repo_path)
    }

    fn predispatch_options(repo: &Path, root: &Path, run_id: &str) -> SupervisorRunOptions {
        SupervisorRunOptions {
            repo: repo.to_path_buf(),
            plan_file: root.join(format!("{run_id}.json")),
            run_id: RunId::new(run_id).expect("valid run id"),
            parent_node: None,
            codex_bin: PathBuf::from("unused-selector-codex"),
            runtime: SupervisorRuntime::Codex,
            allow_dirty_primary: true,
            allow_live_run_collision: false,
            development_codex_network: false,
            admission_overrides: SupervisorAdmissionConfig::default(),
            budget_overrides: RunBudgetLimits::default(),
            budget_max_duration_seconds: None,
            machine_global_retention: None,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn active_session_gate_holds_concurrent_dispatch_until_every_tree_resumes() -> Result<()> {
        use crate::active_session_gate::{
            coordinator::{current_worker_coordinator, WorkerDirective},
            ActiveSessionGate, ActiveSessionGateConfig, DetectorConfig, ProcessTableProvider,
            EVENT_PATH,
        };

        struct FixtureTable(Arc<AtomicBool>);

        impl ProcessTableProvider for FixtureTable {
            fn process_basenames(&self) -> std::io::Result<Vec<String>> {
                let name = if self.0.load(Ordering::SeqCst) {
                    "protected-fixture"
                } else {
                    "ordinary-fixture"
                };
                Ok(vec![name.to_owned()])
            }
        }

        let (temporary, repo) = initialized_repository();
        let mut options = predispatch_options(&repo, temporary.path(), "active-session-scheduler");
        options.runtime = SupervisorRuntime::Fake;
        options.machine_global_retention =
            Some(crate::machine_global::MachineGlobalRetentionBinding {
                config: temporary.path().join("unused-machine-global.json"),
                root_id: "runtime".to_string(),
                owner: "mars-supervise-test".to_string(),
                correction_correlation_id: "active-session-scheduler".to_string(),
            });
        let mut plan = test_plan();
        plan.max_child_assignments = 2;
        plan.assignments = [("first", SELECTOR_TEST_TARGET), ("second", "README.md")]
            .into_iter()
            .map(|(id, path)| OrchestratorAssignment {
                role: AgentRole::ChildOrchestrator,
                assigned_paths: vec![PathBuf::from(path)],
                ..terminal_worker_assignment(id)
            })
            .collect();
        let schedule = plan
            .assignments
            .iter()
            .enumerate()
            .map(|(flattened_index, assignment)| AssignmentScheduleEntry {
                flattened_index,
                assignment_id: assignment.id.clone(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
            })
            .collect::<Vec<_>>();
        drop(crate::artifacts::repository_auth_writer(&repo)?);
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            options.run_id.clone(),
            "active-session-test",
        )?;
        let run_dir = writer.run_dir().to_path_buf();
        let dirs = RunDirs::for_writer(&writer);
        let mut journal = initialize_orchestration_event_journal(
            &repo,
            &options.run_id,
            options.parent_node.as_deref(),
        );
        assert!(journal.is_some());
        let mut kpis = AutonomyKpiCollector::default();
        let mut progress = SchedulerProgress::new(2, 2);
        let protected = Arc::new(AtomicBool::new(false));
        let mut config = ActiveSessionGateConfig::new(DetectorConfig::ProcessPatterns {
            basenames: vec!["protected-fixture".to_owned()],
        });
        config.poll_interval = Duration::from_millis(1);
        let detector =
            ActiveSessionGate::with_process_table(config, FixtureTable(protected.clone()))?;
        let deferred_attempts = Arc::new(AtomicUsize::new(0));
        let _hook = install_budget_admission_test_hook(options.run_id.as_str(), {
            let deferred_attempts = deferred_attempts.clone();
            let in_flight = Mutex::new(None);
            Arc::new(move |stage, owner| match (stage, owner) {
                ("assignment_dispatching", "first") => {
                    let coordinator = current_worker_coordinator().expect("worker run binding");
                    let first = coordinator.register_worker().unwrap();
                    let second = coordinator.register_worker().unwrap();
                    for worker in [&first, &second] {
                        while worker.try_release(|| Some(())).unwrap().is_none() {
                            assert!(coordinator.refresh(false).unwrap().permitted);
                        }
                    }
                    protected.store(true, Ordering::SeqCst);
                    coordinator.refresh(true).unwrap();
                    *in_flight.lock().unwrap() = Some((coordinator, first, second));
                }
                ("active_session_dispatch_held", "second") => {
                    let mut in_flight = in_flight.lock().unwrap();
                    match deferred_attempts.fetch_add(1, Ordering::SeqCst) {
                        0 => {
                            let (coordinator, first, second) = in_flight.as_ref().unwrap();
                            protected.store(false, Ordering::SeqCst);
                            assert!(coordinator.refresh(true).unwrap().permitted);
                            assert_eq!(first.directive().unwrap(), WorkerDirective::Stop);
                            assert_eq!(second.directive().unwrap(), WorkerDirective::Stop);
                            first.acknowledge_stopped().unwrap();
                            assert!(first
                                .try_resume(
                                    || Err(std::io::Error::other("fixture thaw failure")),
                                    || panic!("failed request cannot confirm thaw"),
                                )
                                .is_err());
                            assert!(!coordinator.permits_dispatch().unwrap());
                            assert!(first.try_resume(|| Ok(()), || Ok(())).unwrap());
                        }
                        1 => {
                            let (_, first, second) = in_flight.take().unwrap();
                            second.acknowledge_stopped().unwrap();
                            assert!(second.try_resume(|| Ok(()), || Ok(())).unwrap());
                            first.finish().unwrap();
                            second.finish().unwrap();
                        }
                        _ => panic!("dispatch stayed closed after both acknowledgements"),
                    }
                }
                ("assignment_dispatching", "second") => {
                    assert_eq!(deferred_attempts.load(Ordering::SeqCst), 2);
                    assert!(in_flight.lock().unwrap().is_none());
                }
                _ => {}
            })
        });
        {
            let artifacts = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut writer,
                journal: &mut journal,
                autonomy_kpis: &mut kpis,
                checkpoint: None,
            });
            let budget_config = SupervisorBudgetConfig::default();
            let budget_ledger = RunBudgetLedger::new(budget_config.limits)?;
            let runner = |_: &ExternalAgentCommand,
                          _: &ProcessCancellation,
                          _: Option<ExternalPreActionReviewRuntime<'_>>|
             -> ExternalAgentRun {
                panic!("fixture must use the deterministic fake runtime")
            };
            let context = AssignmentSchedulerContext {
                plan: &plan,
                requested_plan: &plan,
                budget_config: &budget_config,
                consultant: &SupervisorConsultantPlan::default(),
                assignment_metadata: &AssignmentMetadata::new(),
                evidence_only_reaudit: None,
                options: &options,
                repo: &repo,
                run_dir: &run_dir,
                dirs: &dirs,
                execution_runtime: SupervisorExecutionRuntime::NonpublishableSimulation,
                execution_target: None,
                worktree_creation: SupervisorWorktreeCreation::TestOnly,
                manager: &WorktreeManager::new(&repo),
                existing_ids: &BTreeSet::new(),
                sync_store: &SyncStore::open(&repo)?,
                semantic_store: &SemanticIntentStore::open(&repo)?,
                prepared_semantic_assignments: &[
                    PreparedSemanticAssignment::default(),
                    PreparedSemanticAssignment::default(),
                ],
                assignment_schedule: &schedule,
                field_guide: &SupervisorFieldGuidePrompt::empty()?,
                artifacts: &artifacts,
                budget_ledger: &budget_ledger,
                runtime_model_catalog: &RuntimeModelCatalog::LocalDeterministicFake,
                external_runner: &runner,
                release_per_assignment: true,
            };
            with_supervisor_active_session_gate(detector, || {
                run_concurrent_assignment_schedule(
                    &context,
                    &mut progress,
                    &ProcessCancellation::new(),
                    &SemanticBlockGate::default(),
                )
            })?;
        }
        assert_eq!(deferred_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(progress.concurrency.finish().started_assignment_count, 2);
        assert!(progress.indexed_outcomes.iter().all(|outcome| outcome
            .as_ref()
            .is_some_and(|outcome| outcome.fatal_error.is_none() && !outcome.assignment_failed)));

        let report_path = RunArtifactFamily::Supervise.final_report_relative_path();
        writer.write_json(
            &report_path,
            &json!({}),
            ArtifactFileDisposition::PrivateEvidence,
        )?;
        writer.finalize(report_path, false)?;
        let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &options.run_id)?;
        let receipt = reader.read(EVENT_PATH)?;
        let receipt = std::str::from_utf8(&receipt)?;
        let events = receipt
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<serde_json::Result<Vec<_>>>()?;
        let kinds = events
            .iter()
            .map(|event| event["kind"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                "active_session_detected",
                "spawn_held",
                "active_session_cleared",
                "workers_paused",
                "workers_resumed",
                "workers_paused",
                "workers_resumed",
            ]
        );
        assert_eq!(events[0]["worker_count"], 2);
        assert!(!receipt.contains("protected-fixture"));
        assert!(reader
            .finalization()
            .files
            .iter()
            .any(|file| file.path == Path::new(EVENT_PATH)
                && file.disposition == ArtifactFileDisposition::PrivateEvidence));
        Ok(())
    }

    #[test]
    fn preclaim_runtime_is_derived_separately_from_effect_containment() -> Result<()> {
        skip_without_containment!(ok);
        let (_temporary, repo) = initialized_repository();
        let manager = WorktreeManager::new(&repo);
        let cleanliness = manager.acquire_repository_cleanliness()?;

        assert_eq!(
            preclaim_assessment_runtime(
                SupervisorRuntime::Fake,
                SupervisorExecutionRuntime::Verified,
                SupervisorWorktreeCreation::ExistingOnly,
            ),
            SupervisorExecutionRuntime::NonpublishableSimulation
        );
        assert_eq!(
            preclaim_assessment_runtime(
                SupervisorRuntime::Codex,
                SupervisorExecutionRuntime::NonpublishableSimulation,
                SupervisorWorktreeCreation::ExistingOnly,
            ),
            SupervisorExecutionRuntime::NonpublishableSimulation
        );
        assert_eq!(
            preclaim_assessment_runtime(
                SupervisorRuntime::Codex,
                SupervisorExecutionRuntime::Verified,
                SupervisorWorktreeCreation::Bound(&cleanliness),
            ),
            SupervisorExecutionRuntime::NonpublishableSimulation
        );
        assert_eq!(
            preclaim_assessment_runtime(
                SupervisorRuntime::Codex,
                SupervisorExecutionRuntime::Verified,
                SupervisorWorktreeCreation::PrimaryWorktree,
            ),
            SupervisorExecutionRuntime::NonpublishableSimulation
        );
        assert_eq!(
            preclaim_assessment_runtime(
                SupervisorRuntime::Codex,
                SupervisorExecutionRuntime::Verified,
                SupervisorWorktreeCreation::VerifiedTestOnly,
            ),
            SupervisorExecutionRuntime::Verified
        );
        assert_eq!(
            preclaim_assessment_runtime(
                SupervisorRuntime::Codex,
                SupervisorExecutionRuntime::Verified,
                SupervisorWorktreeCreation::ExistingOnly,
            ),
            SupervisorExecutionRuntime::Verified
        );
        Ok(())
    }

    #[test]
    fn selector_override_is_applied_after_legacy_budget_mutations() {
        let mut plan = test_plan();
        plan.review_lenses = single_parent_acceptance_review_lenses();
        plan.role_models.insert(
            AgentRole::ChildOrchestrator,
            role_selection("plan-child", "xhigh"),
        );
        let (initial_auditor_model, initial_auditor_effort) = match &plan.review_lenses[0].backend {
            ReviewLensBackendConfig::Model {
                model,
                reasoning_effort,
                ..
            } => (
                model.clone(),
                reasoning_effort.clone().expect("default effort"),
            ),
            ReviewLensBackendConfig::Precomputed { .. } => panic!("default lens must be a model"),
        };
        plan.role_models.insert(
            AgentRole::Auditor,
            role_selection(&initial_auditor_model, &initial_auditor_effort),
        );
        let mut policy = AssignmentBudgetPolicy {
            worker_effort_degradation_steps: 1,
            assignment_reasoning_effort: Some(ReasoningEffort::Low),
            ..AssignmentBudgetPolicy::default()
        };
        policy.model_overrides.insert(
            AgentRole::ChildOrchestrator,
            role_selection("legacy-degraded-child", "low"),
        );
        policy.model_overrides.insert(
            AgentRole::Worker,
            role_selection("mechanical-degraded-worker", "low"),
        );
        policy.selector_overrides.insert(
            AgentRole::ChildOrchestrator,
            role_selection("selector-child", "high"),
        );
        policy.selector_overrides.insert(
            AgentRole::Auditor,
            role_selection("selector-auditor", "xhigh"),
        );
        policy
            .selector_overrides
            .insert(AgentRole::Worker, role_selection("selector-worker", "high"));

        let effective = policy.apply(&plan);

        assert_eq!(
            effective.role_models[&AgentRole::ChildOrchestrator],
            role_selection("selector-child", "high")
        );
        assert_eq!(
            effective.role_models[&AgentRole::Auditor],
            role_selection("selector-auditor", "xhigh")
        );
        assert_eq!(
            effective.role_models[&AgentRole::Worker].model.as_deref(),
            Some("mechanical-degraded-worker")
        );
        match &effective.review_lenses[0].backend {
            ReviewLensBackendConfig::Model {
                model,
                reasoning_effort,
                ..
            } => {
                assert_eq!(model, "selector-auditor");
                assert_eq!(reasoning_effort.as_deref(), Some("xhigh"));
            }
            ReviewLensBackendConfig::Precomputed { .. } => {
                panic!("selector-bound lens changed backend")
            }
        }
    }

    #[test]
    fn admission_effort_bindings_use_the_active_budget_selection() {
        let mut plan = test_plan();
        plan.review_lenses = single_parent_acceptance_review_lenses();
        let assignment = OrchestratorAssignment {
            assignment_shape: None,
            id: "active-effort-assignment".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from("README.md")],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: vec![WorkerAssignment {
                id: "active-effort-worker".to_string(),
                role: AgentRole::Worker,
                role_category: None,
                selection_source: None,
                assigned_paths: vec![PathBuf::from("README.md")],
                semantic_symbols: Vec::new(),
                semantic_modules: Vec::new(),
                task: None,
                environment_requirements: Vec::new(),
                report_path: None,
            }],
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        };
        plan.assignments = vec![assignment.clone()];
        plan.role_models
            .insert(AgentRole::Worker, role_selection("initial-worker", "low"));
        let (initial_auditor_model, initial_auditor_effort) = match &plan.review_lenses[0].backend {
            ReviewLensBackendConfig::Model {
                model,
                reasoning_effort,
                ..
            } => (
                model.clone(),
                reasoning_effort.clone().expect("default auditor effort"),
            ),
            ReviewLensBackendConfig::Precomputed { .. } => {
                panic!("default lens must be model-backed")
            }
        };
        plan.role_models.insert(
            AgentRole::Auditor,
            role_selection(&initial_auditor_model, &initial_auditor_effort),
        );
        plan.review_lenses.push(ReviewLensConfig {
            id: "active-effort-custom-lens".to_string(),
            backend: ReviewLensBackendConfig::Model {
                backend_id: "custom-provider".to_string(),
                model: "custom-auditor".to_string(),
                model_provider: None,
                reasoning_effort: Some("ultra".to_string()),
            },
            information_scope: ReviewInformationScope::OutputReportOnly,
        });
        let mut policy = AssignmentBudgetPolicy::default();
        policy.set_assignment_reasoning_effort_for_test(Some(ReasoningEffort::Low));
        policy.set_selector_binding_for_test(
            AgentRole::Worker,
            SupervisorRuntime::Codex,
            role_selection("active-worker", "high"),
        );
        policy.set_selector_binding_for_test(
            AgentRole::Auditor,
            SupervisorRuntime::Codex,
            role_selection("active-auditor", "ultra"),
        );
        let active_plan = policy.apply(&plan);
        assert_eq!(
            active_plan.role_models[&AgentRole::Worker]
                .reasoning_effort
                .as_deref(),
            Some("high")
        );
        assert_eq!(
            active_plan.role_models[&AgentRole::Auditor]
                .reasoning_effort
                .as_deref(),
            Some("ultra")
        );
        assert_eq!(active_plan.review_lenses.len(), 2);
        assert_eq!(active_plan.review_lenses[0].id, "parent-acceptance");
        assert_eq!(
            active_plan.review_lenses[0].information_scope,
            ReviewInformationScope::FullChildTranscript
        );
        match &active_plan.review_lenses[0].backend {
            ReviewLensBackendConfig::Model {
                backend_id,
                model,
                reasoning_effort,
                ..
            } => {
                assert_eq!(backend_id, "openai");
                assert_eq!(model, "active-auditor");
                assert_eq!(reasoning_effort.as_deref(), Some("ultra"));
            }
            ReviewLensBackendConfig::Precomputed { .. } => {
                panic!("selector-bound lens changed backend")
            }
        }
        assert_eq!(active_plan.review_lenses[1].id, "active-effort-custom-lens");
        assert_eq!(
            active_plan.review_lenses[1].information_scope,
            ReviewInformationScope::OutputReportOnly
        );
        match &active_plan.review_lenses[1].backend {
            ReviewLensBackendConfig::Model {
                backend_id,
                model,
                reasoning_effort,
                ..
            } => {
                assert_eq!(backend_id, "custom-provider");
                assert_eq!(model, "custom-auditor");
                assert_eq!(reasoning_effort.as_deref(), Some("ultra"));
            }
            ReviewLensBackendConfig::Precomputed { .. } => {
                panic!("independent custom lens changed backend")
            }
        }

        let mut controller = BudgetDegradationController::new(1);
        controller.record_assignment_effort_bindings(
            &assignment,
            Some(ReasoningEffort::Low),
            &plan,
            &policy,
        );
        let worker = controller
            .assignment_effort_bindings
            .iter()
            .find(|binding| binding.role == AgentRole::Worker)
            .expect("nested-worker admission binding");
        assert_eq!(worker.resolved_reasoning_effort, "high");
        assert_eq!(
            worker.resolution_observation,
            EffortResolutionObservation::BudgetDegraded
        );
        assert!(worker
            .unavailable_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("admission-only")));
        let auditors = controller
            .assignment_effort_bindings
            .iter()
            .filter(|binding| binding.role == AgentRole::Auditor)
            .collect::<Vec<_>>();
        assert_eq!(auditors.len(), 2);
        for (lens_index, auditor) in auditors.into_iter().enumerate() {
            assert_eq!(
                auditor.duty_id,
                review_lens_auditor_id(&assignment, lens_index)
            );
            assert_eq!(
                auditor.requested_reasoning_effort,
                Some(ReasoningEffort::Ultra)
            );
            assert_eq!(auditor.fallback_reasoning_effort, "ultra");
            assert_eq!(auditor.resolved_reasoning_effort, "ultra");
            assert_eq!(
                auditor.resolution_observation,
                EffortResolutionObservation::AssignmentOverride
            );
            assert!(auditor
                .unavailable_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("retry-time active effort")));
        }
    }

    #[test]
    fn completed_retry_promotes_matching_execution_override_and_reroute_state() -> Result<()> {
        let (catalog, state, _, plan, frozen) = automatic_selection_fixture()?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen))?;
        let mut controller = BudgetDegradationController::new_with_selection_state(
            2,
            Some(state),
            SupervisorRuntime::Codex,
        )?;
        let mut retry_policy = controller.policy.clone();

        let retry_events = retry_policy.reselect(
            SupervisorRuntime::Codex,
            &catalog,
            SelectorReselectionRequest {
                roles: &[AgentRole::Worker],
                assignment_id: Some("retry-assignment"),
                attempt: 2,
                primary_cause: SupervisorSelectionEventCause::Retry,
                retry_count: 1,
                budget_signal: crate::selection::BudgetSignal::Continue,
                environment_rejections: &[],
            },
        )?;
        let retry_choice = retry_events[0]
            .provenance
            .choice
            .as_ref()
            .context("retry selected worker choice")?
            .candidate
            .clone();
        let retry_selection = retry_policy
            .selector_overrides
            .get(&AgentRole::Worker)
            .context("retry selected executable worker override")?
            .clone();
        assert_eq!(
            retry_policy
                .selected_runtime_for(AgentRole::Worker)
                .map(SupervisorRuntime::as_str),
            Some(retry_choice.runtime.as_str())
        );

        let indexed_outcomes = vec![Some(AssignmentExecutionOutcome {
            selection_decisions: retry_events.clone(),
            ..AssignmentExecutionOutcome::default()
        })];
        controller.commit_completed_selection_prefix(
            &indexed_outcomes,
            SupervisorRuntime::Codex,
            Path::new("/nonexistent-mars-cpo-refresh"),
        )?;

        let continue_plan = controller.policy.apply(&plan);
        assert_eq!(
            continue_plan.role_models.get(&AgentRole::Worker),
            Some(&retry_selection)
        );
        assert_eq!(
            controller
                .policy
                .selected_runtime_for(AgentRole::Worker)
                .map(SupervisorRuntime::as_str),
            Some(retry_choice.runtime.as_str())
        );

        let mut later_policy = controller.policy.clone();
        let later_events = later_policy.reselect(
            SupervisorRuntime::Codex,
            &catalog,
            SelectorReselectionRequest {
                roles: &[AgentRole::Worker],
                assignment_id: Some("later-budget-assignment"),
                attempt: 0,
                primary_cause: SupervisorSelectionEventCause::BudgetDegrade,
                retry_count: 0,
                budget_signal: crate::selection::BudgetSignal::Degrade,
                environment_rejections: &[],
            },
        )?;

        assert_eq!(
            retry_events[0].assignment_id.as_deref(),
            Some("retry-assignment")
        );
        assert_eq!(retry_events[0].attempt, 2);
        assert_eq!(
            later_events[0]
                .provenance
                .normalized_input
                .signals
                .previous_choice
                .as_ref(),
            Some(&retry_choice)
        );
        assert_eq!(
            later_events[0].primary_cause,
            SupervisorSelectionEventCause::BudgetDegrade
        );
        Ok(())
    }

    #[test]
    fn same_run_cost_rows_preserve_selection_lane_identity() -> Result<()> {
        let (catalog, mut state, events, _, frozen) = automatic_selection_fixture()?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen))?;
        let provenance = &events
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("worker selection")?
            .provenance;
        let candidate = provenance
            .choice
            .as_ref()
            .context("worker choice")?
            .candidate
            .clone();
        let binding = AttemptSelectionBinding {
            role: AgentRole::Worker,
            event_assignment_id: None,
            event_attempt: 0,
            normalized_input_sha256: provenance.input_digests.normalized_input.value.clone(),
            task: provenance.normalized_task.clone(),
            assignment_shape_identity: Some(
                crate::selection::AssignmentShapeIdentity::v1("a".repeat(64))
                    .expect("validated shape fixture"),
            ),
            requested_candidate: candidate.clone(),
        };
        let run_dir = tempfile::TempDir::new()?;
        let attempts = run_dir.path().join("selection-attempts");
        std::fs::create_dir_all(&attempts)?;
        for (id, selection) in [
            ("bound", Some(binding.clone())),
            (
                "unbound",
                Some(AttemptSelectionBinding {
                    assignment_shape_identity: None,
                    ..binding.clone()
                }),
            ),
            ("legacy", None),
        ] {
            let evidence = AttemptOutcomeEvidence {
                pricing: Vec::new(),
                version: 1,
                run_id: "cost-cohorts".to_string(),
                assignment_id: id.to_string(),
                attempt: 1,
                verified_execution: false,
                selection,
                requested_runtime: candidate.runtime.clone(),
                requested_model: Some(candidate.model.clone()),
                requested_effort: Some(candidate.effort.as_str().to_string()),
                model_basis: None,
                effort_basis: None,
                observed_candidate: None,
                parent_result: Some(OutcomeResult::Accepted),
                parent_cause: None,
                failure_class: None,
                quality_failure_mode: None,
                costs: complete_attempt_costs(),
                parent_phase_continuation: None,
            };
            std::fs::write(
                attempts.join(format!("{id}.attempt-1.json")),
                serde_json::to_vec(&evidence)?,
            )?;
        }
        let rows = load_this_run_attempt_cost_rows(run_dir.path());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].selection.as_ref(), Some(&binding));
        let records = this_run_attempt_cost_records(&rows, &[]);
        assert_eq!(records[0].selection.as_ref(), Some(&binding));
        let cohorts = this_run_accepted_task_cost_cohorts(&rows, &[]).context("cohorts")?;
        assert_eq!(cohorts.lanes.len(), 1);
        assert_eq!(cohorts.lanes[0].lane.candidate, candidate);
        assert_eq!(cohorts.unattributed.complete_attempt_count, 2);
        let observations = cohorts.observations();
        state.set_observed_accepted_task_cost(observations.clone());
        let replay = reselect_roles_from_supplied_catalog_snapshot(
            &mut state,
            SupervisorRuntime::Codex,
            &catalog,
            &[AgentRole::Worker],
            0,
            crate::selection::BudgetSignal::Continue,
            &[],
        )?;
        let signals = &replay.decisions[0].1.normalized_input.signals;
        assert_eq!(signals.accepted_task_cost_observations, observations);
        assert!(signals.accepted_task_cost_context.is_none());
        Ok(())
    }

    #[test]
    fn this_run_cpo_infers_accepted_from_report_when_parent_result_is_absent() {
        let rows = [ThisRunAttemptCostRow {
            assignment_id: "assignment-1".to_string(),
            attempt: 1,
            selection: None,
            parent_result: None,
            costs: complete_attempt_costs(),
        }];
        let unresolved = this_run_accepted_task_cost(&rows, &[]).expect("unresolved row retained");
        assert_eq!(unresolved.complete_attempt_count, 1);
        assert_eq!(unresolved.unknown_terminal_result_count, 1);
        assert_eq!(unresolved.complete_total_cycle_cost_microunits, 12);
        assert_eq!(
            observed_cost_per_accepted_task_microunits(Some(&unresolved)),
            None
        );
        let rollup = this_run_accepted_task_cost(&rows, &[accepted_review_report("assignment-1")])
            .expect("complete accepted rollup");
        assert_eq!(
            observed_cost_per_accepted_task_microunits(Some(&rollup)),
            Some(12)
        );
    }

    #[test]
    fn this_run_cpo_retains_unresolved_earlier_attempts_after_latest_acceptance() {
        let rows = [
            ThisRunAttemptCostRow {
                assignment_id: "assignment-1".to_string(),
                attempt: 1,
                selection: None,
                parent_result: None,
                costs: complete_attempt_costs(),
            },
            ThisRunAttemptCostRow {
                assignment_id: "assignment-1".to_string(),
                attempt: 2,
                selection: None,
                parent_result: None,
                costs: complete_attempt_costs(),
            },
        ];
        let reports = [accepted_review_report("assignment-1")];
        let records = this_run_attempt_cost_records(&rows, &reports);
        assert_eq!(records.len(), rows.len());
        assert_eq!(records[0].result, None);
        assert_eq!(records[1].result, Some(OutcomeResult::Accepted));
        assert_eq!(records[0].costs, rows[0].costs);
        let rollup = this_run_accepted_task_cost(&rows, &reports).expect("retained cost rollup");
        assert_eq!(rollup.complete_attempt_count, 2);
        assert_eq!(rollup.unknown_terminal_result_count, 1);
        assert_eq!(rollup.complete_total_cycle_cost_microunits, 24);
        assert_eq!(rollup.cost_per_accepted_task_microunits, None);
        assert_eq!(
            observed_cost_per_accepted_task_microunits(Some(&rollup)),
            None
        );
    }

    #[test]
    fn this_run_cpo_refuses_mixed_missing_cost_but_retains_known_subtotal() {
        let mut incomplete_costs = complete_attempt_costs();
        incomplete_costs.environment_cost_microunits = None;
        let rows = [
            ThisRunAttemptCostRow {
                assignment_id: "accepted".to_string(),
                attempt: 1,
                selection: None,
                parent_result: Some(OutcomeResult::Accepted),
                costs: complete_attempt_costs(),
            },
            ThisRunAttemptCostRow {
                assignment_id: "blocked".to_string(),
                attempt: 1,
                selection: None,
                parent_result: Some(OutcomeResult::Blocked),
                costs: incomplete_costs,
            },
        ];
        let records = this_run_attempt_cost_records(&rows, &[]);
        assert_eq!(records.len(), rows.len());
        assert_eq!(records[1].costs.environment_cost_microunits, None);
        let rollup = this_run_accepted_task_cost(&rows, &[]).expect("partial cost rollup");
        assert_eq!(rollup.incomplete_attempt_count, 1);
        assert_eq!(rollup.unknown_terminal_result_count, 0);
        assert_eq!(rollup.complete_total_cycle_cost_microunits, 12);
        assert_eq!(rollup.cost_per_accepted_task_microunits, None);
        assert_eq!(
            observed_cost_per_accepted_task_microunits(Some(&rollup)),
            None
        );
    }

    #[test]
    fn commit_prefix_keeps_unbound_cpo_out_of_shared_policy_reselect() -> Result<()> {
        let (catalog, state, _, _, frozen) = automatic_selection_fixture()?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen))?;
        let mut controller = BudgetDegradationController::new_with_selection_state(
            2,
            Some(state),
            SupervisorRuntime::Codex,
        )?;
        let run_dir = tempfile::TempDir::new()?;
        let attempts = run_dir.path().join("selection-attempts");
        std::fs::create_dir_all(&attempts)?;
        let evidence = AttemptOutcomeEvidence {
            pricing: Vec::new(),
            version: 1,
            run_id: "cpo-refresh".to_string(),
            assignment_id: "assignment-1".to_string(),
            attempt: 1,
            verified_execution: false,
            selection: None,
            requested_runtime: "codex".to_string(),
            requested_model: None,
            requested_effort: None,
            model_basis: None,
            effort_basis: None,
            observed_candidate: None,
            parent_result: None,
            parent_cause: None,
            failure_class: None,
            quality_failure_mode: None,
            costs: complete_attempt_costs(),
            parent_phase_continuation: None,
        };
        std::fs::write(
            attempts.join("assignment-1.attempt-1.json"),
            serde_json::to_vec(&evidence)?,
        )?;
        let indexed_outcomes = vec![Some(AssignmentExecutionOutcome {
            report: Some(accepted_review_report("assignment-1")),
            ..AssignmentExecutionOutcome::default()
        })];
        controller.commit_completed_selection_prefix(
            &indexed_outcomes,
            SupervisorRuntime::Codex,
            run_dir.path(),
        )?;

        let mut later_policy = controller.policy.clone();
        let later_events = later_policy.reselect(
            SupervisorRuntime::Codex,
            &catalog,
            SelectorReselectionRequest {
                roles: &[AgentRole::Worker],
                assignment_id: Some("later-assignment"),
                attempt: 0,
                primary_cause: SupervisorSelectionEventCause::BudgetDegrade,
                retry_count: 0,
                budget_signal: crate::selection::BudgetSignal::Degrade,
                environment_rejections: &[],
            },
        )?;
        let signals = &later_events[0].provenance.normalized_input.signals;
        assert!(signals.accepted_task_cost_context.is_none());
        assert!(signals.accepted_task_cost_observations.is_empty());
        Ok(())
    }

    #[test]
    fn concurrent_retries_share_predispatch_state_and_commit_in_schedule_order() -> Result<()> {
        let (catalog, state, initial_events, plan, frozen) = automatic_selection_fixture()?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let initial_worker = initial_events
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .and_then(|event| event.provenance.choice.as_ref())
            .context("initial worker selection")?
            .candidate
            .clone();
        let mut controller = BudgetDegradationController::new_with_selection_state(
            2,
            Some(state),
            SupervisorRuntime::Codex,
        )?;
        let policies = [controller.policy.clone(), controller.policy.clone()];
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut completed = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (index, mut policy) in policies.into_iter().enumerate() {
                let barrier = barrier.clone();
                let catalog = &catalog;
                let frozen = frozen.clone();
                handles.push(scope.spawn(
                    move || -> Result<(usize, SupervisorSelectionEvent, RoleModelSelection)> {
                        barrier.wait();
                        let _policy =
                            crate::selection::routing_policy::bind_routing_policy(Some(frozen))?;
                        let events = policy.reselect(
                            SupervisorRuntime::Codex,
                            catalog,
                            SelectorReselectionRequest {
                                roles: &[AgentRole::Worker],
                                assignment_id: Some(if index == 0 {
                                    "schedule-0"
                                } else {
                                    "schedule-1"
                                }),
                                attempt: index + 1,
                                primary_cause: SupervisorSelectionEventCause::Retry,
                                retry_count: u32::try_from(index + 1)
                                    .context("test retry count fits u32")?,
                                budget_signal: crate::selection::BudgetSignal::Continue,
                                environment_rejections: &[],
                            },
                        )?;
                        let selection = policy
                            .selector_overrides
                            .get(&AgentRole::Worker)
                            .context("retry worker override")?
                            .clone();
                        Ok((
                            index,
                            events.into_iter().next().context("retry event")?,
                            selection,
                        ))
                    },
                ));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .expect("concurrent retry thread did not panic")
                })
                .collect::<Result<Vec<_>>>()
        })?;
        completed.sort_by_key(|(index, _, _)| *index);
        assert!(completed.iter().all(|(_, event, _)| {
            event
                .provenance
                .normalized_input
                .signals
                .previous_choice
                .as_ref()
                == Some(&initial_worker)
        }));

        let schedule_one_choice = completed[1]
            .1
            .provenance
            .choice
            .as_ref()
            .context("schedule-one retry choice")?
            .clone();
        let mut indexed_outcomes = vec![None, None];
        indexed_outcomes[1] = Some(AssignmentExecutionOutcome {
            selection_decisions: vec![completed[1].1.clone()],
            ..AssignmentExecutionOutcome::default()
        });
        controller.commit_completed_selection_prefix(
            &indexed_outcomes,
            SupervisorRuntime::Codex,
            Path::new("/nonexistent-mars-cpo-refresh"),
        )?;
        assert_eq!(controller.next_selection_commit_index, 0);

        indexed_outcomes[0] = Some(AssignmentExecutionOutcome {
            selection_decisions: vec![completed[0].1.clone()],
            ..AssignmentExecutionOutcome::default()
        });
        controller.commit_completed_selection_prefix(
            &indexed_outcomes,
            SupervisorRuntime::Codex,
            Path::new("/nonexistent-mars-cpo-refresh"),
        )?;
        assert_eq!(controller.next_selection_commit_index, 2);
        assert_eq!(
            controller
                .policy
                .selected_runtime_for(AgentRole::Worker)
                .map(SupervisorRuntime::as_str),
            Some(schedule_one_choice.candidate.runtime.as_str())
        );
        assert_eq!(
            controller
                .policy
                .apply(&plan)
                .role_models
                .get(&AgentRole::Worker),
            Some(&completed[1].2)
        );

        let mut later_policy = controller.policy.clone();
        let later_events = later_policy.reselect(
            SupervisorRuntime::Codex,
            &catalog,
            SelectorReselectionRequest {
                roles: &[AgentRole::Worker],
                assignment_id: Some("schedule-2"),
                attempt: 1,
                primary_cause: SupervisorSelectionEventCause::Retry,
                retry_count: 1,
                budget_signal: crate::selection::BudgetSignal::Continue,
                environment_rejections: &[],
            },
        )?;
        assert_eq!(
            later_events[0]
                .provenance
                .normalized_input
                .signals
                .previous_choice
                .as_ref(),
            Some(&schedule_one_choice.candidate)
        );
        Ok(())
    }

    #[test]
    fn selection_decision_collection_is_schedule_attempt_role_deterministic() -> Result<()> {
        fn tagged(
            mut provenance: crate::selection::SelectionProvenance,
            tag: &str,
        ) -> crate::selection::SelectionProvenance {
            provenance.decision_reason = tag.to_string();
            provenance
        }

        let provenance = automatic_provenance()?;
        let schedule_zero = AssignmentExecutionOutcome {
            selection_decisions: vec![
                SupervisorSelectionEvent {
                    assignment_id: Some("schedule-0".to_string()),
                    parent_assignment_id: None,
                    attempt: 2,
                    role: AgentRole::Worker,
                    primary_cause: SupervisorSelectionEventCause::Retry,
                    provenance: tagged(provenance.clone(), "schedule-0-attempt-2-worker"),
                },
                SupervisorSelectionEvent {
                    assignment_id: Some("schedule-0".to_string()),
                    parent_assignment_id: None,
                    attempt: 1,
                    role: AgentRole::Worker,
                    primary_cause: SupervisorSelectionEventCause::Retry,
                    provenance: tagged(provenance.clone(), "schedule-0-attempt-1-worker"),
                },
                SupervisorSelectionEvent {
                    assignment_id: Some("schedule-0".to_string()),
                    parent_assignment_id: None,
                    attempt: 1,
                    role: AgentRole::ChildOrchestrator,
                    primary_cause: SupervisorSelectionEventCause::Retry,
                    provenance: tagged(provenance.clone(), "schedule-0-attempt-1-child"),
                },
            ],
            ..AssignmentExecutionOutcome::default()
        };
        let schedule_one = AssignmentExecutionOutcome {
            selection_decisions: vec![SupervisorSelectionEvent {
                assignment_id: Some("schedule-1".to_string()),
                parent_assignment_id: None,
                attempt: 1,
                role: AgentRole::Auditor,
                primary_cause: SupervisorSelectionEventCause::Retry,
                provenance: tagged(provenance, "schedule-1-attempt-1-auditor"),
            }],
            ..AssignmentExecutionOutcome::default()
        };
        let mut collected = CollectedAssignmentOutcomes::default();

        let fatal_errors = collect_indexed_assignment_outcomes(
            vec![Some(schedule_zero), Some(schedule_one)],
            false,
            &mut collected,
        );

        assert!(fatal_errors.is_empty());
        assert_eq!(
            collected
                .selection_decisions
                .iter()
                .map(|event| event.provenance.decision_reason.as_str())
                .collect::<Vec<_>>(),
            vec![
                "schedule-0-attempt-1-child",
                "schedule-0-attempt-1-worker",
                "schedule-0-attempt-2-worker",
                "schedule-1-attempt-1-auditor",
            ]
        );
        Ok(())
    }

    #[test]
    fn sequential_legacy_delegating_parents_keep_execution_and_ledger_worker_aligned() -> Result<()>
    {
        let mut codex =
            CodexRuntimeModelCatalog::from_slugs(["gpt-6.3-astra", "gpt-6.2-sol", "gpt-5.6-sol"])?;
        codex.client_version = Some("0.179.0".to_string());
        let catalog = RuntimeModelCatalog::Codex(codex);
        let frozen = crate::selection::routing_policy::load_routing_policy(Path::new(env!(
            "CARGO_MANIFEST_DIR"
        )))?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let mut plan: SupervisorPlan = serde_json::from_value(json!({
            "task": "Update two legacy modules sequentially",
            "assignments": [
                {
                    "id": "legacy-parent-a",
                    "role": "child_orchestrator",
                    "phase": "execution",
                    "task": "Update module A",
                    "assigned_paths": ["src/a.rs"],
                    "worker_assignments": [
                        {"id": "worker-a", "role": "worker", "assigned_paths": ["src/a.rs"]}
                    ]
                },
                {
                    "id": "legacy-parent-b",
                    "role": "child_orchestrator",
                    "phase": "execution",
                    "task": "Update module B",
                    "assigned_paths": ["src/b.rs"],
                    "worker_assignments": [
                        {"id": "worker-b", "role": "worker", "assigned_paths": ["src/b.rs"]}
                    ]
                }
            ]
        }))?;
        let schedule = plan
            .assignments
            .iter()
            .enumerate()
            .map(|(flattened_index, assignment)| AssignmentScheduleEntry {
                assignment_id: assignment.id.clone(),
                parent_assignment_id: None,
                depth: MIN_SUPERVISOR_DEPTH,
                flattened_index,
            })
            .collect::<Vec<_>>();
        let shapes = AssignmentSelectionShapes::validate(&plan, &schedule, None)?;
        let proposal: crate::planning::TaskDecompositionProposal = serde_json::from_value(json!({
            "fragments": [
                {"id": "f1", "text": "Update module A"},
                {"id": "f2", "text": "Update module B"}
            ],
            "assignments": [
                {
                    "id": "worker-a",
                    "task": "Update module A",
                    "fragment_ids": ["f1"],
                    "assigned_paths": ["src/a.rs"],
                    "semantic_symbols": [],
                    "semantic_modules": []
                },
                {
                    "id": "worker-b",
                    "task": "Update module B",
                    "fragment_ids": ["f2"],
                    "assigned_paths": ["src/b.rs"],
                    "semantic_symbols": [],
                    "semantic_modules": []
                }
            ],
            "diagnostics": {"degraded": false, "notes": []},
            "disjointness": {"disjoint": true, "conflicts": []}
        }))?;
        let assessment =
            super::super::task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
        let admission = SupervisorAdmissionPolicyInput {
            entrypoint_bound: 1,
            plan: SupervisorAdmissionConfig::default(),
            cli: SupervisorAdmissionConfig::default(),
            effective: SupervisorAdmissionConfig::default(),
            provider_inflight_bound: 1,
            provider_inflight_source: AdmissionInputSource::ConservativeDefault,
            quota_inflight_bound: None,
            quota_inflight_source: None,
            quota_config_path: None,
            host: SupervisorHostResourcePolicyInput {
                memory_available_mib: None,
                memory_available_source: AdmissionInputSource::ConservativeDefault,
                memory_per_child_mib: DEFAULT_HOST_MEMORY_PER_CHILD_MIB,
                memory_bound: None,
                fd_available: None,
                fd_available_source: AdmissionInputSource::ConservativeDefault,
                fds_per_child: DEFAULT_HOST_FDS_PER_CHILD,
                fd_bound: None,
                disk_available_mib: None,
                disk_available_source: AdmissionInputSource::ConservativeDefault,
                disk_per_child_mib: DEFAULT_HOST_DISK_PER_CHILD_MIB,
                disk_bound: None,
                fallback_children: DEFAULT_HOST_FALLBACK_CHILDREN,
                resolved_bound: 1,
            },
            resolved_bound: 1,
        };
        let resolved_objective_profile = default_resolved_objective_profile()?;
        let resolution =
            super::super::selection_bridge::initialize_supervisor_selection_with_shapes(
                &mut plan,
                SupervisorRuntime::Codex,
                &catalog,
                &admission,
                &AdvertisedCatalogSet::empty(),
                Some(&resolved_objective_profile),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&assessment),
                &shapes,
            )?;
        assert!(resolution.selection_preflight_failure.is_none());
        let state = resolution
            .automatic_state
            .context("legacy automatic state")?;
        let mut controller = BudgetDegradationController::new_with_selection_state(
            1,
            Some(state),
            SupervisorRuntime::Codex,
        )?;
        let budget_report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
        let requested_plan = plan.clone();
        let assignment_metadata = AssignmentMetadata::default();

        // 1. Dispatch legacy Parent A under Continue.
        let mut policy_a = controller
            .assignment_policy(AssignmentBudgetPolicyRequest {
                assignment: &plan.assignments[0],
                requested_reasoning_effort: None,
                report: &budget_report,
                plan: &plan,
                requested_plan: &requested_plan,
                assignment_metadata: &assignment_metadata,
                catalog: &catalog,
                runtime: SupervisorRuntime::Codex,
            })?
            .context("legacy parent A dispatch policy")?;
        let initial_worker_a = policy_a
            .selector_decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .and_then(|event| event.provenance.choice.as_ref())
            .context("legacy parent A initial worker decision")?
            .candidate
            .clone();

        // 2. Parent A's nested Worker capacity-retries, genuinely changing candidate (Low -> Medium).
        let retry_a = super::super::vibe_worker::reselect_capacity_worker_with_policy(
            SupervisorRuntime::Codex,
            &catalog,
            &mut policy_a,
            "legacy-parent-a",
            "worker-a",
            1,
        )?;
        let retried_worker_a = retry_a[0]
            .provenance
            .choice
            .as_ref()
            .context("legacy parent A retried worker choice")?
            .candidate
            .clone();
        assert_ne!(
            retried_worker_a, initial_worker_a,
            "nested Worker retry must genuinely change candidate"
        );
        let mut parent_a_events = policy_a.selector_decisions.clone();
        parent_a_events.extend(retry_a);

        // 3. Commit Parent A via scheduler prefix commit, promoting changed Worker into manager state.
        let mut indexed_outcomes = vec![
            Some(AssignmentExecutionOutcome {
                selection_decisions: parent_a_events.clone(),
                ..AssignmentExecutionOutcome::default()
            }),
            None,
        ];
        controller.commit_completed_selection_prefix(
            &indexed_outcomes,
            SupervisorRuntime::Codex,
            Path::new("/nonexistent-mars-cpo-refresh"),
        )?;

        // 4. Dispatch sequential legacy Parent B under Continue: Parent B must explicitly
        //    reselect and record its effective Worker binding so execution and ledger match.
        let policy_b = controller
            .assignment_policy(AssignmentBudgetPolicyRequest {
                assignment: &plan.assignments[1],
                requested_reasoning_effort: None,
                report: &budget_report,
                plan: &plan,
                requested_plan: &requested_plan,
                assignment_metadata: &assignment_metadata,
                catalog: &catalog,
                runtime: SupervisorRuntime::Codex,
            })?
            .context("legacy parent B dispatch policy")?;
        let parent_b_worker_event = policy_b
            .selector_decisions
            .iter()
            .find(|event| {
                event.role == AgentRole::Worker
                    && event.assignment_id.as_deref() == Some("legacy-parent-b")
            })
            .context("legacy parent B must record its effective Worker selection event")?;
        let parent_b_exec_plan = policy_b.apply(&plan);
        let parent_b_exec_worker = parent_b_exec_plan
            .role_models
            .get(&AgentRole::Worker)
            .context("parent B execution worker binding")?;
        let parent_b_event_choice = parent_b_worker_event
            .provenance
            .choice
            .as_ref()
            .context("parent B worker event choice")?;
        assert_eq!(
            parent_b_exec_worker.model.as_deref(),
            Some(parent_b_event_choice.candidate.model.as_str())
        );
        assert_eq!(
            parent_b_exec_worker.reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                parent_b_event_choice.candidate.effort
            ))
        );

        indexed_outcomes[1] = Some(AssignmentExecutionOutcome {
            selection_decisions: policy_b.selector_decisions.clone(),
            ..AssignmentExecutionOutcome::default()
        });
        controller.commit_completed_selection_prefix(
            &indexed_outcomes,
            SupervisorRuntime::Codex,
            Path::new("/nonexistent-mars-cpo-refresh"),
        )?;

        let mut all_decisions = resolution.decisions;
        all_decisions.extend(parent_a_events);
        all_decisions.extend(policy_b.selector_decisions);
        let ledger = super::super::selection_bridge::build_assignment_selection_ledger(
            &plan,
            &all_decisions,
            SupervisorRuntime::Codex,
        );
        let ledger_a = ledger
            .iter()
            .find(|entry| {
                entry.assignment_id == "legacy-parent-a" && entry.role == AgentRole::Worker
            })
            .context("ledger row for legacy-parent-a Worker")?;
        assert_eq!(ledger_a.selection_source, AssignmentSelectionSource::Retry);
        assert_eq!(
            ledger_a.selected_model.as_deref(),
            Some(retried_worker_a.model.as_str())
        );
        assert_eq!(
            ledger_a.selected_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                retried_worker_a.effort
            ))
        );
        let ledger_b = ledger
            .iter()
            .find(|entry| {
                entry.assignment_id == "legacy-parent-b" && entry.role == AgentRole::Worker
            })
            .context("ledger row for legacy-parent-b Worker")?;
        assert_eq!(ledger_b.selected_model, parent_b_exec_worker.model);
        assert_eq!(
            ledger_b.selected_reasoning_effort,
            parent_b_exec_worker.reasoning_effort
        );

        // Final role-binding aggregation must match parent-qualified nested Worker
        // retry events just like the ledger does, so Parent A's retried Worker binding
        // is retained rather than dropped in favor of Parent B alone.
        let aggregate = assignment_specific_worker_role_binding(&plan, &ledger, &all_decisions)
            .context("aggregate assignment-specific Worker binding")?;
        assert_eq!(
            aggregate.observation,
            RoleBindingObservation::AssignmentSpecific
        );
        assert_eq!(
            aggregate.resolved_model, None,
            "aggregate Worker binding must not falsely report Parent B as the sole model"
        );
        assert_eq!(aggregate.resolved_reasoning_effort, None);
        assert!(
            aggregate
                .unavailable_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("2 distinct")),
            "aggregate Worker binding must report both distinct Worker bindings: {:?}",
            aggregate.unavailable_reason
        );

        // Single-parent contrast: Parent A's nested Worker retry alone must still be
        // recognized by the aggregate binding projection.
        let parent_a_only_ledger = vec![ledger_a.clone()];
        let parent_a_aggregate =
            assignment_specific_worker_role_binding(&plan, &parent_a_only_ledger, &all_decisions)
                .context("Parent A single-binding aggregate Worker binding")?;
        assert_eq!(
            parent_a_aggregate.resolved_model.as_deref(),
            Some(retried_worker_a.model.as_str())
        );
        assert_eq!(
            parent_a_aggregate.resolved_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                retried_worker_a.effort
            ))
        );
        Ok(())
    }

    #[test]
    fn corrective_cycle_without_worker_retry_projects_current_cycle_worker_binding() -> Result<()> {
        let mut codex =
            CodexRuntimeModelCatalog::from_slugs(["gpt-6.3-astra", "gpt-6.2-sol", "gpt-5.6-sol"])?;
        codex.client_version = Some("0.179.0".to_string());
        let catalog = RuntimeModelCatalog::Codex(codex);
        let frozen = crate::selection::routing_policy::load_routing_policy(Path::new(env!(
            "CARGO_MANIFEST_DIR"
        )))?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen.clone()))?;
        let mut plan: SupervisorPlan = serde_json::from_value(json!({
            "task": "Update module A across corrective cycles",
            "assignments": [
                {
                    "id": "parent-a",
                    "role": "child_orchestrator",
                    "phase": "execution",
                    "task": "Delegate worker-a and worker-b",
                    "assigned_paths": ["src/a.rs", "src/b.rs"],
                    "worker_assignments": [
                        {
                            "id": "worker-a",
                            "role": "worker",
                            "assigned_paths": ["src/a.rs"]
                        },
                        {
                            "id": "worker-b",
                            "role": "worker",
                            "assigned_paths": ["src/b.rs"]
                        }
                    ]
                }
            ]
        }))?;
        let mut single_worker_plan = plan.clone();
        single_worker_plan.assignments[0]
            .worker_assignments
            .truncate(1);
        let schedule = vec![AssignmentScheduleEntry {
            assignment_id: "parent-a".to_string(),
            parent_assignment_id: None,
            depth: MIN_SUPERVISOR_DEPTH,
            flattened_index: 0,
        }];
        let shapes = AssignmentSelectionShapes::validate(&plan, &schedule, None)?;
        let proposal: crate::planning::TaskDecompositionProposal = serde_json::from_value(json!({
            "fragments": [
                {"id": "f1", "text": "Update module A"},
                {"id": "f2", "text": "Update module B"}
            ],
            "assignments": [
                {
                    "id": "worker-a",
                    "task": "Update module A",
                    "fragment_ids": ["f1"],
                    "assigned_paths": ["src/a.rs"],
                    "semantic_symbols": [],
                    "semantic_modules": []
                },
                {
                    "id": "worker-b",
                    "task": "Update module B",
                    "fragment_ids": ["f2"],
                    "assigned_paths": ["src/b.rs"],
                    "semantic_symbols": [],
                    "semantic_modules": []
                }
            ],
            "diagnostics": {"degraded": false, "notes": []},
            "disjointness": {"disjoint": true, "conflicts": []}
        }))?;
        let assessment =
            super::super::task_routing::assess_task_routing(&plan.task, &proposal, &frozen)?;
        let admission = SupervisorAdmissionPolicyInput {
            entrypoint_bound: 1,
            plan: SupervisorAdmissionConfig::default(),
            cli: SupervisorAdmissionConfig::default(),
            effective: SupervisorAdmissionConfig::default(),
            provider_inflight_bound: 1,
            provider_inflight_source: AdmissionInputSource::ConservativeDefault,
            quota_inflight_bound: None,
            quota_inflight_source: None,
            quota_config_path: None,
            host: SupervisorHostResourcePolicyInput {
                memory_available_mib: None,
                memory_available_source: AdmissionInputSource::ConservativeDefault,
                memory_per_child_mib: DEFAULT_HOST_MEMORY_PER_CHILD_MIB,
                memory_bound: None,
                fd_available: None,
                fd_available_source: AdmissionInputSource::ConservativeDefault,
                fds_per_child: DEFAULT_HOST_FDS_PER_CHILD,
                fd_bound: None,
                disk_available_mib: None,
                disk_available_source: AdmissionInputSource::ConservativeDefault,
                disk_per_child_mib: DEFAULT_HOST_DISK_PER_CHILD_MIB,
                disk_bound: None,
                fallback_children: DEFAULT_HOST_FALLBACK_CHILDREN,
                resolved_bound: 1,
            },
            resolved_bound: 1,
        };
        let resolved_objective_profile = default_resolved_objective_profile()?;
        let resolution =
            super::super::selection_bridge::initialize_supervisor_selection_with_shapes(
                &mut plan,
                SupervisorRuntime::Codex,
                &catalog,
                &admission,
                &AdvertisedCatalogSet::empty(),
                Some(&resolved_objective_profile),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&assessment),
                &shapes,
            )?;
        assert!(resolution.selection_preflight_failure.is_none());
        let state = resolution
            .automatic_state
            .context("automatic selection state")?;
        let initial_manager_state = state.clone();
        let mut controller = BudgetDegradationController::new_with_selection_state(
            1,
            Some(state),
            SupervisorRuntime::Codex,
        )?;
        let budget_report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
        let requested_plan = plan.clone();
        let assignment_metadata = AssignmentMetadata::default();

        // Cycle 1 (attempt 0 initial dispatch): Parent A records baseline Worker (Low).
        let mut parent_policy = controller
            .assignment_policy(AssignmentBudgetPolicyRequest {
                assignment: &plan.assignments[0],
                requested_reasoning_effort: None,
                report: &budget_report,
                plan: &plan,
                requested_plan: &requested_plan,
                assignment_metadata: &assignment_metadata,
                catalog: &catalog,
                runtime: SupervisorRuntime::Codex,
            })?
            .context("parent A dispatch policy")?;
        let baseline_worker = parent_policy
            .selector_decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .and_then(|event| event.provenance.choice.as_ref())
            .context("baseline Worker choice")?
            .candidate
            .clone();

        // Cycle 1 isolated nested Worker capacity retry (attempt 1) escalates Low -> Medium.
        let mut cycle1_worker_policy = parent_policy.clone();
        let cycle1_worker_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
            SupervisorRuntime::Codex,
            &catalog,
            &mut cycle1_worker_policy,
            "parent-a",
            "worker-a",
            1,
        )?;
        let escalated_worker = cycle1_worker_retry[0]
            .provenance
            .choice
            .as_ref()
            .context("escalated Cycle 1 Worker choice")?
            .candidate
            .clone();
        assert_ne!(
            escalated_worker, baseline_worker,
            "Cycle 1 Worker capacity retry must genuinely change effort"
        );

        // Same-cycle weekly continuation (attempt 2, even) stays inside Cycle 1, so Cycle 1's
        // isolated Worker retry (attempt 1) remains the active Worker binding.
        let mut cycle1_continuation_policy = parent_policy.clone();
        let cycle1_continuation = cycle1_continuation_policy.reselect(
            SupervisorRuntime::Codex,
            &catalog,
            SelectorReselectionRequest {
                roles: &[AgentRole::ChildOrchestrator],
                assignment_id: Some("parent-a"),
                attempt: 2,
                primary_cause: SupervisorSelectionEventCause::Retry,
                retry_count: 1,
                budget_signal: crate::selection::BudgetSignal::Continue,
                environment_rejections: &[],
            },
        )?;
        let mut cycle1_with_cont = resolution.decisions.clone();
        cycle1_with_cont.extend(parent_policy.selector_decisions.clone());
        cycle1_with_cont.extend(cycle1_worker_retry.clone());
        cycle1_with_cont.extend(cycle1_continuation.clone());
        let cycle1_ledger = super::super::selection_bridge::build_assignment_selection_ledger(
            &single_worker_plan,
            &cycle1_with_cont,
            SupervisorRuntime::Codex,
        );
        let cycle1_worker_row = cycle1_ledger
            .iter()
            .find(|entry| entry.assignment_id == "parent-a" && entry.role == AgentRole::Worker)
            .context("Cycle 1 ledger Worker row")?;
        assert_eq!(
            cycle1_worker_row.selected_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                escalated_worker.effort
            )),
            "same-cycle continuation (attempt 2) must keep Cycle 1's isolated Worker retry (attempt 1)"
        );
        let mut cycle1_commit_events = parent_policy.selector_decisions.clone();
        cycle1_commit_events.extend(cycle1_worker_retry.clone());
        cycle1_commit_events.extend(cycle1_continuation);
        let mut manager_cycle1 = initial_manager_state.clone();
        let cycle1_bindings = manager_cycle1.commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("parent-a"),
            Some(&baseline_worker),
            &cycle1_commit_events,
        )?;
        assert_eq!(
            manager_cycle1.selected_candidate_for(AgentRole::Worker),
            Some(escalated_worker.clone()),
            "same-cycle continuation (attempt 2) must commit Cycle 1's Worker retry into manager state"
        );
        assert_eq!(
            cycle1_bindings
                .model_overrides
                .get(&AgentRole::Worker)
                .and_then(|selection| selection.reasoning_effort.as_deref()),
            Some(super::super::selection_bridge::selector_effort_as_str(
                escalated_worker.effort
            ))
        );

        // Cycle 2 corrective retry (attempt 3, odd): Parent reselects ChildOrchestrator,
        // and Cycle 2's nested Worker succeeds at baseline effort without a capacity retry.
        let cycle2_parent_retry = parent_policy.reselect(
            SupervisorRuntime::Codex,
            &catalog,
            SelectorReselectionRequest {
                roles: &[AgentRole::ChildOrchestrator],
                assignment_id: Some("parent-a"),
                attempt: 3,
                primary_cause: SupervisorSelectionEventCause::Retry,
                retry_count: 1,
                budget_signal: crate::selection::BudgetSignal::Continue,
                environment_rejections: &[],
            },
        )?;
        let mut cycle2_no_worker_retry = resolution.decisions.clone();
        cycle2_no_worker_retry.extend(parent_policy.selector_decisions.clone());
        cycle2_no_worker_retry.extend(cycle1_worker_retry.clone());
        cycle2_no_worker_retry.extend(cycle2_parent_retry.clone());

        let cycle2_ledger = super::super::selection_bridge::build_assignment_selection_ledger(
            &plan,
            &cycle2_no_worker_retry,
            SupervisorRuntime::Codex,
        );
        let cycle2_worker_row = cycle2_ledger
            .iter()
            .find(|entry| entry.assignment_id == "parent-a" && entry.role == AgentRole::Worker)
            .context("Cycle 2 ledger Worker row")?;
        assert_eq!(
            cycle2_worker_row.selected_model.as_deref(),
            Some(baseline_worker.model.as_str()),
            "Cycle 2 without a Worker retry must report baseline model, not stale Cycle 1 escalation"
        );
        assert_eq!(
            cycle2_worker_row.selected_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                baseline_worker.effort
            )),
            "Cycle 2 without a Worker retry must report baseline effort, not stale Cycle 1 escalation"
        );
        let cycle2_aggregate =
            assignment_specific_worker_role_binding(&plan, &cycle2_ledger, &cycle2_no_worker_retry)
                .context("Cycle 2 aggregate Worker binding")?;
        assert_eq!(
            cycle2_aggregate.resolved_model.as_deref(),
            Some(baseline_worker.model.as_str())
        );
        assert_eq!(
            cycle2_aggregate.resolved_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                baseline_worker.effort
            ))
        );
        // Manager state replay must match the ledger: Cycle 1's superseded Worker
        // retry (attempt 1) is still validated for chain integrity, but must NOT
        // overwrite manager Worker state after Cycle 2's corrective parent start (attempt 3).
        let mut cycle2_no_retry_commit_events = parent_policy.selector_decisions.clone();
        cycle2_no_retry_commit_events.extend(cycle1_worker_retry.clone());
        cycle2_no_retry_commit_events.extend(cycle2_parent_retry.clone());
        let mut manager_cycle2_no_retry = initial_manager_state.clone();
        let cycle2_no_retry_bindings = manager_cycle2_no_retry
            .commit_completed_selection_events_for_assignment(
                SupervisorRuntime::Codex,
                Some("parent-a"),
                Some(&baseline_worker),
                &cycle2_no_retry_commit_events,
            )?;
        assert_eq!(
            manager_cycle2_no_retry.selected_candidate_for(AgentRole::Worker),
            Some(baseline_worker.clone()),
            "manager state must not retain stale Cycle 1 Worker retry after Cycle 2 correction"
        );
        assert_eq!(
            cycle2_no_retry_bindings
                .model_overrides
                .get(&AgentRole::Worker)
                .and_then(|selection| selection.reasoning_effort.as_deref()),
            Some(super::super::selection_bridge::selector_effort_as_str(
                baseline_worker.effort
            ))
        );

        // Contrast: if Cycle 2 itself performs a nested Worker retry (attempt 3), both ledger
        // and aggregate must project Cycle 2's escalated Worker binding.
        let mut cycle2_worker_policy = parent_policy.clone();
        let cycle2_worker_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
            SupervisorRuntime::Codex,
            &catalog,
            &mut cycle2_worker_policy,
            "parent-a",
            "worker-a",
            3,
        )?;
        let cycle2_escalated = cycle2_worker_retry[0]
            .provenance
            .choice
            .as_ref()
            .context("Cycle 2 escalated Worker choice")?
            .candidate
            .clone();
        let mut cycle2_retried_commit_events = cycle2_no_retry_commit_events;
        cycle2_retried_commit_events.extend(cycle2_worker_retry.clone());
        let mut manager_cycle2_retried = initial_manager_state;
        let cycle2_retried_bindings = manager_cycle2_retried
            .commit_completed_selection_events_for_assignment(
                SupervisorRuntime::Codex,
                Some("parent-a"),
                Some(&baseline_worker),
                &cycle2_retried_commit_events,
            )?;
        assert_eq!(
            manager_cycle2_retried.selected_candidate_for(AgentRole::Worker),
            Some(cycle2_escalated.clone()),
            "Cycle 2 active Worker retry (attempt 3) must commit into manager state"
        );
        assert_eq!(
            cycle2_retried_bindings
                .model_overrides
                .get(&AgentRole::Worker)
                .and_then(|selection| selection.reasoning_effort.as_deref()),
            Some(super::super::selection_bridge::selector_effort_as_str(
                cycle2_escalated.effort
            ))
        );
        let mut cycle2_with_worker_retry = cycle2_no_worker_retry;
        cycle2_with_worker_retry.extend(cycle2_worker_retry);
        let cycle2_retried_ledger =
            super::super::selection_bridge::build_assignment_selection_ledger(
                &single_worker_plan,
                &cycle2_with_worker_retry,
                SupervisorRuntime::Codex,
            );
        let cycle2_retried_row = cycle2_retried_ledger
            .iter()
            .find(|entry| entry.assignment_id == "parent-a" && entry.role == AgentRole::Worker)
            .context("Cycle 2 retried ledger Worker row")?;
        assert_eq!(
            cycle2_retried_row.selected_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                cycle2_escalated.effort
            ))
        );
        let cycle2_retried_aggregate = assignment_specific_worker_role_binding(
            &single_worker_plan,
            &cycle2_retried_ledger,
            &cycle2_with_worker_retry,
        )
        .context("Cycle 2 single-worker retried aggregate Worker binding")?;
        assert_eq!(
            cycle2_retried_aggregate
                .resolved_reasoning_effort
                .as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                cycle2_escalated.effort
            ))
        );

        // Same-cycle mixed-effort sibling contrast: when a delegating parent has two
        // authored Workers (worker-a and worker-b) and only worker-a escalates while
        // worker-b succeeds at baseline, the aggregate must report 2 distinct bindings
        // rather than misreporting worker-a's escalation as unanimous.
        let mixed_ledger = super::super::selection_bridge::build_assignment_selection_ledger(
            &plan,
            &cycle2_with_worker_retry,
            SupervisorRuntime::Codex,
        );
        let worker_a_row = mixed_ledger
            .iter()
            .find(|entry| {
                entry.assignment_id == "parent-a::worker-a" && entry.role == AgentRole::Worker
            })
            .context("mixed-effort ledger must retain sibling worker-a row")?;
        assert_eq!(
            worker_a_row.selection_source,
            AssignmentSelectionSource::Retry
        );
        assert_eq!(
            worker_a_row.selected_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                cycle2_escalated.effort
            ))
        );
        let worker_b_row = mixed_ledger
            .iter()
            .find(|entry| {
                entry.assignment_id == "parent-a::worker-b" && entry.role == AgentRole::Worker
            })
            .context("mixed-effort ledger must retain sibling worker-b baseline row")?;
        assert_eq!(
            worker_b_row.selection_source,
            AssignmentSelectionSource::Automatic
        );
        assert_eq!(
            worker_b_row.selected_reasoning_effort.as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                baseline_worker.effort
            ))
        );
        let mixed_aggregate = assignment_specific_worker_role_binding(
            &plan,
            &mixed_ledger,
            &cycle2_with_worker_retry,
        )
        .context("mixed-effort sibling aggregate Worker binding")?;
        assert_eq!(
            mixed_aggregate.resolved_model, None,
            "mixed-effort siblings in the same cycle must not claim a unanimous Worker model"
        );
        assert_eq!(mixed_aggregate.resolved_reasoning_effort, None);
        assert!(
            mixed_aggregate
                .unavailable_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("2 distinct")),
            "expected 2 distinct bindings for mixed-effort siblings: {:?}",
            mixed_aggregate.unavailable_reason
        );

        // If worker-b ALSO escalates to the same effort in Cycle 2, all authored siblings
        // share that effort, so the aggregate truthfully reports it as unanimous.
        let mut worker_b_policy = parent_policy.clone();
        let worker_b_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
            SupervisorRuntime::Codex,
            &catalog,
            &mut worker_b_policy,
            "parent-a",
            "worker-b",
            3,
        )?;
        let mut both_escalated_events = cycle2_with_worker_retry;
        both_escalated_events.extend(worker_b_retry);
        let both_escalated_ledger =
            super::super::selection_bridge::build_assignment_selection_ledger(
                &plan,
                &both_escalated_events,
                SupervisorRuntime::Codex,
            );
        let both_escalated_aggregate = assignment_specific_worker_role_binding(
            &plan,
            &both_escalated_ledger,
            &both_escalated_events,
        )
        .context("unanimous sibling escalation aggregate Worker binding")?;
        assert_eq!(
            both_escalated_aggregate
                .resolved_reasoning_effort
                .as_deref(),
            Some(super::super::selection_bridge::selector_effort_as_str(
                cycle2_escalated.effort
            ))
        );
        Ok(())
    }

    #[test]
    fn selection_event_serialization_is_strict_and_retains_execution_context() -> Result<()> {
        let event = SupervisorSelectionEvent {
            assignment_id: Some("assignment-a".to_string()),
            parent_assignment_id: None,
            attempt: 2,
            role: AgentRole::Worker,
            primary_cause: SupervisorSelectionEventCause::Retry,
            provenance: automatic_provenance()?,
        };

        let value = serde_json::to_value(&event)?;
        assert_eq!(value["assignment_id"], "assignment-a");
        assert_eq!(value["attempt"], 2);
        assert_eq!(value["role"], "worker");
        assert_eq!(value["primary_cause"], "retry");
        assert_eq!(
            serde_json::from_value::<SupervisorSelectionEvent>(value.clone())?,
            event
        );

        let mut unexpected = value;
        unexpected
            .as_object_mut()
            .context("serialized event object")?
            .insert("unexpected".to_string(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<SupervisorSelectionEvent>(unexpected).is_err());
        Ok(())
    }

    #[test]
    fn empty_role_model_test_catalog_supports_verified_automatic_selection() -> Result<()> {
        let (temporary, repo) = initialized_repository();
        let (mut plan, assessment, frozen) = assessed_selection_fixture()?;
        let _policy = crate::selection::routing_policy::bind_routing_policy(Some(frozen))?;
        let catalog = test_runtime_model_catalog(&plan, SupervisorRuntime::Codex)?;
        let priors = crate::selection::built_in_prior_dataset()?;
        let RuntimeModelCatalog::Codex(codex_catalog) = &catalog else {
            bail!("Codex test runtime did not produce a Codex catalog")
        };
        for prior in priors
            .models
            .iter()
            .filter(|prior| prior.runtime == "codex")
            .filter(|prior| {
                crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(&prior.model)
            })
        {
            assert!(codex_catalog.contains(&prior.model));
        }
        let admission = SupervisorAdmissionPolicyInput::resolve(
            &repo,
            1,
            SupervisorAdmissionConfig::default(),
            SupervisorAdmissionConfig::default(),
        )?;

        let resolved_objective_profile = default_resolved_objective_profile()?;
        let resolution =
            super::super::selection_bridge::initialize_supervisor_selection_with_assessment(
                &mut plan,
                SupervisorRuntime::Codex,
                &catalog,
                &admission,
                &AdvertisedCatalogSet::empty(),
                Some(&resolved_objective_profile),
                SupervisorQuotaSelectionInput::default(),
                None,
                &[],
                Some(&assessment),
            )?;

        assert_eq!(resolution.mode, SupervisorSelectionMode::Automatic);
        assert_eq!(resolution.decisions.len(), 5);
        assert!(resolution.selection_preflight_failure.is_none());
        assert_eq!(plan.role_models.len(), 5);
        drop(temporary);
        Ok(())
    }

    #[test]
    fn verified_automatic_preparation_separates_requested_and_effective_plans() -> Result<()> {
        let (temporary, repo) = initialized_repository();
        let mut plan = test_plan();
        plan.assignments = vec![OrchestratorAssignment {
            assignment_shape: None,
            id: "assignment-a".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from(SELECTOR_TEST_TARGET)],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }];
        let requested_plan = plan.clone();
        let catalog = test_runtime_model_catalog(&plan, SupervisorRuntime::Codex)?;
        #[cfg(target_os = "linux")]
        let _cam = install_positive_injected_cam_fixture(&temporary, &catalog)?;
        let mut plan_metadata = SupervisorPlanMetadata::default();
        let _routing_policy =
            crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut plan_metadata)?;
        let options =
            predispatch_options(&repo, temporary.path(), "automatic-requested-plan-identity");

        let prepared = prepare_supervisor_run(
            LoadedSupervisorPlan {
                plan,
                consultant: SupervisorConsultantPlan::default(),
                assignment_metadata: AssignmentMetadata::new(),
                plan_metadata,
            },
            &options,
            1,
            SupervisorExecutionRuntime::Verified,
            SupervisorWorktreeCreation::ExistingOnly,
            Ok(catalog),
        )?;

        assert_eq!(prepared.requested_plan, requested_plan);
        assert!(prepared.requested_plan.role_models.is_empty());
        assert_eq!(
            prepared.requested_plan.review_lenses,
            requested_plan.review_lenses
        );
        let expected_roles = BTreeSet::from([
            AgentRole::Supervisor,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
            AgentRole::ChildOrchestrator,
        ]);
        let actual_roles: BTreeSet<_> = prepared.plan.role_models.keys().copied().collect();
        assert_eq!(actual_roles, expected_roles);
        assert!(actual_roles.contains(&AgentRole::Supervisor));
        assert!(actual_roles.contains(&AgentRole::GateClassifier));
        assert!(actual_roles.contains(&AgentRole::Auditor));
        assert!(actual_roles.contains(&AgentRole::ChildOrchestrator));
        assert!(!actual_roles.contains(&AgentRole::Researcher));
        assert_ne!(prepared.plan, prepared.requested_plan);
        Ok(())
    }

    #[test]
    fn fail_closed_debug_selection_is_persisted_before_any_external_dispatch() -> Result<()> {
        let (temporary, repo) = initialized_repository();
        let mut plan = test_plan();
        plan.assignments = vec![OrchestratorAssignment {
            assignment_shape: None,
            id: "assignment-a".to_string(),
            phase: AssignmentPhase::Execution,
            runtime: None,
            role: AgentRole::ChildOrchestrator,
            role_category: None,
            selection_source: None,
            assigned_paths: vec![PathBuf::from(SELECTOR_TEST_TARGET)],
            semantic_symbols: Vec::new(),
            semantic_modules: Vec::new(),
            task: None,
            worker_assignments: Vec::new(),
            environment_requirements: Vec::new(),
            licensed_breakage: None,
            notes: None,
            decision_refs: Vec::new(),
        }];
        let priors = crate::selection::built_in_prior_dataset()?;
        let ineligible = priors
            .models
            .iter()
            .find(|prior| {
                prior.runtime == "codex"
                    && prior
                        .prohibited_authority_roles
                        .contains(&crate::selection::AuthorityRole::ReviewAuditor)
            })
            .context("ineligible auditor prior")?;
        plan.role_models.insert(
            AgentRole::Auditor,
            role_selection(&ineligible.model, "high"),
        );
        let original_role_models = plan.role_models.clone();
        let catalog = RuntimeModelCatalog::Codex(CodexRuntimeModelCatalog::from_slugs(
            priors
                .models
                .iter()
                .filter(|prior| prior.runtime == "codex")
                .map(|prior| prior.model.clone()),
        )?);
        #[cfg(target_os = "linux")]
        let _cam = install_positive_injected_cam_fixture(&temporary, &catalog)?;
        let admission = SupervisorAdmissionPolicyInput::resolve(
            &repo,
            1,
            SupervisorAdmissionConfig::default(),
            SupervisorAdmissionConfig::default(),
        )?;
        let mut plan_metadata = SupervisorPlanMetadata::default();
        let _routing_policy =
            crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut plan_metadata)?;
        let mut bridge_plan = plan.clone();
        let resolved_objective_profile = default_resolved_objective_profile()?;
        let bridge_resolution = initialize_supervisor_selection_with_assessment(
            &mut bridge_plan,
            SupervisorRuntime::Codex,
            &catalog,
            &admission,
            &AdvertisedCatalogSet::empty(),
            Some(&resolved_objective_profile),
            SupervisorQuotaSelectionInput::default(),
            None,
            &[],
            plan_metadata.task_routing_assessment.as_ref(),
        )?;
        assert_eq!(bridge_plan.role_models, original_role_models);
        assert!(bridge_resolution.selection_preflight_failure.is_some());
        let options = predispatch_options(
            &repo,
            temporary.path(),
            "selection-fail-closed-before-dispatch",
        );
        let run_id = options.run_id.clone();
        let calls = AtomicUsize::new(0);
        let runner =
            |_command: &ExternalAgentCommand,
             _cancellation: &ProcessCancellation,
             _review_runtime: Option<ExternalPreActionReviewRuntime<'_>>| {
                calls.fetch_add(1, Ordering::SeqCst);
                panic!("selection preflight failure must prevent external dispatch")
            };

        let report = run_supervisor_plan_with_runner_and_creation(
            LoadedSupervisorPlan {
                plan,
                consultant: SupervisorConsultantPlan::default(),
                assignment_metadata: AssignmentMetadata::new(),
                plan_metadata,
            },
            options,
            1,
            SupervisorExecutionRuntime::Verified,
            SupervisorWorktreeCreation::ExistingOnly,
            Ok(catalog),
            &runner,
        )?;

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!report.success);
        assert!(!report.publishable);
        assert!(report.environment_failures.is_empty());
        assert!(report.findings.iter().any(|finding| {
            finding.severity == FindingSeverity::Error
                && finding.message.contains("selection preflight failed")
        }));
        let profile = report
            .role_economics_profile
            .as_ref()
            .context("selection failure economics profile")?;
        assert_eq!(profile.overridden_roles, vec![AgentRole::Auditor]);
        assert_eq!(
            profile.role_models.len(),
            provisional_default_role_models().len()
        );
        let normalized_auditor = &profile.role_models[&AgentRole::Auditor];
        assert_eq!(
            normalized_auditor.model,
            original_role_models[&AgentRole::Auditor].model
        );
        assert_eq!(
            normalized_auditor.reasoning_effort,
            original_role_models[&AgentRole::Auditor].reasoning_effort
        );
        let events = &profile
            .execution
            .as_ref()
            .context("selection failure execution metadata")?
            .selection_decisions;
        let required_roles = BTreeSet::from([
            AgentRole::Supervisor,
            AgentRole::GateClassifier,
            AgentRole::Auditor,
            AgentRole::ChildOrchestrator,
        ]);
        assert_eq!(events.len(), required_roles.len());
        let event_roles: BTreeSet<_> = events.iter().map(|event| event.role).collect();
        assert_eq!(event_roles, required_roles);
        assert!(!event_roles.contains(&AgentRole::Researcher));
        let auditor_event = events
            .iter()
            .find(|event| event.role == AgentRole::Auditor)
            .context("persisted fail-closed auditor selection event")?;
        assert_eq!(
            auditor_event.primary_cause,
            SupervisorSelectionEventCause::DebugOverride
        );
        assert_eq!(
            auditor_event.provenance.status,
            crate::selection::DecisionStatus::FailClosed
        );
        assert!(auditor_event.provenance.choice.is_none());
        assert!(!auditor_event.provenance.candidate_set.is_empty());
        let ledger = &profile
            .execution
            .as_ref()
            .context("selection failure execution metadata")?
            .assignment_selection_ledger;
        assert!(ledger.iter().any(|entry| {
            entry.assignment_id == "assignment-a"
                && entry.role == AgentRole::Auditor
                && entry.selection_source == AssignmentSelectionSource::PlanRoleModels
                && entry.selected_model.is_none()
                && entry.evidence_gap.is_some()
                && !entry.rejected_candidates.is_empty()
        }));

        let reader = ArtifactRunReader::open(&repo, RunArtifactFamily::Supervise, &run_id)?;
        let persisted = read_supervisor_final_report(&reader)?;
        assert_eq!(persisted, report);
        let persisted_ledger: AssignmentSelectionLedger = serde_json::from_slice(
            &reader
                .read(Path::new(SELECTION_LEDGER_RELATIVE))
                .context("read persisted selection ledger")?,
        )?;
        assert_eq!(
            persisted_ledger.schema_version,
            ASSIGNMENT_SELECTION_LEDGER_SCHEMA_VERSION
        );
        assert_eq!(persisted_ledger.entries, *ledger);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    mod account_observe_wire {
        use super::*;
        use coding_agent_manager_lib::account_authority::{
            CategoryObservation, ModelsObservation, ObservationOutcome, ObservedModel,
        };
        use coding_agent_manager_lib::error::Error as CamError;
        use coding_agent_manager_lib::model::{
            Account, AuthKind, InstallState, Maturity, ProviderDescriptor, QuotaSnapshot,
            StoredAccountMaterial, StoredAccountMetadata,
        };
        use coding_agent_manager_lib::paths::stored_accounts_path;
        use coding_agent_manager_lib::providers::ProviderAdapter;

        fn vm_cam_catalog_fixture(provider: &str) -> Result<crate::macos_vm_cam::VmCamCatalog> {
            use coding_agent_manager_lib::account_authority::{
                ModelAccessOutcome, ModelCatalogProvenance, ModelCatalogSourceKind,
                SelectedAccountBinding,
            };
            let binding = SelectedAccountBinding {
                provider_id: provider.into(),
                account_id: "host-selected".into(),
                account_incarnation: "0123456789abcdef0123456789abcdef".into(),
                selection_revision: 7,
            };
            let observation = AccountObserveResult {
                binding: binding.clone(),
                observed_at: "2026-12-24T00:00:00Z".into(),
                auth: None,
                models: Some(CategoryObservation::observed(ModelsObservation {
                    models: vec![ObservedModel {
                        model_id: "claude-sonnet-4-6".into(),
                        supported_efforts: Some(vec!["xhigh".into(), "high".into()]),
                        default_effort: Some("high".into()),
                        access: ModelAccessOutcome::UnknownAccess,
                    }],
                    provenance: Some(ModelCatalogProvenance {
                        source_kind: ModelCatalogSourceKind::ManagedHomeCache,
                        fetched_at: Some("2026-12-24T00:00:00Z".into()),
                        client_version: Some("2.1.0".into()),
                        stale: false,
                        principal_binding: None,
                        access_basis: None,
                    }),
                })),
                quota: None,
            };
            Ok(crate::macos_vm_cam::VmCamCatalog::from_observation(
                "host-authority",
                &binding,
                &observation,
            )?)
        }

        fn account_observation_fixture(provider: &str, account: &str) -> AccountObserveResult {
            AccountObserveResult {
                binding: coding_agent_manager_lib::account_authority::SelectedAccountBinding {
                    provider_id: provider.into(),
                    account_id: account.into(),
                    account_incarnation: format!("incarnation-{account}"),
                    selection_revision: 3,
                },
                observed_at: "2026-12-24T00:00:00Z".into(),
                auth: None,
                models: None,
                quota: None,
            }
        }

        #[test]
        fn normal_intake_keeps_every_registered_account_of_a_runtime_competing() -> Result<()> {
            let qualify = |_runtime: SupervisorRuntime| Ok(PathBuf::from("/bin/true"));
            let (observed, reasons) = normal_intake_account_observations(
                [SupervisorRuntime::Codex, SupervisorRuntime::ClaudeCode],
                qualify,
                |runtime| {
                    Ok(match runtime {
                        SupervisorRuntime::Codex => vec![
                            account_observation_fixture("codex-cli", "work"),
                            account_observation_fixture("codex-cli", "personal"),
                        ],
                        _ => Vec::new(),
                    })
                },
            )?;
            let accounts: Vec<_> = observed
                .iter()
                .map(|(runtime, observation)| (*runtime, observation.binding.account_id.as_str()))
                .collect();
            assert_eq!(
                accounts,
                vec![
                    (SupervisorRuntime::Codex, "work"),
                    (SupervisorRuntime::Codex, "personal"),
                ]
            );
            // A runtime with no complete account is still reported, not dropped.
            assert!(reasons.contains("no_selected_account"));
            assert!(reasons.contains("claude-code"));

            // The legacy single-observation entry point is unchanged.
            let (legacy, _) =
                normal_intake_observations([SupervisorRuntime::Codex], qualify, |_| {
                    Ok(Some(account_observation_fixture("codex-cli", "only")))
                })?;
            assert_eq!(legacy.len(), 1);
            assert_eq!(legacy[0].1.binding.account_id, "only");

            // Nothing launchable anywhere still refuses before dispatch.
            assert!(normal_intake_account_observations(
                [SupervisorRuntime::Codex],
                qualify,
                |_| Ok(Vec::new()),
            )
            .is_err());
            Ok(())
        }

        #[test]
        fn vm_cam_intake_preserves_host_metadata_without_guest_authentication() -> Result<()> {
            let catalog = vm_cam_catalog_fixture("claude-code")?;
            let (runtime, observation) = vm_cam_observation_from_catalog(&catalog)?;
            assert_eq!(runtime, SupervisorRuntime::ClaudeCode);
            assert_eq!(observation.binding, catalog.binding);
            assert_eq!(observation.observed_at, catalog.observed_at);
            assert_eq!(
                observation.models.unwrap().content,
                Some(catalog.models.clone())
            );
            assert!(observation.auth.is_none());
            assert!(observation.quota.is_none());

            let mut tampered = catalog.clone();
            tampered.models.models[0].supported_efforts = Some(vec!["low".into()]);
            assert!(vm_cam_observation_from_catalog(&tampered).is_err());
            assert!(
                vm_cam_observation_from_catalog(&vm_cam_catalog_fixture("codex-cli")?).is_err()
            );
            Ok(())
        }

        #[test]
        fn vm_cam_intake_never_observes_ambient_guest_accounts() -> Result<()> {
            // An ambient observation would fail through this stub. Neither a
            // different provider nor failed executable qualification may use it.
            let _ambient = activate_stub(true, SchedulerObserveStubMode::ObserveError);
            let catalog = vm_cam_catalog_fixture("claude-code")?;
            let _attached = TestVmCamAttachmentGuard::bind(Some(catalog.clone()));
            let run = RunId::new("vm-cam-intake-host-account")?;
            let accounts = account_observations_for_selection(
                SupervisorRuntime::ClaudeCode,
                Some(run.as_str()),
            )?;
            assert_eq!(accounts, vec![vm_cam_observation_from_catalog(&catalog)?]);
            assert!(
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?.is_none()
            );
            assert!(account_observations_for_selection(SupervisorRuntime::Codex, None).is_err());
            let frozen = crate::account_authority::claude_run_account_binding(run.as_str())
                .context("host launch binding")?;
            assert_eq!(
                frozen.authority_id.as_deref(),
                Some(catalog.authority_id.as_str())
            );
            assert!(frozen.matches_selected_binding(&catalog.binding));
            assert!(frozen.authority_socket.is_none());

            let root = tempfile::tempdir()?;
            let error = discover_normal_intake_observations_filtered(
                root.path(),
                None,
                None,
                false,
                &[(
                    SupervisorRuntime::ClaudeCode,
                    root.path().join("missing-claude"),
                )],
            )
            .expect_err("missing attached executable must fail closed");
            let detail = format!("{error:#}");
            assert!(detail.contains("claude-code"), "{detail}");
            assert!(!detail.contains("codex"), "{detail}");
            crate::account_authority::admit_claude_run_account_binding(run.as_str(), None);
            Ok(())
        }

        #[test]
        fn vm_cam_intake_expired_attachment_refuses_before_ambient_discovery() -> Result<()> {
            let _attached = TestVmCamAttachmentGuard::bind(None);
            assert!(
                account_observation_for_launch_runtime(SupervisorRuntime::ClaudeCode, None)
                    .is_err()
            );
            assert!(account_observations_for_selection(SupervisorRuntime::Fake, None).is_err());
            assert!(discover_normal_intake_observations_filtered(
                Path::new("."),
                None,
                None,
                false,
                &[],
            )
            .is_err());
            Ok(())
        }

        #[test]
        fn vm_cam_intake_catalog_acquisition_refuses_changed_receipt() -> Result<()> {
            let catalog = vm_cam_catalog_fixture("claude-code")?;
            let _attached = TestVmCamAttachmentGuard::bind(Some(catalog.clone()));
            let (_, observation) = vm_cam_observation_from_catalog(&catalog)?;
            let root = tempfile::tempdir()?;
            let policy = crate::selection::routing_policy::load_routing_policy(root.path())?;
            let selected =
                super::super::super::selection_bridge::selected_launch_from_account_observation(
                    crate::selection::CandidateKey {
                        runtime: "claude-code".into(),
                        account_id: None,
                        model: "claude-sonnet-4-6".into(),
                        effort: crate::selection::ReasoningEffort::High,
                    },
                    &observation,
                    &policy,
                    super::super::super::selection_bridge::routing_features_from_plan(
                        &super::test_plan(),
                    ),
                    None,
                )?;
            let mut options =
                super::predispatch_options(root.path(), root.path(), "vm-cam-receipt-revalidation");
            options.runtime = SupervisorRuntime::ClaudeCode;
            assert!(acquire_supervisor_catalog_guard(&options)?.is_none());
            assert_eq!(
                acquire_normal_intake_catalog(&options, &selected, &policy)
                    .map_err(|failure| anyhow!(failure.summary))?,
                RuntimeModelCatalog::OperatorDeclared,
            );
            let mut changed_digest = selected.clone();
            changed_digest.catalog_digest = "different-observation".into();
            assert!(acquire_normal_intake_catalog(&options, &changed_digest, &policy).is_err());
            let mut changed_host = selected;
            changed_host.catalog_revision = "different-host-envelope".into();
            assert!(acquire_normal_intake_catalog(&options, &changed_host, &policy).is_err());
            crate::account_authority::admit_claude_run_account_binding(
                options.run_id.as_str(),
                None,
            );
            Ok(())
        }

        enum SchedulerObserveStubMode {
            ObservedModels,
            ObservedSynthetic(ObservedModel),
            ObserveError,
        }

        struct SchedulerObserveStub {
            id: &'static str,
            mode: SchedulerObserveStubMode,
        }

        impl ProviderAdapter for SchedulerObserveStub {
            fn id(&self) -> &'static str {
                self.id
            }

            fn descriptor(&self) -> ProviderDescriptor {
                ProviderDescriptor {
                    id: self.id.to_string(),
                    display_name: self.id.to_string(),
                    vendor: "test".to_string(),
                    auth_kinds: vec![AuthKind::OAuth],
                    maturity: Maturity::Experimental,
                    install_state: InstallState::Unknown,
                    capabilities: Vec::new(),
                }
            }

            fn config_paths(&self) -> Vec<PathBuf> {
                Vec::new()
            }

            fn detect(&self) -> InstallState {
                InstallState::Unknown
            }

            fn list_accounts(&self) -> coding_agent_manager_lib::error::Result<Vec<Account>> {
                Ok(Vec::new())
            }

            fn activate_account(
                &self,
                _account_id: &str,
            ) -> coding_agent_manager_lib::error::Result<()> {
                Err(CamError::NotImplemented("activate"))
            }

            fn quota_for_account(
                &self,
                _account: &StoredAccountMetadata,
            ) -> coding_agent_manager_lib::error::Result<Vec<QuotaSnapshot>> {
                Ok(Vec::new())
            }

            fn observe_models_for_account(
                &self,
                _account: &StoredAccountMetadata,
            ) -> coding_agent_manager_lib::error::Result<CategoryObservation<ModelsObservation>>
            {
                match &self.mode {
                    SchedulerObserveStubMode::ObservedModels => {
                        Ok(CategoryObservation::observed(ModelsObservation {
                            provenance: None,
                            models: vec![ObservedModel {
    access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                                model_id: FRONTIER_PROFILE_MODEL.to_string(),
                                supported_efforts: Some(vec![
                                    "high".to_string(),
                                    "xhigh".to_string(),
                                ]),
                                default_effort: Some("high".to_string()),
                            }],
                        }))
                    }
                    SchedulerObserveStubMode::ObservedSynthetic(model) => {
                        Ok(CategoryObservation::observed(ModelsObservation {
                            provenance: None,
                            models: vec![model.clone()],
                        }))
                    }
                    SchedulerObserveStubMode::ObserveError => Err(CamError::ConfigRead {
                        provider: self.id.to_string(),
                        reason: "scheduler observe stub refused models".to_string(),
                    }),
                }
            }
        }

        fn synthetic_prior_observed_model(prior: &crate::selection::ModelPrior) -> ObservedModel {
            let mut efforts = std::collections::BTreeSet::new();
            for fit in &prior.class_fit {
                efforts.insert(fit.effort.as_str().to_string());
            }
            for evidence in &prior.authority_evidence {
                efforts.insert(evidence.effort.as_str().to_string());
            }
            for effort in &prior.strong_gate_fallback_efforts {
                efforts.insert(effort.as_str().to_string());
            }
            ObservedModel {
                access:
                    coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                model_id: prior.model.clone(),
                supported_efforts: if efforts.is_empty() {
                    None
                } else {
                    Some(efforts.into_iter().collect())
                },
                default_effort: None,
            }
        }

        fn isolated_registry() -> (tempfile::TempDir, StoredAccountRegistry) {
            let root = tempfile::tempdir().expect("isolated CAM data dir");
            let data_dir = root.path().join("data");
            let registry = StoredAccountRegistry::new(stored_accounts_path(&data_dir));
            (root, registry)
        }

        fn seed_complete_account(registry: &StoredAccountRegistry, selected: bool) {
            registry
                .begin_add(
                    "codex-cli",
                    "work",
                    "Work",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin add");
            registry
                .complete_add("codex-cli", "work")
                .expect("complete add");
            if selected {
                registry
                    .select_complete_revision("codex-cli", "work", None)
                    .expect("select complete account");
            }
        }

        fn activate_stub(selected: bool, mode: SchedulerObserveStubMode) -> CamObserveTestGuard {
            activate_stub_with_version(selected, mode, CAM_FIXTURE_CODEX_VERSION)
        }

        fn activate_stub_with_version(
            selected: bool,
            mode: SchedulerObserveStubMode,
            trusted_codex_version: &'static str,
        ) -> CamObserveTestGuard {
            let (root, registry) = isolated_registry();
            if selected {
                seed_complete_account(&registry, true);
            }
            activate_cam_observe_test_harness(CamObserveTestHarness {
                trusted_codex_version,
                registry,
                secondary_adapter: None,
                adapter: Box::new(SchedulerObserveStub {
                    id: "codex-cli",
                    mode,
                }),
                advertised: None,
                resolved_auditor: None,
                _root: root,
            })
        }

        fn prepared_codex_request<'a>(
            repo: &'a Path,
            catalog: &'a RuntimeModelCatalogAcquisition,
            admission: &'a SupervisorAdmissionPolicyInput,
        ) -> PreparedSupervisorSelectionRequest<'a> {
            PreparedSupervisorSelectionRequest {
                assignment_shapes: None,
                repo,
                current_run: None,
                runtime: SupervisorRuntime::Codex,
                codex_bin: None,
                execution_runtime: SupervisorExecutionRuntime::Verified,
                runtime_model_catalog: catalog,
                admission_policy_input: admission,
                quota: SupervisorQuotaSelectionInput::default(),
            }
        }

        fn prepared_selection_fixture() -> Result<(
            tempfile::TempDir,
            PathBuf,
            RuntimeModelCatalogAcquisition,
            SupervisorAdmissionPolicyInput,
            SupervisorPlan,
            SupervisorPlanMetadata,
        )> {
            let (temporary, repo) = super::initialized_repository();
            let plan = super::test_plan();
            let catalog: RuntimeModelCatalogAcquisition = Ok(
                super::super::super::test_runtime_model_catalog(&plan, SupervisorRuntime::Codex)?,
            );
            let admission = SupervisorAdmissionPolicyInput::resolve(
                &repo,
                1,
                SupervisorAdmissionConfig::default(),
                SupervisorAdmissionConfig::default(),
            )?;
            let plan_metadata = SupervisorPlanMetadata {
                resolved_objective_profile: Some(super::default_resolved_objective_profile()?),
                ..SupervisorPlanMetadata::default()
            };
            Ok((temporary, repo, catalog, admission, plan, plan_metadata))
        }

        #[test]
        fn captured_cam_fixture_keeps_child_custody_and_restores_destination() -> Result<()> {
            use crate::account_authority::{codex_run_account_binding, CodexRunAccountBinding};

            let parent_guard = activate_stub(true, SchedulerObserveStubMode::ObservedModels);
            let captured = captured_cam_observe_test_harness().context("parent CAM fixture")?;
            let root = captured._root.path().to_path_buf();
            let registry_path = captured.registry.metadata_path().to_path_buf();
            let expected = captured
                .registry
                .selected_binding("codex-cli")?
                .context("parent selected Codex account")?;
            let authority = authority_id_for(&registry_path);
            let child_root = root.clone();
            thread::scope(|scope| -> Result<()> {
                scope
                    .spawn(|| assert!(captured_cam_observe_test_harness().is_none()))
                    .join()
                    .map_err(|_| anyhow!("unrelated sibling panicked"))?;
                // The capture, then the destination guard, must own the real
                // registry and TempDir after the coordinator's guard is gone.
                drop(parent_guard);
                assert!(root.exists());
                scope
                    .spawn(move || -> Result<()> {
                        assert!(captured_cam_observe_test_harness().is_none());
                        let destination_guard =
                            activate_stub(true, SchedulerObserveStubMode::ObservedModels);
                        let destination =
                            account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?
                                .context("destination selected account")?;
                        let result = (|| -> Result<()> {
                            let _inherited =
                                install_captured_cam_observe_test_harness(Some(captured));
                            let run = "captured-cam-child-owned-registry";
                            let observed = account_observation_for_launch_runtime(
                                SupervisorRuntime::Codex,
                                Some(run),
                            )?
                            .context("inherited selected account")?;
                            assert_eq!(observed.binding, expected);
                            let Some(CodexRunAccountBinding::Selected(frozen)) =
                                codex_run_account_binding(run)
                            else {
                                bail!("child observation did not freeze its genuine selection");
                            };
                            assert_eq!(frozen.to_selected_binding(), expected);
                            assert_eq!(frozen.authority_id, authority);
                            assert!(child_root.exists());
                            assert!(registry_path.exists());
                            bail!("injected child scope exit after genuine observation")
                        })();
                        assert_eq!(
                            result.unwrap_err().to_string(),
                            "injected child scope exit after genuine observation"
                        );
                        assert!(!child_root.exists());
                        let restored =
                            account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?
                                .context("restored destination account")?;
                        assert_eq!(restored.binding, destination.binding);
                        drop(destination_guard);
                        assert!(captured_cam_observe_test_harness().is_none());
                        Ok(())
                    })
                    .join()
                    .map_err(|_| anyhow!("inherited child panicked"))??;
                Ok(())
            })?;
            assert!(!root.exists());
            Ok(())
        }

        #[test]
        fn captured_cam_fixture_reobserves_drift_before_frozen_review() -> Result<()> {
            let _cam = activate_stub(true, SchedulerObserveStubMode::ObservedModels);
            let (_temporary, repo, catalog, admission, mut plan, mut metadata) =
                prepared_selection_fixture()?;
            let mut worker = super::terminal_worker_assignment("captured-review-worker");
            worker.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            plan.assignments = vec![worker];
            let _routing_policy =
                crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut metadata)?;
            let run = RunId::new("captured-cam-live-review-drift")?;
            let mut request = prepared_codex_request(&repo, &catalog, &admission);
            request.current_run = Some(&run);
            let initial = initialize_supervisor_selection_from_prepared_metadata(
                &mut plan,
                &mut metadata,
                request,
            )?;
            assert!(initial.selection_preflight_failure.is_none());
            let baseline = initial
                .decisions
                .iter()
                .find(|decision| decision.role == AgentRole::Auditor)
                .context("genuine assessed Auditor decision")?
                .clone();
            let lens = plan
                .review_lenses
                .first()
                .context("resolved review lens")?
                .clone();
            let effort = lens
                .backend
                .reasoning_effort()
                .context("resolved fixture lens effort")?
                .to_string();
            let supplied_catalog = catalog
                .as_ref()
                .map_err(|_| anyhow!("fixture catalog is unavailable"))?;
            let expected = super::super::super::selection_bridge::frozen_review_account_binding(
                SupervisorRuntime::Codex,
                run.as_str(),
            )?
            .context("frozen selected review account")?;
            let expected_account = (&expected).into();
            let observed = account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?
                .context("original selected account observation")?;
            // Establish the ordinary review contract before introducing drift.
            super::super::super::selection_bridge::select_authored_review_lens(
                &lens,
                &effort,
                SupervisorRuntime::Codex,
                supplied_catalog,
                &baseline.provenance,
                super::super::super::selection_bridge::ReviewLensAccount::Selected {
                    observation: &observed,
                    expected_binding: &expected_account,
                },
                SupervisorQuotaSelectionInput::default(),
            )?;
            let captured =
                captured_cam_observe_test_harness().context("captured review fixture")?;
            captured.registry.begin_add(
                "codex-cli",
                "changed",
                "Synthetic changed account",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )?;
            captured.registry.complete_add("codex-cli", "changed")?;
            captured
                .registry
                .select_complete_revision("codex-cli", "changed", None)?;
            let frozen = metadata
                .resolved_routing_policy
                .context("held frozen policy")?;
            let prior = crate::supervise::prior_input::captured_binding();
            thread::scope(|scope| -> Result<()> {
                scope
                    .spawn(move || -> Result<()> {
                        let _cam = install_captured_cam_observe_test_harness(Some(captured));
                        let _prior = crate::supervise::prior_input::install_captured(prior);
                        let _policy =
                            crate::selection::routing_policy::bind_routing_policy(Some(frozen))?;
                        let observed =
                            account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?
                                .context("current selected account after capture")?;
                        assert_eq!(observed.binding.provider_id, expected.provider_id);
                        assert_eq!(observed.binding.account_id, "changed");
                        assert_ne!(
                            observed.binding.account_incarnation,
                            expected.account_incarnation
                        );
                        assert_ne!(
                            observed.binding.selection_revision,
                            expected.selection_revision
                        );
                        assert_eq!(
                            super::super::super::selection_bridge::frozen_review_account_binding(
                                SupervisorRuntime::Codex,
                                run.as_str(),
                            )?,
                            Some(expected)
                        );
                        let error =
                            super::super::super::selection_bridge::select_authored_review_lens(
                                &lens,
                                &effort,
                                SupervisorRuntime::Codex,
                                supplied_catalog,
                                &baseline.provenance,
                                super::super::super::selection_bridge::ReviewLensAccount::Selected {
                                    observation: &observed, expected_binding: &expected_account,
                                },
                                SupervisorQuotaSelectionInput::default(),
                            )
                            .err()
                            .context("registry drift must refuse the frozen review contract")?;
                        assert_eq!(
                            error.to_string(),
                            "review lens selected account changed from the frozen run binding"
                        );
                        Ok(())
                    })
                    .join()
                    .map_err(|_| anyhow!("drift observation child panicked"))??;
                Ok(())
            })
        }

        #[test]
        fn prepared_local_fake_selection_avoids_discovery_and_account_freezing() -> Result<()> {
            use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;

            let (_temporary, repo, _, admission, mut plan, mut metadata) =
                prepared_selection_fixture()?;
            let absent_socket = repo.join("absent-authority.sock");
            assert!(!absent_socket.exists());
            let _socket = CamAuthoritySocketTestGuard::install(Some(absent_socket.as_os_str()));
            let run = RunId::new("prepared-local-fake-no-authority")?;
            let catalog = Ok(RuntimeModelCatalog::LocalDeterministicFake);
            plan.assignments = vec![super::terminal_worker_assignment("fake-worker")];
            let original_lenses = plan.review_lenses.clone();
            for authored_runtime in [None, Some(SupervisorRuntime::Fake)] {
                plan.assignments[0].runtime = authored_runtime;
                let mut request = prepared_codex_request(&repo, &catalog, &admission);
                request.runtime = SupervisorRuntime::Fake;
                request.current_run = Some(&run);
                // Verified is the production experiment entrypoint, not the
                // legacy nonpublishable-simulation shortcut used by unit helpers.
                let resolution = initialize_supervisor_selection_with_catalog_discovery(
                    &mut plan,
                    &mut metadata,
                    request,
                    |_| bail!("local Fake must not discover real catalogs"),
                )?;
                assert_eq!(resolution.mode, SupervisorSelectionMode::LegacyFake);
                assert!(resolution.selection_preflight_failure.is_none());
                assert!(resolution.decisions.is_empty());
                assert!(resolution.automatic_state.is_none());
                assert_eq!(plan.assignments[0].runtime, authored_runtime);
                assert_eq!(plan.review_lenses, original_lenses);
                assert!(metadata.resolved_routing_policy.is_some());
                assert!(metadata.resolved_objective_profile.is_some());
                let controller = BudgetDegradationController::new_with_selection_state(
                    1,
                    resolution.automatic_state,
                    SupervisorRuntime::Fake,
                )?;
                for role in [AgentRole::Worker, AgentRole::Auditor] {
                    assert!(controller.policy.selected_runtime_for(role).is_none());
                }
                assert!(
                    crate::account_authority::codex_run_account_binding(run.as_str()).is_none()
                );
                assert!(
                    crate::account_authority::claude_run_account_binding(run.as_str()).is_none()
                );
                assert!(crate::account_authority::grok_run_account_binding(run.as_str()).is_none());
                assert!(
                    crate::account_authority::gemini_run_account_binding(run.as_str()).is_none()
                );
                assert!(
                    crate::account_authority::cursor_run_account_binding(run.as_str()).is_none()
                );
            }
            Ok(())
        }

        #[test]
        fn prepared_normal_intake_uses_qualified_accounts_without_catalog_probes() -> Result<()> {
            use std::os::unix::fs::PermissionsExt;

            let _socket = crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(None);
            let _cam = activate_stub(true, SchedulerObserveStubMode::ObservedModels);
            let (_temporary, repo, catalog, admission, mut plan, mut metadata) =
                prepared_selection_fixture()?;
            let program = repo.parent().unwrap().join("codex");
            fs::write(&program, "#!/bin/sh\nexit 99\n")?;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o555))?;
            struct RestoreExecutable;
            impl Drop for RestoreExecutable {
                fn drop(&mut self) {
                    crate::external_agent::set_injected_trusted_codex_executable_for_test(None);
                }
            }
            crate::external_agent::set_injected_trusted_codex_executable_for_test(Some(
                program.clone(),
            ));
            let _executable = RestoreExecutable;
            assert_eq!(
                independently_verified_supervisor_catalog_codex_executable(&program, &repo)
                    .map_err(|failure| anyhow!(failure.summary))?,
                fs::canonicalize(&program)?,
            );
            crate::external_agent::reset_codex_runtime_model_catalog_process_launch_attempts_for_test();
            plan.task = "Create marker.txt with one line: ready".into();
            plan.assignments = vec![super::terminal_worker_assignment("normal-worker")];
            plan.assignments[0].role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            plan.assignments[0].assigned_paths = vec!["marker.txt".into()];
            plan.assignments[0].task = Some(plan.task.clone());
            plan.assignments[0].notes = Some(format!(
                "mars-preclaim-v1:{}",
                serde_json::json!({"verification_contract": {
                    "kind": "direct_explicit_new_file_creation",
                    "assigned_path": "marker.txt",
                    "execution_assignment": {
                        "id": "normal-worker",
                        "phase": "execution",
                        "role": "worker",
                        "role_category": "non_delegating_terminal_worker",
                        "task_sha256": crate::artifacts::state_auth::sha256_hex(plan.task.as_bytes()),
                    }
                }}),
            ));
            plan.role_models.clear();
            let _policy =
                crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut metadata)?;
            let (observations, _) =
                discover_normal_intake_observations(&repo, None, Some(&program))?;
            let (selected, _) =
                super::super::super::selection_bridge::select_normal_account_intake_with_assessment(
                    &plan,
                    metadata.resolved_routing_policy.as_ref().unwrap(),
                    &observations,
                    &admission,
                    metadata.resolved_objective_profile.as_ref().unwrap(),
                    None,
                    metadata.task_routing_assessment.as_ref(),
                )?;
            let selected = selected.context("qualified normal intake")?;
            assert_eq!(selected.account_binding().provider_id, "codex-cli");
            assert_eq!(selected.account_binding().account_id, "work");
            metadata.normal_intake_selection = Some(selected);
            let mut request = prepared_codex_request(&repo, &catalog, &admission);
            request.codex_bin = Some(&program);
            let resolution = initialize_supervisor_selection_with_catalog_discovery(
                &mut plan,
                &mut metadata,
                request,
                |_| panic!("normal intake must not execute optional runtime catalog probes"),
            )?;
            assert!(resolution.selection_preflight_failure.is_none());
            assert_eq!(plan.assignments[0].runtime, Some(SupervisorRuntime::Codex));
            // Keep the qualified logical default installed. Revalidation must
            // still refuse a missing override rather than rediscover that default.
            let missing_program = repo.parent().unwrap().join("missing-codex");
            let mut request = prepared_codex_request(&repo, &catalog, &admission);
            request.codex_bin = Some(&missing_program);
            let error = initialize_supervisor_selection_with_catalog_discovery(
                &mut plan,
                &mut metadata,
                request,
                |_| panic!("normal intake must not probe catalogs on refusal"),
            )
            .expect_err("missing effective Codex override must fail revalidation");
            let message = format!("{error:#}");
            assert!(message.contains("runtime_reasons="), "{message}");
            assert!(message.contains("missing_executable"), "{message}");
            assert!(
                message.contains(&missing_program.display().to_string()),
                "{message}"
            );
            assert_eq!(
                crate::external_agent::codex_runtime_model_catalog_process_launch_attempts_for_test(
                ),
                0,
            );
            Ok(())
        }

        #[test]
        fn prepared_fake_real_runtime_overrides_retain_catalog_discovery_errors() -> Result<()> {
            let (_temporary, repo, _, admission, mut plan, mut metadata) =
                prepared_selection_fixture()?;
            plan.assignments = vec![super::terminal_worker_assignment("mixed-worker")];
            let catalog = Ok(RuntimeModelCatalog::LocalDeterministicFake);
            for authored_runtime in [
                SupervisorRuntime::Codex,
                SupervisorRuntime::Grok,
                SupervisorRuntime::Cursor,
                SupervisorRuntime::ClaudeCode,
                SupervisorRuntime::GeminiCli,
                SupervisorRuntime::DeepSeek,
            ] {
                plan.assignments[0].runtime = Some(authored_runtime);
                let mut request = prepared_codex_request(&repo, &catalog, &admission);
                request.runtime = SupervisorRuntime::Fake;
                let error = initialize_supervisor_selection_with_catalog_discovery(
                    &mut plan,
                    &mut metadata,
                    request,
                    |_| bail!("real catalog discovery refused"),
                )
                .expect_err("an authored real executor must retain discovery failure");
                assert_eq!(error.to_string(), "real catalog discovery refused");
                assert_eq!(plan.assignments[0].runtime, Some(authored_runtime));
            }
            // Neither a real primary executor nor a non-local acquired catalog
            // qualifies, even when assignment runtimes are unspecified.
            plan.assignments[0].runtime = None;
            for (runtime, catalog) in [
                (
                    SupervisorRuntime::Codex,
                    RuntimeModelCatalog::LocalDeterministicFake,
                ),
                (
                    SupervisorRuntime::Fake,
                    RuntimeModelCatalog::OperatorDeclared,
                ),
            ] {
                let catalog = Ok(catalog);
                let mut request = prepared_codex_request(&repo, &catalog, &admission);
                request.runtime = runtime;
                let error = initialize_supervisor_selection_with_catalog_discovery(
                    &mut plan,
                    &mut metadata,
                    request,
                    |_| bail!("real catalog discovery refused"),
                )
                .expect_err("Fake runtime and acquired local catalog are both required");
                assert_eq!(error.to_string(), "real catalog discovery refused");
            }
            Ok(())
        }

        #[test]
        fn headless_codex_setup_selection_supplies_managed_catalog_and_launch_binding() -> Result<()>
        {
            if crate::containment_probe::skip_if_host_ownership_unavailable(
                "supervise::scheduler::selection_policy_tests::account_observe_wire::headless_codex_setup_selection_supplies_managed_catalog_and_launch_binding",
            )? {
                return Ok(());
            }
            use crate::account_authority::{codex_run_account_binding, CodexRunAccountBinding};
            use coding_agent_manager_lib::providers::codex_cli::{device_setup, CodexCliAdapter};
            let _socket = crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard::install(None);
            let (root, registry) = isolated_registry();
            let data = registry.metadata_path().parent().unwrap().to_path_buf();
            let setup = |args: &[&str]| -> Result<String> {
                let args: Vec<String> = ["--data-dir", data.to_str().unwrap()]
                    .into_iter()
                    .chain(args.iter().copied())
                    .map(str::to_string)
                    .collect();
                device_setup::run(&args).map_err(|message| anyhow!(message))
            };
            setup(&["prepare", "headless-work"])?;
            let pending = registry.account("codex-cli", "headless-work")?;
            let home = data.join("accounts/codex-cli/headless-work");
            std::fs::write(
                home.join("auth.json"),
                br#"{"tokens":{"access_token":"FAKE-owner-login"}}"#,
            )?;
            setup(&[
                "complete",
                "headless-work",
                "--incarnation",
                &pending.account_incarnation,
            ])?;
            let selected = registry
                .selected_binding("codex-cli")?
                .context("headless selection")?;
            std::fs::write(home.join("models_cache.json"), br#"{"models":[{"slug":"headless-model","supported_reasoning_levels":[{"effort":"high"}],"default_reasoning_level":"high"}]}"#)?;
            let _cam = activate_cam_observe_test_harness(CamObserveTestHarness {
                trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
                registry,
                adapter: Box::new(
                    CodexCliAdapter::with_home(root.path().join("unused-live-home"))
                        .with_data_dir(&data),
                ),
                secondary_adapter: None,
                advertised: None,
                resolved_auditor: None,
                _root: root,
            });
            let run = "headless-codex-catalog";
            let observation =
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, Some(run))?
                    .context("managed catalog")?;
            assert_eq!(observation.binding, selected);
            let models = observation
                .models
                .as_ref()
                .and_then(|category| category.content.as_ref())
                .context("cached models")?;
            let catalog = CodexRuntimeModelCatalog::from_observed_models(models)?;
            assert!(catalog.contains("headless-model"));
            assert!(catalog.supports_effort("headless-model", "high"));
            let Some(CodexRunAccountBinding::Selected(frozen)) = codex_run_account_binding(run)
            else {
                bail!("missing selected launch binding")
            };
            assert_eq!(frozen.to_selected_binding(), selected);
            assert_eq!(frozen.authority_socket, None);
            freeze_selected_codex_launch_binding(Some("headless-codex-secondary"))?;
            assert_eq!(
                codex_run_account_binding("headless-codex-secondary"),
                Some(CodexRunAccountBinding::Selected(frozen))
            );
            Ok(())
        }

        #[test]
        fn codex_scheduler_observation_and_secondary_selection_are_frozen_per_run() -> Result<()> {
            use crate::account_authority::{codex_run_account_binding, CodexRunAccountBinding};
            let _guard = activate_stub(true, SchedulerObserveStubMode::ObservedModels);
            let run = "synthetic-codex-primary-observed";
            let observation =
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, Some(run))?
                    .context("selected synthetic account")?;
            let Some(CodexRunAccountBinding::Selected(frozen)) = codex_run_account_binding(run)
            else {
                panic!("Codex primary observation did not freeze its selected account");
            };
            assert_eq!(frozen.to_selected_binding(), observation.binding);
            freeze_selected_codex_launch_binding(Some(run))?;
            assert_eq!(
                codex_run_account_binding(run),
                Some(CodexRunAccountBinding::Selected(frozen.clone()))
            );
            let nested_run = "synthetic-codex-secondary-selected";
            freeze_selected_codex_launch_binding(Some(nested_run))?;
            assert_eq!(
                codex_run_account_binding(nested_run),
                Some(CodexRunAccountBinding::Selected(frozen))
            );
            Ok(())
        }

        #[test]
        fn local_auth_codex_scheduler_keeps_primary_with_only_grok_observed() -> Result<()> {
            use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
            use crate::account_authority::{codex_run_account_binding, CodexRunAccountBinding};

            let _socket = CamAuthoritySocketTestGuard::install(None);
            let (root, registry) = isolated_registry();
            registry.begin_add(
                "grok-cli",
                "work",
                "Synthetic Grok account",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )?;
            registry.complete_add("grok-cli", "work")?;
            registry.select_complete_revision("grok-cli", "work", None)?;
            let grok_prior = crate::selection::built_in_prior_dataset()?
                .models
                .into_iter()
                .find(|prior| prior.runtime == "grok" && !prior.prohibited)
                .context("synthetic Grok prior")?;
            let _guard = activate_cam_observe_test_harness(CamObserveTestHarness {
                trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
                registry,
                adapter: Box::new(SchedulerObserveStub {
                    id: "codex-cli",
                    mode: SchedulerObserveStubMode::ObservedModels,
                }),
                secondary_adapter: Some(Box::new(SchedulerObserveStub {
                    id: "grok-cli",
                    mode: SchedulerObserveStubMode::ObservedSynthetic(
                        synthetic_prior_observed_model(&grok_prior),
                    ),
                })),
                advertised: None,
                resolved_auditor: None,
                _root: root,
            });
            let run = RunId::new("r10-local-auth-codex-with-grok")?;
            let observations =
                account_observations_for_selection(SupervisorRuntime::Codex, Some(run.as_str()))?;
            assert_eq!(observations.len(), 1);
            assert_eq!(observations[0].0, SupervisorRuntime::Grok);
            assert_eq!(
                codex_run_account_binding(run.as_str()),
                Some(CodexRunAccountBinding::LocalAuth)
            );

            let (_temporary, repo, catalog, admission, mut plan, mut metadata) =
                prepared_selection_fixture()?;
            plan.assignments = vec![super::terminal_worker_assignment("local-auth-worker")];
            plan.assignments[0].role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            let _policy =
                crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut metadata)?;
            let mut request = prepared_codex_request(&repo, &catalog, &admission);
            request.current_run = Some(&run);
            let resolution = initialize_supervisor_selection_with_catalog_discovery(
                &mut plan,
                &mut metadata,
                request,
                |_| Ok(AdvertisedCatalogSet::empty()),
            )?;
            assert!(resolution.selection_preflight_failure.is_none());
            assert_eq!(plan.assignments[0].runtime, Some(SupervisorRuntime::Codex));
            assert!(resolution.decisions.iter().all(|event| {
                event.provenance.normalized_input.catalogs.len() == 1
                    && event.provenance.normalized_input.catalogs[0].runtime == "codex"
                    && event.provenance.choice.as_ref().unwrap().candidate.runtime == "codex"
            }));
            assert_eq!(
                codex_run_account_binding(run.as_str()),
                Some(CodexRunAccountBinding::LocalAuth)
            );
            Ok(())
        }

        #[test]
        fn codex_scheduler_missing_local_selection_freezes_local_auth() -> Result<()> {
            use crate::account_authority::{codex_run_account_binding, CodexRunAccountBinding};
            let _guard = activate_stub(false, SchedulerObserveStubMode::ObservedModels);
            let run = "synthetic-codex-secondary-missing";
            freeze_selected_codex_launch_binding(Some(run))?;
            assert_eq!(
                codex_run_account_binding(run),
                Some(CodexRunAccountBinding::LocalAuth)
            );
            assert!(codex_run_account_binding("synthetic-never-initialized-codex").is_none());
            Ok(())
        }

        #[test]
        fn absent_implicit_cam_scheduler_observation_uses_local_registry() -> Result<()> {
            use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
            use crate::account_authority::{codex_run_account_binding, CodexRunAccountBinding};

            let runtime = tempfile::tempdir()?;
            let _socket = CamAuthoritySocketTestGuard::install_default(
                runtime.path().join("mars/account-authority.sock"),
            );
            assert!(crate::account_authority::configured_cam_authority_socket().is_none());
            let _selected = activate_stub(true, SchedulerObserveStubMode::ObservedModels);
            let run = "r9-scheduler-local-selected";
            let observation =
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, Some(run))?
                    .context("local registry selection")?;
            let Some(CodexRunAccountBinding::Selected(frozen)) = codex_run_account_binding(run)
            else {
                panic!("local selection was not frozen");
            };
            assert_eq!(frozen.to_selected_binding(), observation.binding);
            assert!(frozen.authority_socket.is_none());
            let _empty = activate_stub(false, SchedulerObserveStubMode::ObservedModels);
            let run = "r9-scheduler-local-empty";
            assert!(
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, Some(run))?
                    .is_none()
            );
            freeze_selected_codex_launch_binding(Some(run))?;
            assert_eq!(
                codex_run_account_binding(run),
                Some(CodexRunAccountBinding::LocalAuth)
            );
            Ok(())
        }

        #[test]
        fn configured_cam_scheduler_observation_refuses_missing_or_unsafe_endpoint() -> Result<()> {
            use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;

            let runtime = tempfile::tempdir()?;
            let socket = runtime.path().join("mars/account-authority.sock");
            {
                let _explicit = CamAuthoritySocketTestGuard::install(Some(socket.as_os_str()));
                assert!(
                    account_observation_for_launch_runtime(SupervisorRuntime::Codex, None).is_err()
                );
                assert!(
                    freeze_selected_codex_launch_binding(Some("r9-explicit-missing-freeze"))
                        .is_err()
                );
            }
            fs::create_dir(socket.parent().unwrap())?;
            std::os::unix::fs::symlink("missing.sock", &socket)?;
            let _default = CamAuthoritySocketTestGuard::install_default(socket);
            assert!(
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, None).is_err()
            );
            assert!(
                freeze_selected_codex_launch_binding(Some("r9-implicit-unsafe-freeze")).is_err()
            );
            Ok(())
        }

        #[test]
        fn socket_source_cannot_be_overwritten_by_local_reobservation() -> Result<()> {
            use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;

            let root = tempfile::tempdir()?;
            let socket = root.path().join("mars/account-authority.sock");
            let _socket = CamAuthoritySocketTestGuard::install_default(socket.clone());
            for runtime in [
                SupervisorRuntime::Codex,
                SupervisorRuntime::Grok,
                SupervisorRuntime::GeminiCli,
                SupervisorRuntime::ClaudeCode,
                SupervisorRuntime::Cursor,
            ] {
                let provider = cam_provider_id_for_supervisor_runtime(runtime).unwrap();
                let run = format!("r9-socket-reobserve-{provider}");
                let binding = coding_agent_manager_lib::account_authority::SelectedAccountBinding {
                    provider_id: provider.into(),
                    account_id: "synthetic".into(),
                    account_incarnation: "synthetic-incarnation".into(),
                    selection_revision: 1,
                };
                record_observed_managed_selection(
                    Some(&run),
                    provider,
                    Some("synthetic-authority".into()),
                    Some(&binding),
                    Some(&socket),
                );
                let error =
                    account_observation_for_launch_runtime(runtime, Some(&run)).unwrap_err();
                assert!(format!("{error:#}").contains("refusing local fallback"));
                assert!(
                    crate::account_authority::cam_socket_for_run_selection(&run, provider).is_err()
                );
            }
            Ok(())
        }

        #[test]
        fn vibe_and_antigravity_selection_freezes_the_managed_home_for_the_run() -> Result<()> {
            use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};

            let data = tempfile::tempdir()?;
            for (provider, run) in [
                (
                    crate::account_authority::VIBE_CLI_PROVIDER_ID,
                    "managed-home-freeze-vibe",
                ),
                (
                    crate::account_authority::ANTIGRAVITY_CLI_PROVIDER_ID,
                    "managed-home-freeze-antigravity",
                ),
            ] {
                let registry = StoredAccountRegistry::new(stored_accounts_path(data.path()));
                for account in ["work", "play"] {
                    registry.begin_add(
                        provider,
                        account,
                        account,
                        AuthKind::OAuth,
                        StoredAccountMaterial::VendorHome,
                    )?;
                    registry.complete_add(provider, account)?;
                }
                registry.select_complete(provider, "work")?;
                let selected = registry
                    .selected_binding(provider)?
                    .context("selected account")?;
                // The selector may choose a sibling of the registry's selected account.
                let winner = coding_agent_manager_lib::account_authority::SelectedAccountBinding {
                    account_id: "play".into(),
                    account_incarnation: registry.account(provider, "play")?.account_incarnation,
                    ..selected
                };
                record_observed_managed_selection_in(
                    Some(run),
                    provider,
                    Some("authority".into()),
                    Some(&winner),
                    None,
                    Some(data.path()),
                );
                let frozen =
                    crate::account_authority::managed_home_run_account_binding(provider, run)
                        .context("the winning account is frozen for the run")?;
                assert_eq!(frozen.account_id, "play");
                assert_eq!(
                    frozen.managed_home.as_deref(),
                    Some(
                        coding_agent_manager_lib::providers::managed_account_dir(
                            data.path(),
                            provider,
                            "play"
                        )
                        .as_path()
                    )
                );
                // A stale incarnation or missing data dir freezes no managed home,
                // which launch (and winning-account freezing) refuses.
                let mut stale = winner.clone();
                stale.account_incarnation = "recreated".into();
                record_observed_managed_selection_in(
                    Some(run),
                    provider,
                    None,
                    Some(&stale),
                    None,
                    Some(data.path()),
                );
                assert!(
                    crate::account_authority::managed_home_run_account_binding(provider, run)
                        .is_some_and(|frozen| frozen.managed_home.is_none())
                );
                record_observed_managed_selection_in(Some(run), provider, None, None, None, None);
                assert!(
                    crate::account_authority::managed_home_run_account_binding(provider, run)
                        .is_none()
                );
            }
            Ok(())
        }

        fn secondary_command(
            runtime: SupervisorRuntime,
            run: &str,
            task: &str,
        ) -> ExternalAgentCommand {
            secondary_role_command(runtime, AgentRole::Worker, run, task)
        }

        fn secondary_role_command(
            runtime: SupervisorRuntime,
            role: AgentRole,
            run: &str,
            task: &str,
        ) -> ExternalAgentCommand {
            let adapter = match runtime {
                SupervisorRuntime::Grok => crate::runtime_adapter::RuntimeId::Grok,
                SupervisorRuntime::GeminiCli => crate::runtime_adapter::RuntimeId::GeminiCli,
                SupervisorRuntime::Cursor => crate::runtime_adapter::RuntimeId::Cursor,
                _ => panic!("secondary fixture requires a managed adapter"),
            };
            // This is the same adapter/lifecycle construction used by ordinary and
            // nested assignment callers; no account is supplied to the command.
            ExternalAgentCommand::codex(
                "unused-provider",
                "/workspace",
                "prompt",
                "log",
                "report",
                Duration::from_secs(1),
            )
            .with_runtime_adapter(
                adapter,
                crate::runtime_adapter::RuntimeAdapterConfig::defaults(adapter),
            )
            .with_agent_lifecycle("/workspace", role.as_str(), run, task)
        }

        #[test]
        fn scheduler_initialization_carries_secondary_grok_to_ordinary_and_nested_commands(
        ) -> Result<()> {
            use crate::runtime_adapter::grok::{
                inject_grok_advertised_catalog, GrokModelCatalog, GrokModelCatalogEntry,
            };
            let (root, registry) = isolated_registry();
            seed_complete_account(&registry, true);
            registry.begin_add(
                "grok-cli",
                "work",
                "Work",
                AuthKind::OAuth,
                StoredAccountMaterial::VendorHome,
            )?;
            registry.complete_add("grok-cli", "work")?;
            registry.select_complete_revision("grok-cli", "work", None)?;
            let expected = registry
                .selected_binding("grok-cli")?
                .context("selected Grok fixture")?;
            let authority = authority_id_for(registry.metadata_path());
            let grok_prior = crate::selection::built_in_prior_dataset()?
                .models
                .into_iter()
                .find(|prior| prior.runtime == "grok" && !prior.prohibited)
                .context("synthetic advertised Grok prior")?;
            let advertised = inject_grok_advertised_catalog(
                GrokModelCatalog::from_injected_entries([GrokModelCatalogEntry::new(
                    grok_prior.model.clone(),
                    "Synthetic Worker",
                )?])?,
                Some(1_787_240_463_000),
                b"synthetic-secondary-grok-catalog",
            )?;
            let _guard = activate_cam_observe_test_harness(CamObserveTestHarness {
                trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
                registry,
                // Both isolated selected accounts use their exact provider's
                // nonlive menu through normal Core observation and validation.
                adapter: Box::new(SchedulerObserveStub {
                    id: "codex-cli",
                    mode: SchedulerObserveStubMode::ObservedModels,
                }),
                secondary_adapter: Some(Box::new(SchedulerObserveStub {
                    id: "grok-cli",
                    mode: SchedulerObserveStubMode::ObservedSynthetic(
                        synthetic_prior_observed_model(&grok_prior),
                    ),
                })),
                advertised: Some(AdvertisedCatalogSet::with_grok(advertised)),
                resolved_auditor: None,
                _root: root,
            });
            let (_temporary, repo, catalog, admission, mut plan, mut metadata) =
                prepared_selection_fixture()?;
            let mut worker = super::terminal_worker_assignment("ordinary-secondary");
            worker.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            worker.assigned_paths = vec![PathBuf::from("tests/ordinary-secondary.txt")];
            let mut parent = super::terminal_worker_assignment("parent-secondary");
            parent.role = AgentRole::ChildOrchestrator;
            parent.worker_assignments = vec![serde_json::from_value(serde_json::json!({
                "id": "nested-secondary", "assigned_paths": [SELECTOR_TEST_TARGET]
            }))?];
            plan.assignments = vec![worker, parent];
            plan.max_child_assignments = plan.assignments.len();
            let _routing_policy =
                crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut metadata)?;
            let available = initialize_supervisor_selection_from_prepared_metadata(
                &mut plan,
                &mut metadata,
                prepared_codex_request(&repo, &catalog, &admission),
            )?;
            assert!(available.selection_preflight_failure.is_none());
            let candidate = available
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::Worker)
                .and_then(|event| {
                    event.provenance.candidate_set.iter().find(|candidate| {
                        candidate.eligible && candidate.candidate.runtime == "grok"
                    })
                })
                .context("eligible synthetic Grok Worker candidate")?
                .candidate
                .clone();
            plan.assignments[0].runtime = Some(SupervisorRuntime::Grok);
            plan.role_models.clear();
            plan.role_models.insert(
                AgentRole::Worker,
                super::role_selection(&candidate.model, selector_effort_as_str(candidate.effort)),
            );
            let run = RunId::new("synthetic-secondary-grok-initialized")?;
            let before =
                secondary_command(SupervisorRuntime::Grok, run.as_str(), "ordinary-secondary");
            assert!(before
                .verify_grok_run_account_binding(run.as_str())
                .is_err());
            let mut request = prepared_codex_request(&repo, &catalog, &admission);
            request.current_run = Some(&run);
            let resolution = initialize_supervisor_selection_from_prepared_metadata(
                &mut plan,
                &mut metadata,
                request,
            )?;
            assert!(
                resolution.selection_preflight_failure.is_none(),
                "{:?}",
                resolution.selection_preflight_failure
            );
            assert_eq!(plan.assignments[0].runtime, Some(SupervisorRuntime::Grok));
            let frozen = crate::account_authority::grok_run_account_binding(run.as_str())
                .context("initialized secondary Grok")?;
            assert_eq!(frozen.to_selected_binding(), expected);
            assert_eq!(frozen.authority_id.as_deref(), Some(authority.as_str()));
            for task in ["ordinary-secondary", "nested-secondary"] {
                let command = secondary_command(SupervisorRuntime::Grok, run.as_str(), task);
                command.verify_grok_run_account_binding(run.as_str())?;
                assert_eq!(
                    command
                        .clone()
                        .with_grok_run_account_binding(Some(frozen.clone())),
                    command
                );
                assert!(command
                    .verify_grok_run_account_binding("synthetic-other-run")
                    .is_err());
            }
            // The same resolved Worker choice must also initialize a nested-only
            // run: there is no top-level Grok assignment in this projection.
            plan.assignments.remove(0);
            let nested_run = "synthetic-secondary-grok-nested-only";
            freeze_selected_secondary_managed_launch_bindings(
                &plan,
                &resolution.decisions,
                SupervisorRuntime::Codex,
                Some(nested_run),
            )?;
            secondary_command(SupervisorRuntime::Grok, nested_run, "nested-secondary")
                .verify_grok_run_account_binding(nested_run)?;
            assert_eq!(
                crate::account_authority::grok_run_account_binding(nested_run),
                Some(frozen)
            );
            assert!(crate::account_authority::gemini_run_account_binding(run.as_str()).is_none());
            assert!(crate::account_authority::cursor_run_account_binding(run.as_str()).is_none());
            Ok(())
        }

        #[test]
        fn scheduler_secondary_metadata_preserves_identity_and_refuses_missing_selection(
        ) -> Result<()> {
            {
                let _guard = activate_stub(true, SchedulerObserveStubMode::ObservedModels);
                let (_temporary, repo, catalog, admission, mut plan, mut metadata) =
                    prepared_selection_fixture()?;
                let mut worker = super::terminal_worker_assignment("codex-reviewed-worker");
                worker.runtime = Some(SupervisorRuntime::Codex);
                worker.role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
                plan.assignments = vec![worker];
                let _routing_policy =
                    crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut metadata)?;
                let initial = initialize_supervisor_selection_from_prepared_metadata(
                    &mut plan,
                    &mut metadata,
                    prepared_codex_request(&repo, &catalog, &admission),
                )?;
                assert!(initial.selection_preflight_failure.is_none());
                let mut auditor = initial
                    .decisions
                    .iter()
                    .find(|decision| decision.role == AgentRole::Auditor)
                    .context("resolved Auditor fixture")?
                    .clone();
                // Only the resolved routing result is synthetic. This exercises
                // initialization and the parent's real automatic budget-policy
                // consumer, not Gemini catalog/provider acceptance.
                auditor
                    .provenance
                    .choice
                    .as_mut()
                    .context("Auditor choice")?
                    .candidate
                    .runtime = "gemini-cli".to_string();
                // Nonlive transport menu only: retain the assessed choice's model
                // and effort without asserting Gemini capability or entitlement.
                let candidate = &auditor
                    .provenance
                    .choice
                    .as_ref()
                    .context("Auditor choice for synthetic transport menu")?
                    .candidate;
                let synthetic_transport_menu = ObservedModel {
                    model_id: candidate.model.clone(),
                    supported_efforts: Some(vec![candidate.effort.as_str().to_string()]),
                    default_effort: Some(candidate.effort.as_str().to_string()),
                    access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                };
                let expected = CAM_OBSERVE_TEST_OVERRIDE.with(|cell| -> Result<_> {
                    let mut cell = cell.borrow_mut();
                    let harness = Arc::get_mut(cell.as_mut().unwrap())
                        .context("CAM fixture setup requires exclusive observer custody")?;
                    harness.registry.begin_add(
                        "gemini-cli",
                        "review",
                        "Review",
                        AuthKind::OAuth,
                        StoredAccountMaterial::VendorHome,
                    )?;
                    harness.registry.complete_add("gemini-cli", "review")?;
                    harness
                        .registry
                        .select_complete_revision("gemini-cli", "review", None)?;
                    harness.secondary_adapter = Some(Box::new(SchedulerObserveStub {
                        id: "gemini-cli",
                        mode: SchedulerObserveStubMode::ObservedSynthetic(
                            synthetic_transport_menu.clone(),
                        ),
                    }));
                    harness.resolved_auditor = Some(auditor);
                    Ok((
                        authority_id_for(harness.registry.metadata_path()),
                        harness
                            .registry
                            .selected_binding("gemini-cli")?
                            .context("selected Gemini Auditor")?,
                    ))
                })?;
                let run = RunId::new("synthetic-codex-worker-gemini-parent-auditor")?;
                assert!(
                    crate::account_authority::gemini_run_account_binding(run.as_str()).is_none()
                );
                assert!(
                    crate::account_authority::require_carried_gemini_launch_binding(None, true)
                        .is_err()
                );
                plan.role_models.clear();
                plan.review_lenses = default_supervisor_review_lenses();
                let mut request = prepared_codex_request(&repo, &catalog, &admission);
                request.current_run = Some(&run);
                let resolution = initialize_supervisor_selection_from_prepared_metadata(
                    &mut plan,
                    &mut metadata,
                    request,
                )?;
                assert!(resolution.selection_preflight_failure.is_none());
                assert_eq!(plan.assignments[0].runtime, Some(SupervisorRuntime::Codex));
                let controller = BudgetDegradationController::new_with_selection_state(
                    1,
                    resolution.automatic_state,
                    SupervisorRuntime::Codex,
                )?;
                let launch_runtime = controller
                    .policy
                    .selected_runtime_for(AgentRole::Auditor)
                    .unwrap_or(SupervisorRuntime::Codex);
                assert_eq!(launch_runtime, SupervisorRuntime::GeminiCli);
                let frozen = crate::account_authority::gemini_run_account_binding(run.as_str())
                    .context("initialized parent Auditor binding")?;
                assert_eq!(frozen.to_selected_binding(), expected.1);
                assert_eq!(frozen.authority_id.as_deref(), Some(expected.0.as_str()));
                let active_plan = controller.policy.apply(&plan);
                assert_eq!(
                    active_plan.review_lenses.len(),
                    default_supervisor_review_lenses().len()
                );
                for (index, lens) in active_plan.review_lenses.iter().enumerate() {
                    let command = secondary_role_command(
                        launch_runtime,
                        AgentRole::Auditor,
                        run.as_str(),
                        &format!("parent-lens-{index}"),
                    )
                    .with_model_selection(
                        Some(lens.backend.model().to_string()),
                        lens.backend.reasoning_effort().map(str::to_string),
                    )
                    .with_agent_parent("codex-reviewed-worker");
                    assert_eq!(
                        command
                            .clone()
                            .with_gemini_run_account_binding(Some(frozen.clone())),
                        command
                    );
                    assert_eq!(
                        crate::account_authority::require_carried_gemini_launch_binding(
                            Some(&frozen),
                            true
                        )?,
                        Some(&frozen)
                    );
                }
                assert!(crate::account_authority::grok_run_account_binding(run.as_str()).is_none());
                assert!(
                    crate::account_authority::cursor_run_account_binding(run.as_str()).is_none()
                );
                let empty_run = "synthetic-gemini-auditor-without-assignment";
                freeze_selected_secondary_managed_launch_bindings(
                    &super::test_plan(),
                    &resolution.decisions,
                    SupervisorRuntime::Codex,
                    Some(empty_run),
                )?;
                assert!(crate::account_authority::gemini_run_account_binding(empty_run).is_none());
                let mut no_lenses = plan.clone();
                no_lenses.review_lenses.clear();
                let unused_run = "synthetic-gemini-auditor-without-lenses";
                freeze_selected_secondary_managed_launch_bindings(
                    &no_lenses,
                    &resolution.decisions,
                    SupervisorRuntime::Codex,
                    Some(unused_run),
                )?;
                assert!(crate::account_authority::gemini_run_account_binding(unused_run).is_none());
                let mut unlaunched_roles = resolution.decisions.clone();
                unlaunched_roles.retain(|decision| decision.role != AgentRole::Auditor);
                for decision in &mut unlaunched_roles {
                    if matches!(
                        decision.role,
                        AgentRole::Supervisor | AgentRole::GateClassifier
                    ) {
                        decision
                            .provenance
                            .choice
                            .as_mut()
                            .context("unused role choice")?
                            .candidate
                            .runtime = "gemini-cli".to_string();
                    }
                }
                let unchosen_run = "synthetic-secondary-unused-selector-roles";
                freeze_selected_secondary_managed_launch_bindings(
                    &plan,
                    &unlaunched_roles,
                    SupervisorRuntime::Codex,
                    Some(unchosen_run),
                )?;
                assert!(
                    crate::account_authority::gemini_run_account_binding(unchosen_run).is_none()
                );
                let _missing = activate_stub(false, SchedulerObserveStubMode::ObserveError);
                CAM_OBSERVE_TEST_OVERRIDE.with(|cell| -> Result<()> {
                    let mut cell = cell.borrow_mut();
                    let harness = Arc::get_mut(cell.as_mut().unwrap())
                        .context("CAM fixture setup requires exclusive observer custody")?;
                    harness.resolved_auditor = resolution
                        .decisions
                        .iter()
                        .find(|decision| decision.role == AgentRole::Auditor)
                        .cloned();
                    Ok(())
                })?;
                let missing_run = RunId::new("synthetic-gemini-parent-auditor-missing-account")?;
                plan.role_models.clear();
                plan.review_lenses = default_supervisor_review_lenses();
                let mut request = prepared_codex_request(&repo, &catalog, &admission);
                request.current_run = Some(&missing_run);
                let error = initialize_supervisor_selection_from_prepared_metadata(
                    &mut plan,
                    &mut metadata,
                    request,
                )
                .expect_err("missing parent Auditor account must refuse at initialization");
                assert!(error
                    .to_string()
                    .contains("no complete selected Coding Agent Manager account"));
                assert!(
                    crate::account_authority::gemini_run_account_binding(missing_run.as_str())
                        .is_none()
                );
            }
            for runtime in [
                SupervisorRuntime::Grok,
                SupervisorRuntime::GeminiCli,
                SupervisorRuntime::Cursor,
            ] {
                let provider = cam_provider_id_for_supervisor_runtime(runtime).unwrap();
                let (root, registry) = isolated_registry();
                registry.begin_add(
                    provider,
                    "work",
                    "Work",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )?;
                registry.complete_add(provider, "work")?;
                registry.select_complete_revision(provider, "work", None)?;
                let expected = registry
                    .selected_binding(provider)?
                    .context("selected fixture")?;
                let authority = authority_id_for(registry.metadata_path());
                let _guard = activate_cam_observe_test_harness(CamObserveTestHarness {
                    trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
                    registry,
                    secondary_adapter: None,
                    adapter: Box::new(SchedulerObserveStub {
                        id: "codex-cli",
                        mode: SchedulerObserveStubMode::ObserveError,
                    }),
                    advertised: None,
                    resolved_auditor: None,
                    _root: root,
                });
                let run = format!("synthetic-secondary-{}", runtime_name(runtime));
                let mut plan = super::test_plan();
                let mut assignment = super::terminal_worker_assignment("secondary-worker");
                assignment.runtime = Some(runtime);
                plan.assignments.push(assignment);
                let before = secondary_command(runtime, &run, "secondary-worker");
                freeze_selected_secondary_managed_launch_bindings(
                    &plan,
                    &[],
                    SupervisorRuntime::Codex,
                    Some(&run),
                )?;
                let carried = secondary_command(runtime, &run, "secondary-worker");
                assert_ne!(before, carried);
                let selected = match runtime {
                    SupervisorRuntime::Grok => {
                        carried.verify_grok_run_account_binding(&run)?;
                        let frozen =
                            crate::account_authority::grok_run_account_binding(&run).unwrap();
                        assert_eq!(frozen.authority_id.as_deref(), Some(authority.as_str()));
                        frozen.to_selected_binding()
                    }
                    SupervisorRuntime::GeminiCli => {
                        let frozen =
                            crate::account_authority::gemini_run_account_binding(&run).unwrap();
                        assert_eq!(frozen.authority_id.as_deref(), Some(authority.as_str()));
                        crate::account_authority::require_carried_gemini_launch_binding(
                            Some(&frozen),
                            false,
                        )?;
                        assert_eq!(
                            carried
                                .clone()
                                .with_gemini_run_account_binding(Some(frozen.clone())),
                            carried
                        );
                        frozen.to_selected_binding()
                    }
                    SupervisorRuntime::Cursor => {
                        let frozen =
                            crate::account_authority::cursor_run_account_binding(&run).unwrap();
                        assert_eq!(frozen.authority_id.as_deref(), Some(authority.as_str()));
                        frozen.to_selected_binding()
                    }
                    _ => unreachable!(),
                };
                assert_eq!(selected, expected);
                CAM_OBSERVE_TEST_OVERRIDE.with(|cell| -> Result<()> {
                    let cell = cell.borrow();
                    let registry = &cell.as_ref().unwrap().registry;
                    registry.begin_add(
                        provider,
                        "other",
                        "Other",
                        AuthKind::OAuth,
                        StoredAccountMaterial::VendorHome,
                    )?;
                    registry.complete_add(provider, "other")?;
                    registry.select_complete_revision(provider, "other", None)?;
                    assert_ne!(
                        registry.selected_binding(provider)?.as_ref(),
                        Some(&expected)
                    );
                    Ok(())
                })?;
                freeze_selected_secondary_managed_launch_bindings(
                    &plan,
                    &[],
                    SupervisorRuntime::Codex,
                    Some(&run),
                )?;
                assert_eq!(
                    secondary_command(runtime, &run, "secondary-worker"),
                    carried
                );
                drop(_guard);

                let (root, registry) = isolated_registry();
                // Incomplete metadata is not a selected account and cannot authorize launch.
                registry.begin_add(
                    provider,
                    "pending",
                    "Pending",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )?;
                let _missing = activate_cam_observe_test_harness(CamObserveTestHarness {
                    trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
                    registry,
                    secondary_adapter: None,
                    adapter: Box::new(SchedulerObserveStub {
                        id: "codex-cli",
                        mode: SchedulerObserveStubMode::ObserveError,
                    }),
                    advertised: None,
                    resolved_auditor: None,
                    _root: root,
                });
                let missing_run = format!("synthetic-secondary-missing-{}", runtime_name(runtime));
                let error = freeze_selected_secondary_managed_launch_bindings(
                    &plan,
                    &[],
                    SupervisorRuntime::Codex,
                    Some(&missing_run),
                )
                .expect_err("missing selected secondary must refuse before command construction");
                assert!(error
                    .to_string()
                    .contains("no complete selected Coding Agent Manager account"));
                assert_eq!(
                    secondary_command(runtime, &missing_run, "secondary-worker"),
                    before.with_agent_lifecycle(
                        "/workspace",
                        "worker",
                        &missing_run,
                        "secondary-worker"
                    )
                );
                // A selected-but-unchosen runtime never creates a slot for this run.
                CAM_OBSERVE_TEST_OVERRIDE.with(|cell| -> Result<()> {
                    let cell = cell.borrow();
                    let registry = &cell.as_ref().unwrap().registry;
                    registry.complete_add(provider, "pending")?;
                    registry.select_complete_revision(provider, "pending", None)?;
                    assert!(registry.selected_binding(provider)?.is_some());
                    Ok(())
                })?;
                let unchosen_run =
                    format!("synthetic-secondary-unchosen-{}", runtime_name(runtime));
                freeze_selected_secondary_managed_launch_bindings(
                    &super::test_plan(),
                    &[],
                    SupervisorRuntime::Codex,
                    Some(&unchosen_run),
                )?;
                match runtime {
                    SupervisorRuntime::Grok => assert!(
                        crate::account_authority::grok_run_account_binding(&unchosen_run).is_none()
                    ),
                    SupervisorRuntime::GeminiCli => assert!(
                        crate::account_authority::gemini_run_account_binding(&unchosen_run)
                            .is_none()
                    ),
                    SupervisorRuntime::Cursor => assert!(
                        crate::account_authority::cursor_run_account_binding(&unchosen_run)
                            .is_none()
                    ),
                    _ => unreachable!(),
                }
            }
            Ok(())
        }

        #[test]
        fn cam_provider_id_maps_supervisor_runtime_and_fake_stays_none() {
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::Grok),
                Some("grok-cli")
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::Codex),
                Some("codex-cli")
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::GeminiCli),
                Some("gemini-cli")
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::ClaudeCode),
                Some("claude-code")
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::Cursor),
                Some("cursor")
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::Vibe),
                Some("vibe-cli")
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::Antigravity),
                Some("antigravity-cli")
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::Fake),
                None
            );
            assert_eq!(
                cam_provider_id_for_supervisor_runtime(SupervisorRuntime::DeepSeek),
                None
            );
        }

        #[test]
        fn trusted_codex_version_below_model_minimum_fails_closed() -> Result<()> {
            use crate::supervise::selection_bridge::SupervisorSelectionPreflightFailureKind;

            let (temporary, repo, catalog, admission, mut plan, mut metadata) =
                prepared_selection_fixture()?;
            plan.assignments = vec![super::terminal_worker_assignment("old-codex-worker")];
            plan.assignments[0].role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            let _routing_policy =
                crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut metadata)?;
            let options = super::predispatch_options(&repo, temporary.path(), "old-codex-version");
            let _cam = activate_stub_with_version(
                true,
                SchedulerObserveStubMode::ObservedModels,
                "0.144.4",
            );
            let _catalog_guard = acquire_supervisor_catalog_guard(&options)?;
            assert_eq!(
                crate::codex_catalog::current_trusted_version().as_deref(),
                Some("0.144.4")
            );

            let resolution = initialize_supervisor_selection_from_prepared_metadata(
                &mut plan,
                &mut metadata,
                prepared_codex_request(&repo, &catalog, &admission),
            )?;
            let failure = resolution
                .selection_preflight_failure
                .context("outdated trusted Codex must refuse selection")?;
            assert_eq!(
                failure.kind,
                SupervisorSelectionPreflightFailureKind::FailClosed
            );
            assert!(failure.message.contains("0.177.0"), "{}", failure.message);
            Ok(())
        }

        #[test]
        fn scheduler_account_observe_admits_observed_models() -> Result<()> {
            let _guard = activate_stub(true, SchedulerObserveStubMode::ObservedModels);
            let observation =
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?
                    .context("selected CAM binding must produce Some observation")?;
            assert_eq!(observation.binding.provider_id, "codex-cli");
            let models = observation.models.as_ref().context("models category")?;
            assert_eq!(models.outcome, ObservationOutcome::Observed);
            let quota = observation.quota.as_ref().context("quota category")?;
            assert_eq!(quota.outcome, ObservationOutcome::Unknown);
            assert!(quota.content.is_none());
            let json = serde_json::to_string(&observation)?;
            assert!(!json.contains("utilization"));

            let (temporary, repo, catalog, admission, mut plan, mut plan_metadata) =
                prepared_selection_fixture()?;
            plan.assignments = vec![super::terminal_worker_assignment("observed-model-worker")];
            plan.assignments[0].role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            let _routing_policy =
                crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut plan_metadata)?;
            let resolution = initialize_supervisor_selection_from_prepared_metadata(
                &mut plan,
                &mut plan_metadata,
                prepared_codex_request(&repo, &catalog, &admission),
            )?;
            assert!(resolution.selection_preflight_failure.is_none());
            let worker = resolution
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::Worker)
                .context("worker decision")?;
            assert_eq!(worker.provenance.normalized_input.catalogs.len(), 1);
            assert!(worker.provenance.normalized_input.catalogs[0]
                .revision
                .starts_with("account-observe-sha256:"));
            assert_eq!(
                worker.provenance.normalized_input.catalogs[0].models.len(),
                1
            );
            assert_eq!(
                worker.provenance.normalized_input.catalogs[0].models[0].model,
                FRONTIER_PROFILE_MODEL
            );
            let choice = worker
                .provenance
                .choice
                .as_ref()
                .context("observed worker choice")?;
            assert_eq!(choice.candidate.model, FRONTIER_PROFILE_MODEL);
            let pool = worker
                .provenance
                .normalized_input
                .pools
                .iter()
                .find(|pool| pool.runtime == "codex")
                .context("codex pool")?;
            assert!(!pool.entitlement_bounded);
            assert_eq!(pool.marginal_cost_microunits, 0);
            drop(temporary);
            Ok(())
        }

        #[test]
        fn scheduler_account_observe_missing_selection_stays_none() -> Result<()> {
            let (root, registry) = isolated_registry();
            seed_complete_account(&registry, false);
            let _guard = activate_cam_observe_test_harness(CamObserveTestHarness {
                trusted_codex_version: CAM_FIXTURE_CODEX_VERSION,
                registry,
                secondary_adapter: None,
                adapter: Box::new(SchedulerObserveStub {
                    id: "codex-cli",
                    mode: SchedulerObserveStubMode::ObservedModels,
                }),
                advertised: None,
                resolved_auditor: None,
                _root: root,
            });
            assert!(
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?.is_none()
            );
            assert!(
                account_observation_for_launch_runtime(SupervisorRuntime::Fake, None)?.is_none()
            );

            let (temporary, repo, catalog, admission, mut plan, mut plan_metadata) =
                prepared_selection_fixture()?;
            plan.assignments = vec![super::terminal_worker_assignment(
                "unselected-account-worker",
            )];
            plan.assignments[0].role_category = Some(RoleCategory::NonDelegatingTerminalWorker);
            let _routing_policy =
                crate::supervise::bind_assessed_injected_plan(&plan, &repo, &mut plan_metadata)?;
            let resolution = initialize_supervisor_selection_from_prepared_metadata(
                &mut plan,
                &mut plan_metadata,
                prepared_codex_request(&repo, &catalog, &admission),
            )?;
            assert!(resolution.selection_preflight_failure.is_none());
            let worker = resolution
                .decisions
                .iter()
                .find(|event| event.role == AgentRole::Worker)
                .context("worker decision")?;
            assert!(worker
                .provenance
                .normalized_input
                .catalogs
                .iter()
                .all(|catalog| !catalog.revision.starts_with("account-observe")));
            let pool = worker
                .provenance
                .normalized_input
                .pools
                .iter()
                .find(|pool| pool.runtime == "codex")
                .context("codex pool")?;
            assert!(pool.entitlement_bounded);
            assert!(pool.admission_provenance.contains("unavailable"));
            drop(temporary);
            Ok(())
        }

        #[test]
        fn scheduler_account_observe_error_fails_closed() -> Result<()> {
            let _guard = activate_stub(true, SchedulerObserveStubMode::ObserveError);
            let error = account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)
                .expect_err("observe error must fail closed");
            assert!(error
                .to_string()
                .contains("failed to observe selected Coding Agent Manager account"));

            let (temporary, repo, catalog, admission, mut plan, mut plan_metadata) =
                prepared_selection_fixture()?;
            let error = initialize_supervisor_selection_from_prepared_metadata(
                &mut plan,
                &mut plan_metadata,
                prepared_codex_request(&repo, &catalog, &admission),
            )
            .expect_err("scheduler observe error must not fall back to advertised catalogs");
            assert!(error
                .to_string()
                .contains("failed to observe selected Coding Agent Manager account"));
            assert!(plan.role_models.is_empty());
            drop(temporary);
            Ok(())
        }

        #[test]
        fn scheduler_account_observe_routes_through_configured_authority_socket() -> Result<()> {
            if crate::containment_probe::skip_if_host_ownership_unavailable(
                "supervise::scheduler::selection_policy_tests::account_observe_wire::scheduler_account_observe_routes_through_configured_authority_socket",
            )? {
                return Ok(());
            }
            use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
            use coding_agent_manager_lib::account_authority::{
                listen, resolve_socket_path, AuthorityContext, AuthorityServerConfig,
                CategoryObservation, ModelsObservation, ObservedModel, StoredAccountRegistry,
            };
            use std::fs;
            use std::os::unix::fs::PermissionsExt;
            use std::sync::Arc;
            use std::thread;

            struct SocketEnvGuard {
                _inner: CamAuthoritySocketTestGuard,
            }

            impl SocketEnvGuard {
                fn set(path: &Path) -> Self {
                    Self {
                        _inner: CamAuthoritySocketTestGuard::install(Some(path.as_os_str())),
                    }
                }
            }

            struct SocketObserveAdapter;

            impl ProviderAdapter for SocketObserveAdapter {
                fn id(&self) -> &'static str {
                    "codex-cli"
                }

                fn descriptor(&self) -> ProviderDescriptor {
                    ProviderDescriptor {
                        id: "codex-cli".to_string(),
                        display_name: "codex-cli".to_string(),
                        vendor: "test".to_string(),
                        auth_kinds: vec![AuthKind::OAuth],
                        maturity: Maturity::Experimental,
                        install_state: InstallState::Unknown,
                        capabilities: Vec::new(),
                    }
                }

                fn config_paths(&self) -> Vec<PathBuf> {
                    Vec::new()
                }

                fn detect(&self) -> InstallState {
                    InstallState::Unknown
                }

                fn list_accounts(&self) -> coding_agent_manager_lib::error::Result<Vec<Account>> {
                    Ok(Vec::new())
                }

                fn activate_account(
                    &self,
                    _account_id: &str,
                ) -> coding_agent_manager_lib::error::Result<()> {
                    Err(CamError::NotImplemented("activate"))
                }

                fn observe_models_for_account(
                    &self,
                    _account: &StoredAccountMetadata,
                ) -> coding_agent_manager_lib::error::Result<CategoryObservation<ModelsObservation>>
                {
                    Ok(CategoryObservation::observed(ModelsObservation {
                        provenance: None,
                        models: vec![ObservedModel {
    access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                            model_id: "socket-routed-model".to_string(),
                            supported_efforts: None,
                            default_effort: None,
                        }],
                    }))
                }
            }

            let dir = tempfile::Builder::new()
                .prefix("mars-t")
                .tempdir_in("/tmp")
                .expect("tempdir");
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
            let root = fs::canonicalize(dir.path()).expect("canonical");
            let data = root.join("data");
            fs::create_dir_all(&data).expect("data");
            let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
            seed_complete_account(&registry, true);

            let socket = root.join("account.sock");
            let safe = resolve_socket_path(&socket).expect("safe socket path");
            let mut ctx = AuthorityContext::new(registry).without_registry_fallback();
            ctx.adapters.insert(
                "codex-cli".to_string(),
                Arc::new(SocketObserveAdapter) as Arc<dyn ProviderAdapter>,
            );
            let listener =
                listen(safe, AuthorityServerConfig::new(ctx).expect("config")).expect("listen");
            let socket_path = listener.path().to_path_buf();
            thread::spawn(move || {
                let _ = listener.accept_once();
                let _ = listener.accept_once();
            });
            let _env = SocketEnvGuard::set(&socket_path);

            let observation =
                account_observation_for_launch_runtime(SupervisorRuntime::Codex, None)?
                    .context("configured authority socket must observe selected account")?;
            assert_eq!(observation.binding.account_id, "work");
            let models = observation.models.as_ref().context("models category")?;
            assert_eq!(models.outcome, ObservationOutcome::Observed);
            assert_eq!(
                models
                    .content
                    .as_ref()
                    .and_then(|content| content.models.first()),
                Some(&ObservedModel {
    access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                    model_id: "socket-routed-model".to_string(),
                    supported_efforts: None,
                    default_effort: None,
                })
            );
            Ok(())
        }

        #[test]
        fn scheduler_grok_socket_observe_freezes_selected_binding() -> Result<()> {
            if crate::containment_probe::skip_if_host_ownership_unavailable(
                "supervise::scheduler::selection_policy_tests::account_observe_wire::scheduler_grok_socket_observe_freezes_selected_binding",
            )? {
                return Ok(());
            }
            use crate::account_authority::authority_socket_config::CamAuthoritySocketTestGuard;
            use crate::account_authority::{
                admit_grok_run_account_binding, frozen_observed_grok_selection,
                grok_run_account_binding, FrozenGrokSelectionGuard, GROK_CLI_PROVIDER_ID,
            };
            use coding_agent_manager_lib::account_authority::{
                authority_id_for, listen, resolve_socket_path, AuthorityContext,
                AuthorityServerConfig, CategoryObservation, ModelsObservation, ObservedModel,
            };
            use std::fs;
            use std::os::unix::fs::PermissionsExt;
            use std::sync::Arc;
            use std::thread;

            struct SocketEnvGuard {
                _inner: CamAuthoritySocketTestGuard,
            }

            impl SocketEnvGuard {
                fn set(path: &Path) -> Self {
                    Self {
                        _inner: CamAuthoritySocketTestGuard::install(Some(path.as_os_str())),
                    }
                }
            }

            struct SocketObserveAdapter;

            impl ProviderAdapter for SocketObserveAdapter {
                fn id(&self) -> &'static str {
                    GROK_CLI_PROVIDER_ID
                }

                fn descriptor(&self) -> ProviderDescriptor {
                    ProviderDescriptor {
                        id: GROK_CLI_PROVIDER_ID.to_string(),
                        display_name: GROK_CLI_PROVIDER_ID.to_string(),
                        vendor: "test".to_string(),
                        auth_kinds: vec![AuthKind::OAuth],
                        maturity: Maturity::Experimental,
                        install_state: InstallState::Unknown,
                        capabilities: Vec::new(),
                    }
                }

                fn config_paths(&self) -> Vec<PathBuf> {
                    Vec::new()
                }

                fn detect(&self) -> InstallState {
                    InstallState::Unknown
                }

                fn list_accounts(&self) -> coding_agent_manager_lib::error::Result<Vec<Account>> {
                    Ok(Vec::new())
                }

                fn activate_account(
                    &self,
                    _account_id: &str,
                ) -> coding_agent_manager_lib::error::Result<()> {
                    Err(CamError::NotImplemented("activate"))
                }

                fn observe_models_for_account(
                    &self,
                    _account: &StoredAccountMetadata,
                ) -> coding_agent_manager_lib::error::Result<CategoryObservation<ModelsObservation>>
                {
                    Ok(CategoryObservation::observed(ModelsObservation {
                        provenance: None,
                        models: vec![ObservedModel {
    access: coding_agent_manager_lib::account_authority::ModelAccessOutcome::UnknownAccess,
                            model_id: "socket-grok-model".to_string(),
                            supported_efforts: None,
                            default_effort: None,
                        }],
                    }))
                }
            }

            let _freeze = FrozenGrokSelectionGuard::pin(None);
            let dir = tempfile::Builder::new()
                .prefix("mars-t")
                .tempdir_in("/tmp")
                .expect("tempdir");
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
            let root = fs::canonicalize(dir.path()).expect("canonical");
            let data = root.join("data");
            fs::create_dir_all(&data).expect("data");
            let registry = StoredAccountRegistry::new(stored_accounts_path(&data));
            registry
                .begin_add(
                    GROK_CLI_PROVIDER_ID,
                    "work",
                    "Work",
                    AuthKind::OAuth,
                    StoredAccountMaterial::VendorHome,
                )
                .expect("begin add");
            registry
                .complete_add(GROK_CLI_PROVIDER_ID, "work")
                .expect("complete add");
            registry
                .select_complete_revision(GROK_CLI_PROVIDER_ID, "work", None)
                .expect("select");
            let expected_authority = authority_id_for(registry.metadata_path());
            let expected_binding = registry
                .selected_binding(GROK_CLI_PROVIDER_ID)
                .expect("binding")
                .expect("selected");

            let socket = root.join("account.sock");
            let safe = resolve_socket_path(&socket).expect("safe socket path");
            let mut ctx = AuthorityContext::new(registry).without_registry_fallback();
            ctx.adapters.insert(
                GROK_CLI_PROVIDER_ID.to_string(),
                Arc::new(SocketObserveAdapter) as Arc<dyn ProviderAdapter>,
            );
            let listener =
                listen(safe, AuthorityServerConfig::new(ctx).expect("config")).expect("listen");
            let socket_path = listener.path().to_path_buf();
            thread::spawn(move || while listener.accept_once().is_ok() {});
            let _env = SocketEnvGuard::set(&socket_path);

            let observation = account_observation_for_launch_runtime(
                SupervisorRuntime::Grok,
                Some("issue-601-scheduler-observe"),
            )?
            .context("configured authority socket must observe selected Grok account")?;
            assert_eq!(observation.binding.account_id, "work");
            let frozen =
                frozen_observed_grok_selection().context("Grok observation must freeze")?;
            assert_eq!(
                frozen.authority_id.as_deref(),
                Some(expected_authority.as_str())
            );
            assert_eq!(frozen.account_id, expected_binding.account_id);
            assert_eq!(
                frozen.account_incarnation,
                expected_binding.account_incarnation
            );
            assert_eq!(
                frozen.selection_revision,
                expected_binding.selection_revision
            );
            let admitted = grok_run_account_binding("issue-601-scheduler-observe")
                .context("Grok observation must admit a per-run binding")?;
            assert_eq!(admitted, frozen);
            admit_grok_run_account_binding("issue-601-scheduler-observe", None);
            Ok(())
        }
    }
}

#[cfg(test)]
mod run_scoped_replan_scheduler_tests {
    use super::*;
    use crate::supervise::dynamic_replan::{
        DynamicO1ExpansionController, DynamicO1ExpansionPolicy,
    };
    use crate::supervise::escalation::{
        EscalationProposal, EscalationProposalKind, RunEscalationLedger,
    };

    #[test]
    fn contract_first_scheduler_pauses_failed_lane_only_for_safe_frozen_revision() -> Result<()> {
        let contract = contract_first::ContractFirst {
            contract_wave: "freeze".into(),
            parallel_impl_wave: BTreeMap::from([("lane".into(), vec![vec!["true".into()]])]),
            frozen_contract_paths: vec!["checks".into()],
            contract_checks: vec![vec!["true".into()]],
            discover_semantic_contracts: false,
        };
        let mut ledger = RunEscalationLedger::new();
        ledger.ingest_idempotent(EscalationProposal {
            proposal_id: "revision-needed".into(),
            origin_assignment_id: "lane".into(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::ArchitectureConflict,
            summary: "The frozen check needs a new case".into(),
            evidence: Vec::new(),
            suggested_paths: vec!["checks/case.sh".into()],
            blocking: true,
        })?;
        assert!(!should_pause_for_human(
            true,
            Some(&contract),
            true,
            &ledger
        ));
        ledger.request_human_decision("revision-needed", "Approve the changed case".into())?;
        assert!(should_pause_for_human(true, Some(&contract), true, &ledger));
        assert!(!should_pause_for_human(
            true,
            Some(&contract),
            false,
            &ledger
        ));
        assert!(!should_pause_for_human(true, None, true, &ledger));
        Ok(())
    }

    fn minimal_assignment(id: &str, paths: &[&str]) -> OrchestratorAssignment {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "phase": "execution",
            "task": format!("Execute {id}"),
            "assigned_paths": paths,
        }))
        .expect("valid minimal OrchestratorAssignment")
    }

    fn succeeded_outcome(id: &str) -> AssignmentExecutionOutcome {
        AssignmentExecutionOutcome {
            report: Some(OrchestratorReviewReport {
                id: id.to_string(),
                role: AgentRole::ChildOrchestrator,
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
        }
    }

    #[test]
    fn dynamic_o1_plan_revision_edges_serialize_overlapping_dispatch_and_block_on_prereq_failure(
    ) -> Result<()> {
        let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
            "task": "Run-scoped dynamic O1 dispatch test",
            "assignments": [
                {
                    "id": "o1-initial",
                    "phase": "execution",
                    "task": "Initial domain",
                    "assigned_paths": ["src/auth/token.rs"]
                }
            ]
        }))?;
        let mut schedule = vec![AssignmentScheduleEntry {
            assignment_id: "o1-initial".to_string(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let mut progress = SchedulerProgress::new(1, 2);
        let mut pending: BTreeSet<usize> = [0].into_iter().collect();

        let mut controller = DynamicO1ExpansionController::new(
            DynamicO1ExpansionPolicy {
                max_replan_rounds: 2,
                autonomous_within_budget: true,
            },
            4,
            2,
            &plan.assignments,
        )?;
        let mut ledger = RunEscalationLedger::new();
        ledger.submit(EscalationProposal {
            proposal_id: "esc-sec".to_string(),
            origin_assignment_id: "o1-initial".to_string(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::NewDomainNeeded,
            summary: "Need security audit department on auth".to_string(),
            evidence: vec!["src/auth/token.rs".to_string()],
            suggested_paths: vec![PathBuf::from("src/auth")],
            blocking: true,
        })?;
        let admission = controller.admit_o1_expansion(
            AgentRole::Supervisor,
            vec!["esc-sec".to_string()],
            vec![minimal_assignment("o1-security", &["src/auth"])],
            "Add overlapping security O1".to_string(),
            &mut ledger,
            true,
            None,
        )?;
        let revision = apply_admitted_o1_plan_revision(
            &mut plan,
            &mut schedule,
            &mut progress,
            &mut pending,
            admission,
        )?
        .expect("expected admitted revision");
        assert_eq!(
            revision.added_dependency_edges,
            vec![("o1-security".to_string(), "o1-initial".to_string())]
        );

        // Even if only `o1-security` (index 1) is in the candidate set while
        // `o1-initial` (index 0) has not completed, the scheduler MUST NOT admit it.
        let only_security: BTreeSet<usize> = [1].into_iter().collect();
        assert_eq!(
            select_ready_nonoverlapping_assignment_with_revisions(
                &only_security,
                &schedule,
                &progress.indexed_outcomes,
                &plan,
                std::iter::empty(),
                &progress.plan_revisions,
            )?,
            None
        );

        // If `o1-initial` finishes with a rejected report (even with assignment_failed=false),
        // `assignment_outcome_succeeded` is false so `o1-security` MUST stay blocked.
        let mut rejected_prereq = succeeded_outcome("o1-initial");
        if let Some(report) = rejected_prereq.report.as_mut() {
            report.accepted = false;
            report.rejected = true;
            report.status = ReviewStatus::Rejected;
        }
        progress.indexed_outcomes[0] = Some(rejected_prereq);
        assert_eq!(
            select_ready_nonoverlapping_assignment_with_revisions(
                &only_security,
                &schedule,
                &progress.indexed_outcomes,
                &plan,
                std::iter::empty(),
                &progress.plan_revisions,
            )?,
            None
        );

        // Once `o1-initial` succeeds, `o1-security` becomes ready.
        progress.indexed_outcomes[0] = Some(succeeded_outcome("o1-initial"));
        assert_eq!(
            select_ready_nonoverlapping_assignment_with_revisions(
                &only_security,
                &schedule,
                &progress.indexed_outcomes,
                &plan,
                std::iter::empty(),
                &progress.plan_revisions,
            )?,
            Some(1)
        );
        Ok(())
    }

    #[test]
    fn retry_preserved_escalation_survives_passing_retry_and_enters_ledger() -> Result<()> {
        let mut outcome = succeeded_outcome("o1-retry");
        // Attempt 1 emitted an escalation, Attempt 2 passed without repeating it.
        outcome.escalation_proposals.push(EscalationProposal {
            proposal_id: "esc-from-attempt-1".to_string(),
            origin_assignment_id: "o1-retry".to_string(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::ArchitectureConflict,
            summary: "Attempt 1 uncovered schema conflict".to_string(),
            evidence: vec!["src/db.rs:10".to_string()],
            suggested_paths: vec![PathBuf::from("src/db.rs")],
            blocking: true,
        });
        let mut collected = CollectedAssignmentOutcomes::default();
        let fatal = collect_indexed_assignment_outcomes(vec![Some(outcome)], false, &mut collected);
        assert!(fatal.is_empty());
        assert!(collected.escalation_ledger.has_unresolved());
        assert_eq!(
            collected.escalation_ledger.unresolved_proposal_ids(),
            vec!["esc-from-attempt-1"]
        );
        Ok(())
    }

    #[test]
    fn failed_plan_revision_prerequisite_suppresses_dependents_transitively_without_deadlock(
    ) -> Result<()> {
        let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
            "task": "Run-scoped revision suppression test",
            "assignments": [
                {
                    "id": "o1-initial",
                    "phase": "execution",
                    "task": "Initial domain",
                    "assigned_paths": ["src/auth/token.rs"]
                }
            ]
        }))?;
        let mut schedule = vec![AssignmentScheduleEntry {
            assignment_id: "o1-initial".to_string(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let mut progress = SchedulerProgress::new(1, 2);
        let mut pending: BTreeSet<usize> = [0].into_iter().collect();

        let mut controller = DynamicO1ExpansionController::new(
            DynamicO1ExpansionPolicy {
                max_replan_rounds: 3,
                autonomous_within_budget: true,
            },
            4,
            2,
            &plan.assignments,
        )?;
        let mut ledger = RunEscalationLedger::new();
        ledger.submit(EscalationProposal {
            proposal_id: "esc-1".to_string(),
            origin_assignment_id: "o1-initial".to_string(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::NewDomainNeeded,
            summary: "Add security department".to_string(),
            evidence: vec!["src/auth/token.rs".to_string()],
            suggested_paths: vec![PathBuf::from("src/auth")],
            blocking: true,
        })?;
        let admission1 = controller.admit_o1_expansion(
            AgentRole::Supervisor,
            vec!["esc-1".to_string()],
            vec![minimal_assignment("o1-security", &["src/auth"])],
            "Add overlapping security O1".to_string(),
            &mut ledger,
            true,
            None,
        )?;
        apply_admitted_o1_plan_revision(
            &mut plan,
            &mut schedule,
            &mut progress,
            &mut pending,
            admission1,
        )?;
        ledger.submit(EscalationProposal {
            proposal_id: "esc-2".to_string(),
            origin_assignment_id: "o1-security".to_string(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::ScopeExpansion,
            summary: "Add follow-up audit department".to_string(),
            evidence: vec!["src/auth/audit.rs".to_string()],
            suggested_paths: vec![PathBuf::from("src/auth/audit.rs")],
            blocking: true,
        })?;
        let admission2 = controller.admit_o1_expansion(
            AgentRole::Supervisor,
            vec!["esc-2".to_string()],
            vec![minimal_assignment("o1-audit", &["src/auth/audit.rs"])],
            "Add transitive overlapping O1".to_string(),
            &mut ledger,
            true,
            None,
        )?;
        apply_admitted_o1_plan_revision(
            &mut plan,
            &mut schedule,
            &mut progress,
            &mut pending,
            admission2,
        )?;

        // Fail `o1-initial` and remove it from pending.
        pending.remove(&0);
        let mut failed_initial = succeeded_outcome("o1-initial");
        failed_initial.assignment_failed = true;
        progress.indexed_outcomes[0] = Some(failed_initial);

        let mut suppressed_pairs = Vec::new();
        suppress_failed_descendants_with_revisions(
            &mut pending,
            &mut progress.indexed_outcomes,
            &plan,
            &schedule,
            &progress.plan_revisions,
            |assignment, prereq| {
                suppressed_pairs.push((assignment.id.clone(), prereq.to_string()));
                Ok(())
            },
        )?;
        assert!(
            pending.is_empty(),
            "all revision-blocked dependents must be suppressed rather than left pending to deadlock"
        );
        assert_eq!(
            suppressed_pairs,
            vec![
                ("o1-security".to_string(), "o1-initial".to_string()),
                ("o1-audit".to_string(), "o1-security".to_string()),
            ]
        );
        assert!(progress.indexed_outcomes[1]
            .as_ref()
            .is_some_and(|o| o.assignment_failed));
        assert!(progress.indexed_outcomes[2]
            .as_ref()
            .is_some_and(|o| o.assignment_failed));

        // Dangling revision prerequisite must fail closed with an error.
        let dangling_revisions = vec![crate::supervise::dynamic_replan::PlanRevision {
            revision: 1,
            trigger_proposal_ids: vec!["esc-1".to_string()],
            added_o1_assignment_ids: vec!["o1-security".to_string()],
            added_dependency_edges: vec![("o1-security".to_string(), "o1-missing".to_string())],
            rationale: "dangling edge".to_string(),
        }];
        let err = assignment_admission_state_with_revisions(
            1,
            &schedule,
            &progress.indexed_outcomes,
            &dangling_revisions,
        )
        .expect_err("missing plan-revision prerequisite must fail closed");
        assert!(format!("{err:#}").contains("missing plan-revision prerequisite"));
        Ok(())
    }

    #[test]
    fn live_o2_wave_loop_admits_serializes_executes_and_resolves_escalations() -> Result<()> {
        let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
            "task": "Live O2 dynamic O1 expansion wave test",
            "max_child_assignments": 4,
            "max_depth": 2,
            "assignments": [
                {
                    "id": "o1-initial",
                    "phase": "execution",
                    "task": "Implement core auth",
                    "assigned_paths": ["src/auth/token.rs"]
                }
            ]
        }))?;
        let mut requested_plan = plan.clone();
        let mut schedule = vec![AssignmentScheduleEntry {
            assignment_id: "o1-initial".to_string(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let mut progress = SchedulerProgress::new(1, 2);
        let mut controller = DynamicO1ExpansionController::new(
            DynamicO1ExpansionPolicy {
                max_replan_rounds: 1,
                autonomous_within_budget: true,
            },
            plan.max_child_assignments,
            plan.max_depth,
            &plan.assignments,
        )?;
        let mut ledger = RunEscalationLedger::new();

        // Wave 0 completes with a passing outcome emitting an overlapping escalation.
        let mut wave0_outcome = succeeded_outcome("o1-initial");
        if let Some(report) = wave0_outcome.report.as_mut() {
            report.escalation_proposals.push(EscalationProposal {
                proposal_id: "esc-auth-audit".to_string(),
                origin_assignment_id: "o1-initial".to_string(),
                origin_role: AgentRole::ChildOrchestrator,
                kind: EscalationProposalKind::NewDomainNeeded,
                summary: "Add dedicated auth security review department".to_string(),
                evidence: vec!["src/auth/token.rs:42".to_string()],
                suggested_paths: vec![PathBuf::from("src/auth")],
                blocking: true,
            });
        }
        progress.indexed_outcomes[0] = Some(wave0_outcome);

        let wave0_indices: BTreeSet<usize> = [0].into_iter().collect();
        let eval1 = evaluate_live_o2_dynamic_replan_wave(
            &wave0_indices,
            &mut plan,
            &mut requested_plan,
            &mut schedule,
            &mut progress,
            &mut controller,
            &mut ledger,
            true,
            DynamicBudgetHeadroom::unbounded(true),
            None,
            false,
            false,
        )?;
        assert!(!eval1.escalation_ingestion_failed);
        let rev1 = eval1
            .admitted_revision
            .expect("Wave 0 escalation must admit PlanRevision 1");
        assert_eq!(rev1.revision, 1);
        assert_eq!(rev1.trigger_proposal_ids, vec!["esc-auth-audit"]);
        assert_eq!(rev1.added_o1_assignment_ids.len(), 1);
        let dynamic_id = rev1.added_o1_assignment_ids[0].clone();
        assert_eq!(
            rev1.added_dependency_edges,
            vec![(dynamic_id.clone(), "o1-initial".to_string())]
        );
        assert_eq!(eval1.admitted_indices, BTreeSet::from([1]));
        assert_eq!(eval1.added_checkpoint_entries.len(), 1);
        assert_eq!(eval1.added_checkpoint_entries[0].assignment_id, dynamic_id);
        assert_eq!(eval1.added_checkpoint_entries[0].index, 1);
        assert_eq!(
            eval1.added_checkpoint_entries[0].claim_paths,
            vec![PathBuf::from("src/auth")]
        );
        assert_eq!(plan.assignments.len(), 2);
        assert_eq!(requested_plan.assignments.len(), 2);
        assert_eq!(schedule.len(), 2);
        assert!(ledger.has_unresolved());

        // Wave 1 dynamic O1 succeeds and emits a second escalation that hits max_replan_rounds=1.
        let mut wave1_outcome = succeeded_outcome(&dynamic_id);
        if let Some(report) = wave1_outcome.report.as_mut() {
            report.escalation_proposals.push(EscalationProposal {
                proposal_id: "esc-round-2".to_string(),
                origin_assignment_id: dynamic_id.clone(),
                origin_role: AgentRole::Worker,
                kind: EscalationProposalKind::ScopeExpansion,
                summary: "Needs another round beyond ceiling".to_string(),
                evidence: vec!["src/crypto.rs:1".to_string()],
                suggested_paths: vec![PathBuf::from("src/crypto.rs")],
                blocking: true,
            });
        }
        progress.indexed_outcomes[1] = Some(wave1_outcome);
        let eval2 = evaluate_live_o2_dynamic_replan_wave(
            &eval1.admitted_indices,
            &mut plan,
            &mut requested_plan,
            &mut schedule,
            &mut progress,
            &mut controller,
            &mut ledger,
            true,
            DynamicBudgetHeadroom::unbounded(true),
            None,
            false,
            false,
        )?;
        assert!(eval2.admitted_revision.is_none());
        assert!(eval2.admitted_indices.is_empty());
        // First escalation auto-resolved; second escalation paused in AwaitingHuman.
        assert!(matches!(
            ledger.get("esc-auth-audit").map(|r| &r.state),
            Some(crate::supervise::escalation::EscalationDispositionState::Resolved { .. })
        ));
        assert!(matches!(
            ledger.get("esc-round-2").map(|r| &r.state),
            Some(crate::supervise::escalation::EscalationDispositionState::AwaitingHuman { .. })
        ));
        assert!(ledger.has_awaiting_human());
        assert!(ledger.has_unresolved());
        Ok(())
    }

    #[test]
    fn live_o2_wave_loop_fails_closed_to_awaiting_human_on_guarded_proposals() -> Result<()> {
        let cases = [
            (
                "human_decision_required",
                EscalationProposalKind::HumanDecisionRequired,
                vec![PathBuf::from("src/a.rs")],
                true,
                true,
                false,
                false,
            ),
            (
                "empty_suggested_paths",
                EscalationProposalKind::NewDomainNeeded,
                Vec::new(),
                true,
                true,
                false,
                false,
            ),
            (
                "protected_git_path",
                EscalationProposalKind::ScopeExpansion,
                vec![PathBuf::from(".git/config")],
                true,
                true,
                false,
                false,
            ),
            (
                "primary_worktree_target",
                EscalationProposalKind::ScopeExpansion,
                vec![PathBuf::from("src/a.rs")],
                true,
                true,
                true,
                false,
            ),
            (
                "evidence_only_reaudit",
                EscalationProposalKind::ScopeExpansion,
                vec![PathBuf::from("src/a.rs")],
                true,
                true,
                false,
                true,
            ),
            (
                "budget_exhausted",
                EscalationProposalKind::ScopeExpansion,
                vec![PathBuf::from("src/a.rs")],
                true,
                false,
                false,
                false,
            ),
            (
                "non_autonomous_policy",
                EscalationProposalKind::ScopeExpansion,
                vec![PathBuf::from("src/a.rs")],
                false,
                true,
                false,
                false,
            ),
        ];

        for (
            case_name,
            kind,
            suggested_paths,
            autonomous_within_budget,
            remaining_budget_ok,
            primary_worktree_target,
            evidence_only_reaudit,
        ) in cases
        {
            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": format!("Fail-closed case {case_name}"),
                "max_child_assignments": 4,
                "max_depth": 2,
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/core.rs"]
                    }
                ]
            }))?;
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 2);
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut ledger = RunEscalationLedger::new();
            let mut outcome = succeeded_outcome("o1-initial");
            outcome.escalation_proposals.push(EscalationProposal {
                proposal_id: format!("esc-{case_name}"),
                origin_assignment_id: "o1-initial".to_string(),
                origin_role: AgentRole::Worker,
                kind,
                summary: format!("Escalation for {case_name}"),
                evidence: vec!["src/core.rs:1".to_string()],
                suggested_paths,
                blocking: true,
            });
            progress.indexed_outcomes[0] = Some(outcome);

            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut ledger,
                true,
                DynamicBudgetHeadroom::unbounded(remaining_budget_ok),
                None,
                primary_worktree_target,
                evidence_only_reaudit,
            )?;
            assert!(
                eval.admitted_revision.is_none(),
                "case {case_name} must not admit a dynamic O1 assignment"
            );
            assert_eq!(plan.assignments.len(), 1, "case {case_name} mutated plan");
            assert!(
                ledger.has_awaiting_human(),
                "case {case_name} must transition proposal to AwaitingHuman"
            );
            assert!(
                ledger.has_unresolved(),
                "case {case_name} must remain unresolved for fail-closed completion"
            );
        }
        Ok(())
    }

    #[test]
    fn live_o2_wave_loop_keeps_escalation_unresolved_when_spawned_o1_fails() -> Result<()> {
        let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
            "task": "Failed dynamic O1 stays unresolved",
            "max_child_assignments": 4,
            "max_depth": 2,
            "assignments": [
                {
                    "id": "o1-initial",
                    "phase": "execution",
                    "task": "Initial",
                    "assigned_paths": ["src/core.rs"]
                }
            ]
        }))?;
        let mut requested_plan = plan.clone();
        let mut schedule = vec![AssignmentScheduleEntry {
            assignment_id: "o1-initial".to_string(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let mut progress = SchedulerProgress::new(1, 2);
        let mut controller = DynamicO1ExpansionController::new(
            DynamicO1ExpansionPolicy {
                max_replan_rounds: 2,
                autonomous_within_budget: true,
            },
            4,
            2,
            &plan.assignments,
        )?;
        let mut ledger = RunEscalationLedger::new();
        let mut wave0 = succeeded_outcome("o1-initial");
        wave0.escalation_proposals.push(EscalationProposal {
            proposal_id: "esc-db".to_string(),
            origin_assignment_id: "o1-initial".to_string(),
            origin_role: AgentRole::Worker,
            kind: EscalationProposalKind::NewDomainNeeded,
            summary: "Add database migration department".to_string(),
            evidence: vec!["src/db.rs:1".to_string()],
            suggested_paths: vec![PathBuf::from("src/db")],
            blocking: true,
        });
        progress.indexed_outcomes[0] = Some(wave0);

        let eval1 = evaluate_live_o2_dynamic_replan_wave(
            &BTreeSet::from([0]),
            &mut plan,
            &mut requested_plan,
            &mut schedule,
            &mut progress,
            &mut controller,
            &mut ledger,
            true,
            DynamicBudgetHeadroom::unbounded(true),
            None,
            false,
            false,
        )?;
        assert!(eval1.admitted_revision.is_some());
        let dynamic_id = plan.assignments[1].id.clone();

        // Spawned dynamic O1 fails.
        let mut failed_wave1 = succeeded_outcome(&dynamic_id);
        failed_wave1.assignment_failed = true;
        progress.indexed_outcomes[1] = Some(failed_wave1);
        let eval2 = evaluate_live_o2_dynamic_replan_wave(
            &eval1.admitted_indices,
            &mut plan,
            &mut requested_plan,
            &mut schedule,
            &mut progress,
            &mut controller,
            &mut ledger,
            true,
            DynamicBudgetHeadroom::unbounded(true),
            None,
            false,
            false,
        )?;
        assert!(eval2.admitted_revision.is_none());
        assert!(matches!(
            ledger.get("esc-db").map(|r| &r.state),
            Some(crate::supervise::escalation::EscalationDispositionState::ApprovedReplan { .. })
        ));
        assert!(ledger.has_unresolved());
        Ok(())
    }

    #[test]
    fn dynamic_o1_registers_selection_shapes_planned_dispatches_and_traceability() -> Result<()> {
        let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
            "task": "Dynamic O1 selection, budget, and traceability integration",
            "max_child_assignments": 4,
            "max_depth": 2,
            "assignments": [
                {
                    "id": "o1-initial",
                    "phase": "execution",
                    "task": "Initial domain",
                    "assigned_paths": ["src/core.rs"]
                }
            ]
        }))?;
        let mut schedule = vec![AssignmentScheduleEntry {
            assignment_id: "o1-initial".to_string(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 0,
        }];
        let mut shapes =
            crate::supervise::AssignmentSelectionShapes::validate(&plan, &schedule, None)?;
        let dyn1 = minimal_assignment("o1-replan-r1-1-sec", &["src/auth"]);
        let dyn2 = minimal_assignment("o1-replan-r1-2-db", &["src/db"]);
        let entry1 = AssignmentScheduleEntry {
            assignment_id: dyn1.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 1,
        };
        let entry2 = AssignmentScheduleEntry {
            assignment_id: dyn2.id.clone(),
            parent_assignment_id: None,
            depth: 1,
            flattened_index: 2,
        };
        shapes.register_dynamic_assignment(&dyn1, entry1.clone())?;
        shapes.register_dynamic_assignment(&dyn2, entry2.clone())?;
        assert!(shapes.has_top_level_assignment("o1-replan-r1-1-sec"));
        assert_eq!(
            shapes.top_level_assignment_id_at(1),
            Some("o1-replan-r1-1-sec")
        );
        assert_eq!(
            shapes.top_level_assignment_id_at(2),
            Some("o1-replan-r1-2-db")
        );
        // Duplicate dynamic registration must fail closed.
        assert!(shapes
            .register_dynamic_assignment(&dyn1, entry1.clone())
            .is_err());

        plan.assignments.push(dyn1);
        plan.assignments.push(dyn2);
        schedule.push(entry1);
        schedule.push(entry2);

        // Concurrent hard-token budget registers planned dispatches for multi-O1 dynamic waves.
        let mut budget_cfg = SupervisorBudgetConfig::default();
        budget_cfg.limits.hard_tokens = Some(100_000);
        budget_cfg
            .role_token_reservations
            .insert(AgentRole::ChildOrchestrator, 2_000);
        budget_cfg
            .role_token_reservations
            .insert(AgentRole::Auditor, 1_000);
        let ledger = RunBudgetLedger::new(budget_cfg.limits)?;
        assert!(!ledger.has_planned_dispatches()?);
        append_dynamic_o1_planned_dispatches(
            &ledger,
            &budget_cfg,
            plan.assignments[1..].iter(),
            1,
            true,
        )?;
        assert!(ledger.has_planned_dispatches()?);
        // Protect concurrent dynamic O1 owners so headroom accounting applies to Wave 1.
        protect_concurrent_coordinator_dispatches_with_revisions(
            &ledger,
            &plan,
            &schedule,
            &[Some(succeeded_outcome("o1-initial")), None, None],
            BTreeSet::from([1, 2]),
            Vec::new(),
            2,
            &[],
        )?;

        // Traceability includes dynamically admitted assignments once schedule is synchronized.
        let metadata = SupervisorPlanMetadata {
            assignment_schedule: schedule,
            ..SupervisorPlanMetadata::default()
        };
        let reports = vec![
            succeeded_outcome("o1-initial").report.expect("report"),
            succeeded_outcome("o1-replan-r1-1-sec")
                .report
                .expect("report"),
            succeeded_outcome("o1-replan-r1-2-db")
                .report
                .expect("report"),
        ];
        let (traceability, _) =
            supervisor_assignment_traceability(&plan, &metadata, &reports, &BTreeMap::new());
        let ids: Vec<&str> = traceability
            .iter()
            .map(|t| t.assignment_id.as_str())
            .collect();
        assert_eq!(
            ids,
            vec!["o1-initial", "o1-replan-r1-1-sec", "o1-replan-r1-2-db"]
        );
        Ok(())
    }

    #[test]
    fn live_o2_wave_blocks_expansion_on_quarantine_abort_failed_overlap_preclaim_and_headroom(
    ) -> Result<()> {
        // 1. P1-1: Quarantined / containment-failed or fatal outcome must NEVER admit expansion
        //    or ingest its proposals into live dynamic planning.
        for abort_kind in ["containment", "quiescence", "fatal"] {
            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": format!("Abort case {abort_kind}"),
                "max_child_assignments": 4,
                "max_depth": 2,
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/core.rs"]
                    }
                ]
            }))?;
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 1);
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget: true,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut ledger = RunEscalationLedger::new();
            let mut aborted = succeeded_outcome("o1-initial");
            match abort_kind {
                "containment" => aborted.external_containment_failed = true,
                "quiescence" => aborted.nested_quiescence_unknown = true,
                "fatal" => aborted.fatal_error = Some("fatal scheduler error".to_string()),
                _ => unreachable!(),
            }
            aborted.escalation_proposals.push(EscalationProposal {
                proposal_id: format!("esc-{abort_kind}"),
                origin_assignment_id: "o1-initial".to_string(),
                origin_role: AgentRole::ChildOrchestrator,
                kind: EscalationProposalKind::NewDomainNeeded,
                summary: "Should not trigger expansion".to_string(),
                evidence: vec!["src/core.rs:1".to_string()],
                suggested_paths: vec![PathBuf::from("src/other.rs")],
                blocking: true,
            });
            progress.indexed_outcomes[0] = Some(aborted);

            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut ledger,
                true,
                DynamicBudgetHeadroom::unbounded(true),
                None,
                false,
                false,
            )?;
            assert!(eval.admitted_revision.is_none(), "{abort_kind}");
            assert_eq!(plan.assignments.len(), 1, "{abort_kind}");
            assert_eq!(controller.replan_rounds_used(), 0, "{abort_kind}");
            assert!(
                ledger.records().is_empty(),
                "aborted/quarantined outcome proposals must not enter live expansion ledger: {abort_kind}"
            );
        }

        // 2. P1-3(b): Overlapping a failed tracked assignment transitions cleanly to AwaitingHuman
        //    without burning a replan round or stranding in ApprovedReplan.
        {
            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": "Failed overlap pauses in AwaitingHuman",
                "max_child_assignments": 4,
                "max_depth": 2,
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/auth/token.rs"]
                    }
                ]
            }))?;
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 1);
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget: true,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut ledger = RunEscalationLedger::new();
            let mut failed_origin = succeeded_outcome("o1-initial");
            failed_origin.assignment_failed = true;
            failed_origin.escalation_proposals.push(EscalationProposal {
                proposal_id: "esc-overlap-failed".to_string(),
                origin_assignment_id: "o1-initial".to_string(),
                origin_role: AgentRole::ChildOrchestrator,
                kind: EscalationProposalKind::ScopeExpansion,
                summary: "Retry overlapping failed auth scope".to_string(),
                evidence: vec!["src/auth/token.rs:10".to_string()],
                suggested_paths: vec![PathBuf::from("src/auth/token.rs")],
                blocking: true,
            });
            progress.indexed_outcomes[0] = Some(failed_origin);

            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut ledger,
                true,
                DynamicBudgetHeadroom::unbounded(true),
                None,
                false,
                false,
            )?;
            assert!(eval.admitted_revision.is_none());
            assert_eq!(controller.replan_rounds_used(), 0);
            assert!(matches!(
                ledger.get("esc-overlap-failed").map(|r| &r.state),
                Some(
                    crate::supervise::escalation::EscalationDispositionState::AwaitingHuman { .. }
                )
            ));
        }

        // 3. P1-3(a): Verified pre-claim rejection (e.g., Directory or unverifiable scope)
        //    transitions cleanly to AwaitingHuman without burning a replan round.
        {
            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": "Verified pre-claim parks candidate into AwaitingHuman",
                "max_child_assignments": 4,
                "max_depth": 2,
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/core.rs"]
                    }
                ]
            }))?;
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 1);
            progress.prepared_preclaim_evidence = Some(PreclaimRunEvidence::missing());
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget: true,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut ledger = RunEscalationLedger::new();
            let mut wave0 = succeeded_outcome("o1-initial");
            wave0.escalation_proposals.push(EscalationProposal {
                proposal_id: "esc-dir-scope".to_string(),
                origin_assignment_id: "o1-initial".to_string(),
                origin_role: AgentRole::Worker,
                kind: EscalationProposalKind::NewDomainNeeded,
                summary: "Add broad directory department".to_string(),
                evidence: vec!["src/auth".to_string()],
                suggested_paths: vec![PathBuf::from("src/auth")],
                blocking: true,
            });
            progress.indexed_outcomes[0] = Some(wave0);

            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut ledger,
                true,
                DynamicBudgetHeadroom::unbounded(true),
                None,
                false,
                false,
            )?;
            assert!(eval.admitted_revision.is_none());
            assert_eq!(controller.replan_rounds_used(), 0);
            match ledger.get("esc-dir-scope").map(|r| &r.state) {
                Some(crate::supervise::escalation::EscalationDispositionState::AwaitingHuman {
                    question,
                    ..
                }) => {
                    assert!(question.contains("pre-claim viability"), "{question}");
                }
                other => panic!("expected AwaitingHuman for pre-claim failure, got {other:?}"),
            }
        }

        // 4. P2-4: Remaining hard_tokens headroom must cover N * (child_orchestrator + lenses * auditor).
        {
            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": "Budget headroom covers N dynamic O1s",
                "max_child_assignments": 4,
                "max_depth": 2,
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/core.rs"]
                    }
                ]
            }))?;
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 2);
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget: true,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut ledger = RunEscalationLedger::new();
            let mut wave0 = succeeded_outcome("o1-initial");
            for (id, path) in [("esc-1", "src/a.rs"), ("esc-2", "src/b.rs")] {
                wave0.escalation_proposals.push(EscalationProposal {
                    proposal_id: id.to_string(),
                    origin_assignment_id: "o1-initial".to_string(),
                    origin_role: AgentRole::Worker,
                    kind: EscalationProposalKind::NewDomainNeeded,
                    summary: format!("Add {id}"),
                    evidence: vec![path.to_string()],
                    suggested_paths: vec![PathBuf::from(path)],
                    blocking: true,
                });
            }
            progress.indexed_outcomes[0] = Some(wave0);

            // 5,000 tokens remaining is enough for 1 O1 (3,000), NOT 2 O1s (6,000).
            let tight_headroom = DynamicBudgetHeadroom {
                new_dispatch_allowed: true,
                has_any_ceiling: true,
                has_hard_cost_ceiling: false,
                remaining_hard_tokens: Some(5_000),
                per_o1_estimated_tokens: Some(3_000),
                remaining_hard_cost_usd: None,
                per_o1_estimated_cost_usd: None,
            };
            assert!(tight_headroom.allows_wave(1));
            assert!(!tight_headroom.allows_wave(2));

            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut ledger,
                true,
                tight_headroom,
                None,
                false,
                false,
            )?;
            assert!(eval.admitted_revision.is_none());
            assert_eq!(controller.replan_rounds_used(), 0);
            assert!(ledger.has_awaiting_human());
            assert!(matches!(
                ledger.get("esc-1").map(|r| &r.state),
                Some(
                    crate::supervise::escalation::EscalationDispositionState::AwaitingHuman { .. }
                )
            ));
            assert!(matches!(
                ledger.get("esc-2").map(|r| &r.state),
                Some(
                    crate::supervise::escalation::EscalationDispositionState::AwaitingHuman { .. }
                )
            ));
        }

        // 5. Atomic messaging credential capacity pre-check transitions proposals cleanly
        //    to AwaitingHuman before admitting or checkpointing any PlanRevision.
        {
            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": "Messaging credential capacity pre-check",
                "max_child_assignments": 4,
                "max_depth": 2,
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/core.rs"]
                    }
                ]
            }))?;
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 2);
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget: true,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut ledger = RunEscalationLedger::new();
            let mut wave0 = succeeded_outcome("o1-initial");
            for (id, path) in [("esc-cap-1", "src/cap1.rs"), ("esc-cap-2", "src/cap2.rs")] {
                wave0.escalation_proposals.push(EscalationProposal {
                    proposal_id: id.to_string(),
                    origin_assignment_id: "o1-initial".to_string(),
                    origin_role: AgentRole::Worker,
                    kind: EscalationProposalKind::NewDomainNeeded,
                    summary: format!("Add {id}"),
                    evidence: vec![path.to_string()],
                    suggested_paths: vec![PathBuf::from(path)],
                    blocking: true,
                });
            }
            progress.indexed_outcomes[0] = Some(wave0);

            // Only 1 credential remains for a 2-candidate wave -> fail closed to AwaitingHuman.
            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut ledger,
                true,
                DynamicBudgetHeadroom::unbounded(true),
                Some(1),
                false,
                false,
            )?;
            assert!(eval.admitted_revision.is_none());
            assert_eq!(plan.assignments.len(), 1);
            assert_eq!(controller.replan_rounds_used(), 0);
            for id in ["esc-cap-1", "esc-cap-2"] {
                match ledger.get(id).map(|r| &r.state) {
                    Some(
                        crate::supervise::escalation::EscalationDispositionState::AwaitingHuman {
                            question,
                            ..
                        },
                    ) => assert!(question.contains("messaging credential"), "{question}"),
                    other => panic!("expected AwaitingHuman for {id}, got {other:?}"),
                }
            }
        }

        // 6. Cost-ceiling headroom projection enforces hard_cost_usd conservatively
        //    from role_models + model_pricing + role token reservations.
        {
            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": "Cost ceiling headroom projection",
                "max_child_assignments": 4,
                "max_depth": 2,
                "role_models": {
                    "child_orchestrator": { "model": "fake-o1" },
                    "auditor": { "model": "fake-auditor" }
                },
                "model_pricing": {
                    "fake-o1": {
                        "input_usd_per_million_tokens": 10.0,
                        "output_usd_per_million_tokens": 20.0
                    },
                    "fake-auditor": {
                        "input_usd_per_million_tokens": 5.0,
                        "output_usd_per_million_tokens": 10.0
                    }
                },
                "review_lenses": [
                    {
                        "id": "lens-1",
                        "backend": { "kind": "model", "backend_id": "b1", "model": "automatic" },
                        "information_scope": "diff_only"
                    }
                ],
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/core.rs"]
                    }
                ]
            }))?;
            let budget_config = SupervisorBudgetConfig {
                limits: crate::supervise_budget::RunBudgetLimits {
                    hard_cost_usd: Some(0.50),
                    ..Default::default()
                },
                role_token_reservations: BTreeMap::from([
                    (AgentRole::ChildOrchestrator, 10_000),
                    (AgentRole::Auditor, 10_000),
                ]),
                ..Default::default()
            };
            // Per O1 conservative cost = 10_000 * $20/1M ($0.20) + 10_000 * $10/1M ($0.10) = $0.30.
            // Remaining hard_cost_usd = $0.50 -> allows 1 O1 ($0.30), refuses 2 O1s ($0.60).
            let ledger_budget = RunBudgetLedger::new(budget_config.limits)?;
            let headroom = DynamicBudgetHeadroom::from_ledger_and_config(
                &ledger_budget,
                &budget_config,
                &plan,
                SupervisorRuntime::Fake,
                &[],
                &[],
            );
            assert!(headroom.has_hard_cost_ceiling);
            assert_eq!(headroom.remaining_hard_cost_usd, Some(0.50));
            let estimated = headroom
                .per_o1_estimated_cost_usd
                .expect("per-O1 cost estimate");
            assert!((estimated - 0.30).abs() < 1e-9, "got {estimated}");
            assert!(headroom.allows_wave(1));
            assert!(!headroom.allows_wave(2));

            // Remaining cost <= 0.0 fails closed even for 1 candidate.
            let zero_cost = DynamicBudgetHeadroom {
                remaining_hard_cost_usd: Some(0.0),
                ..headroom
            };
            assert!(!zero_cost.allows_wave(1));

            // Unknown remaining cost (e.g. incomplete committed cost) fails closed.
            let unknown_remaining = DynamicBudgetHeadroom {
                remaining_hard_cost_usd: None,
                ..headroom
            };
            assert!(!unknown_remaining.allows_wave(1));

            // Missing role pricing under hard_cost_usd fails closed.
            let mut unpriced_plan = plan.clone();
            unpriced_plan.model_pricing.clear();
            let unpriced_headroom = DynamicBudgetHeadroom::from_ledger_and_config(
                &ledger_budget,
                &budget_config,
                &unpriced_plan,
                SupervisorRuntime::Fake,
                &[],
                &[],
            );
            assert!(unpriced_headroom.per_o1_estimated_cost_usd.is_none());
            assert!(!unpriced_headroom.allows_wave(1));

            // Automatic / omitted role_models resolve via selector_decisions / initial_selector_decisions.
            let mut auto_plan = plan.clone();
            auto_plan.role_models.clear();
            auto_plan.review_lenses[0].backend = ReviewLensBackendConfig::Model {
                backend_id: "default-lens".to_string(),
                model: "automatic".to_string(),
                model_provider: None,
                reasoning_effort: None,
            };
            let no_selector_headroom = DynamicBudgetHeadroom::from_ledger_and_config(
                &ledger_budget,
                &budget_config,
                &auto_plan,
                SupervisorRuntime::Fake,
                &[],
                &[],
            );
            assert!(
                no_selector_headroom.per_o1_estimated_cost_usd.is_none(),
                "automatic role_models with no selector decision must still fail closed"
            );
            assert!(!no_selector_headroom.allows_wave(1));

            let base_prov =
                crate::supervise::scheduler::selection_policy_tests::automatic_provenance()?;
            let make_sel = |role: AgentRole, model: &str| {
                let mut prov = base_prov.clone();
                if let Some(choice) = prov.choice.as_mut() {
                    choice.candidate.model = model.to_string();
                }
                SupervisorSelectionEvent {
                    assignment_id: None,
                    parent_assignment_id: None,
                    attempt: 0,
                    role,
                    primary_cause: SupervisorSelectionEventCause::Initial,
                    provenance: prov,
                }
            };
            let initial_sel = vec![
                make_sel(AgentRole::ChildOrchestrator, "fake-o1"),
                make_sel(AgentRole::Auditor, "fake-auditor"),
            ];
            let selector_headroom = DynamicBudgetHeadroom::from_ledger_and_config(
                &ledger_budget,
                &budget_config,
                &auto_plan,
                SupervisorRuntime::Fake,
                &[],
                &initial_sel,
            );
            let sel_est = selector_headroom
                .per_o1_estimated_cost_usd
                .expect("selector-resolved cost estimate");
            assert!((sel_est - 0.30).abs() < 1e-9, "got {sel_est}");
            assert!(selector_headroom.allows_wave(1));
            assert!(!selector_headroom.allows_wave(2));

            // When multiple selector decisions exist for a role, projection uses worst-case max cost.
            auto_plan.model_pricing.insert(
                "fake-o1-expensive".to_string(),
                ModelPricing {
                    input_usd_per_million_tokens: 30.0,
                    output_usd_per_million_tokens: 45.0,
                },
            );
            let mixed_sel = vec![
                make_sel(AgentRole::ChildOrchestrator, "fake-o1-expensive"),
                make_sel(AgentRole::ChildOrchestrator, "fake-o1"),
                make_sel(AgentRole::Auditor, "fake-auditor"),
            ];
            let worst_case_headroom = DynamicBudgetHeadroom::from_ledger_and_config(
                &ledger_budget,
                &budget_config,
                &auto_plan,
                SupervisorRuntime::Fake,
                &mixed_sel,
                &[],
            );
            // 10_000 * $45/1M ($0.45) + 10_000 * $10/1M ($0.10) = $0.55 > $0.50 cap!
            let worst_est = worst_case_headroom
                .per_o1_estimated_cost_usd
                .expect("worst-case selector cost estimate");
            assert!((worst_est - 0.55).abs() < 1e-9, "got {worst_est}");
            assert!(!worst_case_headroom.allows_wave(1));

            // End-to-end wave evaluation refuses a 2-O1 wave into AwaitingHuman under $0.50 cap.
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 2);
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget: true,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut escalation_ledger = RunEscalationLedger::new();
            let mut wave0 = succeeded_outcome("o1-initial");
            for (id, path) in [("esc-cost-1", "src/c1.rs"), ("esc-cost-2", "src/c2.rs")] {
                wave0.escalation_proposals.push(EscalationProposal {
                    proposal_id: id.to_string(),
                    origin_assignment_id: "o1-initial".to_string(),
                    origin_role: AgentRole::Worker,
                    kind: EscalationProposalKind::NewDomainNeeded,
                    summary: format!("Add {id}"),
                    evidence: vec![path.to_string()],
                    suggested_paths: vec![PathBuf::from(path)],
                    blocking: true,
                });
            }
            progress.indexed_outcomes[0] = Some(wave0);

            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut escalation_ledger,
                true,
                headroom,
                None,
                false,
                false,
            )?;
            assert!(eval.admitted_revision.is_none());
            assert_eq!(controller.replan_rounds_used(), 0);
            assert!(escalation_ledger.has_awaiting_human());
        }

        // 7. Two-pass fixed-point pre-claim viability evaluates every surviving candidate
        //    against the complete prospective wave (not incrementally).
        {
            let temp = tempfile::tempdir()?;
            let repo = temp.path().join("repo");
            let _git_repo = git2::Repository::init(&repo)?;
            std::fs::create_dir_all(repo.join("src"))?;
            std::fs::create_dir_all(repo.join("tests"))?;
            std::fs::write(
                repo.join("Cargo.toml"),
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )?;
            std::fs::write(repo.join("src/core.rs"), "pub fn core() {}\n")?;
            std::fs::write(repo.join("src/a.rs"), "pub fn a() {}\n")?;
            std::fs::write(repo.join("tests/a_test.rs"), "#[test] fn a_works() {}\n")?;

            let repo_map = crate::repo_map::RepoMap {
                root: repo.clone(),
                entries: vec![
                    crate::repo_map::RepoMapEntry {
                        path: PathBuf::from("Cargo.toml"),
                        kind: crate::repo_map::RepoEntryKind::File,
                        size_bytes: Some(64),
                        category: "manifest".to_string(),
                        git_status: crate::repo_map::RepoGitStatus::Clean,
                    },
                    crate::repo_map::RepoMapEntry {
                        path: PathBuf::from("src/core.rs"),
                        kind: crate::repo_map::RepoEntryKind::File,
                        size_bytes: Some(17),
                        category: "source".to_string(),
                        git_status: crate::repo_map::RepoGitStatus::Clean,
                    },
                    crate::repo_map::RepoMapEntry {
                        path: PathBuf::from("src/a.rs"),
                        kind: crate::repo_map::RepoEntryKind::File,
                        size_bytes: Some(14),
                        category: "source".to_string(),
                        git_status: crate::repo_map::RepoGitStatus::Clean,
                    },
                    crate::repo_map::RepoMapEntry {
                        path: PathBuf::from("tests/a_test.rs"),
                        kind: crate::repo_map::RepoEntryKind::File,
                        size_bytes: Some(24),
                        category: "source".to_string(),
                        git_status: crate::repo_map::RepoGitStatus::Clean,
                    },
                ],
            };
            let semantic_map = crate::repo_semantic::scan_repository(&repo)?;
            let evidence = PreclaimRunEvidence::verified_for_test(
                repo_map,
                semantic_map,
                SupervisorRuntime::Fake,
            );

            let mut plan: SupervisorPlan = serde_json::from_value(serde_json::json!({
                "task": "Two-pass pre-claim evaluates complete prospective wave",
                "max_child_assignments": 4,
                "max_depth": 2,
                "assignments": [
                    {
                        "id": "o1-initial",
                        "phase": "execution",
                        "task": "Initial",
                        "assigned_paths": ["src/core.rs"]
                    }
                ]
            }))?;
            let mut requested_plan = plan.clone();
            let mut schedule = vec![AssignmentScheduleEntry {
                assignment_id: "o1-initial".to_string(),
                parent_assignment_id: None,
                depth: 1,
                flattened_index: 0,
            }];
            let mut progress = SchedulerProgress::new(1, 2);
            progress.prepared_preclaim_evidence = Some(evidence);
            let mut controller = DynamicO1ExpansionController::new(
                DynamicO1ExpansionPolicy {
                    max_replan_rounds: 2,
                    autonomous_within_budget: true,
                },
                4,
                2,
                &plan.assignments,
            )?;
            let mut ledger = RunEscalationLedger::new();
            let mut wave0 = succeeded_outcome("o1-initial");
            // Candidate 1 targets a valid file; candidate 2 targets a missing/unverifiable
            // file so Pass 2 drops candidate 2 and re-evaluates candidate 1 against the
            // fixed-point surviving slice, matching post-admission evaluation 1-to-1.
            wave0.escalation_proposals.push(EscalationProposal {
                proposal_id: "esc-valid".to_string(),
                origin_assignment_id: "o1-initial".to_string(),
                origin_role: AgentRole::Worker,
                kind: EscalationProposalKind::NewDomainNeeded,
                summary: "Add valid domain".to_string(),
                evidence: vec!["src/a.rs".to_string(), "tests/a_test.rs".to_string()],
                suggested_paths: vec![PathBuf::from("src/a.rs"), PathBuf::from("tests/a_test.rs")],
                blocking: true,
            });
            wave0.escalation_proposals.push(EscalationProposal {
                proposal_id: "esc-invalid".to_string(),
                origin_assignment_id: "o1-initial".to_string(),
                origin_role: AgentRole::Worker,
                kind: EscalationProposalKind::NewDomainNeeded,
                summary: "Add nonexistent directory scope".to_string(),
                evidence: vec!["src/does-not-exist".to_string()],
                suggested_paths: vec![PathBuf::from("src/does-not-exist")],
                blocking: true,
            });
            progress.indexed_outcomes[0] = Some(wave0);

            let eval = evaluate_live_o2_dynamic_replan_wave(
                &BTreeSet::from([0]),
                &mut plan,
                &mut requested_plan,
                &mut schedule,
                &mut progress,
                &mut controller,
                &mut ledger,
                true,
                DynamicBudgetHeadroom::unbounded(true),
                None,
                false,
                false,
            )?;
            let rev = eval
                .admitted_revision
                .expect("surviving valid candidate must still be admitted after fixed-point drop");
            assert_eq!(rev.trigger_proposal_ids, vec!["esc-valid"]);
            assert_eq!(plan.assignments.len(), 2);
            let post_decision = progress
                .prepared_preclaim_evidence
                .as_ref()
                .expect("prepared preclaim evidence")
                .evaluate(&plan.assignments[1], &requested_plan.assignments);
            assert!(
                post_decision.allows_path_claim(),
                "post-admission preclaim must match fixed-point precheck: {post_decision:?}"
            );
            assert!(matches!(
                ledger.get("esc-invalid").map(|r| &r.state),
                Some(
                    crate::supervise::escalation::EscalationDispositionState::AwaitingHuman { .. }
                )
            ));
        }

        Ok(())
    }

    #[test]
    fn collect_indexed_assignment_outcomes_preserves_all_concurrent_fatal_errors() {
        let mut collateral = succeeded_outcome("o1-collateral");
        collateral.fatal_error = Some("assignment cancelled after sibling failure".to_string());
        let mut root_cause = succeeded_outcome("o1-root-cause");
        root_cause.fatal_error = Some("scratch directory collision on attempt-01".to_string());

        let mut collected = CollectedAssignmentOutcomes::default();
        let multi_errors = collect_indexed_assignment_outcomes(
            vec![Some(collateral), Some(root_cause)],
            true,
            &mut collected,
        );
        assert_eq!(multi_errors.len(), 2);
        assert_eq!(
            join_fatal_errors(&multi_errors).as_deref(),
            Some(
                "assignment cancelled after sibling failure; scratch directory collision on attempt-01"
            )
        );

        // Single-error behavior remains identical to the original error string.
        let mut single = succeeded_outcome("o1-single");
        single.fatal_error = Some("single fatal error".to_string());
        let mut collected_single = CollectedAssignmentOutcomes::default();
        let single_errors =
            collect_indexed_assignment_outcomes(vec![Some(single)], true, &mut collected_single);
        assert_eq!(
            join_fatal_errors(&single_errors).as_deref(),
            Some("single fatal error")
        );

        // Empty error list returns None.
        let mut collected_empty = CollectedAssignmentOutcomes::default();
        let empty_errors = collect_indexed_assignment_outcomes(
            vec![Some(succeeded_outcome("o1-ok"))],
            true,
            &mut collected_empty,
        );
        assert_eq!(join_fatal_errors(&empty_errors), None);
    }

    #[test]
    fn auditor_reselection_rebinds_heterogeneous_default_lenses_without_mismatched_pairs_and_preserves_custom_lenses(
    ) -> Result<()> {
        let make_role_selection = |model: &str, effort: &str| RoleModelSelection {
            model: Some(model.to_string()),
            reasoning_effort: Some(effort.to_string()),
            ..RoleModelSelection::default()
        };
        let mut plan: SupervisorPlan = serde_json::from_value(json!({
            "task": "Heterogeneous default lens reselection test",
            "assignments": [{
                "id": "impl-1",
                "phase": "execution",
                "task": "Implement change",
                "assigned_paths": ["src/lib.rs"]
            }]
        }))?;
        plan.role_models
            .insert(AgentRole::Auditor, make_role_selection("gpt-5.4", "xhigh"));
        plan.review_lenses = vec![
            ReviewLensConfig {
                id: "parent-acceptance".to_string(),
                backend: ReviewLensBackendConfig::Model {
                    backend_id: "automatic".to_string(),
                    model: "gpt-5.4".to_string(),
                    model_provider: None,
                    reasoning_effort: Some("xhigh".to_string()),
                },
                information_scope: ReviewInformationScope::FullChildTranscript,
            },
            ReviewLensConfig {
                id: "output-only".to_string(),
                backend: ReviewLensBackendConfig::Model {
                    backend_id: "claude-code".to_string(),
                    model: "claude-opus-4-6".to_string(),
                    model_provider: None,
                    reasoning_effort: Some("high".to_string()),
                },
                information_scope: ReviewInformationScope::OutputReportOnly,
            },
            ReviewLensConfig {
                id: "diff-only".to_string(),
                backend: ReviewLensBackendConfig::Model {
                    backend_id: "automatic".to_string(),
                    model: "gpt-5.3-codex".to_string(),
                    model_provider: None,
                    reasoning_effort: Some("high".to_string()),
                },
                information_scope: ReviewInformationScope::DiffOnly,
            },
        ];

        let mut initial_auditor_prov =
            crate::supervise::scheduler::selection_policy_tests::automatic_provenance()?;
        if let Some(choice) = initial_auditor_prov.choice.as_mut() {
            choice.candidate.runtime = "codex".to_string();
            choice.candidate.model = "gpt-5.4".to_string();
            choice.candidate.effort = crate::selection::ReasoningEffort::Xhigh;
        }
        let initial_auditor_event = SupervisorSelectionEvent {
            assignment_id: None,
            parent_assignment_id: None,
            attempt: 0,
            role: AgentRole::Auditor,
            primary_cause: SupervisorSelectionEventCause::Initial,
            provenance: initial_auditor_prov.clone(),
        };

        // 1. Before any Auditor change (initial policy mirrors initial Auditor),
        // heterogeneous default lenses must stay intact.
        let mut unchanged_policy = AssignmentBudgetPolicy {
            initial_selector_decisions: vec![initial_auditor_event.clone()],
            ..Default::default()
        };
        unchanged_policy.set_selector_binding_for_test(
            AgentRole::Auditor,
            SupervisorRuntime::Codex,
            make_role_selection("gpt-5.4", "xhigh"),
        );
        let unchanged = unchanged_policy.apply(&plan);
        assert_eq!(unchanged.review_lenses, plan.review_lenses);

        // 2. Auditor reselection switches runtime and model without full re-bind provenance:
        // ALL default lenses collapse cleanly to ("automatic", new_model, new_effort) so
        // diff-only never keeps "gpt-5.3-codex" under Claude and output-only never keeps a
        // mismatched (backend_id, model) pair.
        let mut collapsed_policy = AssignmentBudgetPolicy {
            initial_selector_decisions: vec![initial_auditor_event.clone()],
            ..Default::default()
        };
        collapsed_policy.set_selector_binding_for_test(
            AgentRole::Auditor,
            SupervisorRuntime::ClaudeCode,
            make_role_selection("claude-sonnet-4-6", "high"),
        );
        let collapsed = collapsed_policy.apply(&plan);
        assert_eq!(collapsed.review_lenses.len(), 3);
        for lens in &collapsed.review_lenses {
            assert_eq!(lens.backend.backend_id(), "automatic");
            assert_eq!(lens.backend.model(), "claude-sonnet-4-6");
            assert_eq!(lens.backend.reasoning_effort(), Some("high"));
        }

        // 3. Auditor reselection with full SelectionProvenance re-binds all default lenses as
        // complete (backend_id, model, effort) triples from the new Auditor provenance.
        let mut reselected_prov = initial_auditor_prov.clone();
        reselected_prov.normalized_input.debug_override = None;
        reselected_prov
            .normalized_input
            .constraints
            .allowed_runtimes = BTreeSet::from(["claude-code".to_string()]);
        let template = reselected_prov
            .candidate_set
            .first()
            .cloned()
            .context("provenance candidate template")?;
        let mut primary_candidate = template.clone();
        primary_candidate.candidate.runtime = "claude-code".to_string();
        primary_candidate.candidate.model = "claude-opus-4-6".to_string();
        primary_candidate.candidate.effort = crate::selection::ReasoningEffort::High;
        primary_candidate.eligible = true;
        if let Some(score) = primary_candidate.score.as_mut() {
            score.total_score_microunits = 1_500;
        }
        let mut secondary_candidate = template;
        secondary_candidate.candidate.runtime = "claude-code".to_string();
        secondary_candidate.candidate.model = "claude-sonnet-4-6".to_string();
        secondary_candidate.candidate.effort = crate::selection::ReasoningEffort::Medium;
        secondary_candidate.eligible = true;
        if let Some(score) = secondary_candidate.score.as_mut() {
            score.total_score_microunits = 900;
        }
        reselected_prov.candidate_set = vec![primary_candidate, secondary_candidate];
        if let Some(choice) = reselected_prov.choice.as_mut() {
            choice.candidate.runtime = "claude-code".to_string();
            choice.candidate.model = "claude-opus-4-6".to_string();
            choice.candidate.effort = crate::selection::ReasoningEffort::High;
        }
        let mut rebound_policy = AssignmentBudgetPolicy {
            initial_selector_decisions: vec![initial_auditor_event.clone()],
            ..Default::default()
        };
        rebound_policy.set_selector_binding_for_test(
            AgentRole::Auditor,
            SupervisorRuntime::ClaudeCode,
            make_role_selection("claude-opus-4-6", "high"),
        );
        rebound_policy.set_reselected_auditor_provenance_for_test(reselected_prov);
        let rebound = rebound_policy.apply(&plan);
        assert_eq!(rebound.review_lenses[0].backend.backend_id(), "automatic");
        assert_eq!(rebound.review_lenses[0].backend.model(), "claude-opus-4-6");
        assert_eq!(
            rebound.review_lenses[0].backend.reasoning_effort(),
            Some("high")
        );
        assert_eq!(rebound.review_lenses[1].backend.backend_id(), "automatic");
        assert_eq!(
            rebound.review_lenses[1].backend.model(),
            "claude-sonnet-4-6"
        );
        assert_eq!(
            rebound.review_lenses[1].backend.reasoning_effort(),
            Some("medium")
        );
        assert_eq!(rebound.review_lenses[2].backend.backend_id(), "automatic");
        assert_eq!(
            rebound.review_lenses[2].backend.model(),
            "claude-sonnet-4-6"
        );

        // 4. Custom user-authored non-default lenses are preserved untouched even if a custom
        // cross-runtime lens happens to share the initial Auditor's (model, effort).
        let mut custom_plan: SupervisorPlan = serde_json::from_value(json!({
            "task": "Custom non-default lens reselection test",
            "assignments": [{
                "id": "impl-1",
                "phase": "execution",
                "task": "Implement change",
                "assigned_paths": ["src/lib.rs"]
            }]
        }))?;
        custom_plan.role_models.insert(
            AgentRole::Auditor,
            make_role_selection("shared-model", "high"),
        );
        custom_plan.review_lenses = vec![
            ReviewLensConfig {
                id: "custom-claude-lens".to_string(),
                backend: ReviewLensBackendConfig::Model {
                    backend_id: "claude-code".to_string(),
                    model: "shared-model".to_string(),
                    model_provider: None,
                    reasoning_effort: Some("high".to_string()),
                },
                information_scope: ReviewInformationScope::DiffOnly,
            },
            ReviewLensConfig {
                id: "custom-fixed-lens".to_string(),
                backend: ReviewLensBackendConfig::Model {
                    backend_id: "custom-provider".to_string(),
                    model: "fixed-auditor".to_string(),
                    model_provider: None,
                    reasoning_effort: Some("medium".to_string()),
                },
                information_scope: ReviewInformationScope::OutputReportOnly,
            },
        ];
        let mut custom_policy = AssignmentBudgetPolicy {
            initial_selector_decisions: vec![initial_auditor_event],
            ..Default::default()
        };
        custom_policy.set_selector_binding_for_test(
            AgentRole::Auditor,
            SupervisorRuntime::Codex,
            make_role_selection("gpt-5.4", "xhigh"),
        );
        let custom_effective = custom_policy.apply(&custom_plan);
        assert_eq!(custom_effective.review_lenses, custom_plan.review_lenses);
        Ok(())
    }

    #[test]
    fn dynamic_budget_headroom_resolves_cross_runtime_lens_pricing_from_backend_id() -> Result<()> {
        let mut plan: SupervisorPlan = serde_json::from_value(json!({
            "task": "Cross-runtime lens cost estimation test",
            "model_pricing": {
                "codex-o1": {
                    "input_usd_per_million_tokens": 10.0,
                    "output_usd_per_million_tokens": 20.0
                },
                "codex-auditor": {
                    "input_usd_per_million_tokens": 5.0,
                    "output_usd_per_million_tokens": 10.0
                },
                "codex-secondary": {
                    "input_usd_per_million_tokens": 2.0,
                    "output_usd_per_million_tokens": 5.0
                }
            },
            "review_lenses": [
                {
                    "id": "parent-acceptance",
                    "backend": {
                        "kind": "model",
                        "backend_id": "codex-cli",
                        "model": "codex-auditor",
                        "reasoning_effort": "xhigh"
                    },
                    "information_scope": "full_child_transcript"
                },
                {
                    "id": "diff-only",
                    "backend": {
                        "kind": "model",
                        "backend_id": "automatic",
                        "model": "codex-secondary",
                        "reasoning_effort": "high"
                    },
                    "information_scope": "diff_only"
                }
            ],
            "assignments": [
                {
                    "id": "o1-initial",
                    "phase": "execution",
                    "task": "Initial",
                    "assigned_paths": ["src/core.rs"]
                }
            ]
        }))?;
        let budget_config = SupervisorBudgetConfig {
            limits: crate::supervise_budget::RunBudgetLimits {
                hard_cost_usd: Some(0.50),
                ..Default::default()
            },
            role_token_reservations: BTreeMap::from([
                (AgentRole::ChildOrchestrator, 10_000),
                (AgentRole::Auditor, 10_000),
            ]),
            ..Default::default()
        };
        let mut ledger = RunBudgetLedger::new(budget_config.limits)?;
        super::operator_pricing::synthetic_ledger(&plan, &mut ledger);

        let base_prov =
            crate::supervise::scheduler::selection_policy_tests::automatic_provenance()?;
        let make_sel = |role: AgentRole, rt: &str, model: &str| {
            let mut prov = base_prov.clone();
            if let Some(choice) = prov.choice.as_mut() {
                choice.candidate.runtime = rt.to_string();
                choice.candidate.model = model.to_string();
            }
            SupervisorSelectionEvent {
                assignment_id: None,
                parent_assignment_id: None,
                attempt: 0,
                role,
                primary_cause: SupervisorSelectionEventCause::Initial,
                provenance: prov,
            }
        };
        let initial_sel = vec![
            make_sel(AgentRole::ChildOrchestrator, "codex", "codex-o1"),
            make_sel(AgentRole::Auditor, "codex", "codex-auditor"),
        ];

        // Primary runtime is ClaudeCode (no Claude pricing scope), while the lenses target
        // Codex via explicit backend_id="codex-cli" and "automatic" (falling back to the
        // Auditor's selected runtime Codex). Per-O1 cost = $0.20 + $0.10 + $0.05 = $0.35.
        let headroom = DynamicBudgetHeadroom::from_ledger_and_config(
            &ledger,
            &budget_config,
            &plan,
            SupervisorRuntime::ClaudeCode,
            &[],
            &initial_sel,
        );
        let estimated = headroom
            .per_o1_estimated_cost_usd
            .context("cross-runtime lens cost estimate must resolve via lens backend_id")?;
        assert!((estimated - 0.35).abs() < 1e-9, "got {estimated}");
        assert!(headroom.allows_wave(1));
        assert!(!headroom.allows_wave(2));

        // Conversely, a lens explicitly targeting claude-code on a Codex primary run must
        // look up ClaudeCode pricing (not falsely reuse Codex pricing) and fail closed when
        // ClaudeCode has no pricing scope.
        plan.review_lenses[0].backend = ReviewLensBackendConfig::Model {
            backend_id: "claude-code".to_string(),
            model: "codex-auditor".to_string(),
            model_provider: None,
            reasoning_effort: Some("high".to_string()),
        };
        let missing_claude_headroom = DynamicBudgetHeadroom::from_ledger_and_config(
            &ledger,
            &budget_config,
            &plan,
            SupervisorRuntime::Codex,
            &[],
            &initial_sel,
        );
        assert!(
            missing_claude_headroom.per_o1_estimated_cost_usd.is_none(),
            "claude-code lens must look up ClaudeCode pricing rather than primary Codex pricing"
        );
        assert!(!missing_claude_headroom.allows_wave(1));
        Ok(())
    }

    #[test]
    fn intra_run_field_guide_propagates_across_waves_without_finalization_duplicates() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().to_path_buf();
        git2::Repository::init(&repo)?;
        let plan: SupervisorPlan = serde_json::from_value(json!({
            "version": 1,
            "goal": "Propagate accepted field guide entries from Wave 1 to Wave 2",
            "assignments": [
                {
                    "id": "wave1-parent",
                    "phase": "execution",
                    "task": "Discover build cache behavior",
                    "assigned_paths": ["src/wave1.rs"]
                },
                {
                    "id": "wave2-dependent",
                    "phase": "execution",
                    "task": "Use Wave 1 finding without rediscovery",
                    "depends_on": ["wave1-parent"],
                    "assigned_paths": ["src/wave2.rs"]
                }
            ]
        }))?;
        let run_id = RunId::new("intra-run-field-guide-prop")?;
        let store = FieldGuideStore::open(&repo, FieldGuideLimits::default())?;
        let initial_prompt = SupervisorFieldGuidePrompt::from_store(&store)?;
        assert_eq!(initial_prompt.entry_count, 0);

        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            run_id.clone(),
            "intra-run-field-guide-test",
        )?;
        let mut journal = initialize_orchestration_event_journal(&repo, &run_id, None);
        let mut kpis = AutonomyKpiCollector::default();
        let mut progress = SchedulerProgress::new(plan.assignments.len(), 2);
        progress.install_field_guide(Some(store.clone()), initial_prompt.clone());

        let make_audited_report = |assignment: &OrchestratorAssignment,
                                   finding: &str,
                                   context: &str| {
            let mut report = super::tests::injected_child_report(assignment);
            report.field_guide_entries.push(FieldGuideEntrySuggestion {
                finding: finding.to_string(),
                context: context.to_string(),
            });
            report.audit_reports.push(AuditorReport {
                escalation_proposals: Vec::new(),
                id: review_lens_auditor_id(assignment, 0),
                role: AgentRole::Auditor,
                reviewed_worker_ids: required_auditor_prompt_subject_ids(assignment, &report),
                reviewed_paths: required_auditor_review_paths(assignment, &report),
                commands_run: Vec::new(),
                environment_failures: Vec::new(),
                validation_results: vec![ValidationResult {
                    name: "parent auditor validation".to_string(),
                    status: ReviewStatus::Succeeded,
                    command: Vec::new(),
                    message: None,
                }],
                findings: Vec::new(),
                rejection_kind: None,
                no_further_delegation: Some(true),
                read_only: true,
                accepted: true,
                rejected: false,
                status: ReviewStatus::Succeeded,
                remaining_risk: "none".to_string(),
                next_safe_action: "review".to_string(),
            });
            let output_report =
                serde_json::to_string(&report).expect("serialize test orchestrator report");
            let sources = ReviewLensRequestSources {
                child_transcript: "bounded transcript",
                diff: "bounded diff",
                output_report: &output_report,
            };
            let coverage = supervisor_review_coverage_requirement(assignment, &report);
            let requests = plan
                .review_lenses
                .iter()
                .map(|lens| build_review_lens_request(lens, sources).expect("build lens request"))
                .collect::<Vec<_>>();
            let verdicts = plan
                .review_lenses
                .iter()
                .zip(&requests)
                .map(|(lens, request)| {
                    ReviewLensVerdict::for_lens(
                        lens,
                        request.request_binding.clone(),
                        ReviewLensVerdictStatus::Accept,
                        ReviewLensCoverage {
                            worker_ids: coverage.worker_ids.clone(),
                            paths: coverage.paths.clone(),
                        },
                        vec![(
                            ReviewLensEvidenceKind::ModelReview,
                            format!("verified {}", lens.id),
                        )],
                    )
                    .expect("build verdict")
                })
                .collect::<Vec<_>>();
            report.review_lens_aggregate = Some(
                aggregate_review_lenses_against_requests(
                    &plan.review_lenses,
                    &requests,
                    plan.review_aggregation_policy,
                    coverage,
                    verdicts,
                )
                .expect("aggregate review lenses"),
            );
            report
        };

        let wave1_report = make_audited_report(
            &plan.assignments[0],
            "Cargo target cache requires offline locked mode",
            "topic:build-cache",
        );
        let wave2_report = make_audited_report(
            &plan.assignments[1],
            "Wave 2 confirmed offline build passes",
            "wave2 verification",
        );

        {
            let shared_artifacts = Mutex::new(SharedSupervisorArtifacts {
                writer: &mut writer,
                journal: &mut journal,
                autonomy_kpis: &mut kpis,
                checkpoint: None,
            });
            propagate_completed_assignment_field_guide_core(
                &plan,
                &run_id,
                &shared_artifacts,
                &mut progress,
                true,
                Some(&wave1_report),
            );
        }
        assert!(!progress.field_guide_mutation_failed);
        assert!(progress
            .field_guide_propagation
            .contains_assignment("wave1-parent"));

        // Wave 2 receives the refreshed SupervisorFieldGuidePrompt containing Wave 1's finding.
        let wave2_prompt = progress.active_field_guide(&initial_prompt).clone();
        assert_eq!(wave2_prompt.entry_count, 1);
        assert_ne!(wave2_prompt.prompt_sha256(), initial_prompt.prompt_sha256());
        assert!(wave2_prompt
            .section
            .contains("Cargo target cache requires offline locked mode"));
        assert!(wave2_prompt.section.contains("topic:build-cache"));

        // End-of-run finalization appends only Wave 2 and never duplicates Wave 1.
        let final_appended = append_accepted_field_guide_drafts_incremental(
            &plan,
            &[wave1_report, wave2_report],
            &mut progress.field_guide_propagation,
            &run_id,
            Some(&store),
            &mut journal,
            &mut writer,
        )?;
        assert_eq!(final_appended, 1);

        let snapshot = store.snapshot()?;
        assert_eq!(snapshot.entries().len(), 2);
        assert_eq!(
            snapshot.entries()[0].finding(),
            "Cargo target cache requires offline locked mode"
        );
        assert_eq!(
            snapshot.entries()[1].finding(),
            "Wave 2 confirmed offline build passes"
        );

        // Journal contains the intra-run PromptInjectionEvidence refresh with deterministic digest.
        let journal_text = std::fs::read_to_string(
            writer
                .run_dir()
                .join(crate::orchestration_event::ORCHESTRATION_EVENT_PATH),
        )?;
        let events: Vec<crate::orchestration_event::OrchestrationEvent> = journal_text
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?;
        let refresh_event = events
            .iter()
            .find(|event| {
                event.kind == OrchestrationEventKind::Journal
                    && event.payload["field_guide_event_kind"]
                        == json!(FieldGuideEventKind::PromptInjectionEvidence)
                    && event.payload["phase"] == "intra_run_refresh"
            })
            .context("missing intra-run PromptInjectionEvidence event")?;
        assert_eq!(
            refresh_event.payload["prompt_sha256"],
            json!(wave2_prompt.prompt_sha256())
        );
        assert_eq!(refresh_event.payload["entry_count"], json!(1));
        assert_eq!(
            refresh_event.payload["line_count"],
            json!(wave2_prompt.line_count)
        );
        assert_eq!(
            refresh_event.payload["rendered_bytes"],
            json!(wave2_prompt.rendered_bytes)
        );
        Ok(())
    }

    #[test]
    fn field_guide_propagation_state_tracks_appended_waves_and_prompt_sha256_is_deterministic(
    ) -> Result<()> {
        let plan: SupervisorPlan = serde_json::from_value(json!({
            "version": 1,
            "goal": "Track intra-run field guide propagation state without duplicates",
            "assignments": [
                {
                    "id": "wave1-parent",
                    "phase": "execution",
                    "task": "Wave 1",
                    "assigned_paths": ["src/wave1.rs"]
                },
                {
                    "id": "wave2-dependent",
                    "phase": "execution",
                    "task": "Wave 2",
                    "depends_on": ["wave1-parent"],
                    "assigned_paths": ["src/wave2.rs"]
                }
            ]
        }))?;
        let make_audited_report =
            |assignment: &OrchestratorAssignment, finding: &str, context: &str| {
                let mut report = super::tests::injected_child_report(assignment);
                report.field_guide_entries.push(FieldGuideEntrySuggestion {
                    finding: finding.to_string(),
                    context: context.to_string(),
                });
                report.audit_reports.push(AuditorReport {
                    escalation_proposals: Vec::new(),
                    id: review_lens_auditor_id(assignment, 0),
                    role: AgentRole::Auditor,
                    reviewed_worker_ids: required_auditor_prompt_subject_ids(assignment, &report),
                    reviewed_paths: required_auditor_review_paths(assignment, &report),
                    commands_run: Vec::new(),
                    environment_failures: Vec::new(),
                    validation_results: vec![ValidationResult {
                        name: "parent auditor validation".to_string(),
                        status: ReviewStatus::Succeeded,
                        command: Vec::new(),
                        message: None,
                    }],
                    findings: Vec::new(),
                    rejection_kind: None,
                    no_further_delegation: Some(true),
                    read_only: true,
                    accepted: true,
                    rejected: false,
                    status: ReviewStatus::Succeeded,
                    remaining_risk: "none".to_string(),
                    next_safe_action: "review".to_string(),
                });
                let output_report =
                    serde_json::to_string(&report).expect("serialize test orchestrator report");
                let sources = ReviewLensRequestSources {
                    child_transcript: "bounded transcript",
                    diff: "bounded diff",
                    output_report: &output_report,
                };
                let coverage = supervisor_review_coverage_requirement(assignment, &report);
                let requests = plan
                    .review_lenses
                    .iter()
                    .map(|lens| build_review_lens_request(lens, sources).expect("lens request"))
                    .collect::<Vec<_>>();
                let verdicts = plan
                    .review_lenses
                    .iter()
                    .zip(&requests)
                    .map(|(lens, request)| {
                        ReviewLensVerdict::for_lens(
                            lens,
                            request.request_binding.clone(),
                            ReviewLensVerdictStatus::Accept,
                            ReviewLensCoverage {
                                worker_ids: coverage.worker_ids.clone(),
                                paths: coverage.paths.clone(),
                            },
                            vec![(
                                ReviewLensEvidenceKind::ModelReview,
                                format!("verified {}", lens.id),
                            )],
                        )
                        .expect("verdict")
                    })
                    .collect::<Vec<_>>();
                report.review_lens_aggregate = Some(
                    aggregate_review_lenses_against_requests(
                        &plan.review_lenses,
                        &requests,
                        plan.review_aggregation_policy,
                        coverage,
                        verdicts,
                    )
                    .expect("aggregate"),
                );
                report
            };

        let wave1_report = make_audited_report(
            &plan.assignments[0],
            "Wave 1 verified lockfile behavior",
            "topic:lockfile",
        );
        let wave2_report = make_audited_report(
            &plan.assignments[1],
            "Wave 2 applied Wave 1 finding",
            "wave2-context",
        );

        let mut propagation = RunFieldGuidePropagationState::default();
        propagation.restore_prior_assignment(&plan.assignments[0], &wave1_report)?;
        assert!(propagation.contains_assignment("wave1-parent"));
        assert!(!propagation.contains_assignment("wave2-dependent"));
        assert_eq!(propagation.appended_entry_count(), 1);
        assert_eq!(
            propagation.appended_bytes(),
            "Wave 1 verified lockfile behavior".len() + "topic:lockfile".len()
        );

        let empty_prompt = SupervisorFieldGuidePrompt::empty()?;
        let rendered_wave1 = format!(
            "{FIELD_GUIDE_PROMPT_HEADER}\nMARS_FIELD_GUIDE_ENTRY_V1|finding_utf8_hex={}|context_utf8_hex={}|date=2026-07-26|source_run=intra-run-prop",
            crate::field_guide::encode_utf8_lower_hex("Wave 1 verified lockfile behavior"),
            crate::field_guide::encode_utf8_lower_hex("topic:lockfile")
        );
        let mut nonce_1 = || Ok("a".repeat(64));
        let mut nonce_2 = || Ok("b".repeat(64));
        let prompt_a = SupervisorFieldGuidePrompt::from_rendered_with_nonce_source(
            &rendered_wave1,
            &mut nonce_1,
        )?;
        let prompt_b = SupervisorFieldGuidePrompt::from_rendered_with_nonce_source(
            &rendered_wave1,
            &mut nonce_2,
        )?;
        assert_ne!(
            prompt_a.section, prompt_b.section,
            "different framing nonces must produce distinct framed prompt sections"
        );
        assert_eq!(
            prompt_a.prompt_sha256(),
            prompt_b.prompt_sha256(),
            "prompt_sha256 must be reproducible and independent of random framing nonces"
        );
        assert_eq!(prompt_a.prompt_sha256().len(), 64);
        assert_ne!(prompt_a.prompt_sha256(), empty_prompt.prompt_sha256());

        // Injection payload includes the exact nonce-free prompt_sha256.
        let injection_payload =
            field_guide_injection_payload(SupervisePromptRole::O1ChildOrchestrator, &prompt_a, 1);
        assert_eq!(
            injection_payload["prompt_sha256"],
            json!(prompt_a.prompt_sha256())
        );

        let mut progress = SchedulerProgress::new(plan.assignments.len(), 2);
        progress.install_field_guide(None, prompt_a.clone());
        assert_eq!(
            progress.active_field_guide(&empty_prompt).prompt_sha256(),
            prompt_a.prompt_sha256()
        );

        let all_drafts =
            accepted_field_guide_drafts(&plan, &[wave1_report.clone(), wave2_report.clone()])?;
        assert_eq!(all_drafts.len(), 2);
        let (remaining_drafts, covered, _) = accepted_field_guide_drafts_for_state(
            &plan,
            &[wave1_report, wave2_report],
            &propagation,
        )?;
        assert_eq!(remaining_drafts.len(), 1);
        assert_eq!(
            remaining_drafts[0].draft.finding(),
            "Wave 2 applied Wave 1 finding"
        );
        assert!(covered.contains("wave2-dependent"));
        assert!(!covered.contains("wave1-parent"));
        Ok(())
    }

    #[test]
    fn intra_run_field_guide_prompt_sha256_is_nonce_independent() -> Result<()> {
        let rendered = format!(
            "{FIELD_GUIDE_PROMPT_HEADER}\nMARS_FIELD_GUIDE_ENTRY_V1|finding_utf8_hex={}|context_utf8_hex={}|date=2026-07-26|source_run=nonce-test-run",
            crate::field_guide::encode_utf8_lower_hex(
                "Nonce-free digest remains stable across renders"
            ),
            crate::field_guide::encode_utf8_lower_hex("topic:digest-reproducibility")
        );
        let mut nonce_a = || Ok("a".repeat(64));
        let mut nonce_b = || Ok("b".repeat(64));
        let rendered_a =
            SupervisorFieldGuidePrompt::from_rendered_with_nonce_source(&rendered, &mut nonce_a)?;
        let rendered_b =
            SupervisorFieldGuidePrompt::from_rendered_with_nonce_source(&rendered, &mut nonce_b)?;

        assert_ne!(
            rendered_a.section, rendered_b.section,
            "different framing nonces must produce distinct framed prompt sections"
        );
        assert_eq!(
            rendered_a.prompt_sha256(),
            rendered_b.prompt_sha256(),
            "same selected entries rendered with different nonces must have identical prompt_sha256"
        );
        assert_eq!(rendered_a.prompt_sha256().len(), 64);

        let payload_a =
            field_guide_injection_payload(SupervisePromptRole::TerminalWorker, &rendered_a, 1);
        let payload_b =
            field_guide_injection_payload(SupervisePromptRole::TerminalWorker, &rendered_b, 1);
        assert_eq!(payload_a["prompt_sha256"], payload_b["prompt_sha256"]);
        assert_eq!(
            payload_a["prompt_sha256"],
            json!(rendered_a.prompt_sha256())
        );
        Ok(())
    }

    #[test]
    fn intra_run_field_guide_store_prompt_sha256_is_nonce_independent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo_path = temp.path().join("repo");
        let repo = git2::Repository::init(&repo_path)?;
        std::fs::write(repo_path.join("README.md"), "# Field Guide Nonce Test\n")?;
        let mut index = repo.index()?;
        index.add_path(Path::new("README.md"))?;
        index.write()?;
        let tree_id = index.write_tree()?;
        let tree = repo.find_tree(tree_id)?;
        let sig = git2::Signature::now("mars test", "mars-test@example.invalid")?;
        repo.commit(Some("HEAD"), &sig, &sig, "initial", &tree, &[])?;
        drop(tree);
        drop(repo);

        let store = FieldGuideStore::open(&repo_path, FieldGuideLimits::default())?;
        store.append(
            FieldGuideDraft::new(
                "Nonce-free digest remains stable across renders",
                "topic:digest-reproducibility",
            )?,
            ParentFieldGuideProvenance::new("2026-07-26", "nonce-test-run")?,
        )?;

        let mut nonce_a = || Ok("a".repeat(64));
        let mut nonce_b = || Ok("b".repeat(64));
        let rendered_a =
            SupervisorFieldGuidePrompt::from_store_with_nonce_source(&store, &mut nonce_a)?;
        let rendered_b =
            SupervisorFieldGuidePrompt::from_store_with_nonce_source(&store, &mut nonce_b)?;

        assert_ne!(
            rendered_a.section, rendered_b.section,
            "different framing nonces must produce distinct framed prompt sections"
        );
        assert_eq!(
            rendered_a.prompt_sha256(),
            rendered_b.prompt_sha256(),
            "same FieldGuideStore rendered with different nonces must have identical prompt_sha256"
        );
        assert_eq!(rendered_a.prompt_sha256().len(), 64);

        let payload_a =
            field_guide_injection_payload(SupervisePromptRole::TerminalWorker, &rendered_a, 1);
        let payload_b =
            field_guide_injection_payload(SupervisePromptRole::TerminalWorker, &rendered_b, 1);
        assert_eq!(payload_a["prompt_sha256"], payload_b["prompt_sha256"]);
        assert_eq!(
            payload_a["prompt_sha256"],
            json!(rendered_a.prompt_sha256())
        );
        Ok(())
    }

    #[test]
    fn field_guide_propagation_state_preserves_resume_entry_and_byte_bounds() -> Result<()> {
        let plan: SupervisorPlan = serde_json::from_value(json!({
            "version": 1,
            "goal": "Verify resume preserves field-guide run entry and byte counters",
            "assignments": [
                {
                    "id": "wave1-prior",
                    "phase": "execution",
                    "task": "Prior wave before pause",
                    "assigned_paths": ["src/a.rs"]
                },
                {
                    "id": "wave2-resumed",
                    "phase": "execution",
                    "task": "Resumed wave after pause",
                    "depends_on": ["wave1-prior"],
                    "assigned_paths": ["src/b.rs"]
                }
            ]
        }))?;
        let make_audited =
            |assignment: &OrchestratorAssignment, suggestions: Vec<FieldGuideEntrySuggestion>| {
                let mut report = super::tests::injected_child_report(assignment);
                report.field_guide_entries = suggestions;
                report.audit_reports.push(AuditorReport {
                    escalation_proposals: Vec::new(),
                    id: review_lens_auditor_id(assignment, 0),
                    role: AgentRole::Auditor,
                    reviewed_worker_ids: required_auditor_prompt_subject_ids(assignment, &report),
                    reviewed_paths: required_auditor_review_paths(assignment, &report),
                    commands_run: Vec::new(),
                    environment_failures: Vec::new(),
                    validation_results: vec![ValidationResult {
                        name: "parent auditor validation".to_string(),
                        status: ReviewStatus::Succeeded,
                        command: Vec::new(),
                        message: None,
                    }],
                    findings: Vec::new(),
                    rejection_kind: None,
                    no_further_delegation: Some(true),
                    read_only: true,
                    accepted: true,
                    rejected: false,
                    status: ReviewStatus::Succeeded,
                    remaining_risk: "none".to_string(),
                    next_safe_action: "review".to_string(),
                });
                let output_report = serde_json::to_string(&report).expect("serialize report");
                let sources = ReviewLensRequestSources {
                    child_transcript: "bounded",
                    diff: "bounded",
                    output_report: &output_report,
                };
                let coverage = supervisor_review_coverage_requirement(assignment, &report);
                let requests = plan
                    .review_lenses
                    .iter()
                    .map(|lens| build_review_lens_request(lens, sources).expect("lens request"))
                    .collect::<Vec<_>>();
                let verdicts = plan
                    .review_lenses
                    .iter()
                    .zip(&requests)
                    .map(|(lens, request)| {
                        ReviewLensVerdict::for_lens(
                            lens,
                            request.request_binding.clone(),
                            ReviewLensVerdictStatus::Accept,
                            ReviewLensCoverage {
                                worker_ids: coverage.worker_ids.clone(),
                                paths: coverage.paths.clone(),
                            },
                            vec![(ReviewLensEvidenceKind::ModelReview, "ok".to_string())],
                        )
                        .expect("verdict")
                    })
                    .collect::<Vec<_>>();
                report.review_lens_aggregate = Some(
                    aggregate_review_lenses_against_requests(
                        &plan.review_lenses,
                        &requests,
                        plan.review_aggregation_policy,
                        coverage,
                        verdicts,
                    )
                    .expect("aggregate"),
                );
                report
            };

        // 1. Entry-count cap preserved across resume: Wave 1 consumed MAX_FIELD_GUIDE_ENTRIES_PER_RUN - 1 entries.
        let prior_entries: Vec<FieldGuideEntrySuggestion> = (0..MAX_FIELD_GUIDE_ENTRIES_PER_RUN
            - 1)
            .map(|idx| FieldGuideEntrySuggestion {
                finding: format!("prior finding {idx}"),
                context: format!("ctx-{idx}"),
            })
            .collect();
        let expected_prior_bytes: usize = prior_entries
            .iter()
            .map(|s| s.finding.len() + s.context.len())
            .sum();
        let wave1_report = make_audited(&plan.assignments[0], prior_entries);
        let mut restored = RunFieldGuidePropagationState::default();
        restored.restore_prior_assignment(&plan.assignments[0], &wave1_report)?;
        assert_eq!(
            restored.appended_entry_count(),
            MAX_FIELD_GUIDE_ENTRIES_PER_RUN - 1
        );
        assert_eq!(restored.appended_bytes(), expected_prior_bytes);

        // One more entry in Wave 2 fits exactly at the run cap.
        let wave2_fits = make_audited(
            &plan.assignments[1],
            vec![FieldGuideEntrySuggestion {
                finding: "final allowed".to_string(),
                context: "ctx-final".to_string(),
            }],
        );
        let (drafts, _, _) = accepted_field_guide_drafts_for_state(
            &plan,
            &[wave1_report.clone(), wave2_fits],
            &restored,
        )?;
        assert_eq!(drafts.len(), 1);

        // Two entries in Wave 2 exceed MAX_FIELD_GUIDE_ENTRIES_PER_RUN because Wave 1's count was preserved!
        let wave2_overflow = make_audited(
            &plan.assignments[1],
            vec![
                FieldGuideEntrySuggestion {
                    finding: "entry-a".to_string(),
                    context: "ctx-a".to_string(),
                },
                FieldGuideEntrySuggestion {
                    finding: "entry-b".to_string(),
                    context: "ctx-b".to_string(),
                },
            ],
        );
        let err = match accepted_field_guide_drafts_for_state(
            &plan,
            &[wave1_report, wave2_overflow],
            &restored,
        ) {
            Err(err) => err,
            Ok(_) => bail!("resumed wave must enforce preserved run-scoped entry cap"),
        };
        assert!(err.to_string().contains("item run bound"));

        // 2. Byte cap preserved across resume (MAX_FIELD_GUIDE_RUN_BYTES = 64 KiB).
        let heavy_entries: Vec<FieldGuideEntrySuggestion> = (0..16)
            .map(|idx| FieldGuideEntrySuggestion {
                finding: "f".repeat(2000),
                context: format!("c{idx:02}{}", "x".repeat(2000)),
            })
            .collect();
        let heavy_wave1 = make_audited(&plan.assignments[0], heavy_entries);
        let mut byte_restored = RunFieldGuidePropagationState::default();
        byte_restored.restore_prior_assignment(&plan.assignments[0], &heavy_wave1)?;
        assert!(byte_restored.appended_bytes() > 64_000);
        let wave2_byte_overflow = make_audited(
            &plan.assignments[1],
            vec![FieldGuideEntrySuggestion {
                finding: "y".repeat(2000),
                context: "z".repeat(2000),
            }],
        );
        let byte_err = match accepted_field_guide_drafts_for_state(
            &plan,
            &[heavy_wave1, wave2_byte_overflow],
            &byte_restored,
        ) {
            Err(err) => err,
            Ok(_) => bail!("resumed wave must enforce preserved run-scoped byte cap"),
        };
        assert!(byte_err.to_string().contains("byte run bound"));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn field_guide_propagation_state_retry_refreshes_snapshot_and_updates_digest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo_path = temp.path().join("repo");
        git2::Repository::init(&repo_path)?;

        let store = FieldGuideStore::open(&repo_path, FieldGuideLimits::default())?;
        let initial_prompt = SupervisorFieldGuidePrompt::from_store(&store)?;
        assert_eq!(initial_prompt.entry_count, 0);

        // Attempt 1 uses the initial snapshot without re-reading disk.
        let attempt_1 = super::assignment_execution::resolve_attempt_field_guide(
            &repo_path,
            &[PathBuf::from("crates/mars/src/messaging.rs")],
            &initial_prompt,
            1,
        )?;
        assert_eq!(attempt_1.prompt_sha256(), initial_prompt.prompt_sha256());

        // While assignment is running attempt 1, a sibling completes and appends a finding.
        store.append(
            FieldGuideDraft::new(
                "Sibling discovered lock ordering in crates/mars/src/messaging.rs",
                "path:crates/mars/src/messaging.rs",
            )?,
            ParentFieldGuideProvenance::new("2026-07-26", "retry-refresh-run")?,
        )?;

        // Attempt 2 (retry) refreshes from the authenticated store, observes the sibling
        // finding, and records a new deterministic prompt_sha256.
        let attempt_2 = super::assignment_execution::resolve_attempt_field_guide(
            &repo_path,
            &[PathBuf::from("crates/mars/src/messaging.rs")],
            &initial_prompt,
            2,
        )?;
        assert_eq!(attempt_2.entry_count, 1);
        assert_ne!(attempt_2.prompt_sha256(), initial_prompt.prompt_sha256());
        assert!(attempt_2
            .section
            .contains("Sibling discovered lock ordering in crates/mars/src/messaging.rs"));

        let payload_1 =
            field_guide_injection_payload(SupervisePromptRole::O1ChildOrchestrator, &attempt_1, 1);
        let payload_2 =
            field_guide_injection_payload(SupervisePromptRole::O1ChildOrchestrator, &attempt_2, 2);
        assert_ne!(payload_1["prompt_sha256"], payload_2["prompt_sha256"]);
        assert_eq!(payload_2["attempt"], json!(2));

        // Path-scoped active prompt helper prioritizes assigned paths cleanly.
        let mut progress = SchedulerProgress::new(1, 1);
        progress.install_field_guide(Some(store), initial_prompt.clone());
        let scoped = progress.active_field_guide_for_paths(
            &initial_prompt,
            &[PathBuf::from("crates/mars/src/messaging.rs")],
        )?;
        assert_eq!(scoped.prompt_sha256(), attempt_2.prompt_sha256());
        Ok(())
    }

    #[test]
    fn field_guide_propagation_state_retry_helper_preserves_base_when_store_absent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo_path = temp.path().join("repo");
        git2::Repository::init(&repo_path)?;

        let rendered = format!(
            "{FIELD_GUIDE_PROMPT_HEADER}\nMARS_FIELD_GUIDE_ENTRY_V1|finding_utf8_hex={}|context_utf8_hex={}|date=2026-07-26|source_run=retry-absent-store",
            crate::field_guide::encode_utf8_lower_hex("Baseline finding"),
            crate::field_guide::encode_utf8_lower_hex("path:crates/mars/src/messaging.rs")
        );
        let base = SupervisorFieldGuidePrompt::from_rendered(&rendered)?;
        let retry_prompt = super::assignment_execution::resolve_attempt_field_guide(
            &repo_path,
            &[PathBuf::from("crates/mars/src/messaging.rs")],
            &base,
            2,
        )?;
        assert_eq!(retry_prompt.prompt_sha256(), base.prompt_sha256());
        let mut progress = SchedulerProgress::new(1, 1);
        progress.install_field_guide(None, base.clone());
        let active = progress.active_field_guide_for_paths(
            &base,
            &[PathBuf::from("crates/mars/src/messaging.rs")],
        )?;
        assert_eq!(active.prompt_sha256(), base.prompt_sha256());
        Ok(())
    }
}

#[cfg(test)]
mod decomposition_tests;
