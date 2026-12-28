//! Runtime allocation from trusted goal/spec lowering, never from a plan receipt.

use super::*;
use crate::optimizer::depth_decision::{
    split_budget, DepthBudgetError, DepthBudgetSplit, DepthDecisionRecord, DepthLevelRole,
};
use crate::supervise_budget::{DepthBudgetScope, DepthRuntimeBudget};

const DECISION_ARTIFACT: &str = "evidence/depth_budget_decision.json";

#[derive(Serialize)]
struct DepthBudgetDecision<'a> {
    record: &'a DepthDecisionRecord,
    decision: DepthBudgetOutcome,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DepthBudgetOutcome {
    Split { split: DepthBudgetSplit },
    NoHardTokenCeiling,
    BelowPlanningEstimate {
        required_tokens: u64,
        hard_tokens: u64,
    },
}

pub(super) fn configure_and_record(
    writer: &mut ArtifactRunWriter,
    ledger: &RunBudgetLedger,
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
) -> Result<()> {
    if let Some(decision) = configure(ledger, plan, metadata)? {
        writer.write_json(DECISION_ARTIFACT, &decision, ArtifactFileDisposition::PrivateEvidence)?;
    }
    Ok(())
}

fn configure<'a>(
    ledger: &RunBudgetLedger,
    plan: &SupervisorPlan,
    metadata: &'a SupervisorPlanMetadata,
) -> Result<Option<DepthBudgetDecision<'a>>> {
    let Some(record) = &metadata.applied_depth_decision else {
        return Ok(None);
    };
    let decision = configure_scopes(ledger, plan, metadata, record)?;
    Ok(Some(DepthBudgetDecision { record, decision }))
}

fn configure_scopes(
    ledger: &RunBudgetLedger,
    plan: &SupervisorPlan,
    metadata: &SupervisorPlanMetadata,
    record: &DepthDecisionRecord,
) -> Result<DepthBudgetOutcome> {
    if !record.fixed_workstreams {
        bail!("runtime depth budgets require trusted goal/spec workstream lowering");
    }
    // The uncalibrated estimate is a minimum for proportional allocation.
    // A lower ceiling still applies to ordinary run-wide budget admission.
    let Some(hard) = ledger.effective_limits().hard_tokens else {
        return Ok(DepthBudgetOutcome::NoHardTokenCeiling);
    };
    let parent = u64::try_from(hard).context("depth parent token budget overflow")?;
    let split = match split_budget(record, parent) {
        Ok(split) => split,
        Err(DepthBudgetError::InsufficientBudget { required, available }) => {
            return Ok(DepthBudgetOutcome::BelowPlanningEstimate {
                required_tokens: required,
                hard_tokens: available,
            });
        }
        Err(error) => return Err(error.into()),
    };
    let flattened = plan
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
        flattened.clone()
    } else {
        metadata.assignment_schedule.clone()
    };
    let schedule = validate_assignment_schedule(supplied, &flattened, plan.max_depth)?;
    if plan.max_depth
        != split
            .depth
            .checked_add(1)
            .context("depth plan ceiling overflow")?
        || schedule.len() != plan.assignments.len()
    {
        bail!("trusted depth decision does not match the runtime plan ceiling or schedule");
    }
    let mut scopes = Vec::new();
    let mut nodes = BTreeMap::<u8, u64>::new();
    let mut ids = BTreeSet::new();
    let mut add = |level: u8,
                   role: AgentRole,
                   task_ids: Vec<String>,
                   parent_id: Option<String>,
                   tokens: u64|
     -> Result<()> {
        if task_ids.is_empty() || task_ids.iter().any(|id| !ids.insert(id.clone())) {
            bail!("depth allocation has duplicate or empty dispatch identities");
        }
        scopes.push(DepthBudgetScope {
            level,
            role,
            task_ids,
            parent_id,
            tokens: usize::try_from(tokens).context("depth node token allocation overflow")?,
        });
        Ok(())
    };
    for entry in &schedule {
        let assignment = plan
            .assignments
            .get(entry.flattened_index)
            .filter(|assignment| assignment.id == entry.assignment_id)
            .context("depth schedule does not match the runtime assignments")?;
        let level = entry
            .depth
            .checked_sub(1)
            .context("invalid depth schedule level")?;
        let allocation = split
            .levels
            .iter()
            .find(|allocation| allocation.level == level)
            .context("scheduled assignment exceeds the selected depth")?;
        if level == 1 {
            if entry.parent_assignment_id.is_some() {
                bail!("top-level depth assignment has a scheduled parent");
            }
        } else {
            let parent_id = entry
                .parent_assignment_id
                .as_deref()
                .context("nested depth coordinator has no scheduled parent")?;
            let parent_entry = schedule
                .iter()
                .find(|candidate| candidate.assignment_id == parent_id)
                .context("depth coordinator parent is absent")?;
            let parent_assignment = plan
                .assignments
                .get(parent_entry.flattened_index)
                .context("depth coordinator parent index is absent")?;
            if parent_entry.depth.checked_add(1) != Some(entry.depth)
                || parent_assignment.phase != AssignmentPhase::Planning
                || parent_assignment.role != AgentRole::ChildOrchestrator
            {
                bail!("depth schedule does not preserve the Planning-to-Execution topology");
            }
        }
        *nodes.entry(level).or_default() += 1;
        let auditor_ids = std::iter::once(parent_auditor_id(assignment))
            .chain(
                (0..plan.review_lenses.len())
                    .map(|index| review_lens_auditor_id(assignment, index)),
            )
            .collect();
        match allocation.role {
            DepthLevelRole::Worker => {
                if assignment.role != AgentRole::Worker
                    || assignment.phase != AssignmentPhase::Execution
                    || assignment.effective_role_category()
                        != RoleCategory::NonDelegatingTerminalWorker
                    || !assignment.worker_assignments.is_empty()
                    || split.depth != 1
                {
                    bail!("selected direct depth requires exactly one terminal Worker");
                }
                // Direct execution still passes parent review. Its Worker
                // overhead funds that independent pool within the leaf share.
                let audit = u64::try_from(
                    (u128::from(record.model.per_worker_overhead_tokens)
                        * u128::from(split.parent_budget_tokens))
                    .checked_div(u128::from(split.required_tokens))
                    .context("direct depth budget has no required tokens")?,
                )
                .context("direct auditor allocation overflow")?;
                let worker = allocation
                    .tokens_per_node
                    .checked_sub(audit)
                    .context("direct Worker overhead exceeds its depth allocation")?;
                add(
                    level,
                    AgentRole::Worker,
                    vec![assignment.id.clone()],
                    None,
                    worker,
                )?;
                add(
                    level,
                    AgentRole::Auditor,
                    auditor_ids,
                    Some(assignment.id.clone()),
                    audit,
                )?;
            }
            DepthLevelRole::Coordinator => {
                if assignment.role != AgentRole::ChildOrchestrator
                    || assignment.effective_role_category() != RoleCategory::DelegatingCoordinator
                {
                    bail!("selected coordinator depth requires a delegating coordinator");
                }
                add(
                    level,
                    assignment.role,
                    vec![assignment.id.clone()],
                    entry.parent_assignment_id.clone(),
                    allocation.tokens_per_node,
                )?;
                // Every lens and legacy parent review draws from the same
                // independent auditor allocation, across retries as well.
                add(
                    level,
                    AgentRole::Auditor,
                    auditor_ids,
                    Some(assignment.id.clone()),
                    allocation.tokens_per_auditor,
                )?;
                if level.checked_add(1) == Some(split.depth) {
                    if assignment.phase != AssignmentPhase::Execution
                        || assignment.worker_assignments.len() < 2
                        || assignment.worker_assignments.len()
                            > record.input.max_child_assignments as usize
                    {
                        bail!("Execution coordinator violates the selected Worker fan-out");
                    }
                    let leaves = split
                        .levels
                        .last()
                        .context("depth allocation has no Worker level")?;
                    for worker in &assignment.worker_assignments {
                        if worker.role != AgentRole::Worker
                            || worker.effective_role_category()
                                != RoleCategory::NonDelegatingTerminalWorker
                        {
                            bail!("depth leaf is not a terminal Worker");
                        }
                        *nodes.entry(split.depth).or_default() += 1;
                        add(
                            split.depth,
                            worker.role,
                            vec![worker.id.clone()],
                            Some(assignment.id.clone()),
                            leaves.tokens_per_node,
                        )?;
                    }
                } else if assignment.phase != AssignmentPhase::Planning
                    || !assignment.worker_assignments.is_empty()
                {
                    bail!("upper depth coordinator must be a workerless Planning gate");
                }
            }
        }
    }
    if split
        .levels
        .iter()
        .any(|level| nodes.get(&level.level).copied().unwrap_or(0) != level.nodes)
    {
        bail!("runtime node counts do not match the trusted depth decision");
    }
    ledger.configure_depth_budget(DepthRuntimeBudget {
        split: split.clone(),
        scopes,
        reservations: BTreeMap::new(),
    })?;
    Ok(DepthBudgetOutcome::Split { split })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::optimizer::depth_decision::{
        decide_goal_spec_depth, DepthCostModel, DepthDecisionInput,
    };
    use crate::optimizer::EvaluationFunction;

    fn fixture(workers: u32) -> Result<(SupervisorPlan, SupervisorPlanMetadata)> {
        let record = decide_goal_spec_depth(
            &DepthDecisionInput {
                work_units: workers,
                estimated_work_tokens: u64::from(workers) * 10,
                max_child_assignments: 2,
                depth_ceiling: 3,
            },
            &DepthCostModel {
                worker_capacity_tokens: 10,
                per_worker_overhead_tokens: 2,
                per_coordinator_overhead_tokens: 4,
                per_auditor_overhead_tokens: 3,
                base_quality_bp: 9500,
                per_level_quality_loss_bp: 200,
            },
            &EvaluationFunction::shipped_default(),
        )?;
        let depth = match record.decision {
            crate::optimizer::depth_decision::DepthDecision::Selected { depth, .. } => depth,
            _ => bail!("fixture refused"),
        };
        let mut assignments = Vec::new();
        if depth == 3 {
            assignments
                .push(json!({"id":"planning", "phase":"planning", "role":"child_orchestrator"}));
        }
        if depth == 1 {
            assignments.push(json!({"id":"w1", "phase":"execution", "role":"worker"}));
        } else {
            for group in 0..workers.div_ceil(2) {
                let leaves = (group * 2 + 1..=group * 2 + 2)
                    .map(|index| json!({"id":format!("w{index}"), "role":"worker"}))
                    .collect::<Vec<_>>();
                assignments.push(json!({"id":format!("c{group}"), "phase":"execution", "role":"child_orchestrator", "worker_assignments":leaves}));
            }
        }
        let plan: SupervisorPlan = serde_json::from_value(json!({
            "version":SUPERVISOR_SCHEMA_VERSION, "task":"depth fixture", "max_depth":depth+1,
            "assignments":assignments, "review_lenses":[],
        }))?;
        let schedule = plan
            .assignments
            .iter()
            .enumerate()
            .map(|(index, assignment)| AssignmentScheduleEntry {
                assignment_id: assignment.id.clone(),
                parent_assignment_id: (depth == 3 && index > 0).then(|| "planning".to_string()),
                depth: MIN_SUPERVISOR_DEPTH + u8::from(depth == 3 && index > 0),
                flattened_index: index,
            })
            .collect();
        Ok((
            plan,
            SupervisorPlanMetadata {
                applied_depth_decision: Some(record),
                assignment_schedule: schedule,
                ..Default::default()
            },
        ))
    }

    fn generated_direct_plan(repo: &Path) -> Result<LoadedSupervisorPlan> {
        const TASK: &str = "Create marker.txt with one line: ready";
        super::super::plan_api::supervisor_plan_and_consultant_from_goal_spec_proposal(
            "",
            TASK,
            None,
            serde_json::from_value(json!({
                "fragments": [{"id": "fragment", "text": TASK}],
                "assignments": [{
                    "id": "marker", "task": TASK, "fragment_ids": ["fragment"],
                    "assigned_paths": ["marker.txt"], "semantic_symbols": [], "semantic_modules": [],
                }],
                "diagnostics": {"notes": []},
                "disjointness": {"disjoint": true},
            }))?,
            Some(repo),
        )
    }

    fn reserve(
        ledger: &RunBudgetLedger,
        role: AgentRole,
        task: &str,
        parent: Option<&str>,
    ) -> Result<BudgetReservation> {
        match ledger.reserve_dispatch_waiting_for_live_grants(
            BudgetReservationRequest {
                role,
                tokens: 1,
                cost_usd: None,
            },
            Some((task, parent)),
            Duration::ZERO,
            || false,
        )? {
            BudgetAdmission::Admitted { reservation, .. } => Ok(reservation),
            BudgetAdmission::Refused { refusal, .. } => {
                bail!("fixture admission refused: {refusal:?}")
            }
        }
    }

    #[test]
    fn trusted_lowering_enables_runtime_split_for_all_supported_depths() -> Result<()> {
        for (workers, hard_tokens) in [(1, 12), (2, 31), (4, 69)] {
            let (plan, metadata) = fixture(workers)?;
            let ledger = RunBudgetLedger::new(RunBudgetLimits {
                hard_tokens: Some(hard_tokens),
                ..Default::default()
            })?;
            let recorded = configure(&ledger, &plan, &metadata)?.context("missing depth decision")?;
            let report = ledger.report()?;
            let allocation = report.depth_budget.context("missing depth allocation")?;
            assert!(matches!(recorded.decision, DepthBudgetOutcome::Split { split } if split == allocation.split));
            assert_eq!(allocation.split.depth + 1, plan.max_depth);
            assert_eq!(
                allocation
                    .scopes
                    .iter()
                    .map(|scope| scope.tokens)
                    .sum::<usize>(),
                report.limits.hard_tokens.unwrap()
            );
        }
        Ok(())
    }

    #[test]
    fn generated_run_below_planning_estimate_records_fallback_and_keeps_hard_ceiling() -> Result<()> {
        let repo = tempfile::tempdir()?;
        git2::Repository::init(repo.path())?;
        let loaded = generated_direct_plan(repo.path())?;
        let record = loaded
            .plan_metadata
            .applied_depth_decision
            .as_ref()
            .context("direct plan has no applied depth decision")?;
        let limits = RunBudgetLimits {
            hard_tokens: Some(200_000),
            ..Default::default()
        };
        let ledger = RunBudgetLedger::new_composed(
            loaded.plan_metadata.run_budget.limits,
            limits,
            None,
            None,
        )?;
        let effective_limits = ledger.effective_limits();
        assert_eq!(effective_limits.hard_tokens, Some(200_000));
        #[cfg(target_os = "linux")]
        let evidence: Value = {
            let mut writer = ArtifactRunWriter::reserve(
                repo.path(),
                RunArtifactFamily::Supervise,
                RunId::new("depth-budget-fallback")?,
                "test",
            )?;
            configure_and_record(&mut writer, &ledger, &loaded.plan, &loaded.plan_metadata)?;
            serde_json::from_slice(&fs::read(writer.run_dir().join(DECISION_ARTIFACT))?)?
        };
        #[cfg(not(target_os = "linux"))]
        let evidence = serde_json::to_value(
            configure(&ledger, &loaded.plan, &loaded.plan_metadata)?
                .context("missing depth decision")?,
        )?;
        assert_eq!(evidence["record"], serde_json::to_value(record)?);
        assert_eq!(
            evidence["decision"],
            json!({"kind": "below_planning_estimate", "required_tokens": 460_000, "hard_tokens": 200_000})
        );
        let report = ledger.report()?;
        assert!(report.depth_budget.is_none());
        assert_eq!(report.limits, effective_limits);

        let worker = reserve(&ledger, AgentRole::Worker, &loaded.plan.assignments[0].id, None)?;
        ledger.release(worker.id)?;
        let over_ceiling = ledger.reserve_dispatch_waiting_for_live_grants(
            BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 200_001,
                cost_usd: None,
            },
            None,
            Duration::ZERO,
            || false,
        )?;
        assert!(matches!(
            over_ceiling,
            BudgetAdmission::Refused {
                refusal: BudgetAdmissionRefusal::HardTokenCeiling { limit: 200_000, .. },
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn generated_direct_auditor_pool_admits_parent_review_and_all_default_lenses() -> Result<()> {
        let repo = tempfile::tempdir()?;
        git2::Repository::init(repo.path())?;
        let loaded = generated_direct_plan(repo.path())?;
        let [worker] = loaded.plan.assignments.as_slice() else {
            bail!("expected one terminal Worker");
        };
        assert_eq!(loaded.plan.review_lenses.len(), 3);
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(460_000),
            ..Default::default()
        })?;
        configure(&ledger, &loaded.plan, &loaded.plan_metadata)?;
        let tokens = loaded
            .plan_metadata
            .run_budget
            .reservation_tokens(AgentRole::Auditor)
            .context("generated plan has no Auditor reservation")?;
        let reviewers = std::iter::once(parent_auditor_id(worker)).chain(
            (0..loaded.plan.review_lenses.len()).map(|index| review_lens_auditor_id(worker, index)),
        );
        for (index, reviewer) in reviewers.enumerate() {
            let BudgetAdmission::Admitted { reservation, .. } =
                ledger.reserve_dispatch_waiting_for_live_grants(
                    BudgetReservationRequest {
                        role: AgentRole::Auditor,
                        tokens,
                        cost_usd: None,
                    },
                    Some((&reviewer, Some(&worker.id))),
                    Duration::ZERO,
                    || false,
                )?
            else {
                bail!("reviewer {reviewer} did not fit within the direct auditor share");
            };
            let grant = ledger.live_token_grant(reservation.id)?.context("missing grant")?;
            assert_eq!(grant.tokens(), 60_000 - u64::try_from(index)? * 15_000);
            ledger.reconcile(reservation.id, UsageMeasurement::Reliable {
                tokens: 15_000,
                cost_usd: None,
            })?;
        }
        Ok(())
    }

    #[test]
    fn shadow_shape_never_enables_depth_enforcement_and_mismatched_topology_refuses() -> Result<()>
    {
        let (mut plan, mut metadata) = fixture(4)?;
        let saved = metadata.applied_depth_decision.take();
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(69),
            ..Default::default()
        })?;
        configure(&ledger, &plan, &metadata)?;
        assert!(ledger.report()?.depth_budget.is_none());
        metadata.applied_depth_decision = saved;
        plan.assignments[1].worker_assignments.pop();
        assert!(configure(&ledger, &plan, &metadata).is_err());
        assert!(ledger.report()?.depth_budget.is_none());

        let record = metadata.applied_depth_decision.as_mut().context("missing fixture record")?;
        record.model.per_worker_overhead_tokens += 1;
        let below_estimate = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(1),
            ..Default::default()
        })?;
        let error = configure(&below_estimate, &plan, &metadata).err().context("invalid record accepted")?;
        assert_eq!(error.downcast_ref(), Some(&DepthBudgetError::InvalidRecord));
        Ok(())
    }

    #[test]
    fn depth_budget_refuses_an_adapter_without_live_control_before_reserving() -> Result<()> {
        let (plan, metadata) = fixture(1)?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(12),
            ..Default::default()
        })?;
        configure(&ledger, &plan, &metadata)?;
        let root = tempfile::tempdir()?;
        let command = ExternalAgentCommand::codex(
            "codex",
            root.path(),
            root.path().join("prompt"),
            root.path().join("log"),
            root.path().join("report"),
            Duration::from_secs(1),
        );
        let admission = reserve_dispatch_budget(
            &plan,
            &SupervisorBudgetConfig::default(),
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::Vibe),
            &command,
        );
        assert!(matches!(admission, Err(error) if error.to_string().contains("live token control")));
        assert_eq!(ledger.report()?.active_reservations, 0);
        Ok(())
    }

    #[test]
    fn sibling_starts_and_independent_auditors_keep_disjoint_caps_across_resume() -> Result<()> {
        let (plan, metadata) = fixture(4)?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(69),
            ..Default::default()
        })?;
        configure(&ledger, &plan, &metadata)?;
        let first = reserve(&ledger, AgentRole::Worker, "w1", Some("c0"))?;
        let first_grant = ledger
            .live_token_grant(first.id)?
            .context("missing grant")?;
        assert_eq!(first_grant.tokens(), 12);
        first_grant.exhaust();
        assert!(!ledger.dispatch_stopped());
        // Neither a sibling nor the other branch had reserved when w1 bound.
        let sibling = reserve(&ledger, AgentRole::Worker, "w2", Some("c0"))?;
        assert_eq!(
            ledger
                .live_token_grant(sibling.id)?
                .context("missing grant")?
                .tokens(),
            12
        );
        let branch = reserve(&ledger, AgentRole::Worker, "w3", Some("c1"))?;
        ledger.configure_live_token_limit(branch.id, 5)?;
        assert_eq!(
            ledger
                .live_token_grant(branch.id)?
                .context("missing grant")?
                .tokens(),
            5
        );
        let auditor = reserve(&ledger, AgentRole::Auditor, "c0-review-auditor", Some("c0"))?;
        assert_eq!(
            ledger
                .live_token_grant(auditor.id)?
                .context("missing grant")?
                .tokens(),
            3
        );
        for (reservation, tokens) in [(first, 12), (sibling, 2), (branch, 2), (auditor, 3)] {
            ledger.reconcile(
                reservation.id,
                UsageMeasurement::Reliable {
                    tokens,
                    cost_usd: None,
                },
            )?;
        }
        let report = serde_json::from_value(serde_json::to_value(ledger.report()?)?)?;
        let restored = RunBudgetLedger::from_paused_report(
            Default::default(),
            Default::default(),
            None,
            None,
            &report,
        )?;
        for (role, task, parent) in [
            (AgentRole::Worker, "w1", "c0"),
            (AgentRole::Auditor, "c0-review-auditor", "c0"),
        ] {
            let admission = restored.reserve_dispatch_waiting_for_live_grants(
                BudgetReservationRequest {
                    role,
                    tokens: 1,
                    cost_usd: None,
                },
                Some((task, Some(parent))),
                Duration::ZERO,
                || false,
            )?;
            assert!(matches!(
                admission,
                BudgetAdmission::Refused {
                    refusal: BudgetAdmissionRefusal::DepthTokenCeiling { .. },
                    ..
                }
            ));
            assert!(!restored.dispatch_stopped());
        }
        // A different coordinator's audit remains independently available.
        let audit = reserve(
            &restored,
            AgentRole::Auditor,
            "c1-review-auditor",
            Some("c1"),
        )?;
        restored.release(audit.id)?;
        Ok(())
    }

    #[test]
    fn explicit_budget_caps_estimates_and_parent_ceiling_survive_composition() -> Result<()> {
        let (plan, mut metadata) = fixture(2)?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(30),
            ..Default::default()
        })?;
        let recorded = configure(&ledger, &plan, &metadata)?.context("missing depth decision")?;
        assert!(matches!(
            recorded.decision,
            DepthBudgetOutcome::BelowPlanningEstimate {
                required_tokens: 31,
                hard_tokens: 30,
            }
        ));
        assert!(ledger.report()?.depth_budget.is_none());
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(35),
            soft_tokens: Some(30),
            ..Default::default()
        })?;
        metadata
            .run_budget
            .role_token_reservations
            .insert(AgentRole::Worker, 2);
        configure(&ledger, &plan, &metadata)?;
        assert_eq!(ledger.effective_limits().hard_tokens, Some(35));
        assert_eq!(ledger.effective_limits().soft_tokens, Some(30));
        assert_eq!(
            metadata.run_budget.role_token_reservations[&AgentRole::Worker],
            2
        );
        assert_eq!(
            ledger
                .report()?
                .depth_budget
                .context("missing split")?
                .split
                .levels[1]
                .tokens_per_node,
            13
        );
        Ok(())
    }

    #[test]
    fn soft_limit_does_not_become_a_hard_parent_budget() -> Result<()> {
        let (plan, metadata) = fixture(4)?;
        let limits = RunBudgetLimits {
            soft_tokens: Some(200),
            ..Default::default()
        };
        let ledger = RunBudgetLedger::new(limits)?;
        let recorded = configure(&ledger, &plan, &metadata)?.context("missing depth decision")?;
        assert!(matches!(recorded.decision, DepthBudgetOutcome::NoHardTokenCeiling));
        assert_eq!(ledger.effective_limits(), limits);
        assert!(ledger.report()?.depth_budget.is_none());
        Ok(())
    }

    #[test]
    fn coordinator_continuations_and_review_lenses_share_only_their_own_pool() -> Result<()> {
        let (mut plan, metadata) = fixture(2)?;
        plan.review_lenses = default_supervisor_review_lenses();
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(31),
            ..Default::default()
        })?;
        configure(&ledger, &plan, &metadata)?;
        let source = reserve(&ledger, AgentRole::ChildOrchestrator, "c0", None)?;
        assert!(ledger.require_depth_grant(source.id).is_err());
        let grant = ledger
            .live_token_grant(source.id)?
            .context("coordinator grant")?;
        assert_eq!(grant.tokens(), 4);
        ledger.require_depth_grant(source.id)?;
        ledger.reconcile(
            source.id,
            UsageMeasurement::Reliable {
                tokens: 3,
                cost_usd: None,
            },
        )?;
        let continuation = reserve(&ledger, AgentRole::ChildOrchestrator, "c0", None)?;
        let grant = ledger
            .live_token_grant(continuation.id)?
            .context("continuation grant")?;
        assert_eq!(grant.tokens(), 1);
        grant.exhaust_with_observed(1);
        assert!(grant.stopped());
        assert!(!ledger.dispatch_stopped());
        ledger.reconcile(
            continuation.id,
            UsageMeasurement::Reliable {
                tokens: 1,
                cost_usd: None,
            },
        )?;
        for index in 0..3 {
            let audit = reserve(
                &ledger,
                AgentRole::Auditor,
                &format!("c0-review-auditor-lens-{index}"),
                Some("c0"),
            )?;
            assert_eq!(
                ledger
                    .live_token_grant(audit.id)?
                    .context("grant")?
                    .tokens(),
                3 - index
            );
            ledger.reconcile(
                audit.id,
                UsageMeasurement::Reliable {
                    tokens: 1,
                    cost_usd: None,
                },
            )?;
        }
        assert!(reserve(&ledger, AgentRole::Worker, "unknown", Some("c0")).is_err());
        assert!(reserve(&ledger, AgentRole::Worker, "w1", Some("wrong-parent")).is_err());
        let worker = reserve(&ledger, AgentRole::Worker, "w1", Some("c0"))?;
        assert_eq!(
            ledger
                .live_token_grant(worker.id)?
                .context("grant")?
                .tokens(),
            12
        );
        ledger.release(worker.id)?;
        Ok(())
    }

    #[test]
    fn interrupted_checkpoint_recovery_preserves_depth_reservation_membership() -> Result<()> {
        let (plan, metadata) = fixture(2)?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(31),
            ..Default::default()
        })?;
        configure(&ledger, &plan, &metadata)?;
        let worker = reserve(&ledger, AgentRole::Worker, "w1", Some("c0"))?;
        let grant = ledger.live_token_grant(worker.id)?.context("grant")?;
        ledger.bind_dispatch(
            worker.id,
            crate::supervise_budget::BudgetDispatchInvocation {
                run_id: "depth-recovery".into(),
                assignment_id: "w1".into(),
                parent_id: Some("c0".into()),
                attempt: 1,
                runtime: "codex".into(),
                account: crate::supervise_budget::BudgetAccountIdentity::Unspecified,
                command_sha256: "0".repeat(64),
            },
            &grant,
        )?;
        let recovered = ledger
            .report()?
            .reconcile_interrupted_dispatches(&BTreeMap::from([(
                worker.id.get(),
                worker.clone(),
            )]))?;
        let depth = recovered
            .depth_budget
            .context("depth recovery allocation")?;
        assert!(depth.reservations.contains_key(&worker.id.get()));
        assert_eq!(recovered.consumed.tokens, worker.tokens);
        assert_eq!(recovered.active_reservations, 0);
        assert!(!recovered.new_dispatch_allowed);
        ledger.release(worker.id)?;
        Ok(())
    }

    #[test]
    fn depth_budget_recovers_interrupted_coordinator_and_auditor_grants() -> Result<()> {
        let (plan, metadata) = fixture(2)?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(31),
            ..Default::default()
        })?;
        configure(&ledger, &plan, &metadata)?;
        let coordinator = reserve(&ledger, AgentRole::ChildOrchestrator, "c0", None)?;
        let auditor = reserve(&ledger, AgentRole::Auditor, "c0-review-auditor", Some("c0"))?;
        let mut admissions = Vec::new();
        for reservation in [coordinator, auditor] {
            let grant = ledger.live_token_grant(reservation.id)?.context("depth grant")?;
            let held = usize::try_from(grant.tokens())?;
            admissions.push((reservation, held, "codex".into()));
        }
        let recovered = ledger.report()?.reconcile_interrupted_depth_dispatches(&admissions)?;
        assert_eq!(recovered.active_reservations, 0);
        assert_eq!(recovered.reserved.tokens, 0);
        assert!(!recovered.new_dispatch_allowed);
        assert!(recovered.dispatch_bindings.is_empty());
        assert_eq!(recovered.charges.len(), 2);
        for (charge, (reservation, _, _)) in recovered.charges.iter().zip(&admissions) {
            assert_eq!(charge.role, reservation.role);
            assert_eq!(charge.tokens, reservation.tokens);
            assert!(!charge.usage_complete);
        }
        assert_eq!(recovered.reconcile_interrupted_depth_dispatches(&admissions)?, recovered);
        Ok(())
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux authenticated state")]
    fn depth_local_exhaustion_preserves_rolling_usage_and_sibling_headroom() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let repo = temp.path().join("repo");
        git2::Repository::init(&repo)?;
        let quota = crate::budget_ledger::RollingBudgetQuota {
            max_tokens: Some(1000),
            max_cost_usd: None,
            window_seconds: crate::budget_ledger::DEFAULT_ROLLING_WINDOW_SECONDS,
        };
        let _binding = crate::budget_ledger::bind_rolling_budget(&repo, quota, "depth-rolling")?;
        let (plan, metadata) = fixture(4)?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(69),
            ..Default::default()
        })?;
        configure(&ledger, &plan, &metadata)?;
        let first = reserve(&ledger, AgentRole::Worker, "w1", Some("c0"))?;
        let grant = ledger
            .live_token_grant(first.id)?
            .context("rolling grant")?;
        grant.exhaust_with_observed(13);
        assert!(grant.stopped());
        assert!(!ledger.dispatch_stopped());
        ledger.reconcile(
            first.id,
            UsageMeasurement::Reliable {
                tokens: 13,
                cost_usd: None,
            },
        )?;
        let sibling = reserve(&ledger, AgentRole::Worker, "w3", Some("c1"))?;
        assert_eq!(
            ledger
                .live_token_grant(sibling.id)?
                .context("sibling grant")?
                .tokens(),
            12
        );
        ledger.reconcile(
            sibling.id,
            UsageMeasurement::Reliable {
                tokens: 2,
                cost_usd: None,
            },
        )?;
        // The grant shares the run ledger's workspace lock.
        drop(grant);
        drop(ledger);
        let workspace = crate::budget_ledger::WorkspaceBudgetLedger::open_or_create(&repo)?;
        let usage =
            workspace.usage_in_window(quota.window_seconds, crate::budget_ledger::unix_now()?)?;
        assert_eq!(usage.tokens, 15);
        Ok(())
    }
}
