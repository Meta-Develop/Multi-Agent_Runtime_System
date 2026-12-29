fn declared_selection_fixture() -> Result<(SupervisorPlan, AssignmentSelectionShapes)> {
    let frozen =
        crate::selection::routing_policy::current_routing_policy().context("fixture policy")?;
    let mut plan = test_plan();
    plan.task = "Fix documentation".into();
    plan.assignments = ["tight", "broad", "high", "context", "horizon"]
        .into_iter()
        .map(|id| {
            serde_json::from_value(json!({
                "id": id, "role": "worker", "phase": "execution",
                "task": "Fix one documentation typo", "assigned_paths": ["README.md"]
            }))
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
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
    for (index, raised) in [
        None,
        Some(("boundedness", "cross_cutting")),
        Some(("risk", "high")),
        Some(("context", "long")),
        Some(("horizon", "long")),
    ]
    .into_iter()
    .enumerate()
    {
        let declaration = AssignmentShapeDeclaration::assess(
            &plan,
            index,
            &schedule,
            &frozen,
            AssignmentEffects::RepositoryWrite,
        )?;
        let mut wire = serde_json::to_value(declaration)?;
        if let Some((dimension, value)) = raised {
            wire["profile"][dimension] = json!(value);
        }
        plan.assignments[index].assignment_shape = Some(serde_json::from_value(wire)?);
    }
    let shapes = AssignmentSelectionShapes::validate(&plan, &schedule, Some(&frozen))?;
    Ok((plan, shapes))
}

#[test]
fn same_role_assignment_shapes_enforce_cheap_lane_ceilings() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, shapes) = declared_selection_fixture()?;
    let catalog = codex_catalog()?;
    let advertised = advertised_with_grok(discover_grok_observation(CAPTURED_GROK_CATALOG)?);
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &advertised,
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let initial = resolution
        .automatic_state
        .context("assignment replay state")?;
    for assignment in &plan.assignments {
        let dispatch =
            super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
                initial.clone(),
                assignment,
                &RunBudgetLedger::new(RunBudgetLimits::default())?.report()?,
                &plan,
                &catalog,
                SupervisorRuntime::Codex,
            )?;
        let initial_dispatch = &dispatch.selector_decisions[0];
        assert_eq!(
            initial_dispatch.assignment_id.as_deref(),
            Some(assignment.id.as_str())
        );
        assert!(initial_dispatch
            .provenance
            .normalized_input
            .assignment_shape_identity
            .is_some());
        for budget_signal in [BudgetSignal::Continue, BudgetSignal::Degrade] {
            if budget_signal == BudgetSignal::Degrade {
                let mut budget_report =
                    RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
                budget_report.action = BudgetAction::Degrade;
                budget_report.reasons = vec![BudgetReason::SoftTokenCeilingReached];
                let mut dispatch =
                    super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
                        initial.clone(),
                        assignment,
                        &budget_report,
                        &plan,
                        &catalog,
                        SupervisorRuntime::Codex,
                    )?;
                assert_eq!(dispatch.active_budget_signal, BudgetSignal::Degrade);
                assert!(dispatch.selector_decisions.iter().all(|event| {
                    event.role == AgentRole::Worker || event.role == AgentRole::Auditor
                }));
                assert!(dispatch.selector_decisions.iter().any(|event| {
                    event.role == AgentRole::Worker
                        && event.provenance.normalized_input.assignment_shape_identity
                            == initial_dispatch
                                .provenance
                                .normalized_input
                                .assignment_shape_identity
                }));
                let initial_worker_effort = dispatch
                    .selector_decisions
                    .iter()
                    .find(|event| event.role == AgentRole::Worker)
                    .and_then(|event| event.provenance.choice.as_ref())
                    .expect("degraded initial worker choice")
                    .candidate
                    .effort;
                let retry_events = dispatch.reselect(
                    SupervisorRuntime::Codex,
                    &catalog,
                    super::super::scheduler::SelectorReselectionRequest {
                        roles: &[AgentRole::Worker],
                        assignment_id: Some(&assignment.id),
                        attempt: 2,
                        primary_cause: SupervisorSelectionEventCause::Retry,
                        retry_count: 1,
                        budget_signal: dispatch.active_budget_signal,
                        environment_rejections: &[],
                    },
                )?;
                let retry_decision = &retry_events[0].provenance;
                assert_eq!(
                    retry_decision.normalized_input.signals.budget_signal,
                    BudgetSignal::Degrade
                );
                assert!(
                    retry_decision
                        .choice
                        .as_ref()
                        .expect("degraded retry worker choice")
                        .candidate
                        .effort
                        <= initial_worker_effort,
                    "retry under degraded budget policy must not escalate effort"
                );
            }
            let mut state = initial.clone();
            if budget_signal == BudgetSignal::Degrade {
                for decision in state.decisions.values_mut() {
                    for pool in &mut decision.normalized_input.pools {
                        pool.pool_pressure_basis_points = 10_000;
                        pool.marginal_cost_microunits = 3_000_000;
                    }
                }
            }
            for retry in [0, 1] {
                let selected = reselect_assignment_from_supplied_catalog_snapshot(
                    &mut state,
                    SupervisorRuntime::Codex,
                    &catalog,
                    &[AgentRole::Worker],
                    retry,
                    budget_signal,
                    &[],
                    Some(&assignment.id),
                    None,
                )?;
                let decision = &selected.decisions[0].1;
                assert_eq!(
                    decision.normalized_input.assignment_shape_identity,
                    initial_dispatch
                        .provenance
                        .normalized_input
                        .assignment_shape_identity
                );
                assert_eq!(
                    decision.normalized_task,
                    assignment
                        .assignment_shape
                        .as_ref()
                        .unwrap()
                        .validate(
                            &plan,
                            plan.assignments
                                .iter()
                                .position(|entry| entry.id == assignment.id)
                                .unwrap(),
                            &plan
                                .assignments
                                .iter()
                                .enumerate()
                                .map(|(flattened_index, assignment)| AssignmentScheduleEntry {
                                    assignment_id: assignment.id.clone(),
                                    parent_assignment_id: None,
                                    depth: MIN_SUPERVISOR_DEPTH,
                                    flattened_index,
                                })
                                .collect::<Vec<_>>(),
                            &crate::selection::routing_policy::current_routing_policy().unwrap()
                        )?
                        .profile()
                        .clone()
                );
                let cheap = decision
                    .candidate_set
                    .iter()
                    .filter(|candidate| {
                        candidate.candidate.runtime
                            == crate::optimizer::objective::SEED_PRIOR_TERMINAL_RUNTIME
                            && candidate.candidate.model
                                == crate::optimizer::objective::SEED_PRIOR_TERMINAL_MODEL
                    })
                    .collect::<Vec<_>>();
                assert!(!cheap.is_empty());
                let cheap_shape_rejected = cheap.iter().all(|candidate| {
                    candidate.ineligibility_reasons.iter().any(|reason| {
                        matches!(
                            reason.code,
                            selection::IneligibilityCode::TaskShapeNotAdvertised
                                | selection::IneligibilityCode::LongContextProhibited
                        )
                    })
                });
                assert_eq!(
                    !cheap_shape_rejected,
                    assignment.id == "tight",
                    "{} {retry} {budget_signal:?} task-shape ceiling",
                    assignment.id
                );
                let degraded_effort_capped = retry > 0
                    && budget_signal == BudgetSignal::Degrade
                    && decision
                        .normalized_input
                        .signals
                        .previous_choice
                        .as_ref()
                        .is_some_and(|prior| prior.effort < SelectorEffort::Xhigh);
                if degraded_effort_capped && assignment.id == "tight" {
                    assert!(
                        cheap.iter().all(|candidate| {
                            !candidate.eligible
                                && candidate.ineligibility_reasons.iter().any(|reason| {
                                    reason.code == selection::IneligibilityCode::OperatorConstraint
                                        && reason
                                            .detail
                                            .contains("forbids escalating to a higher effort")
                                })
                        }),
                        "degraded retry must cap Xhigh cheap lane below prior effort"
                    );
                } else {
                    assert_eq!(
                        cheap.iter().any(|candidate| candidate.eligible),
                        assignment.id == "tight",
                        "{} {retry} {budget_signal:?}",
                        assignment.id
                    );
                }
                assert_eq!(
                    decision
                        .normalized_input
                        .signals
                        .accepted_task_cost_context
                        .as_ref()
                        .unwrap()
                        .assignment_shape_identity,
                    *decision
                        .normalized_input
                        .assignment_shape_identity
                        .as_ref()
                        .unwrap()
                );
                let decoded: SelectionInput =
                    serde_json::from_slice(&serde_json::to_vec(&decision.normalized_input)?)?;
                assert_eq!(
                    decoded.assignment_shape_identity,
                    decision.normalized_input.assignment_shape_identity
                );
                assert_eq!(
                    selection::select(&decoded)?.input_digests,
                    selection::select(&decision.normalized_input)?.input_digests
                );
                let event = SupervisorSelectionEvent {
                    assignment_id: Some(assignment.id.clone()),
                    parent_assignment_id: None,
                    attempt: retry as usize,
                    role: AgentRole::Worker,
                    primary_cause: SupervisorSelectionEventCause::Initial,
                    provenance: decision.clone(),
                };
                let mut manager = initial.clone();
                manager.commit_completed_selection_events(
                    SupervisorRuntime::Codex,
                    std::slice::from_ref(&event),
                )?;
                let mut substituted = event.clone();
                substituted.assignment_id = Some(
                    if assignment.id == "tight" {
                        "high"
                    } else {
                        "tight"
                    }
                    .into(),
                );
                assert!(manager
                    .commit_completed_selection_events(SupervisorRuntime::Codex, &[substituted])
                    .is_err());
            }
        }
    }
    Ok(())
}

fn delegating_shape_fixture(
    mixed: bool,
    raised: bool,
) -> Result<(
    SupervisorPlan,
    AssignmentSelectionShapes,
    ValidatedAssignmentShape,
)> {
    let frozen = crate::selection::routing_policy::current_routing_policy().unwrap();
    let mut plan = test_plan();
    plan.task = "Update two interfaces".into();
    plan.assignments = vec![serde_json::from_value(json!({
        "id": "declared-parent", "role": "child_orchestrator", "phase": "execution",
        "task": "Update two interfaces", "assigned_paths": ["src"],
        "worker_assignments": [
            {"id": "first-worker", "role": "worker", "assigned_paths": ["src/a.rs"]},
            {"id": "second-worker", "role": "worker", "assigned_paths": ["src/b.rs"]}
        ]
    }))?];
    if mixed {
        let mut undeclared = plan.assignments[0].clone();
        undeclared.id = "undeclared-parent".into();
        for worker in &mut undeclared.worker_assignments {
            worker.id = format!("undeclared-{}", worker.id);
        }
        plan.assignments.push(undeclared);
    }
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
    let declaration = AssignmentShapeDeclaration::assess(
        &plan,
        0,
        &schedule,
        &frozen,
        AssignmentEffects::RepositoryWrite,
    )?;
    let mut wire = serde_json::to_value(declaration)?;
    if raised {
        wire["profile"]["risk"] = json!("high");
        wire["profile"]["boundedness"] = json!("cross_cutting");
        wire["profile"]["context"] = json!("long");
        wire["profile"]["horizon"] = json!("long");
    }
    let declaration: AssignmentShapeDeclaration = serde_json::from_value(wire)?;
    let validated = declaration.validate(&plan, 0, &schedule, &frozen)?;
    plan.assignments[0].assignment_shape = Some(declaration);
    let shapes = AssignmentSelectionShapes::validate(&plan, &schedule, Some(&frozen))?;
    Ok((plan, shapes, validated))
}

#[test]
fn nested_initial_launches_bind_and_retain_each_sibling() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, shapes, parent_shape) = delegating_shape_fixture(false, true)?;
    let catalog = codex_catalog()?;
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    let initial = resolution
        .automatic_state
        .context("validated selector state")?;
    let parent = &plan.assignments[0];
    let parent_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            initial.clone(),
            parent,
            &RunBudgetLedger::new(RunBudgetLimits::default())?.report()?,
            &plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;
    let mut events = parent_policy.selector_decisions.clone();
    let mut identities = BTreeSet::new();
    let mut retry = Vec::new();
    for worker in &parent.worker_assignments {
        let mut worker_policy = parent_policy.clone();
        let selected =
            super::super::assignment_execution::reselect_nested_worker_for_initial_launch(
                SupervisorRuntime::Codex,
                &catalog,
                &mut worker_policy,
                &parent.id,
                &worker.id,
                1,
            )?;
        let [event] = selected.as_slice() else {
            bail!("Worker must have one launch decision")
        };
        let identity = event
            .provenance
            .normalized_input
            .assignment_shape_identity
            .as_ref()
            .context("exact Worker shape")?;
        assert_ne!(identity, parent_shape.identity());
        assert!(identities.insert(identity.clone()));
        shapes.validate_nested_worker_event(&parent.id, &worker.id, event)?;
        let selected_candidate = &event
            .provenance
            .choice
            .as_ref()
            .context("Worker choice")?
            .candidate;
        assert_eq!(
            worker_policy.selected_runtime_for(AgentRole::Worker),
            Some(runtime_from_name(&selected_candidate.runtime)?)
        );
        assert_eq!(
            event.provenance.normalized_task.authority_role,
            AuthorityRole::TerminalLeaf
        );
        events.extend(selected);
        if retry.is_empty() {
            retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
                SupervisorRuntime::Codex,
                &catalog,
                &mut worker_policy,
                &parent.id,
                &worker.id,
                1,
            )?;
        }
    }
    let rows = build_assignment_selection_ledger(&plan, &events, SupervisorRuntime::Codex);
    for worker in &parent.worker_assignments {
        let row = rows
            .iter()
            .find(|row| row.assignment_id == format!("{}::{}", parent.id, worker.id))
            .context("separate Worker launch row")?;
        assert_eq!(row.selection_source, AssignmentSelectionSource::Automatic);
        assert!(row.selected_model.is_some() && row.selected_reasoning_effort.is_some());
    }
    let mut refused = events[parent_policy.selector_decisions.len()].clone();
    let mut input = refused.provenance.normalized_input.clone();
    input
        .constraints
        .forbidden_runtimes
        .extend(input.catalogs.iter().map(|catalog| catalog.runtime.clone()));
    refused.provenance = select_with_live_switch_cost_for_policy(
        &input,
        refused.provenance.routing_policy.as_ref(),
    )?;
    assert_eq!(refused.provenance.status, DecisionStatus::FailClosed);
    let mut refused_events = parent_policy.selector_decisions.clone();
    refused_events.push(refused.clone());
    let rows = build_assignment_selection_ledger(&plan, &refused_events, SupervisorRuntime::Codex);
    let refused_row = rows
        .iter()
        .find(|row| {
            row.assignment_id == format!("{}::{}", parent.id, parent.worker_assignments[0].id,)
        })
        .context("exact Worker refusal row")?;
    assert!(refused_row.selected_model.is_none() && refused_row.evidence_gap.is_some());
    initial
        .clone()
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some(&parent.id),
            None,
            &refused_events,
        )?;
    assert_eq!(retry.len(), 1);
    events.extend(retry);
    let mut manager = initial;
    manager.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some(&parent.id),
        None,
        &events,
    )?;
    Ok(())
}

#[test]
fn depth_budget_requires_a_runtime_with_live_token_control() -> Result<()> {
    use crate::optimizer::depth_decision::DepthBudgetSplit;
    use crate::supervise_budget::{DepthBudgetScope, DepthRuntimeBudget};
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(100),
        ..Default::default()
    })?;
    let mut input = selection::selection_test_base_input();
    let mut claude = input.catalogs[0].clone();
    claude.runtime = runtime_name(SupervisorRuntime::ClaudeCode).into();
    input.catalogs[0].runtime = "vibe".into();
    input.catalogs.push(claude);
    constrain_depth_budget_runtimes(&mut input, AgentRole::Worker, Some(&ledger))?;
    assert!(!input.constraints.forbidden_runtimes.contains("vibe"));
    ledger.configure_depth_budget(DepthRuntimeBudget {
        split: DepthBudgetSplit {
            depth: 1,
            parent_budget_tokens: 100,
            required_tokens: 100,
            levels: Vec::new(),
            reserve_tokens: 0,
        },
        scopes: vec![DepthBudgetScope {
            level: 1,
            role: AgentRole::Worker,
            task_ids: vec!["test-worker".into()],
            parent_id: None,
            tokens: 100,
        }],
        reservations: BTreeMap::new(),
    })?;
    constrain_depth_budget_runtimes(&mut input, AgentRole::Worker, Some(&ledger))?;
    assert!(input.constraints.forbidden_runtimes.contains("vibe"));
    assert!(input
        .constraints
        .forbidden_runtimes
        .contains(runtime_name(SupervisorRuntime::ClaudeCode)));
    Ok(())
}

#[test]
fn delegating_assignment_shapes_bind_nested_workers_on_initial_dispatch_and_degrade() -> Result<()>
{
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, shapes, validated) = delegating_shape_fixture(false, true)?;
    let catalog = codex_catalog()?;
    let advertised = advertised_with_grok(discover_grok_observation(CAPTURED_GROK_CATALOG)?);
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &advertised,
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    assert!(resolution.selection_preflight_failure.is_none());
    let initial = resolution
        .automatic_state
        .context("delegating replay state")?;
    let assignment = &plan.assignments[0];
    let expected_worker = TaskProfile {
        risk: RiskLevel::High,
        boundedness: Boundedness::CrossCutting,
        context: ContextSize::Long,
        horizon: TaskHorizon::Long,
        ..task_profile_for_role(AgentRole::Worker)
    };
    for degrade in [false, true] {
        let mut report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
        if degrade {
            report.action = BudgetAction::Degrade;
            report.reasons = vec![BudgetReason::SoftTokenCeilingReached];
        }
        let dispatch =
            super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
                initial.clone(),
                assignment,
                &report,
                &plan,
                &catalog,
                SupervisorRuntime::Codex,
            )?;
        let worker = dispatch
            .selector_decisions
            .iter()
            .find(|event| event.role == AgentRole::Worker)
            .context("nested worker must be reselected before dispatch")?;
        assert_eq!(worker.provenance.normalized_task, expected_worker);
        assert_eq!(
            worker.provenance.normalized_task.authority_role,
            AuthorityRole::TerminalLeaf
        );
        assert_eq!(
            worker
                .provenance
                .normalized_input
                .assignment_shape_identity
                .as_ref(),
            Some(validated.identity())
        );
        assert_eq!(
            worker
                .provenance
                .normalized_input
                .signals
                .accepted_task_cost_context
                .as_ref()
                .unwrap()
                .role,
            AgentRole::Worker
        );
        assert_eq!(
            worker.primary_cause,
            if degrade {
                SupervisorSelectionEventCause::BudgetDegrade
            } else {
                SupervisorSelectionEventCause::Initial
            }
        );
        let cheap = worker
            .provenance
            .candidate_set
            .iter()
            .filter(|candidate| {
                candidate.candidate.runtime == crate::optimizer::objective::SEED_PRIOR_TERMINAL_RUNTIME
                    && candidate.candidate.model
                        == crate::optimizer::objective::SEED_PRIOR_TERMINAL_MODEL
            })
            .collect::<Vec<_>>();
        assert!(!cheap.is_empty());
        assert!(cheap.iter().all(|candidate| !candidate.eligible));
        let parent = dispatch
            .selector_decisions
            .iter()
            .find(|event| event.role == AgentRole::ChildOrchestrator)
            .unwrap();
        assert_eq!(&parent.provenance.normalized_task, validated.profile());
        assert_eq!(
            parent.provenance.normalized_task.authority_role,
            AuthorityRole::Delegating
        );
        let prompt_plan = super::super::prompts::runtime_resolved_prompt_plan(
            &dispatch.apply(&plan),
            assignment,
            dispatch
                .selected_runtime_for(AgentRole::ChildOrchestrator)
                .unwrap(),
            dispatch.selected_runtime_for(AgentRole::Worker).unwrap(),
            &catalog,
        )?;
        assert_eq!(
            prompt_plan.role_models[&AgentRole::Worker],
            role_selection_from_choice(worker.provenance.choice.as_ref().unwrap())
        );
        let mut manager = initial.clone();
        manager.commit_completed_selection_events(
            SupervisorRuntime::Codex,
            &dispatch.selector_decisions,
        )?;
        let mut malformed = worker.clone();
        malformed
            .provenance
            .normalized_input
            .assignment_shape_identity = None;
        assert!(manager
            .commit_completed_selection_events(SupervisorRuntime::Codex, &[malformed])
            .is_err());
        let mut malformed = worker.clone();
        malformed.provenance.normalized_input.task.risk = RiskLevel::Medium;
        malformed.provenance.normalized_task.risk = RiskLevel::Medium;
        assert!(manager
            .commit_completed_selection_events(SupervisorRuntime::Codex, &[malformed])
            .is_err());
    }
    Ok(())
}

#[test]
fn nested_worker_shape_preserves_intrinsic_profile_minimums() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (_, shapes, parent) = delegating_shape_fixture(false, false)?;
    let intrinsic = task_profile_for_role(AgentRole::Worker);
    assert!(parent.profile().risk <= intrinsic.risk);
    assert!(parent.profile().boundedness <= intrinsic.boundedness);
    assert!(parent.profile().context <= intrinsic.context);
    assert!(parent.profile().horizon <= intrinsic.horizon);
    let mut input = selection::selection_test_base_input();
    shapes.bind_input("declared-parent", AgentRole::Worker, &mut input)?;
    assert_eq!(input.task, intrinsic);
    assert_eq!(
        input.assignment_shape_identity.as_ref(),
        Some(parent.identity())
    );
    Ok(())
}

#[test]
fn mixed_delegating_declarations_do_not_poison_declared_sibling_preflight() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, shapes, validated) = delegating_shape_fixture(true, true)?;
    let catalog = codex_catalog()?;
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    assert!(resolution.selection_preflight_failure.is_none());
    let state = resolution
        .automatic_state
        .context("mixed-plan replay state")?;
    let report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
    let declared = super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
        state.clone(),
        &plan.assignments[0],
        &report,
        &plan,
        &catalog,
        SupervisorRuntime::Codex,
    )?;
    for role in [AgentRole::ChildOrchestrator, AgentRole::Worker] {
        let event = declared
            .selector_decisions
            .iter()
            .find(|event| event.role == role)
            .unwrap();
        assert_eq!(
            event
                .provenance
                .normalized_input
                .assignment_shape_identity
                .as_ref(),
            Some(validated.identity())
        );
        let mut input = event.provenance.normalized_input.clone();
        shapes.bind_input("undeclared-parent", role, &mut input)?;
        assert_eq!(input.task.risk, RiskLevel::Unknown);
        assert!(input.assignment_shape_identity.is_none());
        assert!(selection::select(&input).is_err());
    }
    let unknown = super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
        state,
        &plan.assignments[1],
        &report,
        &plan,
        &catalog,
        SupervisorRuntime::Codex,
    )
    .unwrap_err();
    assert!(unknown.to_string().contains("task.risk must be known"));
    Ok(())
}

#[test]
fn dispatch_revalidates_assignment_shape_after_plan_changes() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (plan, shapes) = declared_selection_fixture()?;
    let frozen = crate::selection::routing_policy::current_routing_policy().unwrap();
    for mutation in 0..4 {
        let mut changed = plan.clone();
        match mutation {
            0 => changed.assignments[0].task = Some("Fix another task".into()),
            1 => changed.assignments[0]
                .assigned_paths
                .push("other.md".into()),
            2 => changed.assignments[0].assignment_shape = None,
            3 => {
                let mut declaration =
                    serde_json::to_value(changed.assignments[0].assignment_shape.as_ref())?;
                declaration["profile"]["risk"] = json!("high");
                changed.assignments[0].assignment_shape =
                    Some(serde_json::from_value(declaration)?);
            }
            _ => unreachable!(),
        }
        assert!(shapes
            .validate_current_assignment(&changed, &changed.assignments[0], Some(&frozen))
            .is_err());
    }
    let mut rerouted = plan.clone();
    rerouted.assignments[0].runtime = Some(SupervisorRuntime::Grok);
    shapes.validate_current_assignment(&rerouted, &rerouted.assignments[0], Some(&frozen))?;
    Ok(())
}

#[test]
fn undeclared_assignment_shape_remains_unknown() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, _) = declared_selection_fixture()?;
    for assignment in &mut plan.assignments {
        assignment.assignment_shape = None;
    }
    let shapes = AssignmentSelectionShapes::validate(&plan, &[], None)?;
    let mut input = selection::selection_test_base_input();
    input.task = task_profile_with_assessment(AgentRole::Worker, None, None, None)?;
    shapes.bind_input("tight", AgentRole::Worker, &mut input)?;
    assert_eq!(input.task.risk, RiskLevel::Unknown);
    assert!(input.assignment_shape_identity.is_none());
    assert!(selection::select(&input).is_err());
    assert!(shapes.role_profile(&plan, AgentRole::Worker)?.is_none());
    Ok(())
}

#[test]
fn child_worker_capacity_retry_chains_commit_cleanly_and_reject_foreign_assignments() -> Result<()>
{
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, shapes, _) = delegating_shape_fixture(false, true)?;
    let parent_id = plan.assignments[0].id.clone();
    let child_a = plan.assignments[0].worker_assignments[0].id.clone();
    let child_b = plan.assignments[0].worker_assignments[1].id.clone();
    let catalog = codex_catalog()?;
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    assert!(resolution.selection_preflight_failure.is_none());
    let initial = resolution.automatic_state.context("delegating state")?;
    let mut budget_report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
    budget_report.action = BudgetAction::Degrade;
    budget_report.reasons = vec![BudgetReason::SoftTokenCeilingReached];
    let parent_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            initial.clone(),
            &plan.assignments[0],
            &budget_report,
            &plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;
    assert_eq!(parent_policy.active_budget_signal, BudgetSignal::Degrade);

    let initial_worker_effort = parent_policy
        .selector_decisions
        .iter()
        .find(|event| event.role == AgentRole::Worker)
        .and_then(|event| event.provenance.choice.as_ref())
        .context("degraded initial worker choice")?
        .candidate
        .effort;

    // Isolated worker capacity retry (attempt = parent_attempt = 1) +
    // nested worker capacity retries for two distinct child workers (attempt = 2)
    // must commit cleanly when combined into the parent's completed events.
    let mut isolated_policy = parent_policy.clone();
    let isolated_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut isolated_policy,
        &parent_id,
        &child_a,
        1,
    )?;
    assert_eq!(
        isolated_retry[0].assignment_id.as_deref(),
        Some(child_a.as_str())
    );
    assert_eq!(
        isolated_retry[0]
            .provenance
            .normalized_input
            .signals
            .budget_signal,
        BudgetSignal::Degrade
    );
    assert!(
        isolated_retry[0]
            .provenance
            .choice
            .as_ref()
            .context("degraded isolated capacity retry choice")?
            .candidate
            .effort
            <= initial_worker_effort,
        "capacity retry under degraded budget policy must not escalate effort"
    );

    let mut nested_a_policy = parent_policy.clone();
    let nested_a_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut nested_a_policy,
        &parent_id,
        &child_a,
        2,
    )?;
    let mut nested_b_policy = parent_policy.clone();
    let nested_b_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut nested_b_policy,
        &parent_id,
        &child_b,
        2,
    )?;

    let mut isolated_events = parent_policy.selector_decisions.clone();
    isolated_events.extend(isolated_retry);
    let mut manager_isolated = initial.clone();
    manager_isolated
        .commit_completed_selection_events(SupervisorRuntime::Codex, &isolated_events)?;

    let mut nested_events = parent_policy.selector_decisions.clone();
    nested_events.extend(nested_a_retry);
    nested_events.extend(nested_b_retry);
    let mut manager_nested = initial.clone();
    manager_nested.commit_completed_selection_events(SupervisorRuntime::Codex, &nested_events)?;

    // Foreign / unregistered child assignment IDs must still fail closed.
    let mut foreign_events = parent_policy.selector_decisions.clone();
    let mut forged = nested_events
        .iter()
        .find(|event| event.assignment_id.as_deref() == Some(child_a.as_str()))
        .cloned()
        .context("child event")?;
    forged.assignment_id = Some(format!("{parent_id}-foreign-worker"));
    foreign_events.push(forged);
    let mut manager_foreign = initial;
    assert!(manager_foreign
        .commit_completed_selection_events(SupervisorRuntime::Codex, &foreign_events)
        .is_err());
    Ok(())
}

#[test]
fn legacy_and_shaped_completion_reject_unregistered_or_mismatched_root_identities() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let catalog = codex_catalog()?;
    let mut multi_effort_codex =
        CodexRuntimeModelCatalog::from_slugs(["gpt-6.3-astra", "gpt-6.2-sol", "gpt-5.6-sol"])?;
    multi_effort_codex.client_version = Some("0.179.0".to_string());
    let multi_effort_catalog = RuntimeModelCatalog::Codex(multi_effort_codex);

    // 1. Legacy plan validated via AssignmentSelectionShapes::validate (no assignment_shape)
    //    must reject unregistered root IDs and standalone nested workers while accepting
    //    registered top-level IDs and scheduler-expected nested worker-only batches.
    let mut legacy_plan = test_plan();
    legacy_plan.task = "Update legacy module".into();
    legacy_plan.assignments = vec![serde_json::from_value(json!({
        "id": "legacy-parent",
        "role": "child_orchestrator",
        "phase": "execution",
        "task": "Update legacy module",
        "assigned_paths": ["src"],
        "worker_assignments": [
            {"id": "legacy-worker", "role": "worker", "assigned_paths": ["src/a.rs"]}
        ]
    }))?];
    let legacy_schedule = vec![AssignmentScheduleEntry {
        assignment_id: "legacy-parent".to_string(),
        parent_assignment_id: None,
        depth: MIN_SUPERVISOR_DEPTH,
        flattened_index: 0,
    }];
    let legacy_shapes = AssignmentSelectionShapes::validate(&legacy_plan, &legacy_schedule, None)?;
    let (legacy_assessment, _, _) = fixture_task_assessment(&legacy_plan)?;
    let legacy_resolution = initialize_supervisor_selection_with_shapes(
        &mut legacy_plan,
        SupervisorRuntime::Codex,
        &multi_effort_catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        Some(&legacy_assessment),
        &legacy_shapes,
    )?;
    assert!(legacy_resolution.selection_preflight_failure.is_none());
    let legacy_initial = legacy_resolution
        .automatic_state
        .context("legacy automatic state")?;
    let mut legacy_retry_state = legacy_initial.clone();
    let legacy_retry = reselect_assignment_from_supplied_catalog_snapshot(
        &mut legacy_retry_state,
        SupervisorRuntime::Codex,
        &multi_effort_catalog,
        &[AgentRole::ChildOrchestrator],
        1,
        BudgetSignal::Continue,
        &[],
        Some("legacy-parent"),
        None,
    )?;
    let valid_legacy_event = SupervisorSelectionEvent {
        assignment_id: Some("legacy-parent".to_string()),
        parent_assignment_id: None,
        attempt: 2,
        role: AgentRole::ChildOrchestrator,
        primary_cause: SupervisorSelectionEventCause::Retry,
        provenance: legacy_retry.decisions[0].1.clone(),
    };
    let mut manager_legacy_ok = legacy_initial.clone();
    manager_legacy_ok.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some("legacy-parent"),
        None,
        std::slice::from_ref(&valid_legacy_event),
    )?;

    // Changing every event in a validated legacy batch to an unregistered ID must fail closed.
    let mut unregistered_legacy = valid_legacy_event.clone();
    unregistered_legacy.assignment_id = Some("unregistered-legacy-id".to_string());
    let mut manager_legacy_bad = legacy_initial.clone();
    assert!(manager_legacy_bad
        .commit_completed_selection_events(SupervisorRuntime::Codex, &[unregistered_legacy])
        .is_err());

    // A legacy ChildOrchestrator whose only reselection is a nested Worker capacity retry
    // must be rejected as a standalone batch (no expected root), rejected if its initial
    // previous_choice is tampered OR its parent_assignment_id is stripped, and accepted when
    // the scheduler supplies the enclosing top-level parent identity + dispatch Worker baseline.
    let dispatched_worker = legacy_initial
        .selected_candidate_for(AgentRole::Worker)
        .context("legacy initial worker choice")?;
    let mut legacy_nested_state = legacy_initial.clone();
    let legacy_nested = reselect_assignment_from_supplied_catalog_snapshot_with_parent(
        &mut legacy_nested_state,
        SupervisorRuntime::Codex,
        &multi_effort_catalog,
        &[AgentRole::Worker],
        1,
        BudgetSignal::Continue,
        &[],
        Some("legacy-worker"),
        Some("legacy-parent"),
        None,
    )?;
    let legacy_nested_chosen = legacy_nested.decisions[0]
        .1
        .choice
        .as_ref()
        .context("legacy nested retry choice")?
        .candidate
        .clone();
    assert_ne!(
        legacy_nested_chosen, dispatched_worker,
        "legacy nested retry must advance Worker choice so concurrent dispatch snapshot is exercised"
    );
    let legacy_nested_event = SupervisorSelectionEvent {
        assignment_id: Some("legacy-worker".to_string()),
        parent_assignment_id: Some("legacy-parent".to_string()),
        attempt: 1,
        role: AgentRole::Worker,
        primary_cause: SupervisorSelectionEventCause::Retry,
        provenance: legacy_nested.decisions[0].1.clone(),
    };
    let mut manager_nested_standalone = legacy_initial.clone();
    assert!(manager_nested_standalone
        .commit_completed_selection_events(
            SupervisorRuntime::Codex,
            std::slice::from_ref(&legacy_nested_event),
        )
        .is_err());
    let mut stripped_parent_event = legacy_nested_event.clone();
    stripped_parent_event.parent_assignment_id = None;
    let mut manager_stripped_parent = legacy_initial.clone();
    assert!(manager_stripped_parent
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("legacy-parent"),
            Some(&dispatched_worker),
            &[stripped_parent_event],
        )
        .is_err());
    let mut tampered_initial_prev = legacy_nested_event.clone();
    tampered_initial_prev
        .provenance
        .normalized_input
        .signals
        .previous_choice = Some(CandidateKey { account_id: None,
        runtime: "codex".to_string(),
        model: "tampered-legacy-initial".to_string(),
        effort: SelectorEffort::Low,
    });
    let mut manager_tampered_legacy = legacy_initial.clone();
    assert!(manager_tampered_legacy
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("legacy-parent"),
            Some(&dispatched_worker),
            &[tampered_initial_prev.clone()],
        )
        .is_err());
    assert!(manager_tampered_legacy
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("legacy-parent"),
            None,
            &[tampered_initial_prev],
        )
        .is_err());
    // Even if another concurrent assignment already advanced manager's Worker state,
    // the scheduler's per-assignment dispatched_worker snapshot still validates the
    // legacy child-only retry cleanly.
    let mut manager_nested_expected = legacy_initial;
    manager_nested_expected.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some("legacy-parent"),
        Some(&dispatched_worker),
        std::slice::from_ref(&legacy_nested_event),
    )?;
    // After committing once, manager's Worker state has moved; committing a concurrent
    // sibling with the original dispatched_worker snapshot still succeeds, while passing
    // None (relying on post-commit manager state) fails closed.
    let mut manager_concurrent = manager_nested_expected.clone();
    assert!(manager_concurrent
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("legacy-parent"),
            Some(&dispatched_worker),
            std::slice::from_ref(&legacy_nested_event),
        )
        .is_ok());
    assert!(
        manager_nested_expected
            .commit_completed_selection_events_for_assignment(
                SupervisorRuntime::Codex,
                Some("legacy-parent"),
                None,
                std::slice::from_ref(&legacy_nested_event),
            )
            .is_err(),
        "without the per-assignment dispatched_worker snapshot, post-commit manager state must reject stale previous_choice"
    );

    // 2. Shaped plan: a registered nested Worker cannot pose as its own standalone root batch,
    //    and a valid top-level batch must fail when the scheduler expects a different root ID.
    let (mut shaped_plan, shaped_shapes, _) = delegating_shape_fixture(false, true)?;
    let shaped_resolution = initialize_supervisor_selection_with_shapes(
        &mut shaped_plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shaped_shapes,
    )?;
    assert!(shaped_resolution.selection_preflight_failure.is_none());
    let shaped_initial = shaped_resolution
        .automatic_state
        .context("shaped automatic state")?;
    let report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
    let mut parent_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            shaped_initial.clone(),
            &shaped_plan.assignments[0],
            &report,
            &shaped_plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;
    let nested_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut parent_policy,
        "declared-parent",
        "first-worker",
        1,
    )?;
    assert_eq!(
        nested_retry[0].parent_assignment_id.as_deref(),
        Some("declared-parent")
    );
    let mut manager_standalone_nested = shaped_initial.clone();
    assert!(manager_standalone_nested
        .commit_completed_selection_events(SupervisorRuntime::Codex, &nested_retry)
        .is_err());
    let mut manager_mismatched_expected = shaped_initial;
    assert!(manager_mismatched_expected
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("other-parent"),
            None,
            &parent_policy.selector_decisions,
        )
        .is_err());
    Ok(())
}

#[test]
fn crossed_legacy_sibling_nested_workers_with_colliding_id_fail_closed() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let catalog = codex_catalog()?;
    let mut plan = test_plan();
    plan.task = "Update two legacy sibling parents".into();
    plan.assignments = vec![
        serde_json::from_value(json!({
            "id": "legacy-parent-a",
            "role": "child_orchestrator",
            "phase": "execution",
            "task": "Update module A",
            "assigned_paths": ["src/a.rs"],
            "worker_assignments": [
                {"id": "shared-worker", "role": "worker", "assigned_paths": ["src/a.rs"]}
            ]
        }))?,
        serde_json::from_value(json!({
            "id": "legacy-parent-b",
            "role": "child_orchestrator",
            "phase": "execution",
            "task": "Update module B",
            "assigned_paths": ["src/b.rs"],
            "worker_assignments": [
                {"id": "shared-worker", "role": "worker", "assigned_paths": ["src/b.rs"]}
            ]
        }))?,
    ];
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
    let (assessment, _, _) = fixture_task_assessment(&plan)?;
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        Some(&assessment),
        &shapes,
    )?;
    assert!(resolution.selection_preflight_failure.is_none());
    let initial = resolution
        .automatic_state
        .context("legacy sibling automatic state")?;
    let dispatched_worker = initial
        .selected_candidate_for(AgentRole::Worker)
        .context("legacy sibling initial worker")?;
    let report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
    let mut parent_a_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            initial.clone(),
            &plan.assignments[0],
            &report,
            &plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;
    let retry_under_a = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut parent_a_policy,
        "legacy-parent-a",
        "shared-worker",
        1,
    )?;
    assert_eq!(
        retry_under_a[0].parent_assignment_id.as_deref(),
        Some("legacy-parent-a")
    );
    // Committing under its true parent succeeds.
    let mut manager_ok = initial.clone();
    manager_ok.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some("legacy-parent-a"),
        Some(&dispatched_worker),
        &retry_under_a,
    )?;
    // Crossing legacy-parent-a's shared-worker retry into legacy-parent-b MUST fail closed.
    let mut manager_crossed = initial;
    assert!(manager_crossed
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("legacy-parent-b"),
            Some(&dispatched_worker),
            &retry_under_a,
        )
        .is_err());
    Ok(())
}

#[test]
fn parent_qualified_nested_worker_identities_isolate_colliding_worker_ids_across_parents(
) -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let frozen = crate::selection::routing_policy::current_routing_policy().context("policy")?;
    let mut plan = test_plan();
    plan.task = "Update two independent modules".into();
    plan.assignments = vec![
        serde_json::from_value(json!({
            "id": "parent-tight",
            "role": "child_orchestrator",
            "phase": "execution",
            "task": "Fix one documentation typo",
            "assigned_paths": ["README.md"],
            "worker_assignments": [
                {"id": "shared-worker", "role": "worker", "assigned_paths": ["README.md"]}
            ]
        }))?,
        serde_json::from_value(json!({
            "id": "parent-raised",
            "role": "child_orchestrator",
            "phase": "execution",
            "task": "Refactor distributed state machine",
            "assigned_paths": ["src"],
            "worker_assignments": [
                {"id": "shared-worker", "role": "worker", "assigned_paths": ["src/a.rs"]}
            ]
        }))?,
    ];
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
    let tight_decl = AssignmentShapeDeclaration::assess(
        &plan,
        0,
        &schedule,
        &frozen,
        AssignmentEffects::RepositoryWrite,
    )?;
    let raised_decl = AssignmentShapeDeclaration::assess(
        &plan,
        1,
        &schedule,
        &frozen,
        AssignmentEffects::RepositoryWrite,
    )?;
    let mut raised_wire = serde_json::to_value(raised_decl)?;
    raised_wire["profile"]["risk"] = json!("high");
    raised_wire["profile"]["boundedness"] = json!("cross_cutting");
    raised_wire["profile"]["context"] = json!("long");
    raised_wire["profile"]["horizon"] = json!("long");
    plan.assignments[0].assignment_shape = Some(tight_decl);
    plan.assignments[1].assignment_shape = Some(serde_json::from_value(raised_wire)?);
    let shapes = AssignmentSelectionShapes::validate(&plan, &schedule, Some(&frozen))?;

    let catalog = codex_catalog()?;
    let advertised = advertised_with_grok(discover_grok_observation(CAPTURED_GROK_CATALOG)?);
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &advertised,
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    assert!(resolution.selection_preflight_failure.is_none());
    let initial = resolution
        .automatic_state
        .context("colliding nested worker replay state")?;
    let report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;

    let mut tight_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            initial.clone(),
            &plan.assignments[0],
            &report,
            &plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;
    let mut raised_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            initial.clone(),
            &plan.assignments[1],
            &report,
            &plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;

    let tight_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut tight_policy,
        "parent-tight",
        "shared-worker",
        1,
    )?;
    let raised_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut raised_policy,
        "parent-raised",
        "shared-worker",
        1,
    )?;
    assert_ne!(
        tight_retry[0]
            .provenance
            .normalized_input
            .assignment_shape_identity,
        raised_retry[0]
            .provenance
            .normalized_input
            .assignment_shape_identity,
        "same nested worker ID under distinct parents must bind distinct parent shapes"
    );
    assert!(
        tight_retry[0]
            .provenance
            .candidate_set
            .iter()
            .any(|candidate| {
                candidate.candidate.runtime == crate::optimizer::objective::SEED_PRIOR_TERMINAL_RUNTIME
                    && candidate.candidate.model
                        == crate::optimizer::objective::SEED_PRIOR_TERMINAL_MODEL
                    && candidate.eligible
            }),
        "tight parent's shared-worker must keep cheap-lane eligibility"
    );
    assert!(
        raised_retry[0]
            .provenance
            .candidate_set
            .iter()
            .filter(|candidate| {
                candidate.candidate.runtime == crate::optimizer::objective::SEED_PRIOR_TERMINAL_RUNTIME
                    && candidate.candidate.model
                        == crate::optimizer::objective::SEED_PRIOR_TERMINAL_MODEL
            })
            .all(|candidate| !candidate.eligible),
        "raised parent's shared-worker must forbid cheap-lane eligibility"
    );

    let mut tight_batch = tight_policy.selector_decisions.clone();
    tight_batch.extend(tight_retry.clone());
    let mut raised_batch = raised_policy.selector_decisions.clone();
    raised_batch.extend(raised_retry);

    let mut manager = initial.clone();
    manager.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some("parent-tight"),
        None,
        &tight_batch,
    )?;
    manager.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some("parent-raised"),
        None,
        &raised_batch,
    )?;

    // Swapping tight's shared-worker retry into raised's batch must fail validation.
    let mut crossed_batch = raised_policy.selector_decisions.clone();
    crossed_batch.extend(tight_retry);
    let mut manager_crossed = initial;
    assert!(manager_crossed
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some("parent-raised"),
            None,
            &crossed_batch,
        )
        .is_err());
    Ok(())
}

#[test]
fn repeated_child_capacity_retries_across_enclosing_attempts_commit_and_reject_tampering(
) -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, shapes, _) = delegating_shape_fixture(false, true)?;
    let parent_id = plan.assignments[0].id.clone();
    let child_a = plan.assignments[0].worker_assignments[0].id.clone();
    let catalog = codex_catalog()?;
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    assert!(resolution.selection_preflight_failure.is_none());
    let initial = resolution.automatic_state.context("delegating state")?;
    let report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
    let parent_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            initial.clone(),
            &plan.assignments[0],
            &report,
            &plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;

    // Initial enclosing parent cycle (attempt 1) clones parent_policy and triggers capacity retry.
    let mut cycle1_child_policy = parent_policy.clone();
    let cycle1_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut cycle1_child_policy,
        &parent_id,
        &child_a,
        1,
    )?;
    // Corrective enclosing parent cycle (attempt 3) clones parent_policy fresh and triggers
    // another capacity retry for the same child worker.
    let mut cycle2_child_policy = parent_policy.clone();
    let cycle2_retry = super::super::vibe_worker::reselect_capacity_worker_with_policy(
        SupervisorRuntime::Codex,
        &catalog,
        &mut cycle2_child_policy,
        &parent_id,
        &child_a,
        3,
    )?;
    assert_eq!(
        cycle1_retry[0]
            .provenance
            .normalized_input
            .signals
            .previous_choice,
        cycle2_retry[0]
            .provenance
            .normalized_input
            .signals
            .previous_choice,
        "fresh enclosing attempts start from the same enclosing parent Worker choice"
    );

    let mut events = parent_policy.selector_decisions.clone();
    events.extend(cycle1_retry.clone());
    events.extend(cycle2_retry.clone());
    let mut manager_ok = initial.clone();
    manager_ok.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some(&parent_id),
        None,
        &events,
    )?;

    // Tampering the second retry's previous_choice to a candidate matching neither the
    // enclosing parent Worker nor the first child retry must fail closed.
    let mut tampered_retry = cycle2_retry[0].clone();
    tampered_retry
        .provenance
        .normalized_input
        .signals
        .previous_choice = Some(CandidateKey { account_id: None,
        runtime: "codex".to_string(),
        model: "tampered-child-previous".to_string(),
        effort: SelectorEffort::Low,
    });
    let mut tampered_events = parent_policy.selector_decisions.clone();
    tampered_events.extend(cycle1_retry);
    tampered_events.push(tampered_retry);
    let mut manager_tampered = initial;
    assert!(manager_tampered
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some(&parent_id),
            None,
            &tampered_events,
        )
        .is_err());
    Ok(())
}

#[test]
fn weekly_continuation_carries_selected_policy_into_subsequent_corrective_cycle() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (mut plan, shapes, _) = delegating_shape_fixture(false, true)?;
    let parent_id = plan.assignments[0].id.clone();
    let mut multi_effort_codex =
        CodexRuntimeModelCatalog::from_slugs(["gpt-6.3-astra", "gpt-6.2-sol", "gpt-5.6-sol"])?;
    multi_effort_codex.client_version = Some("0.179.0".to_string());
    let catalog = RuntimeModelCatalog::Codex(multi_effort_codex);
    let resolution = initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &catalog,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        None,
        &shapes,
    )?;
    assert!(resolution.selection_preflight_failure.is_none());
    let initial = resolution.automatic_state.context("delegating state")?;
    // Start the parent at Medium (after a Continue retry at attempt 1), then enter
    // budget degradation so weekly continuation (attempt 2) drops Medium -> Low (A -> B).
    let continue_report = RunBudgetLedger::new(RunBudgetLimits::default())?.report()?;
    let mut pre_continuation_policy =
        super::super::scheduler::assignment_policy_after_completed_settlement_for_test(
            initial.clone(),
            &plan.assignments[0],
            &continue_report,
            &plan,
            &catalog,
            SupervisorRuntime::Codex,
        )?;
    let escalated_events = pre_continuation_policy.reselect(
        SupervisorRuntime::Codex,
        &catalog,
        super::super::scheduler::SelectorReselectionRequest {
            roles: &[AgentRole::ChildOrchestrator],
            assignment_id: Some(&parent_id),
            attempt: 1,
            primary_cause: SupervisorSelectionEventCause::Retry,
            retry_count: 1,
            budget_signal: BudgetSignal::Continue,
            environment_rejections: &[],
        },
    )?;
    let initial_parent_choice = escalated_events[0]
        .provenance
        .choice
        .as_ref()
        .context("escalated parent choice A")?
        .candidate
        .clone();
    assert_eq!(initial_parent_choice.effort, SelectorEffort::Medium);
    pre_continuation_policy.active_budget_signal = BudgetSignal::Degrade;

    // Weekly continuation reselects on a cloned policy (attempt 2): A (Medium) -> B (Low).
    let mut continuation_policy = pre_continuation_policy.clone();
    let continuation_events = continuation_policy.reselect_with_weekly_source(
        SupervisorRuntime::Codex,
        &catalog,
        super::super::scheduler::SelectorReselectionRequest {
            roles: &[AgentRole::ChildOrchestrator],
            assignment_id: Some(&parent_id),
            attempt: 2,
            primary_cause: SupervisorSelectionEventCause::Retry,
            retry_count: 1,
            budget_signal: pre_continuation_policy.active_budget_signal,
            environment_rejections: &[],
        },
        Some(SupervisorRuntime::Codex),
    )?;
    let continuation_choice = continuation_events[0]
        .provenance
        .choice
        .as_ref()
        .context("continuation parent choice")?
        .candidate
        .clone();
    assert_eq!(
        continuation_events[0]
            .provenance
            .normalized_input
            .signals
            .previous_choice
            .as_ref(),
        Some(&initial_parent_choice)
    );
    assert!(
        continuation_choice.effort < initial_parent_choice.effort,
        "degraded weekly continuation must drop effort below A ({initial_parent_choice:?} -> {continuation_choice:?})"
    );
    assert_ne!(
        continuation_choice, initial_parent_choice,
        "weekly continuation must select a distinct candidate B from A to exercise chain continuity"
    );

    // Carrying continuation_policy into active_budget_policy ensures a subsequent
    // corrective parent cycle (attempt 3) chains from B (never stale A) and preserves
    // B's degraded effort cap without restoring A's higher Medium cap.
    let mut carried_policy = continuation_policy;
    let corrective_events = carried_policy.reselect(
        SupervisorRuntime::Codex,
        &catalog,
        super::super::scheduler::SelectorReselectionRequest {
            roles: &[AgentRole::ChildOrchestrator],
            assignment_id: Some(&parent_id),
            attempt: 3,
            primary_cause: SupervisorSelectionEventCause::Retry,
            retry_count: 1,
            budget_signal: carried_policy.active_budget_signal,
            environment_rejections: &[],
        },
    )?;
    let corrective_choice = corrective_events[0]
        .provenance
        .choice
        .as_ref()
        .context("corrective parent choice")?
        .candidate
        .clone();
    assert_eq!(
        corrective_events[0]
            .provenance
            .normalized_input
            .signals
            .previous_choice
            .as_ref(),
        Some(&continuation_choice)
    );
    assert!(
        corrective_choice.effort <= continuation_choice.effort,
        "degraded corrective retry after weekly continuation must not exceed continuation effort"
    );

    let mut carried_batch = pre_continuation_policy.selector_decisions.clone();
    carried_batch.extend(escalated_events.clone());
    carried_batch.extend(continuation_events.clone());
    carried_batch.extend(corrective_events);
    let mut manager_carried = initial.clone();
    manager_carried.commit_completed_selection_events_for_assignment(
        SupervisorRuntime::Codex,
        Some(&parent_id),
        None,
        &carried_batch,
    )?;

    // Contrast: dropping continuation_policy so corrective attempt 3 starts from stale A
    // fails completion because completion expects previous_choice == B.
    let mut stale_policy = pre_continuation_policy.clone();
    let stale_corrective = stale_policy.reselect(
        SupervisorRuntime::Codex,
        &catalog,
        super::super::scheduler::SelectorReselectionRequest {
            roles: &[AgentRole::ChildOrchestrator],
            assignment_id: Some(&parent_id),
            attempt: 3,
            primary_cause: SupervisorSelectionEventCause::Retry,
            retry_count: 1,
            budget_signal: stale_policy.active_budget_signal,
            environment_rejections: &[],
        },
    )?;
    let mut stale_batch = pre_continuation_policy.selector_decisions.clone();
    stale_batch.extend(escalated_events);
    stale_batch.extend(continuation_events);
    stale_batch.extend(stale_corrective);
    let mut manager_stale = initial;
    assert!(manager_stale
        .commit_completed_selection_events_for_assignment(
            SupervisorRuntime::Codex,
            Some(&parent_id),
            None,
            &stale_batch,
        )
        .is_err());
    Ok(())
}
