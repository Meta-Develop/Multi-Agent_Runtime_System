use std::collections::BTreeSet;

use super::*;
use crate::optimizer::ids::RuntimeSlug;
use crate::optimizer::quota_pools::{
    AccountId, ConsumptionSource, ExhaustionBehavior, PoolKind, PoolReference, ResetWindow,
};

fn leaf_task() -> TaskProfile {
    TaskProfile {
        task_class: "localized_code_change".to_string(),
        risk: RiskLevel::Medium,
        boundedness: Boundedness::Bounded,
        context: ContextSize::Medium,
        horizon: TaskHorizon::Medium,
        authority_role: AuthorityRole::TerminalLeaf,
    }
}

fn capabilities(
    task_class: &str,
    authority: AuthorityRole,
    long_context: bool,
) -> CandidateCapabilities {
    CandidateCapabilities {
        task_classes: [task_class.to_string()].into_iter().collect(),
        authority_roles: [authority].into_iter().collect(),
        boundedness: [
            Boundedness::TightlyBounded,
            Boundedness::Bounded,
            Boundedness::CrossCutting,
        ]
        .into_iter()
        .collect(),
        maximum_risk: RiskLevel::Critical,
        maximum_context: ContextSize::Long,
        maximum_horizon: TaskHorizon::Long,
        long_context,
    }
}

fn catalog(
    runtime: &str,
    revision: &str,
    task_class: &str,
    authority: AuthorityRole,
    models: &[(&str, &[ReasoningEffort], bool)],
) -> RuntimeCatalog {
    RuntimeCatalog {
        runtime: runtime.to_string(),
        revision: revision.to_string(),
        advertised_at: "2026-08-21".to_string(),
        models: models
            .iter()
            .map(|(model, efforts, long_context)| CatalogModel {
                model: (*model).to_string(),
                available: true,
                access: None,
                supported_efforts: efforts.to_vec(),
                capabilities: capabilities(task_class, authority, *long_context),
            })
            .collect(),
    }
}

fn pool(runtime: &str, pressure: u16) -> RuntimePoolState {
    RuntimePoolState {
        account_id: None,
        quota_group: None,
        runtime: runtime.to_string(),
        admission_open: true,
        pool_reference: None,
        pool_kind: None,
        entitlement_bounded: true,
        entitlement_capacity_units: 100,
        entitlement_remaining_units: 100,
        pool_pressure_basis_points: pressure,
        reset_remaining_basis_points: None,
        expected_burn_before_reset_basis_points: None,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: false,
        exhaustion_behavior: None,
        authorized_alternatives: Vec::new(),
        observation_revision: format!("{runtime}-pool-r1"),
        observation_source: None,
        admission_provenance: "deterministic fixture".to_string(),
        limit_closed: false,
        soft_reached: false,
        failover_provenance: None,
    }
}

fn pool_reference(runtime: &str) -> PoolReference {
    PoolReference {
        runtime: RuntimeSlug::new(runtime).expect("runtime"),
        account: AccountId::new("operator").expect("account"),
        window: ResetWindow::CalendarMonth,
    }
}

fn configure_exhausted_quota(
    input: &mut SelectionInput,
    behavior: ExhaustionBehavior,
    authorized_runtimes: &[&str],
) {
    let source = pool_reference("codex");
    let authorized_alternatives = authorized_runtimes
        .iter()
        .map(|runtime| pool_reference(runtime))
        .collect::<Vec<_>>();
    for pool in &mut input.pools {
        let reference = pool_reference(&pool.runtime);
        let is_source = reference == source;
        pool.pool_reference = Some(reference);
        pool.pool_kind = Some(PoolKind::SubscriptionIncluded);
        pool.entitlement_bounded = true;
        pool.entitlement_capacity_units = 100;
        pool.entitlement_remaining_units = if is_source { 0 } else { 100 };
        pool.exhausted = is_source;
        pool.admission_open = !is_source || behavior == ExhaustionBehavior::Degrade;
        pool.exhaustion_behavior = Some(if is_source {
            behavior
        } else {
            ExhaustionBehavior::FailClosed
        });
        pool.authorized_alternatives = if is_source {
            authorized_alternatives.clone()
        } else {
            Vec::new()
        };
        pool.observation_revision = format!("{}-workspace-ledger-r7", pool.runtime);
        pool.observation_source = Some(ConsumptionSource::LocalObserved);
    }
    input.quota_source = Some(source);
}

pub(crate) fn base_input() -> SelectionInput {
    SelectionInput {
        task: leaf_task(),
        assignment_shape_identity: None,
        catalogs: vec![
            catalog(
                "codex",
                "codex-r1",
                "localized_code_change",
                AuthorityRole::TerminalLeaf,
                &[
                    (
                        "gpt-5.6-sol",
                        &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                        true,
                    ),
                    ("gpt-5.6-luna", &[ReasoningEffort::High], false),
                ],
            ),
            catalog(
                "grok",
                "grok-r1",
                "localized_code_change",
                AuthorityRole::TerminalLeaf,
                &[("grok-code-fast-1", &[ReasoningEffort::High], false)],
            ),
            catalog(
                "cursor",
                "cursor-r1",
                "localized_code_change",
                AuthorityRole::TerminalLeaf,
                &[("cursor-composer-1", &[ReasoningEffort::High], false)],
            ),
        ],
        pools: vec![pool("codex", 0), pool("grok", 0), pool("cursor", 0)],
        quota_source: None,
        constraints: OperatorConstraints {
            allowed_runtimes: BTreeSet::new(),
            allowed_models: BTreeSet::new(),
            forbidden_runtimes: BTreeSet::new(),
            forbidden_models: BTreeSet::new(),
            forbidden_candidates: BTreeSet::new(),
            allow_debug_override: false,
        },
        priors: built_in_prior_dataset().expect("built-in priors"),
        objective_profile: SelectorCalibrationRef {
            name: "accepted-task-total-cost".to_string(),
            version: 3,
            expected_digest: None,
        },
        resolved_objective_profile: crate::objective_profile::ResolvedObjectiveProfile {
            profile: crate::objective_profile::default_objective_profile()
                .binding()
                .expect("default objective profile binding"),
            source: crate::objective_profile::ObjectiveProfileSource::BuiltIn,
        },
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
    }
}

pub(crate) fn loaded_policy_test_receipt() -> anyhow::Result<routing_policy::RoutingPolicyReceipt> {
    use super::routing_policy::*;
    let temp = tempfile::tempdir()?;
    Ok(RoutingPolicyReceipt {
        frozen: load_routing_policy(temp.path())?,
        role: "worker".into(),
        features: TaskRoutingFeatures {
            scope_paths: 1,
            scope_modules: 0,
            complexity: 0,
            risk: 0,
            horizon: 0,
            context_tokens: 0,
            dependency_edges: 0,
            independent_groups: 1,
            evidence: vec!["test scope".into()],
        },
    })
}

#[test]
fn outcome_history_and_replay_bind_exact_assignment_shape() -> anyhow::Result<()> {
    let mut input = base_input();
    let identity = AssignmentShapeIdentity::v1("a".repeat(64)).map_err(anyhow::Error::msg)?;
    input.assignment_shape_identity = Some(identity.clone());
    let candidate = select(&input)?.choice.expect("candidate").candidate;
    let row = OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "shape-outcome".into(),
        task: input.task.clone(),
        assignment_shape_identity: Some(identity),
        candidate: candidate.clone(),
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 10,
        review_cost_microunits: 0,
        rework_cost_microunits: 0,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    };
    for (shape, expected) in [
        (None, 0),
        (
            Some(AssignmentShapeIdentity::v1("b".repeat(64)).unwrap()),
            0,
        ),
        (input.assignment_shape_identity.clone(), 1),
    ] {
        let mut row = row.clone();
        row.assignment_shape_identity = shape;
        input.outcomes = vec![row];
        let result = select(&input)?;
        assert_eq!(
            result
                .candidate_set
                .iter()
                .find(|entry| entry.candidate == candidate)
                .unwrap()
                .ledger
                .matching_attempts,
            expected
        );
        let decoded: SelectionInput =
            serde_json::from_slice(&serde_json::to_vec(&result.normalized_input)?)?;
        assert_eq!(select(&decoded)?, result);
    }
    let original = select(&input)?;
    input.assignment_shape_identity = Some(AssignmentShapeIdentity::v1("b".repeat(64)).unwrap());
    let changed = select(&input)?;
    assert_ne!(original.input_digests.task, changed.input_digests.task);
    assert_ne!(
        original.input_digests.normalized_input,
        changed.input_digests.normalized_input
    );
    input.assignment_shape_identity = None;
    let wire = serde_json::to_value(&input)?;
    assert!(wire.get("assignment_shape_identity").is_none());
    assert!(serde_json::from_value::<SelectionInput>(wire).is_ok());
    Ok(())
}

fn single_current_prior_input() -> SelectionInput {
    let mut input = base_input();
    input.catalogs.truncate(1);
    input.catalogs[0].models.truncate(1);
    input.catalogs[0].models[0].supported_efforts = [ReasoningEffort::High].into_iter().collect();
    let prior = input
        .priors
        .models
        .iter_mut()
        .find(|prior| {
            prior.runtime == input.catalogs[0].runtime
                && prior.model == input.catalogs[0].models[0].model
        })
        .expect("current fixture prior");
    prior.prohibited = false;
    prior.prohibited_authority_roles.clear();
    prior.prohibition_reason = Some("current operator evaluation prohibition".into());
    input
}

#[test]
fn refreshed_catalog_cannot_revive_shipped_ineligible_models_or_debug_override(
) -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    let policy = crate::supervise::default_model_capability_policy();
    for forbidden in policy.models.iter().filter(|entry| !entry.eligible) {
        for routing in [None, Some(&receipt)] {
            let mut input = single_current_prior_input();
            let original_model = input.catalogs[0].models[0].model.clone();
            let prior = input
                .priors
                .models
                .iter()
                .find(|prior| prior.runtime == "codex" && prior.model == original_model)
                .unwrap()
                .clone();
            let mut permitted = input.catalogs[0].models[0].clone();
            permitted.model = "gpt-6.2-sol".into();
            let mut banned = permitted.clone();
            banned.model.clone_from(&forbidden.model);
            input.catalogs[0].models = vec![permitted, banned];
            input.priors.models.retain(|prior| {
                prior.runtime != "codex"
                    || (prior.model != "gpt-6.2-sol" && prior.model != forbidden.model)
            });
            for model in ["gpt-6.2-sol", forbidden.model.as_str()] {
                let mut supplied = prior.clone();
                supplied.model = model.into();
                supplied.prohibited = false;
                supplied.prohibited_authority_roles.clear();
                input.priors.models.push(supplied);
            }
            let decision = select_with_loaded_routing_policy(&input, &[], routing)?;
            assert_eq!(
                decision.choice.as_ref().unwrap().candidate.model,
                "gpt-6.2-sol"
            );
            let rejected = decision
                .candidate_set
                .iter()
                .find(|candidate| candidate.candidate.model == forbidden.model)
                .unwrap();
            assert!(!rejected.eligible);
            assert!(rejected.score.is_none());
            assert!(rejected
                .ineligibility_reasons
                .iter()
                .any(|reason| reason.code == IneligibilityCode::PolicyProhibited));
            input.constraints.allow_debug_override = true;
            input.debug_override = Some(DebugOverride {
                candidate: rejected.candidate.clone(),
                requested_by: "regression-test".into(),
                reason: "regression attempt to override a shipped prohibition".into(),
            });
            let attempted = select_with_loaded_routing_policy(&input, &[], routing)?;
            assert!(attempted.choice.is_none());
            assert_eq!(
                attempted.debug_override.unwrap().disposition,
                DebugOverrideDisposition::Rejected
            );
        }
    }
    Ok(())
}

#[test]
fn loaded_policy_preserves_current_model_wide_prohibition() -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    for routing in [None, Some(&receipt)] {
        let mut input = single_current_prior_input();
        let permitted = select_with_loaded_routing_policy(&input, &[], routing)?;
        assert!(
            permitted.choice.is_some(),
            "permitted control must remain selectable"
        );
        let candidate = permitted.choice.as_ref().unwrap().candidate.clone();
        let prior = input
            .priors
            .models
            .iter_mut()
            .find(|prior| prior.runtime == candidate.runtime && prior.model == candidate.model)
            .unwrap();
        prior.prohibited = true;
        let prohibited = select_with_loaded_routing_policy(&input, &[], routing)?;
        assert!(prohibited.choice.is_none());
        assert!(!prohibited.candidate_set[0].eligible);
        assert!(prohibited.candidate_set[0].score.is_none());
        let reasons = &prohibited.candidate_set[0].ineligibility_reasons;
        assert_eq!(
            reasons
                .iter()
                .filter(|reason| reason.code == IneligibilityCode::PolicyProhibited)
                .count(),
            1
        );
        assert!(reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::PolicyProhibited
                && reason.detail == "current operator evaluation prohibition"));
    }
    Ok(())
}

#[test]
fn loaded_policy_preserves_current_role_prohibition_and_permitted_role() -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    let mut input = single_current_prior_input();
    input.catalogs[0].models[0]
        .capabilities
        .authority_roles
        .insert(AuthorityRole::ReviewAuditor);
    input
        .priors
        .models
        .iter_mut()
        .find(|prior| {
            prior.runtime == input.catalogs[0].runtime
                && prior.model == input.catalogs[0].models[0].model
        })
        .unwrap()
        .prohibited_authority_roles
        .insert(AuthorityRole::ReviewAuditor);
    let permitted = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    assert!(
        permitted.choice.is_some(),
        "role-specific prohibition must not exclude a permitted role"
    );
    assert!(!permitted.candidate_set[0]
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::PolicyProhibited));
    input.task.authority_role = AuthorityRole::ReviewAuditor;
    receipt.role = "auditor".into();
    let prohibited = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    assert!(prohibited.choice.is_none());
    assert!(!prohibited.candidate_set[0].eligible);
    assert!(prohibited.candidate_set[0].score.is_none());
    assert!(prohibited.candidate_set[0]
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::PolicyProhibited));
    Ok(())
}

#[test]
fn loaded_policy_unknown_models_fail_closed_for_judgment_roles() -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    for (role, authority) in [
        ("supervisor", AuthorityRole::AcceptanceGate),
        ("child_orchestrator", AuthorityRole::Delegating),
        ("auditor", AuthorityRole::ReviewAuditor),
        ("auditor", AuthorityRole::Audit),
        ("supervisor", AuthorityRole::ConflictResolution),
        ("gate_classifier", AuthorityRole::FailureClassification),
        ("supervisor", AuthorityRole::GitPublication),
        ("supervisor", AuthorityRole::UnknownJudgment),
    ] {
        receipt.role = role.into();
        let mut input = base_input();
        input.task.authority_role = authority;
        input.catalogs = vec![catalog(
            "grok",
            "observed-menu",
            &input.task.task_class,
            authority,
            &[("unknown-grok-model", &[ReasoningEffort::Xhigh], true)],
        )];
        input.pools = vec![pool("grok", 0)];
        let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        assert_eq!(decision.status, DecisionStatus::FailClosed, "{role}");
        assert!(decision.choice.is_none());
        assert_eq!(decision.candidate_set.len(), 1);
        let candidate = &decision.candidate_set[0];
        assert!(!candidate.eligible);
        assert!(candidate.score.is_none());
        assert!(candidate
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::MissingDatedPrior));
    }
    Ok(())
}

#[test]
fn loaded_policy_unknown_model_none_effort_is_honest_and_exactly_authorized() -> anyhow::Result<()>
{
    use super::routing_policy::*;
    let temp = tempfile::tempdir()?;
    let frozen = load_routing_policy(temp.path())?;
    let receipt = RoutingPolicyReceipt {
        frozen: frozen.clone(),
        role: "worker".into(),
        features: TaskRoutingFeatures {
            scope_paths: 1,
            scope_modules: 0,
            complexity: 0,
            risk: 0,
            horizon: 0,
            context_tokens: 0,
            dependency_edges: 0,
            independent_groups: 1,
            evidence: vec!["test scope".into()],
        },
    };
    let mut input = base_input();
    input.catalogs = vec![catalog(
        "codex",
        "observed-menu",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[(
            "account-advertised-unmeasured-model",
            &[ReasoningEffort::None],
            true,
        )],
    )];
    input.pools = vec![pool("codex", 0)];
    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    assert!(decision.candidate_set.iter().all(|entry| !entry
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::PolicyProhibited)));
    let chosen = decision
        .choice
        .as_ref()
        .expect("unknown model policy choice");
    assert_eq!(chosen.candidate.effort, ReasoningEffort::None);
    let evidence = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == chosen.candidate)
        .and_then(|entry| entry.loaded_policy_evidence.as_ref())
        .expect("explicit unknown evidence");
    assert_eq!(evidence.quality_basis_points, None);
    assert_eq!(evidence.expected_accepted_cycle_cost_microunits, None);
    assert_eq!(evidence.samples, 0);
    assert!(evidence.uncertainty_penalty > 0);
    let _binding = bind_routing_policy(Some(frozen))?;
    assert!(validate_selected_launch("worker", "codex", &chosen.candidate.model, "none").is_err());
    seal_selected_candidate("worker", &decision)?;
    validate_selected_launch("worker", "codex", &chosen.candidate.model, "none")?;
    for (role, runtime, model, effort) in [
        ("auditor", "codex", chosen.candidate.model.as_str(), "none"),
        ("worker", "grok", chosen.candidate.model.as_str(), "none"),
        ("worker", "codex", "unselected-model", "none"),
        ("worker", "codex", chosen.candidate.model.as_str(), "high"),
    ] {
        assert!(validate_selected_launch(role, runtime, model, effort).is_err());
    }
    input.catalogs[0].models[0].available = false;
    assert!(
        select_with_loaded_routing_policy(&input, &[], Some(&receipt))?
            .choice
            .is_none()
    );
    input.catalogs[0].models[0].available = true;
    input.pools[0].admission_open = false;
    assert!(
        select_with_loaded_routing_policy(&input, &[], Some(&receipt))?
            .choice
            .is_none()
    );
    Ok(())
}

#[test]
fn loaded_policy_score_semantics_v1_remains_deserializable() {
    let v1 = serde_json::from_value::<RoutingScoreSemantics>(serde_json::json!(
        "loaded_policy_evidence_penalty_v1"
    ))
    .expect("historical loaded-policy v1 token");
    assert_eq!(v1, RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV1);
    let v2 = serde_json::from_value::<RoutingScoreSemantics>(serde_json::json!(
        "loaded_policy_evidence_penalty_v2"
    ))
    .expect("loaded-policy v2 token");
    assert_eq!(v2, RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2);

    let schema = schema::selection_event_schema_value();
    let score = &schema["properties"]["provenance"]["properties"]["candidate_set"]["items"]
        ["properties"]["score"];
    let score_object = score["oneOf"]
        .as_array()
        .expect("nullable score schema")
        .iter()
        .find(|alt| alt.get("properties").is_some())
        .expect("candidate_set item score object schema");
    let tokens = score_object["properties"]["routing_score_semantics"]["enum"]
        .as_array()
        .expect("routing_score_semantics enum");
    let tokens = tokens
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert!(tokens.contains(&"legacy_baseline_plus_cost_proxy_adjustments_v1"));
    assert!(tokens.contains(&"loaded_policy_evidence_penalty_v1"));
    assert!(tokens.contains(&"loaded_policy_evidence_penalty_v2"));
}

#[test]
fn loaded_policy_unknown_evidence_skips_quality_normalization() -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    let mut input = base_input();
    input.catalogs = vec![catalog(
        "codex",
        "observed-menu",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[(
            "account-advertised-unmeasured-model",
            &[ReasoningEffort::None],
            true,
        )],
    )];
    input.pools = vec![pool("codex", 0)];
    let candidate = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "account-advertised-unmeasured-model".to_string(),
        effort: ReasoningEffort::None,
    };
    input.signals.previous_choice = Some(candidate.clone());
    input.signals.retry_count = 3;
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.id = "review-sensitive-unknown-loaded-v1".to_string();
    profile.tradeoffs.monetary_cost_percent = 25;
    profile.tradeoffs.human_review_percent = 75;
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let evaluation = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == candidate)
        .expect("unknown loaded-policy evaluation");
    let evidence = evaluation
        .loaded_policy_evidence
        .as_ref()
        .expect("unknown loaded-policy evidence");
    assert_eq!(evidence.quality_basis_points, None);
    assert_eq!(evidence.expected_accepted_cycle_cost_microunits, None);
    assert!(evidence.uncertainty_penalty > 0);
    let score = evaluation
        .score
        .as_ref()
        .expect("unknown loaded-policy score");
    assert_eq!(
        score.routing_score_semantics,
        RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2
    );
    assert_eq!(score.posterior_quality_basis_points, 0);
    assert_eq!(score.retry_cost_microunits, 0);
    assert_eq!(score.human_review_cost_proxy_microunits, 0);
    assert_eq!(score.human_review_adjustment_microunits, 0);
    Ok(())
}

#[test]
fn loaded_policy_observed_ledger_without_class_fit_applies_review_tradeoffs() -> anyhow::Result<()>
{
    let receipt = loaded_policy_test_receipt()?;
    let mut input = base_input();
    input.catalogs = vec![catalog(
        "codex",
        "observed-menu",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[(
            "account-advertised-unmeasured-model",
            &[ReasoningEffort::None],
            true,
        )],
    )];
    input.pools = vec![pool("codex", 0)];
    let candidate = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "account-advertised-unmeasured-model".to_string(),
        effort: ReasoningEffort::None,
    };
    input.outcomes.push(OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "attempt-1".to_string(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate: candidate.clone(),
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 10,
        review_cost_microunits: 25,
        rework_cost_microunits: 8,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    });
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.id = "review-sensitive-observed-ledger-loaded-v1".to_string();
    profile.tradeoffs.monetary_cost_percent = 25;
    profile.tradeoffs.human_review_percent = 75;
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let evaluation = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == candidate)
        .expect("observed-ledger loaded-policy evaluation");
    assert!(evaluation.prior_source_id.is_none());
    assert!(evaluation.eligible);
    let evidence = evaluation
        .loaded_policy_evidence
        .as_ref()
        .expect("observed-ledger loaded-policy evidence");
    assert!(evidence.quality_basis_points.is_some());
    assert!(evidence.expected_accepted_cycle_cost_microunits.is_some());
    assert_eq!(evidence.uncertainty_penalty, 0);
    let score = evaluation
        .score
        .as_ref()
        .expect("observed-ledger loaded-policy score");
    assert_eq!(
        score.routing_score_semantics,
        RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2
    );
    assert_eq!(score.human_review_cost_proxy_microunits, 25);
    assert_eq!(score.retry_rework_cost_proxy_microunits, 8);
    assert_eq!(
        score.human_review_adjustment_microunits,
        score.human_review_cost_proxy_microunits * 75 / 25
    );
    assert_eq!(
        score.total_score_microunits,
        score.legacy_baseline_score_microunits + score.total_adjustment_microunits
    );
    Ok(())
}

#[test]
fn loaded_policy_known_fit_uses_prior_review_and_previous_choice_retry() -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.id = "review-sensitive-known-loaded-v1".to_string();
    profile.tradeoffs.monetary_cost_percent = 25;
    profile.tradeoffs.human_review_percent = 75;
    let mut input = base_input();
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    let initial = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    for evaluation in initial.candidate_set.iter().filter(|entry| entry.eligible) {
        let score = evaluation.score.as_ref().expect("known-fit loaded score");
        assert_eq!(
            score.routing_score_semantics,
            RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2
        );
        assert_eq!(score.retry_cost_microunits, 0);
        assert_eq!(
            score.human_review_adjustment_microunits,
            score.human_review_cost_proxy_microunits * 75 / 25
        );
        assert_eq!(
            score.total_score_microunits,
            score.legacy_baseline_score_microunits + score.total_adjustment_microunits
        );
        assert!(score.human_review_cost_proxy_microunits > 0);
    }
    let previous = initial
        .choice
        .as_ref()
        .expect("known-fit loaded choice")
        .candidate
        .clone();
    input.signals.previous_choice = Some(previous.clone());
    input.signals.retry_count = 3;
    let retried = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let previous_score = retried
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == previous)
        .and_then(|entry| entry.score.as_ref())
        .expect("previous loaded-policy retry score");
    assert!(previous_score.retry_cost_microunits > 0);
    assert!(retried.candidate_set.iter().all(|entry| {
        entry.candidate == previous
            || entry
                .score
                .as_ref()
                .is_none_or(|score| score.retry_cost_microunits == 0)
    }));
    Ok(())
}

#[test]
fn loaded_policy_nonzero_retry_rework_weight_adds_utility_preference_not_a_second_bill(
) -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.id = "retry-rework-utility-loaded-v1".to_string();
    profile.tradeoffs.monetary_cost_percent = 75;
    profile.tradeoffs.quota_consumption_percent = 0;
    profile.tradeoffs.latency_percent = 0;
    profile.tradeoffs.retry_rework_percent = 25;
    profile.tradeoffs.human_review_percent = 0;
    let mut input = base_input();
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    let initial = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let previous = initial
        .choice
        .as_ref()
        .expect("initial loaded-policy choice")
        .candidate
        .clone();
    let before = initial
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == previous)
        .and_then(|entry| entry.score.as_ref())
        .expect("initial previous-candidate score");
    assert_eq!(before.retry_cost_microunits, 0);
    assert_eq!(before.switch_cost_microunits, 0);
    assert_eq!(before.switch_transition, ContextSwitchTransition::Continue);
    let r = before.retry_rework_cost_proxy_microunits;
    let before_cycle = before.expected_total_cost_per_accepted_task_microunits;
    let before_baseline = before.legacy_baseline_score_microunits;
    let before_total = before.total_score_microunits;
    input.signals.previous_choice = Some(previous.clone());
    input.signals.retry_count = 3;
    let retried = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let after_eval = retried
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == previous)
        .expect("retried previous-candidate evaluation");
    let after = after_eval
        .score
        .as_ref()
        .expect("retried previous-candidate score");
    let p = after.retry_cost_microunits;
    assert!(p > 0);
    assert!(retried.candidate_set.iter().all(|entry| {
        entry.candidate == previous
            || entry
                .score
                .as_ref()
                .is_none_or(|score| score.retry_cost_microunits == 0)
    }));
    assert_eq!(
        after.expected_total_cost_per_accepted_task_microunits,
        before_cycle
    );
    assert_eq!(
        after_eval
            .loaded_policy_evidence
            .as_ref()
            .and_then(|evidence| evidence.expected_accepted_cycle_cost_microunits),
        Some(before_cycle)
    );
    assert_eq!(after.switch_cost_microunits, 0);
    assert_eq!(after.switch_transition, ContextSwitchTransition::Continue);
    assert_eq!(after.legacy_baseline_score_microunits, before_baseline + p);
    assert_eq!(after.retry_rework_cost_proxy_microunits, r + p);
    assert_eq!(after.human_review_adjustment_microunits, 0);
    let expected_total_increment = p + ((r + p) * 25 / 75) - (r * 25 / 75);
    assert_eq!(
        after.total_score_microunits,
        before_total + expected_total_increment
    );
    Ok(())
}

#[test]
fn legacy_catalog_access_absence_preserves_wire_digest_and_replay() {
    let input = base_input();
    let legacy_bytes = serde_json::to_vec(&input).unwrap();
    let legacy: serde_json::Value = serde_json::from_slice(&legacy_bytes).unwrap();
    for catalog in legacy["catalogs"].as_array().unwrap() {
        for model in catalog["models"].as_array().unwrap() {
            assert!(model.get("access").is_none());
            assert_eq!(model.as_object().unwrap().len(), 4);
        }
    }
    let restored: SelectionInput = serde_json::from_slice(&legacy_bytes).unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), legacy_bytes);
    assert!(restored
        .catalogs
        .iter()
        .all(|catalog| { catalog.models.iter().all(|model| model.access.is_none()) }));
    let decision = select(&input).unwrap();
    let replayed = select(&restored).unwrap();
    assert_eq!(decision, replayed);
    let catalog_bytes = serde_json::to_vec(&decision.normalized_input.catalogs).unwrap();
    assert_eq!(
        decision.input_digests.catalogs.value,
        crate::artifacts::state_auth::sha256_hex(&catalog_bytes)
    );
    assert_eq!(decision.schema_version, 4);
}

#[test]
fn typed_catalog_access_survives_normalization_and_changes_digests() {
    use crate::selection::ModelAccessOutcome;
    let mut input = base_input();
    let runtime = input.catalogs[0].runtime.clone();
    let model = input.catalogs[0].models[0].model.clone();
    input.catalogs[0].models[0].access = Some(ModelAccessOutcome::UnknownAccess);
    let unknown = select(&input).unwrap();
    input.catalogs[0].models[0].access = Some(ModelAccessOutcome::Available);
    let available = select(&input).unwrap();
    for (decision, access) in [
        (&unknown, ModelAccessOutcome::UnknownAccess),
        (&available, ModelAccessOutcome::Available),
    ] {
        let retained = decision
            .normalized_input
            .catalogs
            .iter()
            .find(|catalog| catalog.runtime == runtime)
            .unwrap()
            .models
            .iter()
            .find(|entry| entry.model == model)
            .unwrap();
        assert_eq!(retained.access, Some(access));
        assert!(retained.available);
        let candidates: Vec<_> = decision
            .candidate_set
            .iter()
            .filter(|entry| entry.candidate.runtime == runtime && entry.candidate.model == model)
            .collect();
        assert!(!candidates.is_empty());
        assert!(candidates.iter().all(|entry| !entry
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::CatalogUnavailable)));
    }
    assert_ne!(
        unknown.input_digests.catalogs,
        available.input_digests.catalogs
    );
    assert_ne!(
        unknown.input_digests.normalized_input,
        available.input_digests.normalized_input
    );
}

#[test]
fn explicit_catalog_access_never_overrides_eligibility_refusal() {
    use crate::selection::ModelAccessOutcome;
    for (eligible, access) in [
        (true, ModelAccessOutcome::Unavailable),
        (false, ModelAccessOutcome::Available),
    ] {
        let mut input = base_input();
        let runtime = input.catalogs[0].runtime.clone();
        let model = input.catalogs[0].models[0].model.clone();
        input.catalogs[0].models[0].available = eligible;
        input.catalogs[0].models[0].access = Some(access);
        let decision = select(&input).unwrap();
        let candidates: Vec<_> = decision
            .candidate_set
            .iter()
            .filter(|entry| entry.candidate.runtime == runtime && entry.candidate.model == model)
            .collect();
        assert!(!candidates.is_empty());
        assert!(candidates.iter().all(|entry| !entry.eligible
            && entry
                .ineligibility_reasons
                .iter()
                .any(|reason| reason.code == IneligibilityCode::CatalogUnavailable)));
        assert!(decision.choice.as_ref().is_none_or(|choice| {
            choice.candidate.runtime != runtime || choice.candidate.model != model
        }));
    }
}

fn codex_model_switch_input(model_switch_cost_microunits: u64) -> SelectionInput {
    let mut input = base_input();
    input.catalogs.retain(|catalog| catalog.runtime == "codex");
    input.catalogs[0]
        .models
        .retain(|model| matches!(model.model.as_str(), "gpt-5.6-sol" | "gpt-5.6-luna"));
    for model in &mut input.catalogs[0].models {
        model
            .supported_efforts
            .retain(|effort| *effort == ReasoningEffort::High);
    }
    input.pools.retain(|pool| pool.runtime == "codex");
    input.signals.previous_choice = Some(CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-sol".to_string(),
        effort: ReasoningEffort::High,
    });
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.switch_costs.model_change_same_runtime_microunits = model_switch_cost_microunits;
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::BuiltIn,
    );
    input
}

fn resolved_routing_profile(
    profile: crate::objective_profile::ObjectiveProfile,
    source: crate::objective_profile::ObjectiveProfileSource,
) -> crate::objective_profile::ResolvedObjectiveProfile {
    crate::objective_profile::ResolvedObjectiveProfile {
        profile: profile.binding().expect("routing objective binding"),
        source,
    }
}

#[test]
fn built_in_routing_objective_preserves_legacy_scores_choice_and_runner_order() {
    let decision = select(&base_input()).expect("default objective selection");
    assert_eq!(decision.schema_version, 4);
    let mut legacy_ranked = decision
        .candidate_set
        .iter()
        .filter(|candidate| candidate.eligible)
        .map(|candidate| {
            let score = candidate.score.as_ref().expect("eligible candidate score");
            assert_eq!(
                score.total_score_microunits,
                score.legacy_baseline_score_microunits
            );
            assert_eq!(score.total_adjustment_microunits, 0);
            assert_eq!(
                score.routing_score_semantics,
                RoutingScoreSemantics::LegacyBaselinePlusCostProxyAdjustmentsV1
            );
            assert_eq!(score.routing_tradeoff_weights.monetary_cost_percent, 100);
            assert_eq!(score.routing_tradeoff_weights.quota_consumption_percent, 0);
            (
                candidate.candidate.clone(),
                score.legacy_baseline_score_microunits,
            )
        })
        .collect::<Vec<_>>();
    legacy_ranked.sort_by(|left, right| left.1.cmp(&right.1).then_with(|| left.0.cmp(&right.0)));
    let choice = decision.choice.as_ref().expect("default choice");
    assert_eq!(
        choice.reason,
        ChoiceReason::LowestExpectedTotalCostPerAcceptedTask
    );
    assert_eq!(
        Some(&choice.candidate),
        legacy_ranked.first().map(|(candidate, _)| candidate)
    );
    assert_eq!(
        decision
            .runner_up_scores
            .iter()
            .map(|ranked| (&ranked.candidate, ranked.total_score_microunits))
            .collect::<Vec<_>>(),
        legacy_ranked
            .iter()
            .skip(1)
            .map(|(candidate, score)| (candidate, *score))
            .collect::<Vec<_>>()
    );
}

#[test]
fn unsupported_quota_and_latency_weights_fail_closed_without_numeric_zero_evidence() {
    let mut input = base_input();
    let mut quota_profile = crate::objective_profile::default_objective_profile();
    quota_profile.id = "quota-first-routing-v1".to_string();
    quota_profile.tradeoffs.monetary_cost_percent = 75;
    quota_profile.tradeoffs.quota_consumption_percent = 25;
    input.resolved_objective_profile = resolved_routing_profile(
        quota_profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message == "resolved objective profile requests quota_consumption_percent=25 but typed contract-backed per-runtime quota evidence is unavailable"
    ));

    let mut latency_profile = crate::objective_profile::default_objective_profile();
    latency_profile.id = "latency-first-routing-v1".to_string();
    latency_profile.tradeoffs.monetary_cost_percent = 75;
    latency_profile.tradeoffs.latency_percent = 25;
    input.resolved_objective_profile = resolved_routing_profile(
        latency_profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message == "resolved objective profile requests latency_percent=25 but typed per-candidate observed or predicted latency evidence is unavailable"
    ));
}

#[test]
fn typed_quota_and_latency_observations_admit_nonzero_profile_weights() {
    let mut input = base_input();
    let mut quota_profile = crate::objective_profile::default_objective_profile();
    quota_profile.id = "quota-first-routing-v1".to_string();
    quota_profile.tradeoffs.monetary_cost_percent = 75;
    quota_profile.tradeoffs.quota_consumption_percent = 25;
    input.resolved_objective_profile = resolved_routing_profile(
        quota_profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    input.operational_observations = Some(LiveOperationalObservations {
        quota: Some(TypedAxisObservation {
            kind: TypedObservationKind::Measured,
            unit: "entitlement_consumed_fraction_bp".to_string(),
            value_basis_points: 2_500,
        }),
        latency: Some(TypedAxisObservation {
            kind: TypedObservationKind::Measured,
            unit: "wall_time_ms".to_string(),
            value_basis_points: 1_000,
        }),
        retry_rate: None,
        review_load: None,
    });
    select(&input).expect("typed quota observation licenses the quota weight");

    let mut latency_profile = crate::objective_profile::default_objective_profile();
    latency_profile.id = "latency-first-routing-v1".to_string();
    latency_profile.tradeoffs.monetary_cost_percent = 75;
    latency_profile.tradeoffs.latency_percent = 25;
    input.resolved_objective_profile = resolved_routing_profile(
        latency_profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    select(&input).expect("typed latency observation licenses the latency weight");
}

#[test]
fn supported_cost_proxy_adjustments_use_exact_arithmetic_and_can_change_ranking() {
    let input = base_input();
    let default = select(&input).expect("default objective selection");
    let default_choice = default
        .choice
        .as_ref()
        .expect("default choice")
        .candidate
        .clone();

    let mut profile = crate::objective_profile::default_objective_profile();
    profile.id = "review-sensitive-routing-v1".to_string();
    profile.tradeoffs.monetary_cost_percent = 25;
    profile.tradeoffs.human_review_percent = 75;
    let mut adjusted_input = input;
    adjusted_input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    let adjusted = select(&adjusted_input).expect("supported adjusted selection");
    let adjusted_choice = adjusted.choice.as_ref().expect("adjusted choice");
    assert_eq!(
        adjusted_choice.reason,
        ChoiceReason::LowestLegacyBaselinePlusCostProxyAdjustments
    );
    assert_ne!(adjusted_choice.candidate, default_choice);

    for candidate in adjusted
        .candidate_set
        .iter()
        .filter(|candidate| candidate.eligible)
    {
        let score = candidate.score.as_ref().expect("eligible score");
        assert_eq!(
            score.routing_score_semantics,
            RoutingScoreSemantics::LegacyBaselinePlusCostProxyAdjustmentsV1
        );
        assert_eq!(score.routing_tradeoff_weights.monetary_cost_percent, 25);
        assert_eq!(score.routing_tradeoff_weights.human_review_percent, 75);
        assert_eq!(score.retry_rework_adjustment_microunits, 0);
        assert_eq!(
            score.human_review_adjustment_microunits,
            score.human_review_cost_proxy_microunits * 75 / 25
        );
        assert_eq!(
            score.total_adjustment_microunits,
            score.human_review_adjustment_microunits
        );
        assert_eq!(
            score.total_score_microunits,
            score.legacy_baseline_score_microunits + score.total_adjustment_microunits
        );
    }
}

#[test]
fn retry_and_review_cost_proxy_adjustments_are_proportional_to_the_monetary_baseline() {
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.id = "retry-and-review-sensitive-routing-v1".to_string();
    profile.tradeoffs.monetary_cost_percent = 50;
    profile.tradeoffs.retry_rework_percent = 25;
    profile.tradeoffs.human_review_percent = 25;
    let mut input = base_input();
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );

    let decision = select(&input).expect("supported retry/review adjusted selection");
    for candidate in decision
        .candidate_set
        .iter()
        .filter(|candidate| candidate.eligible)
    {
        let score = candidate.score.as_ref().expect("eligible score");
        assert_eq!(
            score.retry_rework_adjustment_microunits,
            score.retry_rework_cost_proxy_microunits * 25 / 50
        );
        assert_eq!(
            score.human_review_adjustment_microunits,
            score.human_review_cost_proxy_microunits * 25 / 50
        );
        assert_eq!(
            score.total_adjustment_microunits,
            score.retry_rework_adjustment_microunits + score.human_review_adjustment_microunits
        );
        assert_eq!(
            score.total_score_microunits,
            score.legacy_baseline_score_microunits + score.total_adjustment_microunits
        );
    }
}

#[test]
fn resolved_routing_objective_round_trips_and_invalid_binding_fails_closed() {
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.id = "review-aware-routing-v1".to_string();
    profile.tradeoffs.monetary_cost_percent = 50;
    profile.tradeoffs.human_review_percent = 50;
    let mut input = base_input();
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::RepositoryOverride,
    );
    let input_json = serde_json::to_value(&input).expect("serialize selection input");
    let input_round_trip: SelectionInput =
        serde_json::from_value(input_json.clone()).expect("deserialize selection input");
    assert_eq!(input_round_trip, input);
    let decision = select(&input_round_trip).expect("selection with resolved objective");
    assert_eq!(
        decision.resolved_objective_profile,
        input.resolved_objective_profile
    );
    let decision_round_trip: SelectionProvenance = serde_json::from_value(
        serde_json::to_value(&decision).expect("serialize selection provenance"),
    )
    .expect("deserialize selection provenance");
    assert_eq!(decision_round_trip, decision);

    let mut missing = input_json.clone();
    missing
        .as_object_mut()
        .expect("selection input object")
        .remove("resolved_objective_profile");
    assert!(serde_json::from_value::<SelectionInput>(missing).is_err());

    let mut invalid_source = input_json;
    invalid_source["resolved_objective_profile"]["source"] =
        serde_json::Value::String("unverified_external".to_string());
    assert!(serde_json::from_value::<SelectionInput>(invalid_source).is_err());

    let mut invalid = input;
    invalid.resolved_objective_profile.profile.content_hash = "0".repeat(64);
    assert!(matches!(
        select(&invalid),
        Err(SelectionError::InvalidInput(message)) if message.contains("content_hash")
    ));
}

#[test]
fn legacy_v2_selector_wire_is_explicitly_rejected_after_objective_split() {
    let mut legacy = base_input();
    legacy.priors.schema_version = 1;
    legacy.objective_profile.version = 2;
    legacy.priors.objective_profiles[0].version = 2;

    let error = select(&legacy).expect_err("legacy v2 selector semantics must fail closed");
    assert!(matches!(
        error,
        SelectionError::InvalidInput(message)
            if message.contains("legacy selector wire is incompatible")
                && message.contains("embedded switch-cost objective semantics")
    ));
}

#[test]
fn cheap_lane_shape_ceilings_survive_pressure_and_loaded_policy() -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    for widened in [false, true] {
        let mut input = base_input();
        input.task.risk = RiskLevel::Low;
        input.task.boundedness = Boundedness::TightlyBounded;
        input.task.context = ContextSize::Small;
        input.task.horizon = TaskHorizon::Short;
        configure_exhausted_quota(&mut input, ExhaustionBehavior::Degrade, &["grok", "cursor"]);
        input.signals.budget_signal = BudgetSignal::Degrade;
        for prior in &mut input.priors.models {
            if prior.model == "gpt-5.6-sol" {
                continue;
            }
            prior.long_context_eligible = true;
            prior.task_shape_ceiling = widened.then(|| TaskShapeCeiling {
                boundedness: [
                    Boundedness::TightlyBounded,
                    Boundedness::Bounded,
                    Boundedness::CrossCutting,
                ]
                .into_iter()
                .collect(),
                maximum_risk: RiskLevel::Critical,
                maximum_context: ContextSize::Long,
                maximum_horizon: TaskHorizon::Long,
            });
        }
        for loaded in [false, true] {
            let evaluate = |input: &SelectionInput| {
                select_with_loaded_routing_policy(input, &[], loaded.then_some(&receipt))
            };
            let tight = evaluate(&input)?;
            assert!(tight.choice.is_some(), "bounded task remains eligible");
            let mut unknown = input.clone();
            unknown.task.risk = RiskLevel::Unknown;
            assert!(evaluate(&unknown).is_err());
            for catalog in &tight.normalized_input.catalogs {
                for model in &catalog.models {
                    if model.model != "gpt-5.6-sol" {
                        assert_eq!(model.capabilities.maximum_risk, RiskLevel::Medium);
                        assert_eq!(model.capabilities.maximum_horizon, TaskHorizon::Medium);
                    }
                }
            }
            for dimension in ["risk", "boundedness", "context", "horizon"] {
                let mut broad = input.clone();
                match dimension {
                    "risk" => broad.task.risk = RiskLevel::High,
                    "boundedness" => broad.task.boundedness = Boundedness::CrossCutting,
                    "context" => broad.task.context = ContextSize::Large,
                    "horizon" => broad.task.horizon = TaskHorizon::Long,
                    _ => unreachable!(),
                }
                let decision = evaluate(&broad)?;
                assert!(decision.choice.is_none(), "{dimension}, loaded={loaded}");
                for candidate in decision
                    .candidate_set
                    .iter()
                    .filter(|candidate| candidate.candidate.model != "gpt-5.6-sol")
                {
                    assert!(!candidate.eligible);
                    assert!(candidate.ineligibility_reasons.iter().any(|reason| {
                        reason.code == IneligibilityCode::TaskShapeNotAdvertised
                    }));
                }
                assert_eq!(evaluate(&decision.normalized_input)?, decision);
            }
        }
    }
    Ok(())
}

#[test]
fn task_shape_ceiling_prior_compatibility_and_validation() -> anyhow::Result<()> {
    let priors = built_in_prior_dataset()?;
    validate_prior_dataset(&priors)?;
    let prior = priors
        .models
        .iter()
        .find(|prior| prior.model == "gpt-5.6-luna")
        .unwrap();
    let mut legacy = serde_json::to_value(prior)?;
    legacy.as_object_mut().unwrap().remove("task_shape_ceiling");
    let legacy: ModelPrior = serde_json::from_value(legacy)?;
    assert!(legacy.task_shape_ceiling.is_none());
    let legacy_wire = serde_json::to_value(&legacy)?;
    assert_eq!(
        legacy_wire.get("task_shape_ceiling"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(serde_json::from_value::<ModelPrior>(legacy_wire)?, legacy);
    assert_eq!(
        effective_task_shape_ceiling(&legacy.runtime, &legacy.model, None)?,
        TaskShapeCeiling::bounded_terminal()
    );
    let mut invalid = priors.clone();
    invalid.models[0]
        .task_shape_ceiling
        .as_mut()
        .unwrap()
        .maximum_risk = RiskLevel::Unknown;
    assert!(validate_prior_dataset(&invalid).is_err());
    let mut input = base_input();
    input.priors = invalid;
    assert!(select(&input).is_err());
    let mut narrow = TaskShapeCeiling::bounded_terminal();
    narrow.maximum_risk = RiskLevel::Low;
    let mut input = base_input();
    input
        .priors
        .models
        .iter_mut()
        .find(|model| model.model == prior.model)
        .unwrap()
        .task_shape_ceiling = Some(narrow);
    let decision = select(&input)?;
    let narrowed = decision
        .candidate_set
        .iter()
        .find(|row| row.candidate.model == prior.model)
        .unwrap();
    assert!(!narrowed.eligible);
    assert!(narrowed
        .ineligibility_reasons
        .iter()
        .any(|reason| { reason.code == IneligibilityCode::TaskShapeNotAdvertised }));
    let unqualified = effective_task_shape_ceiling("unknown", "new-model", None)?;
    assert_eq!(unqualified, TaskShapeCeiling::bounded_terminal());
    let wire = serde_json::to_value(select(&base_input())?)?;
    let decoded: SelectionProvenance = serde_json::from_value(wire)?;
    assert_eq!(select(&decoded.normalized_input)?, decoded);
    let schema = selection_event_schema_value();
    let model_schema = &schema["properties"]["provenance"]["properties"]["normalized_input"]
        ["properties"]["priors"]["properties"]["models"]["items"];
    assert!(model_schema["properties"]["task_shape_ceiling"].is_object());
    assert!(model_schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|field| field == "task_shape_ceiling"));
    Ok(())
}

#[test]
fn built_in_data_is_dated_and_keeps_policy_in_data() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    let _: &SelectorCalibration = &priors.objective_profiles[0];
    assert_eq!(priors.revision, "2026-12-22.1");
    assert_eq!(priors.published_on, "2026-10-29");
    assert_eq!(priors.schema_version, 2);
    assert_eq!(priors.models.len(), 60);
    assert_eq!(priors.objective_profiles[0].version, 3);
    assert_eq!(priors.objective_profiles[0].effective_date, "2026-08-26");
    assert!(priors.models.iter().any(|prior| prior.prohibited));
    assert!(priors
        .models
        .iter()
        .any(|prior| !prior.strong_gate_fallback_efforts.is_empty()));
    assert_eq!(
        base_input().resolved_objective_profile.profile.switch_costs,
        ContextSwitchCosts::default()
    );
}

const ALL_AUTHORITY_ROLES: [AuthorityRole; 9] = [
    AuthorityRole::TerminalLeaf,
    AuthorityRole::Delegating,
    AuthorityRole::AcceptanceGate,
    AuthorityRole::ReviewAuditor,
    AuthorityRole::Audit,
    AuthorityRole::ConflictResolution,
    AuthorityRole::FailureClassification,
    AuthorityRole::GitPublication,
    AuthorityRole::UnknownJudgment,
];

fn current_codex_input(authority: AuthorityRole) -> SelectionInput {
    let mut input = base_input();
    input.task.authority_role = authority;
    if authority != AuthorityRole::TerminalLeaf {
        input.task.task_class = "review_gate".into();
        input.task.risk = RiskLevel::Critical;
        input.task.boundedness = Boundedness::CrossCutting;
        input.task.context = ContextSize::Long;
        input.task.horizon = TaskHorizon::Long;
    }
    input.catalogs = vec![catalog(
        "codex",
        "codex-0.162.0",
        &input.task.task_class,
        authority,
        &[
            (
                "gpt-6-astra",
                &[
                    ReasoningEffort::None,
                    ReasoningEffort::Minimal,
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                    ReasoningEffort::Max,
                    ReasoningEffort::Ultra,
                ],
                true,
            ),
            (
                "gpt-6.1-sol",
                &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                true,
            ),
        ],
    )];
    input.pools = vec![pool("codex", 0)];
    input
}

#[test]
fn prior_dataset_rejects_non_adjacent_duplicate_runtime_model_pairs() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    validate_prior_dataset(&priors).expect("valid built-in priors");
    assert!(priors.models.len() >= 2);
    let mut keys = BTreeSet::new();
    for prior in &priors.models {
        assert!(keys.insert((prior.runtime.clone(), prior.model.clone())));
    }
    let mut invalid = priors.clone();
    invalid.models.push(invalid.models[0].clone());
    let err = validate_prior_dataset(&invalid).expect_err("non-adjacent duplicate rejected");
    match err {
        SelectionError::InvalidInput(message) => {
            assert!(message.contains("duplicate runtime/model entry"))
        }
        other => panic!("unexpected error: {other:?}"),
    }
    invalid
        .models
        .sort_by(|a, b| (&a.runtime, &a.model).cmp(&(&b.runtime, &b.model)));
    let err = validate_prior_dataset(&invalid).expect_err("adjacent duplicate rejected");
    match err {
        SelectionError::InvalidInput(message) => {
            assert!(message.contains("duplicate runtime/model entry"))
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn current_codex_priors_keep_owner_policy_distinct_from_measured_evidence() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    validate_prior_dataset(&priors).expect("valid built-in priors");
    let prior = |model| {
        priors
            .models
            .iter()
            .find(|prior| prior.runtime == "codex" && prior.model == model)
            .expect("Codex policy prior")
    };
    let sol = prior("gpt-6.1-sol");
    let previous = prior("gpt-5.6-sol");
    assert!(sol.source_id.starts_with("owner-policy-"));
    assert!(sol.limitations.iter().any(|limitation| limitation
        .contains("owner-policy baseline values")
        && limitation.contains("not measured local evidence")));
    assert_eq!(sol.class_fit, previous.class_fit);
    assert!(sol.strength_rank > previous.strength_rank);
    assert_eq!(
        sol.strong_gate_fallback_efforts,
        previous.strong_gate_fallback_efforts
    );
    assert!(sol.authority_evidence.is_empty());
    let astra = prior("gpt-6-astra");
    let terra = prior("gpt-5.6-terra");
    assert!(astra.prohibited && terra.prohibited);
    assert!(astra
        .prohibition_reason
        .as_ref()
        .unwrap()
        .contains("owner policy"));
    assert_eq!(
        astra.prohibited_authority_roles,
        terra.prohibited_authority_roles
    );
    assert_eq!(
        astra.prohibited_authority_roles,
        ALL_AUTHORITY_ROLES.into_iter().collect()
    );
    for model in ["gpt-6-sol", "gpt-6-luna"] {
        assert_eq!(
            priors.measured_authority_eligibility(model, AuthorityRole::TerminalLeaf),
            MeasuredAuthorityEligibility::NoDatedEvidence
        );
    }
}

#[test]
fn current_sol_passes_judgment_admission_while_astra_is_prohibited() -> anyhow::Result<()> {
    use crate::supervise::{
        admit_role_category, validate_known_judgment_role_model, AgentRole, RoleCategory,
    };

    for role in [
        AgentRole::Supervisor,
        AgentRole::ChildOrchestrator,
        AgentRole::Worker,
        AgentRole::Researcher,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ] {
        validate_known_judgment_role_model(role, Some("gpt-6.1-sol"))?;
        let denied = validate_known_judgment_role_model(role, Some("gpt-6-astra"))
            .expect_err("standing owner prohibition must precede static capability fallback");
        assert!(denied.to_string().contains("standing owner policy"));
    }
    for category in [
        RoleCategory::DelegatingCoordinator,
        RoleCategory::ReadOnlyReviewAuditor,
    ] {
        admit_role_category(category, Some("gpt-6.1-sol"))?;
        assert!(admit_role_category(category, Some("gpt-6-astra")).is_err());
    }
    Ok(())
}

#[test]
fn no_prior_astra_is_refused_by_loaded_policy_and_legacy_selector() -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    let mut input = current_codex_input(AuthorityRole::AcceptanceGate);
    // Removing the dated prohibition cannot grant an unknown model judgment authority.
    input
        .priors
        .models
        .retain(|prior| prior.model != "gpt-6-astra");
    input.catalogs[0]
        .models
        .retain(|model| model.model == "gpt-6-astra");
    assert_eq!(
        input
            .priors
            .measured_authority_eligibility("gpt-6-astra", input.task.authority_role),
        MeasuredAuthorityEligibility::NoDatedEvidence
    );
    let legacy = select(&input)?;
    assert!(legacy.choice.is_none());
    assert!(legacy.candidate_set.iter().all(|evaluation| evaluation
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::MissingDatedPrior)));
    let loaded = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    assert!(loaded.choice.is_none());
    assert!(!loaded.candidate_set.is_empty());
    assert!(loaded.candidate_set.iter().all(|evaluation| {
        !evaluation.eligible
            && evaluation.score.is_none()
            && evaluation.ineligibility_reasons.iter().any(|reason| {
                reason.code == IneligibilityCode::MissingDatedPrior
                    && reason
                        .detail
                        .contains("judgment authority requires a dated model prior")
            })
    }));
    Ok(())
}

#[test]
fn current_codex_policy_excludes_astra_for_every_authority_and_catalog_fallback(
) -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    for authority in ALL_AUTHORITY_ROLES {
        let input = current_codex_input(authority);
        assert!(matches!(
            input
                .priors
                .measured_authority_eligibility("gpt-6-astra", authority),
            MeasuredAuthorityEligibility::Ineligible { .. }
        ));
        assert_eq!(
            input
                .priors
                .measured_authority_eligibility("gpt-6.1-sol", authority),
            MeasuredAuthorityEligibility::Eligible
        );
        for routing in [None, Some(&receipt)] {
            let decision = select_with_loaded_routing_policy(&input, &[], routing)?;
            let astra = decision
                .candidate_set
                .iter()
                .filter(|evaluation| evaluation.candidate.model == "gpt-6-astra")
                .collect::<Vec<_>>();
            assert_eq!(astra.len(), 8);
            assert!(astra.iter().all(|evaluation| !evaluation.eligible
                && evaluation.score.is_none()
                && evaluation
                    .ineligibility_reasons
                    .iter()
                    .any(|reason| reason.code == IneligibilityCode::PolicyProhibited)));
            if authority == AuthorityRole::UnknownJudgment {
                assert!(decision.choice.is_none());
            } else {
                let choice = decision.choice.expect("permitted Sol choice");
                assert_eq!(choice.candidate.model, "gpt-6.1-sol");
                if routing.is_none() && authority != AuthorityRole::TerminalLeaf {
                    assert_eq!(
                        choice.reason,
                        ChoiceReason::StrongestNoEvidenceJudgmentFallback
                    );
                    assert_eq!(choice.candidate.effort, ReasoningEffort::Xhigh);
                }
            }
            let mut withdrawn = input.clone();
            withdrawn.catalogs[0]
                .models
                .retain(|model| model.model != "gpt-6.1-sol");
            assert!(select_with_loaded_routing_policy(&withdrawn, &[], routing)?
                .choice
                .is_none());
        }
    }
    Ok(())
}

fn codex_policy_catalog(
    task_class: &str,
    authority: AuthorityRole,
    models: &[(&str, &[ReasoningEffort], bool)],
) -> SelectionInput {
    let mut input = base_input();
    if authority != AuthorityRole::TerminalLeaf {
        input.task.authority_role = authority;
        input.task.task_class = task_class.into();
        input.task.risk = RiskLevel::Critical;
        input.task.boundedness = Boundedness::CrossCutting;
        input.task.context = ContextSize::Long;
        input.task.horizon = TaskHorizon::Long;
    }
    input.catalogs = vec![catalog(
        "codex",
        "codex-0.169.1",
        task_class,
        authority,
        models,
    )];
    input.pools = vec![pool("codex", 0)];
    input
}

fn assert_forbidden(input: &SelectionInput, model: &str, forbidden: bool) {
    for effort in [ReasoningEffort::High, ReasoningEffort::Xhigh] {
        assert_eq!(
            input
                .constraints
                .forbidden_candidates
                .contains(&CandidateKey {
                    account_id: None,
                    runtime: "codex".into(),
                    model: model.into(),
                    effort,
                }),
            forbidden,
            "{model} forbidden state"
        );
    }
}

#[test]
fn codex_policy_keeps_all_compatible_models_eligible_for_objective_ranking() -> anyhow::Result<()> {
    let efforts = &[ReasoningEffort::High, ReasoningEffort::Xhigh];
    let models: &[(&str, &[ReasoningEffort], bool)] = &[
        ("gpt-6.2-sol", efforts, true),
        ("gpt-6.1-sol", efforts, true),
        ("gpt-6.2-astra", efforts, true),
        ("gpt-6.1-terra", efforts, true),
    ];
    let mut input =
        codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
    runtime_model_policy::constrain(&mut input);
    // Compatible models must not be artificially forbidden; the objective function ranks them.
    assert_forbidden(&input, "gpt-6.2-sol", false);
    assert_forbidden(&input, "gpt-6.1-sol", false);
    assert_forbidden(&input, "gpt-6.2-astra", false);
    assert_forbidden(&input, "gpt-6.1-terra", false);
    assert_eq!(runtime_model_policy::missing_model_guidance(&input), "");
    let decision = select(&input)?;
    let leaf_choice = decision.choice.expect("objective leaf choice");
    assert_eq!(leaf_choice.candidate.runtime, "codex");
    // Multiple compatible models remain eligible for ranking.
    assert!(
        decision
            .candidate_set
            .iter()
            .filter(|c| c.eligible)
            .map(|c| c.candidate.model.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            >= 2
    );

    let mut judgment = codex_policy_catalog("review_gate", AuthorityRole::ReviewAuditor, models);
    runtime_model_policy::constrain(&mut judgment);
    assert_eq!(runtime_model_policy::missing_model_guidance(&judgment), "");
    let decision = select(&judgment)?;
    let judgment_choice = decision.choice.expect("objective judgment choice");
    assert_eq!(judgment_choice.candidate.runtime, "codex");
    assert_eq!(judgment_choice.candidate.effort, ReasoningEffort::Xhigh);
    Ok(())
}

#[test]
fn codex_policy_falls_back_cleanly_when_a_model_is_absent_or_unavailable() -> anyhow::Result<()> {
    let efforts = &[ReasoningEffort::High, ReasoningEffort::Xhigh];
    let models: &[(&str, &[ReasoningEffort], bool)] = &[
        ("gpt-6.2-sol", efforts, true),
        ("gpt-6.1-sol", efforts, true),
    ];
    for case in ["absent", "unavailable", "access-unavailable"] {
        let mut input =
            codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
        match case {
            "absent" => input.catalogs[0]
                .models
                .retain(|model| model.model != "gpt-6.2-sol"),
            "unavailable" => {
                input.catalogs[0]
                    .models
                    .iter_mut()
                    .find(|model| model.model == "gpt-6.2-sol")
                    .expect("gpt-6.2-sol catalog entry")
                    .available = false
            }
            _ => {
                input.catalogs[0]
                    .models
                    .iter_mut()
                    .find(|model| model.model == "gpt-6.2-sol")
                    .expect("gpt-6.2-sol catalog entry")
                    .access = Some(crate::selection::ModelAccessOutcome::Unavailable)
            }
        }
        runtime_model_policy::constrain(&mut input);
        assert_forbidden(&input, "gpt-6.1-sol", false);
        assert_eq!(runtime_model_policy::missing_model_guidance(&input), "");
        let decision = select(&input)?;
        assert_eq!(
            decision
                .choice
                .expect("fallback Sol choice")
                .candidate
                .model,
            "gpt-6.1-sol"
        );
    }
    Ok(())
}

#[test]
fn codex_policy_emits_guidance_only_when_no_usable_model_remains() -> anyhow::Result<()> {
    let efforts = &[ReasoningEffort::High, ReasoningEffort::Xhigh];
    let models: &[(&str, &[ReasoningEffort], bool)] = &[("gpt-6.2-sol", efforts, true)];
    let mut input =
        codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
    input.catalogs[0].models[0].available = false;
    runtime_model_policy::constrain(&mut input);
    let guidance = runtime_model_policy::missing_model_guidance(&input);
    assert!(
        guidance.contains("no usable codex model is available")
            && guidance.contains("gpt-6.3-astra")
            && guidance.contains("0.177.0"),
        "unexpected guidance: {guidance}"
    );
    assert!(select(&input)?.choice.is_none());
    Ok(())
}

#[test]
fn codex_policy_ranks_gpt_6_3_astra_low_by_objective_and_enforces_cli_version_floor(
) -> anyhow::Result<()> {
    let astra_efforts = &[
        ReasoningEffort::Low,
        ReasoningEffort::Medium,
        ReasoningEffort::High,
        ReasoningEffort::Xhigh,
    ];
    let sol_efforts = &[ReasoningEffort::High, ReasoningEffort::Xhigh];
    let models: &[(&str, &[ReasoningEffort], bool)] = &[
        ("gpt-6.3-astra", astra_efforts, true),
        ("gpt-6.2-sol", sol_efforts, true),
    ];
    let mut input =
        codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
    input.catalogs[0].revision = "codex-0.177.0".into();
    runtime_model_policy::constrain(&mut input);
    // Both models remain eligible; the objective function selects gpt-6.3-astra (low) on cost-performance.
    assert_forbidden(&input, "gpt-6.3-astra", false);
    assert_forbidden(&input, "gpt-6.2-sol", false);
    let choice = select(&input)?.choice.expect("gpt-6.3-astra choice");
    assert_eq!(choice.candidate.model, "gpt-6.3-astra");
    assert_eq!(choice.candidate.effort, ReasoningEffort::Low);

    // Below 0.177.0, the CLI version gate forbids gpt-6.3-astra and falls back to gpt-6.2-sol.
    let mut older_cli =
        codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
    older_cli.catalogs[0].revision = "codex-0.176.9".into();
    runtime_model_policy::constrain(&mut older_cli);
    assert_forbidden(&older_cli, "gpt-6.3-astra", true);
    assert_forbidden(&older_cli, "gpt-6.2-sol", false);
    let fallback = select(&older_cli)?.choice.expect("gpt-6.2-sol fallback");
    assert_eq!(fallback.candidate.model, "gpt-6.2-sol");

    // Production `account-observe-sha256:...;client_version=0.176.9` format enforces the same
    // version gate and fails closed when only gpt-6.3-astra is offered.
    let astra_only: &[(&str, &[ReasoningEffort], bool)] = &[("gpt-6.3-astra", astra_efforts, true)];
    let mut prod_older = codex_policy_catalog(
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        astra_only,
    );
    prod_older.catalogs[0].revision =
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.176.9".into();
    runtime_model_policy::constrain(&mut prod_older);
    assert_forbidden(&prod_older, "gpt-6.3-astra", true);
    assert!(select(&prod_older)?.choice.is_none());

    let mut prod_current = codex_policy_catalog(
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        astra_only,
    );
    prod_current.catalogs[0].revision =
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.179.0+001"
            .into();
    runtime_model_policy::constrain(&mut prod_current);
    assert_forbidden(&prod_current, "gpt-6.3-astra", false);
    assert_eq!(
        select(&prod_current)?
            .choice
            .expect("astra")
            .candidate
            .model,
        "gpt-6.3-astra"
    );

    // Unknown, malformed, prerelease-below-floor, or digest-only CLI revisions fail closed.
    for unknown_rev in [
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=unknown",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=bad.version",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.177.0-",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.177.0+",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.177.0-rc..1",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.0177.0",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.177.00",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.177.0-rc.01",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.177.0-rc.1",
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.177.0;garbage",
        "account-observe-sha256:abc",
    ] {
        let mut unknown_cli = codex_policy_catalog(
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            astra_only,
        );
        unknown_cli.catalogs[0].revision = unknown_rev.into();
        runtime_model_policy::constrain(&mut unknown_cli);
        assert_forbidden(&unknown_cli, "gpt-6.3-astra", true);
        assert!(
            select(&unknown_cli)?.choice.is_none(),
            "revision {unknown_rev} must fail closed"
        );
        assert!(
            runtime_model_policy::missing_model_guidance(&unknown_cli)
                .contains("no usable codex model is available"),
            "revision {unknown_rev} must emit missing-model guidance"
        );
    }

    // Prohibited-only catalog emits missing-model guidance even when `available == true`.
    let prohibited_only: &[(&str, &[ReasoningEffort], bool)] =
        &[("gpt-6.2-astra", sol_efforts, true)];
    let mut prohibited_input = codex_policy_catalog(
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        prohibited_only,
    );
    runtime_model_policy::constrain(&mut prohibited_input);
    assert!(
        runtime_model_policy::missing_model_guidance(&prohibited_input)
            .contains("no usable codex model is available")
    );
    assert!(select(&prohibited_input)?.choice.is_none());

    // Debug override cannot bypass a CLI version floor on an incompatible model.
    let mut override_older = codex_policy_catalog(
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        astra_only,
    );
    override_older.catalogs[0].revision =
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.176.9".into();
    override_older.constraints.allow_debug_override = true;
    override_older.debug_override = Some(DebugOverride {
        candidate: CandidateKey {
            account_id: None,
            runtime: "codex".into(),
            model: "gpt-6.3-astra".into(),
            effort: ReasoningEffort::Low,
        },
        requested_by: "test".into(),
        reason: "must not bypass CLI version floor".into(),
    });
    runtime_model_policy::constrain(&mut override_older);
    assert!(select(&override_older)?.choice.is_none());

    // Trusted executable evidence overrides newer catalog metadata (e.g. catalog claims 0.179.0
    // while installed trusted CLI is 0.169.1 -> gpt-6.3-astra is forbidden).
    let mut mismatch =
        codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
    mismatch.catalogs[0].revision =
        "account-observe-sha256:abc;fetched_at=2026-12-19T00:00:00Z;client_version=0.179.0".into();
    runtime_model_policy::constrain_with_trusted_codex_version(&mut mismatch, Some("0.169.1"));
    assert_forbidden(&mismatch, "gpt-6.3-astra", true);
    assert_forbidden(&mismatch, "gpt-6.2-sol", false);
    assert_eq!(
        select(&mismatch)?
            .choice
            .expect("fallback sol")
            .candidate
            .model,
        "gpt-6.2-sol"
    );

    // Launch-preflight helper enforces full SemVer precedence (including prereleases).
    assert_eq!(
        runtime_model_policy::minimum_cli_version_for_model("codex", "gpt-6.3-astra"),
        Some((0, 177, 0))
    );
    assert_eq!(
        runtime_model_policy::minimum_cli_version_for_model("codex", "gpt-6.2-sol"),
        Some((0, 169, 1))
    );
    assert_eq!(
        runtime_model_policy::check_cli_version_for_model("codex", "gpt-6.3-astra", "0.177.0-rc.1"),
        Err("0.177.0")
    );
    assert_eq!(
        runtime_model_policy::check_cli_version_for_model("codex", "gpt-6.3-astra", "0.177.0"),
        Ok(())
    );
    assert_eq!(
        runtime_model_policy::check_cli_version_for_model("codex", "gpt-6.3-astra", "0.179.0+001"),
        Ok(())
    );

    Ok(())
}

fn forbidden_for_account(input: &SelectionInput, account: Option<&str>, model: &str) -> bool {
    [ReasoningEffort::High, ReasoningEffort::Xhigh]
        .into_iter()
        .all(|effort| {
            input
                .constraints
                .forbidden_candidates
                .contains(&CandidateKey {
                    account_id: account.map(str::to_string),
                    runtime: "codex".into(),
                    model: model.into(),
                    effort,
                })
        })
}

#[test]
fn cli_version_gate_forbids_named_account_candidates_too() -> anyhow::Result<()> {
    let efforts = &[ReasoningEffort::High, ReasoningEffort::Xhigh];
    let models: &[(&str, &[ReasoningEffort], bool)] = &[
        ("gpt-6.3-astra", efforts, true),
        ("gpt-6.2-sol", efforts, true),
    ];
    let mut input =
        codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
    input.catalogs[0].revision = "codex-0.176.9".into();
    let named = |account: &str| {
        let mut named = pool("codex", 0);
        named.account_id = Some(account.to_string());
        named
    };
    // Several accounts of one runtime generate named candidate keys.
    input.pools = vec![named("acct-a"), named("acct-b")];
    runtime_model_policy::constrain_with_trusted_codex_version(&mut input, None);
    for account in [None, Some("acct-a"), Some("acct-b")] {
        assert!(
            forbidden_for_account(&input, account, "gpt-6.3-astra"),
            "version gate must name account {account:?}"
        );
        assert!(
            !forbidden_for_account(&input, account, "gpt-6.2-sol"),
            "compatible model stays eligible for account {account:?}"
        );
    }
    // No named candidate can win with the model below the CLI floor.
    for evaluation in &select(&input)?.candidate_set {
        if evaluation.candidate.model == "gpt-6.3-astra" {
            assert!(
                !evaluation.eligible,
                "named candidate {:?} bypassed the gate",
                evaluation.candidate
            );
        }
    }
    let choice = select(&input)?.choice.expect("compatible sibling choice");
    assert_eq!(choice.candidate.model, "gpt-6.2-sol");
    assert!(choice.candidate.account_id.is_some());
    // A single named pool (quota overlay of one configured account) is gated too.
    input.pools = vec![named("acct-a")];
    input.constraints.forbidden_candidates.clear();
    runtime_model_policy::constrain_with_trusted_codex_version(&mut input, None);
    assert!(forbidden_for_account(
        &input,
        Some("acct-a"),
        "gpt-6.3-astra"
    ));
    Ok(())
}

#[test]
fn cli_gate_is_judged_per_catalog_before_siblings_are_combined() {
    let efforts = &[ReasoningEffort::High, ReasoningEffort::Xhigh];
    let models: &[(&str, &[ReasoningEffort], bool)] = &[("gpt-6.3-astra", efforts, true)];
    let mut older =
        codex_policy_catalog("localized_code_change", AuthorityRole::TerminalLeaf, models);
    older.catalogs[0].revision = "codex-0.176.9".into();
    let mut newer = older.clone();
    newer.catalogs[0].revision = "codex-0.180.0".into();
    let gated = |input: &SelectionInput| {
        runtime_model_policy::cli_gated_models_with_trusted_codex_version(&input.catalogs[0], None)
    };
    assert!(gated(&older).contains("gpt-6.3-astra"));
    assert!(gated(&newer).is_empty());
    // The trusted executable version still bounds a newer catalog claim.
    assert!(
        runtime_model_policy::cli_gated_models_with_trusted_codex_version(
            &newer.catalogs[0],
            Some("0.169.1")
        )
        .contains("gpt-6.3-astra")
    );
}

#[test]
fn current_sol_is_the_strongest_approved_no_evidence_judgment_fallback() {
    for authority in ALL_AUTHORITY_ROLES.into_iter().filter(|authority| {
        !matches!(
            authority,
            AuthorityRole::TerminalLeaf | AuthorityRole::UnknownJudgment
        )
    }) {
        let mut input = current_codex_input(authority);
        let mut previous = input.catalogs[0].models[1].clone();
        previous.model = "gpt-5.6-sol".into();
        input.catalogs[0].models.push(previous);
        let decision = select(&input).expect("owner-policy default gate fallback");
        let choice = decision.choice.expect("strong Sol judgment choice");
        assert_eq!(choice.candidate.model, "gpt-6.1-sol");
        assert_eq!(
            choice.reason,
            ChoiceReason::StrongestNoEvidenceJudgmentFallback
        );
    }
}

#[test]
fn astra_prohibition_cannot_be_bypassed_by_environment_fallback_or_debug_override(
) -> anyhow::Result<()> {
    let receipt = loaded_policy_test_receipt()?;
    for authority in ALL_AUTHORITY_ROLES {
        let mut input = current_codex_input(authority);
        let source = CandidateKey {
            account_id: None,
            runtime: "codex".into(),
            model: "gpt-6.1-sol".into(),
            effort: ReasoningEffort::Xhigh,
        };
        let target = CandidateKey {
            model: "gpt-6-astra".into(),
            ..source.clone()
        };
        input
            .priors
            .models
            .iter_mut()
            .find(|prior| prior.model == source.model)
            .unwrap()
            .one_shot_environment_fallbacks
            .push(OneShotEnvironmentFallback {
                rejection_code: "test_environment_rejection".into(),
                target_runtime: target.runtime.clone(),
                target_model: target.model.clone(),
                target_effort: target.effort,
            });
        input.signals.previous_choice = Some(source.clone());
        input
            .signals
            .environment_rejections
            .push(EnvironmentRejectionState {
                candidate: source,
                rejection_code: "test_environment_rejection".into(),
                evidence_id: "test-rejection-evidence".into(),
                fallback_transition_used: false,
            });
        if authority != AuthorityRole::UnknownJudgment {
            let mut no_prior = input.clone();
            no_prior
                .priors
                .models
                .retain(|prior| prior.model != target.model);
            if authority != AuthorityRole::TerminalLeaf {
                let broad = select_with_loaded_routing_policy(&no_prior, &[], Some(&receipt))?;
                assert!(broad.environment_fallback.is_none());
                assert!(broad
                    .candidate_set
                    .iter()
                    .filter(|evaluation| evaluation.candidate.model == target.model)
                    .all(|evaluation| !evaluation.eligible
                        && evaluation.ineligibility_reasons.iter().any(|reason| {
                            reason.code == IneligibilityCode::TaskShapeNotAdvertised
                        })));
            }
            // Isolate authority from the independent bundled shape ceiling.
            input.task.risk = RiskLevel::Medium;
            input.task.boundedness = Boundedness::Bounded;
            input.task.context = ContextSize::Medium;
            input.task.horizon = TaskHorizon::Medium;
            no_prior.task = input.task.clone();
            let control = select_with_loaded_routing_policy(&no_prior, &[], Some(&receipt))?;
            assert_eq!(
                control
                    .choice
                    .expect("unmeasured environment fallback")
                    .reason,
                ChoiceReason::OneShotEnvironmentFallback
            );
            assert_eq!(control.environment_fallback.unwrap().target, target);
            if authority != AuthorityRole::TerminalLeaf {
                // The source declaration authorizes only this unused transition,
                // never ordinary unknown-model judgment or a debug override.
                for invalidation in 0..5 {
                    let mut invalid = no_prior.clone();
                    match invalidation {
                        0 => {
                            invalid.signals.environment_rejections[0].fallback_transition_used =
                                true
                        }
                        1 => {
                            invalid.signals.environment_rejections[0].rejection_code =
                                "different_rejection".into()
                        }
                        2 => invalid.signals.previous_choice = None,
                        3 => invalid
                            .priors
                            .models
                            .iter_mut()
                            .find(|prior| prior.model == "gpt-6.1-sol")
                            .unwrap()
                            .one_shot_environment_fallbacks
                            .clear(),
                        4 => {
                            invalid.constraints.allow_debug_override = true;
                            invalid.debug_override = Some(DebugOverride {
                                candidate: target.clone(),
                                requested_by: "test operator".into(),
                                reason: "fallback is not debug judgment authority".into(),
                            });
                        }
                        _ => unreachable!(),
                    }
                    let denied = select_with_loaded_routing_policy(&invalid, &[], Some(&receipt))?;
                    assert!(
                        denied
                            .choice
                            .as_ref()
                            .is_none_or(|choice| choice.candidate.model != target.model),
                        "{authority:?}, case {invalidation}"
                    );
                    assert!(denied.environment_fallback.is_none());
                    assert!(
                        denied
                            .candidate_set
                            .iter()
                            .filter(|evaluation| { evaluation.candidate.model == target.model })
                            .all(|evaluation| !evaluation.eligible
                                && evaluation.score.is_none()
                                && evaluation.ineligibility_reasons.iter().any(|reason| {
                                    reason.code == IneligibilityCode::MissingDatedPrior
                                })),
                        "{authority:?}, case {invalidation}"
                    );
                }
            }
        }
        for routing in [None, Some(&receipt)] {
            let decision = select_with_loaded_routing_policy(&input, &[], routing)?;
            assert!(decision.environment_fallback.is_none());
            assert!(decision
                .candidate_set
                .iter()
                .filter(|evaluation| evaluation.candidate.model == target.model)
                .all(|evaluation| !evaluation.eligible
                    && evaluation.score.is_none()
                    && evaluation
                        .ineligibility_reasons
                        .iter()
                        .any(|reason| { reason.code == IneligibilityCode::PolicyProhibited })));
            assert!(decision
                .choice
                .is_none_or(|choice| choice.candidate.model == "gpt-6.1-sol"));
            let mut overridden = input.clone();
            overridden.constraints.allow_debug_override = true;
            overridden.debug_override = Some(DebugOverride {
                candidate: target.clone(),
                requested_by: "test operator".into(),
                reason: "prove the standing prohibition survives an explicit override".into(),
            });
            let decision = select_with_loaded_routing_policy(&overridden, &[], routing)?;
            assert!(decision.choice.is_none());
            assert_eq!(
                decision.debug_override.unwrap().disposition,
                DebugOverrideDisposition::Rejected
            );
        }
    }
    Ok(())
}

#[test]
fn configured_resolved_prior_and_inferred_evidence_charge_conservative_maximum() {
    let switch = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };

    for cost in [0, 20_000, 400_000] {
        let decision = select(&codex_model_switch_input(cost)).expect("inferred-prior selection");
        let switch_score = decision
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == switch)
            .and_then(|evaluation| evaluation.score.as_ref())
            .expect("switch score");
        assert_eq!(switch_score.configured_switch_cost_microunits, cost);
        assert_eq!(
            switch_score.configured_switch_cost_origin,
            ConfiguredSwitchCostOrigin::ResolvedProfileInferredPrior
        );
        assert_eq!(
            switch_score.switch_cost_origin,
            SwitchCostEvidenceOrigin::OptimizerColdStartPrior
        );
        assert_eq!(
            switch_score.switch_cost_estimate.status,
            crate::optimizer::switch_cost::SwitchEvidenceStatus::Inferred
        );
        let evidence_derived = u64::try_from(
            switch_score
                .switch_cost_estimate
                .explicit_objective_term_micros(),
        )
        .expect("nonnegative inferred switch estimate");
        assert_eq!(
            switch_score.applied_switch_cost_microunits,
            evidence_derived.max(cost)
        );
        assert!(switch_score.switch_cost_microunits >= switch_score.applied_switch_cost_microunits);
    }
}

#[test]
fn measured_optimizer_switch_evidence_is_applied_and_preserved_for_ranking() {
    let input = codex_model_switch_input(0);
    let stay = input
        .signals
        .previous_choice
        .clone()
        .expect("previous candidate");
    let switch = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    let measured = crate::optimizer::switch_cost::SwitchCostEstimate::from_explicit_terms(
        crate::optimizer::switch_cost::TransitionClass::ModelChangeSameRuntime,
        0,
        0,
        0,
        1_000_000,
        crate::optimizer::resources::ObservationKind::Measured,
    );

    let decision = select_with_switch_cost_estimates(
        &input,
        &[CandidateSwitchCostEvidence {
            candidate: switch.clone(),
            estimate: measured.clone(),
        }],
    )
    .expect("selection with canonical measured switch evidence");

    assert_eq!(
        decision
            .choice
            .as_ref()
            .expect("measured-cost choice")
            .candidate,
        stay,
        "measured optimizer evidence must be applied to the literal stay/switch comparison"
    );
    let runner_up = decision
        .runner_up_scores
        .iter()
        .find(|score| score.candidate == switch)
        .expect("measured switch runner-up");
    assert_eq!(
        runner_up.switch_cost_origin,
        SwitchCostEvidenceOrigin::OptimizerEstimate
    );
    assert_eq!(runner_up.switch_cost_estimate, measured);
    assert_eq!(runner_up.configured_switch_cost_microunits, 0);
    assert_eq!(
        runner_up.configured_switch_cost_origin,
        ConfiguredSwitchCostOrigin::ResolvedProfileInferredPrior
    );
    assert_eq!(runner_up.applied_switch_cost_microunits, 1_000_000);
    assert!(runner_up.switch_cost_microunits >= 1_000_000);
    assert_eq!(decision.provided_switch_cost_evidence.len(), 1);
    let replay = select_with_switch_cost_estimates(
        &decision.normalized_input,
        &decision.provided_switch_cost_evidence,
    )
    .expect("self-contained switch-evidence replay");
    assert_eq!(replay, decision);
}

#[test]
fn explicit_fresh_session_estimate_overrides_candidate_key_transition_class() {
    let input = codex_model_switch_input(0);
    let switch = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    let fresh = crate::optimizer::switch_cost::SwitchCostEstimate::from_explicit_terms(
        crate::optimizer::switch_cost::TransitionClass::FreshSessionOrWorktree,
        0,
        0,
        0,
        1,
        crate::optimizer::resources::ObservationKind::Measured,
    );
    let decision = select_with_switch_cost_estimates(
        &input,
        &[CandidateSwitchCostEvidence {
            candidate: switch.clone(),
            estimate: fresh.clone(),
        }],
    )
    .expect("fresh-session selection");
    let choice = decision.choice.expect("fresh-session choice");
    assert_eq!(choice.candidate, switch);
    assert_eq!(
        choice.switch_transition,
        crate::optimizer::switch_cost::TransitionClass::FreshSessionOrWorktree
    );
    assert_eq!(choice.switch_cost_estimate, fresh);
    assert_eq!(
        choice.switch_cost_origin,
        SwitchCostEvidenceOrigin::OptimizerEstimate
    );
    assert_eq!(choice.applied_switch_cost_microunits, 1);
    assert!(choice.switch_cost_microunits >= 1);
}

#[test]
fn supplied_inferred_optimizer_estimate_is_charged_without_relabelling() {
    let input = codex_model_switch_input(0);
    let switch = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    let inferred = crate::optimizer::switch_cost::SwitchCostEstimate::from_explicit_terms(
        crate::optimizer::switch_cost::TransitionClass::ModelChangeSameRuntime,
        0,
        0,
        0,
        1_000_000,
        crate::optimizer::resources::ObservationKind::Inferred,
    );
    let decision = select_with_switch_cost_estimates(
        &input,
        &[CandidateSwitchCostEvidence {
            candidate: switch.clone(),
            estimate: inferred.clone(),
        }],
    )
    .expect("inferred-evidence selection");
    let score = decision
        .candidate_set
        .iter()
        .find(|evaluation| evaluation.candidate == switch)
        .and_then(|evaluation| evaluation.score.as_ref())
        .expect("inferred-evidence switch score");
    assert_eq!(score.switch_cost_estimate, inferred);
    assert_eq!(
        score.switch_cost_origin,
        SwitchCostEvidenceOrigin::OptimizerEstimate
    );
    assert_eq!(score.applied_switch_cost_microunits, 1_000_000);
    assert!(score.switch_cost_microunits >= 1_000_000);
}

#[test]
fn supplied_runtime_transition_uses_canonical_runtime_class() {
    let mut input = base_input();
    input.signals.previous_choice = Some(CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-sol".to_string(),
        effort: ReasoningEffort::High,
    });
    let runtime = CandidateKey {
        account_id: None,
        runtime: "grok".to_string(),
        model: "grok-code-fast-1".to_string(),
        effort: ReasoningEffort::High,
    };
    let measured = crate::optimizer::switch_cost::SwitchCostEstimate::from_explicit_terms(
        crate::optimizer::switch_cost::TransitionClass::RuntimeAdapterChange,
        0,
        0,
        1,
        0,
        crate::optimizer::resources::ObservationKind::Measured,
    );
    let decision = select_with_switch_cost_estimates(
        &input,
        &[CandidateSwitchCostEvidence {
            candidate: runtime.clone(),
            estimate: measured.clone(),
        }],
    )
    .expect("runtime evidence selection");
    let score = decision
        .candidate_set
        .iter()
        .find(|evaluation| evaluation.candidate == runtime)
        .and_then(|evaluation| evaluation.score.as_ref())
        .expect("runtime score");
    assert_eq!(
        score.switch_transition,
        TransitionClass::RuntimeAdapterChange
    );
    assert_eq!(score.switch_cost_estimate, measured);
    assert_eq!(score.applied_switch_cost_microunits, 25_000);
    assert!(score.switch_cost_microunits >= 25_000);
}

#[test]
fn duplicate_mismatched_and_invalid_switch_evidence_fail_closed() {
    let input = codex_model_switch_input(0);
    let switch = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    let measured = crate::optimizer::switch_cost::SwitchCostEstimate::from_explicit_terms(
        TransitionClass::ModelChangeSameRuntime,
        0,
        0,
        0,
        10,
        crate::optimizer::resources::ObservationKind::Measured,
    );
    let item = CandidateSwitchCostEvidence {
        candidate: switch.clone(),
        estimate: measured.clone(),
    };
    assert!(matches!(
        select_with_switch_cost_estimates(&input, &[item.clone(), item]),
        Err(SelectionError::InvalidInput(message)) if message.contains("duplicate candidate")
    ));

    let mismatched = CandidateSwitchCostEvidence {
        candidate: switch.clone(),
        estimate: crate::optimizer::switch_cost::SwitchCostEstimate::from_explicit_terms(
            TransitionClass::RuntimeAdapterChange,
            0,
            0,
            10,
            0,
            crate::optimizer::resources::ObservationKind::Measured,
        ),
    };
    assert!(matches!(
        select_with_switch_cost_estimates(&input, &[mismatched]),
        Err(SelectionError::InvalidInput(message)) if message.contains("candidate keys imply")
    ));

    let mut invalid = measured;
    invalid.total_cost_micros += 1;
    assert!(matches!(
        select_with_switch_cost_estimates(
            &input,
            &[CandidateSwitchCostEvidence {
                candidate: switch,
                estimate: invalid,
            }],
        ),
        Err(SelectionError::InvalidInput(message)) if message.contains("aggregate fields conflict")
    ));
}

#[test]
fn continue_model_and_runtime_transitions_are_typed_with_honest_fallbacks() {
    let initial = select(&base_input()).expect("initial selection");
    assert!(initial
        .candidate_set
        .iter()
        .filter_map(|candidate| candidate.score.as_ref())
        .all(
            |score| score.switch_transition == ContextSwitchTransition::Initial
                && score.configured_switch_cost_microunits == 0
                && score.switch_cost_microunits == 0
        ));

    let previous = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-sol".to_string(),
        effort: ReasoningEffort::High,
    };
    let mut input = base_input();
    input.signals.previous_choice = Some(previous.clone());
    let decision = select(&input).expect("transition classification");
    let score_for = |candidate: &CandidateKey| {
        decision
            .candidate_set
            .iter()
            .find(|evaluation| &evaluation.candidate == candidate)
            .and_then(|evaluation| evaluation.score.as_ref())
            .expect("eligible candidate score")
    };

    let stay = score_for(&previous);
    assert_eq!(stay.switch_transition, ContextSwitchTransition::Stay);
    assert_eq!(stay.switch_cost_microunits, 0);

    let effort = score_for(&CandidateKey {
        effort: ReasoningEffort::Xhigh,
        ..previous.clone()
    });
    assert_eq!(
        effort.switch_transition,
        ContextSwitchTransition::EffortChangeSameRuntimeModel
    );
    assert_eq!(effort.configured_switch_cost_microunits, 0);
    assert_eq!(effort.switch_cost_microunits, 0);

    let model = score_for(&CandidateKey {
        model: "gpt-5.6-luna".to_string(),
        ..previous.clone()
    });
    assert_eq!(
        model.switch_transition,
        ContextSwitchTransition::ModelChangeSameRuntime
    );
    assert_eq!(model.configured_switch_cost_microunits, 10_000);
    assert_eq!(
        model.switch_cost_origin,
        SwitchCostEvidenceOrigin::OptimizerColdStartPrior
    );
    assert_eq!(
        model.configured_switch_cost_origin,
        ConfiguredSwitchCostOrigin::ResolvedProfileInferredPrior
    );
    assert_eq!(
        model.switch_cost_estimate.status,
        crate::optimizer::switch_cost::SwitchEvidenceStatus::Inferred
    );
    assert_eq!(model.switch_cost_estimate.sample_count, 0);
    assert!(
        model
            .switch_cost_estimate
            .provenance
            .cached_prefix_invalidation
            .source
            == crate::optimizer::switch_cost::SwitchEvidenceSource::ColdStartPrior
    );
    assert!(model.applied_switch_cost_microunits > 0);
    assert!(model.switch_cost_microunits > 0);
    assert!(
        model.switch_cost_estimate.uncertainty_micros.lower
            < model.switch_cost_estimate.total_cost_micros
    );
    assert!(
        model.switch_cost_estimate.uncertainty_micros.upper
            > model.switch_cost_estimate.total_cost_micros
    );

    let runtime = score_for(&CandidateKey {
        account_id: None,
        runtime: "grok".to_string(),
        model: "grok-code-fast-1".to_string(),
        effort: ReasoningEffort::High,
    });
    assert_eq!(
        runtime.switch_transition,
        ContextSwitchTransition::RuntimeChange
    );
    assert_eq!(runtime.configured_switch_cost_microunits, 25_000);
    assert_eq!(
        runtime.switch_cost_origin,
        SwitchCostEvidenceOrigin::OptimizerColdStartPrior
    );
    assert!(runtime.applied_switch_cost_microunits > 0);
    assert!(runtime.switch_cost_microunits > 0);
}

#[test]
fn zero_config_still_prices_inferred_switches_and_keeps_continue_zero() {
    let decision = select(&codex_model_switch_input(0)).expect("zero-config selection");

    for evaluation in &decision.candidate_set {
        let score = evaluation.score.as_ref().expect("candidate score");
        assert_eq!(
            score.switch_cost_microunits == 0,
            !score.switch_transition.is_switch()
        );
    }
}

#[test]
fn switch_evidence_round_trips_and_matches_selected_and_runner_up_scores() {
    let decision = select(&codex_model_switch_input(20_000)).expect("switch decision");
    let selected = decision.choice.as_ref().expect("selected choice");
    let selected_score = decision
        .candidate_set
        .iter()
        .find(|evaluation| evaluation.candidate == selected.candidate)
        .and_then(|evaluation| evaluation.score.as_ref())
        .expect("selected candidate score");
    assert_eq!(selected.switch_transition, selected_score.switch_transition);
    assert_eq!(
        selected.switch_cost_origin,
        selected_score.switch_cost_origin
    );
    assert_eq!(
        selected.switch_cost_estimate,
        selected_score.switch_cost_estimate
    );
    assert_eq!(
        selected.configured_switch_cost_microunits,
        selected_score.configured_switch_cost_microunits
    );
    assert_eq!(
        selected.configured_switch_cost_origin,
        selected_score.configured_switch_cost_origin
    );
    assert_eq!(
        selected.applied_switch_cost_microunits,
        selected_score.applied_switch_cost_microunits
    );
    assert_eq!(
        selected.switch_cost_microunits,
        selected_score.switch_cost_microunits
    );
    assert_eq!(
        selected.total_score_microunits,
        selected_score.total_score_microunits
    );

    for runner_up in &decision.runner_up_scores {
        let score = decision
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == runner_up.candidate)
            .and_then(|evaluation| evaluation.score.as_ref())
            .expect("runner-up score");
        assert_eq!(runner_up.switch_transition, score.switch_transition);
        assert_eq!(runner_up.switch_cost_origin, score.switch_cost_origin);
        assert_eq!(runner_up.switch_cost_estimate, score.switch_cost_estimate);
        assert_eq!(
            runner_up.configured_switch_cost_microunits,
            score.configured_switch_cost_microunits
        );
        assert_eq!(
            runner_up.configured_switch_cost_origin,
            score.configured_switch_cost_origin
        );
        assert_eq!(
            runner_up.applied_switch_cost_microunits,
            score.applied_switch_cost_microunits
        );
        assert_eq!(
            runner_up.switch_cost_microunits,
            score.switch_cost_microunits
        );
        assert_eq!(
            runner_up.total_score_microunits,
            score.total_score_microunits
        );
    }

    let json = serde_json::to_vec(&decision).expect("serialize selection evidence");
    let round_trip: SelectionProvenance =
        serde_json::from_slice(&json).expect("deserialize selection evidence");
    assert_eq!(round_trip, decision);
    assert_eq!(round_trip.schema_version, 4);
}

#[test]
fn selector_calibration_rejects_duplicate_objective_switch_costs() {
    let mut value =
        serde_json::to_value(built_in_prior_dataset().expect("priors")).expect("serialize priors");
    value["objective_profiles"][0]["switch_costs"] = serde_json::json!({
        "model_change_same_runtime_microunits": 10_000,
        "runtime_change_microunits": 25_000
    });
    assert!(serde_json::from_value::<PriorDataset>(value).is_err());
}

#[test]
fn unnormalizable_maximum_resolved_profile_switch_cost_fails_closed() {
    let mut input = codex_model_switch_input(u64::MAX);
    let mut profile = crate::objective_profile::default_objective_profile();
    profile.switch_costs.model_change_same_runtime_microunits = u64::MAX;
    profile.switch_costs.runtime_change_microunits = u64::MAX;
    input.resolved_objective_profile = resolved_routing_profile(
        profile,
        crate::objective_profile::ObjectiveProfileSource::BuiltIn,
    );
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("context-switch cost per accepted task overflowed u64")
    ));
}

#[test]
fn measured_eligibility_keeps_static_table_from_overriding_dated_ineligibility() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    assert!(matches!(
        priors.measured_authority_eligibility("gpt-5.6-luna", AuthorityRole::TerminalLeaf),
        MeasuredAuthorityEligibility::Eligible
    ));
    assert!(matches!(
        priors.measured_authority_eligibility("gpt-5.6-luna", AuthorityRole::Delegating),
        MeasuredAuthorityEligibility::Ineligible { .. }
    ));
    assert!(matches!(
        priors.measured_authority_eligibility("gpt-5.6-terra", AuthorityRole::TerminalLeaf),
        MeasuredAuthorityEligibility::Ineligible { .. }
    ));
    assert!(matches!(
        priors.measured_authority_eligibility("gpt-5.6-sol", AuthorityRole::AcceptanceGate),
        MeasuredAuthorityEligibility::Eligible
    ));
    assert_eq!(
        priors.measured_authority_eligibility("unknown-model", AuthorityRole::Delegating),
        MeasuredAuthorityEligibility::NoDatedEvidence
    );
    assert!(matches!(
        measured_authority_eligibility("gpt-5.6-luna", AuthorityRole::Delegating)
            .expect("built-in eligibility"),
        MeasuredAuthorityEligibility::Ineligible { .. }
    ));
}

#[test]
fn owner_same_class_fixture_uses_codex_fresh_and_alternate_under_pressure() {
    let fresh = select(&base_input()).expect("fresh selection");
    assert_eq!(fresh.status, DecisionStatus::Selected);
    assert_eq!(
        fresh
            .choice
            .as_ref()
            .expect("fresh choice")
            .candidate
            .runtime,
        "codex"
    );
    assert!(fresh.quota.is_none());

    let mut pressured = base_input();
    pressured
        .pools
        .iter_mut()
        .find(|pool| pool.runtime == "codex")
        .expect("Codex pool")
        .pool_pressure_basis_points = 10_000;
    let pressured = select(&pressured).expect("pressured selection");
    assert!(matches!(
        pressured
            .choice
            .as_ref()
            .map(|choice| choice.candidate.runtime.as_str()),
        Some("grok" | "cursor")
    ));
}

#[test]
fn exhausted_source_degrades_only_to_an_exact_authorized_pool() {
    let mut input = base_input();
    configure_exhausted_quota(&mut input, ExhaustionBehavior::Degrade, &["grok"]);

    let decision = select(&input).expect("authorized quota degrade");
    let choice = decision.choice.as_ref().expect("authorized alternative");
    assert_eq!(choice.candidate.runtime, "grok");
    assert_eq!(choice.reason, ChoiceReason::AuthorizedQuotaDegrade);
    assert!(decision
        .triggers
        .contains(&SelectionTrigger::QuotaExhaustion));
    let quota = decision.quota.as_ref().expect("quota provenance");
    assert_eq!(quota.source_pool, pool_reference("codex"));
    assert_eq!(quota.configured_behavior, ExhaustionBehavior::Degrade);
    assert_eq!(quota.disposition, QuotaDecisionDisposition::Degraded);
    assert_eq!(quota.selected_alternative.as_ref(), Some(&choice.candidate));
    assert!(quota
        .eligible_alternatives
        .iter()
        .all(|candidate| candidate.runtime == "grok"));
    assert!(decision
        .candidate_set
        .iter()
        .filter(|candidate| candidate.candidate.runtime == "cursor")
        .all(|candidate| candidate
            .ineligibility_reasons
            .iter()
            .any(|reason| { reason.code == IneligibilityCode::QuotaAlternativeNotAuthorized })));
}

#[test]
fn fail_closed_exhaustion_refuses_even_with_unrelated_eligible_catalogs() {
    let mut input = base_input();
    configure_exhausted_quota(&mut input, ExhaustionBehavior::FailClosed, &[]);

    let decision = select(&input).expect("quota fail closed");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
    assert_eq!(
        decision
            .quota
            .as_ref()
            .expect("quota provenance")
            .disposition,
        QuotaDecisionDisposition::FailClosed
    );
    assert!(decision.candidate_set.iter().all(|candidate| candidate
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::QuotaFailClosed)));
}

/// The source pool is closed by an operator hard ceiling / reserve floor rather
/// than by entitlement exhaustion: capacity remains, admission does not.
fn configure_limit_closed_quota(
    input: &mut SelectionInput,
    behavior: ExhaustionBehavior,
    authorized_runtimes: &[&str],
) {
    configure_exhausted_quota(input, behavior, authorized_runtimes);
    let source = pool_reference("codex");
    for pool in &mut input.pools {
        if pool.pool_reference.as_ref() == Some(&source) {
            pool.exhausted = false;
            pool.entitlement_remaining_units = 100;
            pool.admission_open = false;
            pool.limit_closed = true;
        }
    }
}

#[test]
fn limit_closed_source_fails_closed_and_never_routes_outside_its_authorization() {
    let mut input = base_input();
    configure_limit_closed_quota(&mut input, ExhaustionBehavior::FailClosed, &[]);

    let decision = select(&input).expect("limit closure fail closed");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(
        decision.choice.is_none(),
        "no spend outside the source pool"
    );
    let quota = decision.quota.as_ref().expect("quota provenance");
    assert_eq!(quota.disposition, QuotaDecisionDisposition::FailClosed);
    assert!(
        quota.reason.contains("operator limit"),
        "the refusal names the limit, not an exhausted entitlement: {}",
        quota.reason
    );
    assert!(decision.candidate_set.iter().all(|candidate| candidate
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::QuotaFailClosed)));
}

#[test]
fn limit_closed_source_degrades_only_to_an_explicitly_authorized_pool() {
    let mut input = base_input();
    configure_limit_closed_quota(&mut input, ExhaustionBehavior::Degrade, &["grok"]);

    let decision = select(&input).expect("authorized limit-closure degrade");
    let choice = decision.choice.as_ref().expect("authorized alternative");
    assert_eq!(choice.candidate.runtime, "grok");
    assert_eq!(choice.reason, ChoiceReason::AuthorizedQuotaDegrade);
    let quota = decision.quota.as_ref().expect("quota provenance");
    assert_eq!(quota.disposition, QuotaDecisionDisposition::Degraded);
    assert!(quota
        .eligible_alternatives
        .iter()
        .all(|candidate| candidate.runtime == "grok"));
    assert!(decision
        .candidate_set
        .iter()
        .filter(|candidate| candidate.candidate.runtime == "cursor")
        .all(|candidate| candidate
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::QuotaAlternativeNotAuthorized)));
}

#[test]
fn limit_closed_degrade_without_any_authorized_alternative_is_refused_as_input() {
    let mut input = base_input();
    configure_limit_closed_quota(&mut input, ExhaustionBehavior::Degrade, &[]);

    // A degrade policy with nothing authorized never reaches ordinary
    // selection: it is refused outright, exactly like an exhausted source.
    assert!(select(&input).is_err());
}

#[test]
fn a_limit_closed_authorized_alternative_is_not_a_fallback_either() {
    let mut input = base_input();
    configure_limit_closed_quota(&mut input, ExhaustionBehavior::Degrade, &["grok"]);
    let grok = pool_reference("grok");
    for pool in &mut input.pools {
        if pool.pool_reference.as_ref() == Some(&grok) {
            pool.admission_open = false;
            pool.limit_closed = true;
        }
    }

    let decision = select(&input).expect("both pools closed by limits");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
}

#[test]
fn limit_closure_without_closed_admission_or_a_configured_pool_is_invalid_input() {
    let mut open_admission = base_input();
    configure_limit_closed_quota(&mut open_admission, ExhaustionBehavior::FailClosed, &[]);
    for pool in &mut open_admission.pools {
        pool.admission_open = true;
    }
    assert!(select(&open_admission).is_err());

    let mut unconfigured = base_input();
    unconfigured.pools[0].limit_closed = true;
    unconfigured.pools[0].admission_open = false;
    assert!(select(&unconfigured).is_err());
}

#[test]
fn authorized_degrade_refuses_when_the_authorized_pool_fails_catalog_gate() {
    let mut input = base_input();
    configure_exhausted_quota(&mut input, ExhaustionBehavior::Degrade, &["grok"]);
    input
        .catalogs
        .iter_mut()
        .find(|catalog| catalog.runtime == "grok")
        .expect("Grok catalog")
        .models
        .iter_mut()
        .for_each(|model| model.available = false);

    let decision = select(&input).expect("no eligible authorized alternative");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
    let quota = decision.quota.expect("quota provenance");
    assert_eq!(
        quota.disposition,
        QuotaDecisionDisposition::RefusedNoEligibleAlternative
    );
    assert!(quota.eligible_alternatives.is_empty());
    assert!(quota.rejected_alternatives.iter().any(|alternative| {
        alternative.candidate.runtime == "grok"
            && alternative
                .reasons
                .iter()
                .any(|reason| reason.code == IneligibilityCode::CatalogUnavailable)
    }));
}

#[test]
fn unauthorized_debug_override_cannot_bypass_exhausted_pool_policy() {
    let mut input = base_input();
    configure_exhausted_quota(&mut input, ExhaustionBehavior::Degrade, &["grok"]);
    input.constraints.allow_debug_override = true;
    input.debug_override = Some(DebugOverride {
        candidate: CandidateKey {
            account_id: None,
            runtime: "cursor".to_string(),
            model: "cursor-composer-1".to_string(),
            effort: ReasoningEffort::High,
        },
        requested_by: "test operator".to_string(),
        reason: "verify quota authorization remains a hard gate".to_string(),
    });

    let decision = select(&input).expect("debug override refusal");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
    assert_eq!(
        decision
            .debug_override
            .as_ref()
            .expect("debug provenance")
            .disposition,
        DebugOverrideDisposition::Rejected
    );
    assert_eq!(
        decision
            .quota
            .as_ref()
            .expect("quota provenance")
            .disposition,
        QuotaDecisionDisposition::RefusedByExplicitOverride
    );
}

#[test]
fn marginal_cost_reorders_only_the_authorized_alternative_set() {
    let mut input = base_input();
    configure_exhausted_quota(&mut input, ExhaustionBehavior::Degrade, &["grok", "cursor"]);
    let first = select(&input)
        .expect("first quota choice")
        .choice
        .expect("first alternative")
        .candidate;
    input
        .pools
        .iter_mut()
        .find(|pool| pool.runtime == first.runtime)
        .expect("selected pool")
        .marginal_cost_microunits = 10_000_000_000;

    let second = select(&input)
        .expect("repriced quota choice")
        .choice
        .expect("repriced alternative")
        .candidate;
    assert_ne!(second.runtime, first.runtime);
    assert!(matches!(second.runtime.as_str(), "grok" | "cursor"));
}

#[test]
fn pool_pressure_cannot_bypass_class_fit_eligibility() {
    let mut input = base_input();
    input
        .pools
        .iter_mut()
        .find(|pool| pool.runtime == "codex")
        .expect("Codex pool")
        .pool_pressure_basis_points = 10_000;
    for catalog in input
        .catalogs
        .iter_mut()
        .filter(|catalog| catalog.runtime != "codex")
    {
        for model in &mut catalog.models {
            model.capabilities.task_classes.clear();
        }
    }
    let decision = select(&input).expect("class-fit constrained selection");
    assert_eq!(
        decision
            .choice
            .as_ref()
            .expect("eligible Codex choice")
            .candidate
            .runtime,
        "codex"
    );
}

#[test]
fn judgment_authority_uses_data_marked_strong_fallback_and_otherwise_fails_closed() {
    let mut strong = base_input();
    strong.task = TaskProfile {
        task_class: "review_gate".to_string(),
        risk: RiskLevel::Critical,
        boundedness: Boundedness::CrossCutting,
        context: ContextSize::Long,
        horizon: TaskHorizon::Long,
        authority_role: AuthorityRole::AcceptanceGate,
    };
    strong.catalogs = vec![catalog(
        "codex",
        "codex-gate-r1",
        "review_gate",
        AuthorityRole::AcceptanceGate,
        &[("gpt-5.6-sol", &[ReasoningEffort::Xhigh], true)],
    )];
    strong.pools = vec![pool("codex", 0)];
    let decision = select(&strong).expect("strong gate selection");
    assert_eq!(
        decision.choice.as_ref().expect("strong choice").reason,
        ChoiceReason::StrongestNoEvidenceJudgmentFallback
    );
    assert!(decision.candidate_set[0].strong_gate_fallback);

    let mut unknown = strong;
    unknown.catalogs = vec![catalog(
        "grok",
        "grok-gate-r1",
        "review_gate",
        AuthorityRole::AcceptanceGate,
        &[("grok-code-fast-1", &[ReasoningEffort::High], false)],
    )];
    unknown.pools = vec![pool("grok", 0)];
    let decision = select(&unknown).expect("unknown authority decision");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
}

#[test]
fn judgment_fallback_below_xhigh_remains_ineligible_despite_prior_declaration() {
    let mut input = base_input();
    input.task = TaskProfile {
        task_class: "review_gate".to_string(),
        risk: RiskLevel::Critical,
        boundedness: Boundedness::CrossCutting,
        context: ContextSize::Long,
        horizon: TaskHorizon::Long,
        authority_role: AuthorityRole::AcceptanceGate,
    };
    let prior = input
        .priors
        .models
        .iter_mut()
        .find(|prior| !prior.strong_gate_fallback_efforts.is_empty())
        .expect("dated prior with a strong-gate fallback");
    let mut low_class_fit = prior
        .class_fit
        .iter()
        .find(|class_fit| {
            class_fit.task_class == input.task.task_class
                && class_fit.effort == ReasoningEffort::Xhigh
        })
        .cloned()
        .expect("strong-gate prior has exact xhigh class-fit evidence");
    low_class_fit.effort = ReasoningEffort::Low;
    prior.class_fit.push(low_class_fit);
    prior.strong_gate_fallback_efforts = [ReasoningEffort::Low].into_iter().collect();
    let runtime = prior.runtime.clone();
    let model = prior.model.clone();
    let long_context = prior.long_context_eligible;
    input.catalogs = vec![catalog(
        &runtime,
        "malformed-low-gate-fallback",
        &input.task.task_class,
        input.task.authority_role,
        &[(model.as_str(), &[ReasoningEffort::Low], long_context)],
    )];
    input.pools = vec![pool(&runtime, 0)];
    input.outcomes.push(OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "verified-low-gate-outcome-fixture".to_string(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate: CandidateKey {
            account_id: None,
            runtime: runtime.clone(),
            model,
            effort: ReasoningEffort::Low,
        },
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 1,
        review_cost_microunits: 0,
        rework_cost_microunits: 0,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    });

    let decision = select(&input).expect("low judgment fallback decision");

    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
    assert!(!decision.candidate_set[0].strong_gate_fallback);
    assert!(decision.candidate_set[0]
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::MissingAuthorityEvidence));
}

#[test]
fn unknown_judgment_authority_never_uses_strong_fallback() {
    let mut input = base_input();
    input.task = TaskProfile {
        task_class: "review_gate".to_string(),
        risk: RiskLevel::Critical,
        boundedness: Boundedness::CrossCutting,
        context: ContextSize::Long,
        horizon: TaskHorizon::Long,
        authority_role: AuthorityRole::UnknownJudgment,
    };
    input.catalogs = vec![catalog(
        "codex",
        "codex-unknown-gate-r1",
        "review_gate",
        AuthorityRole::UnknownJudgment,
        &[("gpt-5.6-sol", &[ReasoningEffort::Xhigh], true)],
    )];
    input.pools = vec![pool("codex", 0)];

    let decision = select(&input).expect("unknown judgment decision");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
    assert!(!decision.candidate_set[0].strong_gate_fallback);
    assert!(decision.candidate_set[0]
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::UnknownJudgmentAuthority));
}

#[test]
fn eligible_debug_override_is_applied_and_recorded() {
    let mut input = base_input();
    input.constraints.allow_debug_override = true;
    input.debug_override = Some(DebugOverride {
        candidate: CandidateKey {
            account_id: None,
            runtime: "grok".to_string(),
            model: "grok-code-fast-1".to_string(),
            effort: ReasoningEffort::High,
        },
        requested_by: "test operator".to_string(),
        reason: "replay a bounded debug case".to_string(),
    });
    let decision = select(&input).expect("debug selection");
    assert_eq!(
        decision.choice.as_ref().expect("debug choice").reason,
        ChoiceReason::DebugOverride
    );
    assert_eq!(
        decision
            .debug_override
            .as_ref()
            .expect("debug provenance")
            .disposition,
        DebugOverrideDisposition::Applied
    );
    assert_eq!(decision.triggers, vec![SelectionTrigger::DebugOverride]);
}

#[test]
fn normalization_is_deterministic_across_input_order() {
    let input = base_input();
    let expected = select(&input).expect("ordered selection");
    let mut shuffled = input;
    shuffled.catalogs.reverse();
    shuffled.pools.reverse();
    for catalog in &mut shuffled.catalogs {
        catalog.models.reverse();
        for model in &mut catalog.models {
            model.supported_efforts.reverse();
        }
    }
    shuffled.priors.models.reverse();
    let actual = select(&shuffled).expect("shuffled selection");
    assert_eq!(actual, expected);
}

#[test]
fn retry_degrade_and_catalog_change_are_provenance_triggers() {
    let initial = select(&base_input()).expect("initial decision");
    let mut input = base_input();
    input.signals.retry_count = 1;
    input.signals.budget_signal = BudgetSignal::Degrade;
    input.signals.previous_choice = initial.choice.map(|choice| choice.candidate);
    input.signals.previous_catalog_digest = Some("0".repeat(64));
    let decision = select(&input).expect("dynamic selection");
    assert!(decision.triggers.contains(&SelectionTrigger::Retry));
    assert!(decision.triggers.contains(&SelectionTrigger::BudgetDegrade));
    assert!(decision.triggers.contains(&SelectionTrigger::CatalogChange));
    let previous = decision
        .normalized_input
        .signals
        .previous_choice
        .as_ref()
        .expect("same-run previous choice");
    let stay = decision
        .candidate_set
        .iter()
        .find(|evaluation| &evaluation.candidate == previous)
        .and_then(|evaluation| evaluation.score.as_ref())
        .expect("previous choice evaluation");
    assert_eq!(stay.switch_transition, ContextSwitchTransition::Stay);
    assert_eq!(stay.switch_cost_microunits, 0);
}

#[test]
fn observed_cost_feedback_requires_exact_lane_match() {
    use crate::supervise::AgentRole;

    let initial = select(&base_input()).expect("initial decision");
    let candidate = initial
        .choice
        .as_ref()
        .expect("initial choice")
        .candidate
        .clone();
    let shape = AssignmentShapeIdentity::v1("a".repeat(64)).expect("shape");
    let context = AcceptedTaskCostContext {
        role: AgentRole::Worker,
        assignment_shape_identity: shape.clone(),
    };
    let observation = AcceptedTaskCostObservation {
        lane: AcceptedTaskCostLane {
            role: AgentRole::Worker,
            task: base_input().task,
            assignment_shape_identity: shape,
            candidate: candidate.clone(),
        },
        cost_per_accepted_task_microunits: 9_000_001,
    };
    let expected_cost = |input: &SelectionInput| {
        select(input)
            .expect("cost feedback decision")
            .candidate_set
            .iter()
            .find(|evaluation| evaluation.candidate == candidate)
            .and_then(|evaluation| evaluation.score.as_ref())
            .expect("candidate score")
            .expected_total_cost_per_accepted_task_microunits
    };
    let baseline = expected_cost(&base_input());
    let mut exact = base_input();
    exact.signals.accepted_task_cost_context = Some(context);
    exact.signals.accepted_task_cost_observations = vec![observation.clone()];
    // Candidate identity, rather than the previous choice, determines attribution.
    assert!(exact.signals.previous_choice.is_none());
    assert_eq!(expected_cost(&exact), 9_000_001);
    for mismatch in 0..8 {
        let mut input = exact.clone();
        let lane = &mut input.signals.accepted_task_cost_observations[0].lane;
        match mismatch {
            0 => lane.candidate.runtime = "other-runtime".to_string(),
            1 => lane.candidate.model = "other-model".to_string(),
            2 => lane.candidate.effort = ReasoningEffort::Ultra,
            3 => lane.role = AgentRole::Researcher,
            4 => {
                lane.assignment_shape_identity =
                    AssignmentShapeIdentity::v1("b".repeat(64)).expect("different shape");
            }
            5 => lane.task.context = ContextSize::Long,
            6 => input.signals.accepted_task_cost_context = None,
            7 => input
                .signals
                .accepted_task_cost_observations
                .push(observation.clone()),
            _ => unreachable!(),
        }
        assert_eq!(expected_cost(&input), baseline, "mismatch {mismatch}");
    }
    let wire = serde_json::to_value(&exact).expect("serialize selection input");
    assert!(wire["signals"].get("accepted_task_cost_context").is_none());
    assert!(wire["signals"]
        .get("accepted_task_cost_observations")
        .is_none());
    let decoded: SelectionInput = serde_json::from_value(wire).expect("wire selection input");
    assert!(decoded.signals.accepted_task_cost_context.is_none());
    assert!(decoded.signals.accepted_task_cost_observations.is_empty());
    assert_eq!(expected_cost(&decoded), baseline);
}

#[test]
fn observed_cost_feedback_keeps_two_candidate_costs_separate() {
    use crate::supervise::AgentRole;

    let mut input = base_input();
    let decision = select(&input).expect("initial decision");
    let candidates = decision
        .candidate_set
        .iter()
        .filter(|evaluation| evaluation.score.is_some())
        .take(2)
        .map(|evaluation| evaluation.candidate.clone())
        .collect::<Vec<_>>();
    assert_eq!(candidates.len(), 2);
    let shape = AssignmentShapeIdentity::v1("a".repeat(64)).expect("shape");
    input.signals.accepted_task_cost_context = Some(AcceptedTaskCostContext {
        role: AgentRole::Worker,
        assignment_shape_identity: shape.clone(),
    });
    input.signals.accepted_task_cost_observations = candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| AcceptedTaskCostObservation {
            lane: AcceptedTaskCostLane {
                role: AgentRole::Worker,
                task: input.task.clone(),
                assignment_shape_identity: shape.clone(),
                candidate: candidate.clone(),
            },
            cost_per_accepted_task_microunits: 9_000_001 + index as u64,
        })
        .collect();
    input.signals.previous_choice = Some(candidates[1].clone());
    let decision = select(&input).expect("lane-bound decision");
    for (index, candidate) in candidates.iter().enumerate() {
        let cost = decision
            .candidate_set
            .iter()
            .find(|evaluation| &evaluation.candidate == candidate)
            .and_then(|evaluation| evaluation.score.as_ref())
            .expect("candidate score")
            .expected_total_cost_per_accepted_task_microunits;
        assert_eq!(cost, 9_000_001 + index as u64);
    }
}

#[test]
fn accepted_task_cost_ledger_includes_every_cost_class() {
    let mut input = base_input();
    let candidate = CandidateKey {
        account_id: None,
        runtime: "grok".to_string(),
        model: "grok-code-fast-1".to_string(),
        effort: ReasoningEffort::High,
    };
    input.outcomes.push(OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "attempt-1".to_string(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate: candidate.clone(),
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 1,
        review_cost_microunits: 2,
        rework_cost_microunits: 3,
        rereview_cost_microunits: 4,
        environment_cost_microunits: 5,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    });
    let decision = select(&input).expect("ledger selection");
    let ledger = &decision
        .candidate_set
        .iter()
        .find(|evaluation| evaluation.candidate == candidate)
        .expect("Grok evaluation")
        .ledger;
    assert_eq!(ledger.total_cycle_cost_microunits, 15);
    assert_eq!(ledger.accepted, 1);
}

#[test]
fn native_environment_rejection_allows_exactly_one_data_declared_fallback() {
    let mut input = base_input();
    let rejected = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    input.signals.previous_choice = Some(rejected.clone());
    input.signals.environment_rejections = vec![EnvironmentRejectionState {
        candidate: rejected,
        rejection_code: "native_multiagent_v2_model_rejected".to_string(),
        evidence_id: "environment-evidence-1".to_string(),
        fallback_transition_used: false,
    }];
    let decision = select(&input).expect("environment fallback");
    assert_eq!(
        decision.choice.as_ref().expect("fallback choice").reason,
        ChoiceReason::OneShotEnvironmentFallback
    );
    let transition = decision.environment_fallback.expect("fallback provenance");
    assert_eq!(transition.transition_ordinal, 1);
    assert_eq!(transition.maximum_transitions, 1);
    let choice = decision.choice.as_ref().expect("fallback choice evidence");
    assert_eq!(
        choice.switch_transition,
        ContextSwitchTransition::ModelChangeSameRuntime
    );
    assert_eq!(choice.configured_switch_cost_microunits, 10_000);
    assert!(choice.applied_switch_cost_microunits > 0);
    assert!(choice.switch_cost_microunits > 0);

    input.signals.environment_rejections[0].fallback_transition_used = true;
    let second = select(&input).expect("post-fallback selection");
    assert!(second.environment_fallback.is_none());
}

#[test]
fn malformed_pool_pressure_is_rejected() {
    let mut input = base_input();
    input.pools[0].pool_pressure_basis_points = 10_001;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(_))
    ));
}

#[test]
fn reset_remaining_basis_points_out_of_range_is_rejected() {
    let mut input = base_input();
    input.pools[0].reset_remaining_basis_points = Some(10_001);
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(_))
    ));
}

#[test]
fn expected_burn_before_reset_basis_points_out_of_range_is_rejected() -> anyhow::Result<()> {
    let mut input = base_input();
    let receipt = loaded_policy_test_receipt()?;
    input.pools[0].expected_burn_before_reset_basis_points = Some(10_001);
    for routing in [None, Some(&receipt)] {
        let result = select_with_loaded_routing_policy(&input, &[], routing);
        assert!(matches!(
            result,
            Err(SelectionError::InvalidInput(message))
                if message.contains("expected_burn_before_reset_basis_points")
        ));
    }
    Ok(())
}

#[test]
fn reset_aware_scarcity_scales_bounded_pools_and_never_discounts_exhausted() {
    let mut p = pool("codex", 0);
    p.entitlement_capacity_units = 100;
    p.entitlement_remaining_units = 50; // 50% used -> raw scarcity = 5000 bp
    assert_eq!(
        super::selector::effective_entitlement_scarcity_bp(&p).expect("unadjusted"),
        5_000
    );

    // Imminent reset (10% window remaining) lowers effective scarcity so quota is used before expiring
    p.reset_remaining_basis_points = Some(1_000);
    assert_eq!(
        super::selector::effective_entitlement_scarcity_bp(&p).expect("near reset"),
        500
    );

    // Full window remaining (100%) preserves full scarcity
    p.reset_remaining_basis_points = Some(10_000);
    assert_eq!(
        super::selector::effective_entitlement_scarcity_bp(&p).expect("full window"),
        5_000
    );

    // Explicitly exhausted legacy pool (exhausted=true with remaining > 0) is NEVER discounted
    p.entitlement_remaining_units = 50;
    p.exhausted = true;
    p.reset_remaining_basis_points = Some(0);
    assert_eq!(
        super::selector::effective_entitlement_scarcity_bp(&p).expect("explicitly exhausted"),
        5_000
    );

    // Exhausted pool (0 remaining units) is NEVER discounted even with Some(0)
    p.entitlement_remaining_units = 0;
    p.exhausted = true;
    p.reset_remaining_basis_points = Some(0);
    assert_eq!(
        super::selector::effective_entitlement_scarcity_bp(&p).expect("exhausted"),
        10_000
    );
}

#[test]
fn selector_prefers_pool_closer_to_reset_and_keeps_exhausted_ineligible() {
    // Baseline vs None equivalence
    let mut baseline = base_input();
    for p in &mut baseline.pools {
        p.entitlement_capacity_units = 100;
        p.entitlement_remaining_units = 40;
    }
    let baseline_res = select(&baseline).expect("baseline selection");
    let baseline_choice = baseline_res.choice.as_ref().expect("baseline choice");

    // Give two identical pools different reset timings: pool closer to reset gets lower scarcity cost
    let mut near_reset_input = baseline.clone();
    near_reset_input
        .pools
        .iter_mut()
        .find(|p| p.runtime == baseline_choice.candidate.runtime)
        .expect("chosen pool")
        .reset_remaining_basis_points = Some(1_000);
    let near_reset_res = select(&near_reset_input).expect("near-reset selection");
    let near_choice = near_reset_res.choice.as_ref().expect("near choice");
    let baseline_score = baseline_res
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == baseline_choice.candidate)
        .and_then(|eval| eval.score.as_ref())
        .expect("baseline candidate score");
    let near_score = near_reset_res
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == near_choice.candidate)
        .and_then(|eval| eval.score.as_ref())
        .expect("near candidate score");
    assert!(
        near_score.entitlement_scarcity_cost_microunits
            < baseline_score.entitlement_scarcity_cost_microunits,
        "pool closer to reset must receive strictly lower entitlement scarcity cost"
    );

    // Exhausted pool remains ineligible even when reset_remaining_basis_points == Some(0)
    let mut exhausted_input = baseline.clone();
    for p in &mut exhausted_input.pools {
        p.entitlement_remaining_units = 0;
        p.exhausted = true;
        p.reset_remaining_basis_points = Some(0);
    }
    let exhausted_res = select(&exhausted_input).expect("exhausted selection");
    assert!(
        exhausted_res.choice.is_none(),
        "exhausted pools must remain ineligible regardless of reset_remaining_basis_points"
    );
}

#[test]
fn malformed_prior_dataset_published_date_is_rejected() {
    let mut input = base_input();
    input.priors.published_on = "2026-8-21".to_string();
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("priors.published_on must be a valid YYYY-MM-DD calendar date")
    ));
}

#[test]
fn invalid_objective_profile_calendar_date_is_rejected() {
    let mut input = base_input();
    input.priors.objective_profiles[0].effective_date = "2026-02-30".to_string();
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("objective_profile.effective_date must be a valid YYYY-MM-DD calendar date")
    ));
}

#[test]
fn invalid_prior_observation_calendar_date_is_rejected() {
    let mut input = base_input();
    input.priors.models[0].observed_on = "2026-13-01".to_string();
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("prior.observed_on must be a valid YYYY-MM-DD calendar date")
    ));
}

#[test]
fn empty_debug_requester_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.constraints.allow_debug_override = true;
    input.debug_override = Some(DebugOverride {
        candidate: CandidateKey {
            account_id: None,
            runtime: input.catalogs[0].runtime.clone(),
            model: input.catalogs[0].models[0].model.clone(),
            effort: input.catalogs[0].models[0].supported_efforts[0],
        },
        requested_by: String::new(),
        reason: "bounded replay".to_string(),
    });
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("debug_override.requested_by must be non-empty and trimmed")
    ));
}

#[test]
fn empty_debug_reason_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.constraints.allow_debug_override = true;
    input.debug_override = Some(DebugOverride {
        candidate: CandidateKey {
            account_id: None,
            runtime: input.catalogs[0].runtime.clone(),
            model: input.catalogs[0].models[0].model.clone(),
            effort: input.catalogs[0].models[0].supported_efforts[0],
        },
        requested_by: "test operator".to_string(),
        reason: String::new(),
    });
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("debug_override.reason must be non-empty and trimmed")
    ));
}

#[test]
fn unknown_catalog_boundedness_member_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.catalogs[0].models[0]
        .capabilities
        .boundedness
        .insert(Boundedness::Unknown);
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("capabilities.boundedness must not contain unknown")
    ));
}

#[test]
fn unknown_catalog_maximum_risk_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.catalogs[0].models[0].capabilities.maximum_risk = RiskLevel::Unknown;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("capabilities.maximum_risk must be known")
    ));
}

#[test]
fn unknown_catalog_maximum_context_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.catalogs[0].models[0].capabilities.maximum_context = ContextSize::Unknown;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("capabilities.maximum_context must be known")
    ));
}

#[test]
fn unknown_catalog_maximum_horizon_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.catalogs[0].models[0].capabilities.maximum_horizon = TaskHorizon::Unknown;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message))
            if message.contains("capabilities.maximum_horizon must be known")
    ));
}

#[test]
fn unknown_task_risk_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.task.risk = RiskLevel::Unknown;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message)) if message.contains("task.risk must be known")
    ));
}

#[test]
fn unknown_task_boundedness_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.task.boundedness = Boundedness::Unknown;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message)) if message.contains("task.boundedness must be known")
    ));
}

#[test]
fn unknown_task_context_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.task.context = ContextSize::Unknown;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message)) if message.contains("task.context must be known")
    ));
}

#[test]
fn unknown_task_horizon_is_rejected_before_candidate_evaluation() {
    let mut input = base_input();
    input.task.horizon = TaskHorizon::Unknown;
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message)) if message.contains("task.horizon must be known")
    ));
}

#[test]
fn duplicate_supported_efforts_are_canonicalized_as_set_membership() {
    let canonical = base_input();
    let mut repeated = canonical.clone();
    let effort = repeated.catalogs[0].models[0].supported_efforts[0];
    repeated.catalogs[0].models[0]
        .supported_efforts
        .extend([effort, effort]);

    assert_eq!(
        select(&repeated).expect("repeated effort advertisement"),
        select(&canonical).expect("canonical effort advertisement")
    );
}

#[test]
fn conflicting_duplicate_outcome_attempt_ids_fail_independent_of_order() {
    let mut input = base_input();
    let candidate = input.catalogs[0].models[0].model.clone();
    let candidate = CandidateKey {
        account_id: None,
        runtime: input.catalogs[0].runtime.clone(),
        model: candidate,
        effort: input.catalogs[0].models[0].supported_efforts[0],
    };
    let accepted = OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "duplicate-attempt".to_string(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate: candidate.clone(),
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 10,
        review_cost_microunits: 20,
        rework_cost_microunits: 0,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    };
    let mut rejected = accepted.clone();
    rejected.result = OutcomeResult::Rejected;
    rejected.failure_class = Some(FailureClass::ModelQuality);
    rejected.execution_cost_microunits = 99;
    input.outcomes = vec![accepted.clone(), rejected.clone()];
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message)) if message.contains("duplicate attempt_id")
    ));

    input.outcomes = vec![rejected, accepted];
    assert!(matches!(
        select(&input),
        Err(SelectionError::InvalidInput(message)) if message.contains("duplicate attempt_id")
    ));
}

#[test]
fn operational_costs_are_normalized_per_accepted_task() {
    let mut input = base_input();
    for pool in &mut input.pools {
        pool.marginal_cost_microunits = 9_001;
    }
    let decision = select(&input).expect("operational-cost decision");
    let choice = decision.choice.as_ref().expect("operational-cost choice");
    let score = decision
        .candidate_set
        .iter()
        .find(|candidate| candidate.candidate == choice.candidate)
        .and_then(|candidate| candidate.score.as_ref())
        .expect("operational-cost score");
    let quality = u128::from(score.posterior_quality_basis_points);
    let expected = (u128::from(9_001u64) * 10_000).div_ceil(quality);
    assert_eq!(score.marginal_cost_microunits, expected as u64);
}

#[test]
fn ambiguous_semantic_keys_are_rejected_independent_of_order() {
    let mut objective = base_input();
    let mut duplicate_profile = objective.priors.objective_profiles[0].clone();
    duplicate_profile.minimum_quality_basis_points = duplicate_profile
        .minimum_quality_basis_points
        .saturating_sub(1);
    objective.priors.objective_profiles.push(duplicate_profile);
    assert!(matches!(
        select(&objective),
        Err(SelectionError::InvalidInput(_))
    ));
    objective.priors.objective_profiles.reverse();
    assert!(matches!(
        select(&objective),
        Err(SelectionError::InvalidInput(_))
    ));

    let mut class_fit = base_input();
    {
        let prior = class_fit
            .priors
            .models
            .iter_mut()
            .find(|prior| !prior.class_fit.is_empty())
            .expect("class-fit prior");
        let mut duplicate_class_fit = prior.class_fit[0].clone();
        duplicate_class_fit.quality_basis_points =
            duplicate_class_fit.quality_basis_points.saturating_sub(1);
        prior.class_fit.push(duplicate_class_fit);
    }
    assert!(matches!(
        select(&class_fit),
        Err(SelectionError::InvalidInput(_))
    ));
    class_fit
        .priors
        .models
        .iter_mut()
        .find(|prior| prior.class_fit.len() > 1)
        .expect("duplicated class-fit prior")
        .class_fit
        .reverse();
    assert!(matches!(
        select(&class_fit),
        Err(SelectionError::InvalidInput(_))
    ));

    let mut authority = base_input();
    {
        let prior = authority
            .priors
            .models
            .iter_mut()
            .find(|prior| !prior.class_fit.is_empty())
            .expect("class-fit prior for authority fixture");
        let class_fit = &prior.class_fit[0];
        let evidence = AuthorityEvidencePrior {
            task_class: class_fit.task_class.clone(),
            role: AuthorityRole::AcceptanceGate,
            effort: class_fit.effort,
            quality_basis_points: class_fit.quality_basis_points,
            sample_size: class_fit.sample_size,
        };
        let mut duplicate_authority = evidence.clone();
        duplicate_authority.sample_size = duplicate_authority.sample_size.saturating_add(1);
        prior.authority_evidence.push(evidence);
        prior.authority_evidence.push(duplicate_authority);
    }
    assert!(matches!(
        select(&authority),
        Err(SelectionError::InvalidInput(_))
    ));
    authority
        .priors
        .models
        .iter_mut()
        .find(|prior| prior.authority_evidence.len() > 1)
        .expect("duplicated authority prior")
        .authority_evidence
        .reverse();
    assert!(matches!(
        select(&authority),
        Err(SelectionError::InvalidInput(_))
    ));

    let mut fallback = base_input();
    {
        let prior = fallback
            .priors
            .models
            .iter_mut()
            .find(|prior| !prior.one_shot_environment_fallbacks.is_empty())
            .expect("environment fallback prior");
        let mut duplicate_fallback = prior.one_shot_environment_fallbacks[0].clone();
        duplicate_fallback.target_effort = ReasoningEffort::Xhigh;
        prior
            .one_shot_environment_fallbacks
            .push(duplicate_fallback);
    }
    assert!(matches!(
        select(&fallback),
        Err(SelectionError::InvalidInput(_))
    ));
    fallback
        .priors
        .models
        .iter_mut()
        .find(|prior| prior.one_shot_environment_fallbacks.len() > 1)
        .expect("duplicated environment fallback prior")
        .one_shot_environment_fallbacks
        .reverse();
    assert!(matches!(
        select(&fallback),
        Err(SelectionError::InvalidInput(_))
    ));

    let mut rejection = base_input();
    let candidate = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    rejection.signals.environment_rejections = vec![
        EnvironmentRejectionState {
            candidate: candidate.clone(),
            rejection_code: "native_rejection".to_string(),
            evidence_id: "evidence-a".to_string(),
            fallback_transition_used: false,
        },
        EnvironmentRejectionState {
            candidate,
            rejection_code: "native_rejection".to_string(),
            evidence_id: "evidence-b".to_string(),
            fallback_transition_used: true,
        },
    ];
    assert!(matches!(
        select(&rejection),
        Err(SelectionError::InvalidInput(_))
    ));
    rejection.signals.environment_rejections.reverse();
    assert!(matches!(
        select(&rejection),
        Err(SelectionError::InvalidInput(_))
    ));
}

#[test]
fn cost_and_score_overflow_fail_closed() {
    let mut prior_cost = base_input();
    for prior in &mut prior_cost.priors.models {
        for class_fit in &mut prior.class_fit {
            class_fit.execution_cost_microunits = u64::MAX;
            class_fit.review_cost_microunits = 1;
        }
    }
    assert!(matches!(
        select(&prior_cost),
        Err(SelectionError::InvalidInput(message)) if message.contains("prior cycle cost overflowed")
    ));

    let mut total_score = base_input();
    for pool in &mut total_score.pools {
        pool.marginal_cost_microunits = u64::MAX;
    }
    assert!(matches!(
        select(&total_score),
        Err(SelectionError::InvalidInput(message)) if message.contains("overflowed")
    ));
}

#[test]
fn prohibited_debug_override_is_rejected_and_fails_closed() {
    let mut input = base_input();
    input.catalogs[0].models.push(CatalogModel {
        model: "gpt-5.6-terra".to_string(),
        available: true,
        access: None,
        supported_efforts: vec![ReasoningEffort::High],
        capabilities: capabilities("localized_code_change", AuthorityRole::TerminalLeaf, false),
    });
    let prohibited = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-terra".to_string(),
        effort: ReasoningEffort::High,
    };
    input.constraints.allow_debug_override = true;
    input.debug_override = Some(DebugOverride {
        candidate: prohibited.clone(),
        requested_by: "test operator".to_string(),
        reason: "prove a policy prohibition cannot be bypassed".to_string(),
    });

    let decision = select(&input).expect("prohibited debug decision");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.choice.is_none());
    assert_eq!(
        decision
            .debug_override
            .as_ref()
            .expect("debug provenance")
            .disposition,
        DebugOverrideDisposition::Rejected
    );
    let evaluation = decision
        .candidate_set
        .iter()
        .find(|evaluation| evaluation.candidate == prohibited)
        .expect("prohibited candidate evaluation");
    assert!(evaluation
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::PolicyProhibited));
}

#[test]
fn catalog_withdrawal_reselects_deterministically() {
    let initial = select(&base_input()).expect("initial decision");
    let previous = initial
        .choice
        .as_ref()
        .expect("initial choice")
        .candidate
        .clone();
    let mut withdrawn = base_input();
    withdrawn
        .catalogs
        .iter_mut()
        .find(|catalog| catalog.runtime == previous.runtime)
        .expect("selected runtime catalog")
        .models
        .retain(|model| model.model != previous.model);
    withdrawn.signals.previous_choice = Some(previous.clone());
    withdrawn.signals.previous_catalog_digest = Some(initial.input_digests.catalogs.value);

    let first = select(&withdrawn).expect("withdrawal decision");
    let replay = select(&withdrawn).expect("withdrawal replay");
    assert_eq!(first, replay);
    assert!(first.triggers.contains(&SelectionTrigger::CatalogChange));
    assert_ne!(
        first.choice.as_ref().expect("replacement choice").candidate,
        previous
    );
    let replacement = first.choice.as_ref().expect("replacement evidence");
    assert!(matches!(
        replacement.switch_transition,
        ContextSwitchTransition::ModelChangeSameRuntime | ContextSwitchTransition::RuntimeChange
    ));
    assert!(replacement.configured_switch_cost_microunits > 0);
    assert!(replacement.applied_switch_cost_microunits > 0);
    assert!(replacement.switch_cost_microunits > 0);
}

#[test]
fn normalized_input_is_a_self_contained_replay_fixture() {
    let decision = select(&base_input()).expect("initial decision");
    let replay = select(&decision.normalized_input).expect("provenance replay");
    assert_eq!(replay, decision);
}

#[test]
fn quota_provenance_round_trips_and_is_required_by_the_strict_artifact_schema() {
    let mut input = base_input();
    configure_exhausted_quota(&mut input, ExhaustionBehavior::Degrade, &["grok"]);
    let decision = select(&input).expect("quota decision");
    let bytes = serde_json::to_vec(&decision).expect("serialize quota decision");
    let decoded = serde_json::from_slice::<SelectionProvenance>(&bytes)
        .expect("strict quota provenance round trip");
    assert_eq!(decoded, decision);
    assert_eq!(decoded.schema_version, 4);

    let schema = selection_event_schema_value();
    let provenance = &schema["properties"]["provenance"];
    let required = provenance["required"].as_array().expect("required fields");
    assert!(required.iter().any(|field| field == "quota"));
    let runtime_pool = &provenance["properties"]["runtime_operations"]["items"];
    let pool_required = runtime_pool["required"]
        .as_array()
        .expect("runtime pool required fields");
    for field in [
        "pool_reference",
        "pool_kind",
        "exhausted",
        "exhaustion_behavior",
        "authorized_alternatives",
        "observation_source",
        "marginal_cost_microunits",
    ] {
        assert!(pool_required.iter().any(|required| required == field));
    }
}

#[test]
fn schema_v3_without_canonical_switch_evidence_is_rejected() {
    let decision = select(&base_input()).expect("schema-v4 decision");
    let mut value = serde_json::to_value(decision).expect("selector JSON");
    let object = value.as_object_mut().expect("selector object");
    object.insert("schema_version".to_string(), serde_json::json!(3));
    object.remove("provided_switch_cost_evidence");
    object["input_digests"]
        .as_object_mut()
        .expect("input digests")
        .remove("switch_cost_evidence");
    for candidate in object["candidate_set"]
        .as_array_mut()
        .expect("candidate set")
    {
        if let Some(score) = candidate["score"].as_object_mut() {
            for field in [
                "switch_cost_origin",
                "switch_cost_estimate",
                "configured_switch_cost_origin",
                "applied_switch_cost_microunits",
            ] {
                score.remove(field);
            }
        }
    }
    if let Some(choice) = object["choice"].as_object_mut() {
        for field in [
            "switch_cost_origin",
            "switch_cost_estimate",
            "configured_switch_cost_origin",
            "applied_switch_cost_microunits",
        ] {
            choice.remove(field);
        }
    }
    for runner in object["runner_up_scores"]
        .as_array_mut()
        .expect("runner ups")
    {
        let runner = runner.as_object_mut().expect("runner-up object");
        for field in [
            "switch_cost_origin",
            "switch_cost_estimate",
            "configured_switch_cost_origin",
            "applied_switch_cost_microunits",
        ] {
            runner.remove(field);
        }
    }

    assert!(serde_json::from_value::<SelectionProvenance>(value).is_err());
}

#[test]
fn historical_schema_v1_without_quota_fields_remains_readable() {
    let decision = select(&base_input()).expect("legacy-compatible decision");
    let mut value = serde_json::to_value(decision).expect("selector JSON");
    let object = value.as_object_mut().expect("selector object");
    object.insert("schema_version".to_string(), serde_json::json!(1));
    object.remove("quota");
    object
        .get_mut("normalized_input")
        .and_then(serde_json::Value::as_object_mut)
        .expect("normalized input")
        .remove("quota_source");
    for collection in ["normalized_input", "runtime_operations"] {
        let pools = if collection == "normalized_input" {
            object[collection]["pools"]
                .as_array_mut()
                .expect("normalized pools")
        } else {
            object[collection]
                .as_array_mut()
                .expect("runtime operations")
        };
        for pool in pools {
            let pool = pool.as_object_mut().expect("pool object");
            for field in [
                "pool_reference",
                "pool_kind",
                "entitlement_bounded",
                "exhausted",
                "exhaustion_behavior",
                "authorized_alternatives",
                "observation_source",
            ] {
                pool.remove(field);
            }
        }
    }
    for candidate in object["candidate_set"]
        .as_array_mut()
        .expect("candidate set")
    {
        candidate
            .as_object_mut()
            .expect("candidate object")
            .remove("quota");
    }

    let decoded = serde_json::from_value::<SelectionProvenance>(value)
        .expect("historical schema-v1 selector event");
    assert_eq!(decoded.schema_version, 1);
    assert!(decoded.quota.is_none());
    assert!(decoded.candidate_set.iter().all(|candidate| {
        candidate.quota.disposition == QuotaCandidateDisposition::LegacyUnconfigured
    }));
}

#[test]
fn legacy_unconfigured_zero_remaining_pool_still_fails_exhausted() {
    let mut input = base_input();
    input.constraints.allowed_runtimes = ["codex".to_string()].into_iter().collect();
    let codex = input
        .pools
        .iter_mut()
        .find(|pool| pool.runtime == "codex")
        .expect("Codex pool");
    codex.entitlement_remaining_units = 0;
    codex.exhausted = false;

    let decision = select(&input).expect("legacy exhaustion decision");
    assert_eq!(decision.status, DecisionStatus::FailClosed);
    assert!(decision.quota.is_none());
    assert!(decision
        .candidate_set
        .iter()
        .filter(|candidate| candidate.candidate.runtime == "codex")
        .all(|candidate| candidate
            .ineligibility_reasons
            .iter()
            .any(|reason| { reason.code == IneligibilityCode::EntitlementExhausted })));
}

fn rust_source_excluding_cfg_test(source: &str) -> String {
    let mut output = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(idx) = rest.find("#[cfg(test)]") {
        output.push_str(&rest[..idx]);
        rest = rest[idx + "#[cfg(test)]".len()..].trim_start();
        rest = skip_following_rust_item(rest);
    }
    output.push_str(rest);
    output
}

fn skip_following_rust_item(source: &str) -> &str {
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut seen_brace = false;
    let mut in_string = None;
    let mut escaped = false;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(quote) = in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == quote {
                in_string = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'/' if bytes[i..].starts_with(b"//") => {
                i = source[i..].find('\n').map_or(bytes.len(), |end| i + end);
            }
            b'/' if bytes[i..].starts_with(b"/*") => {
                i += 2;
                let mut comment_depth = 1;
                while i < bytes.len() && comment_depth > 0 {
                    if bytes[i..].starts_with(b"/*") {
                        comment_depth += 1;
                        i += 2;
                    } else if bytes[i..].starts_with(b"*/") {
                        comment_depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                in_string = Some(c);
                i += 1;
            }
            b'\'' => {
                // A lifetime starts with an apostrophe but has no closing quote.
                if source[i + 1..].chars().next().is_some_and(|ch| {
                    ch == '\\' || bytes.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
                }) {
                    in_string = Some(c);
                }
                i += 1;
            }
            b'{' => {
                depth += 1;
                seen_brace = true;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if seen_brace && depth == 0 {
                    return &source[i..];
                }
            }
            b';' if !seen_brace && depth == 0 => return &source[i + 1..],
            _ => i += 1,
        }
    }
    &source[i..]
}

#[test]
fn cfg_test_item_skips_comments_lifetimes_and_char_literals() {
    let source = r#"
#[cfg(test)]
mod tests {
    // This item's comment contains }
    /* } /* nested comment */ still inside the comment's braces } */
    fn helper<'a>(value: &'a str) -> &'a str {
        let _chars = ['}', '\'', 'é'];
        value
    }
}
const PRODUCTION: &str = "visible";
"#;
    assert_eq!(
        rust_source_excluding_cfg_test(source).trim(),
        r#"const PRODUCTION: &str = "visible";"#
    );
}

#[test]
fn automatic_policy_and_bridge_contain_no_model_slug_constants() {
    let automatic_sources = [
        include_str!("selector.rs"),
        include_str!("../supervise/selection_bridge.rs"),
        include_str!("../optimizer/evaluation_fn.rs"),
        include_str!("../optimizer/seed_evidence.rs"),
    ]
    .into_iter()
    .map(rust_source_excluding_cfg_test)
    .collect::<Vec<_>>()
    .join("\n");
    for slug in [
        "gpt-5.6-sol",
        "gpt-5.6-terra",
        "gpt-5.6-luna",
        "grok-code-fast-1",
        "cursor-composer-1",
    ] {
        assert!(
            !automatic_sources.contains(slug),
            "automatic Rust policy path hardcodes model slug {slug}"
        );
    }
}

#[test]
fn production_sources_contain_no_pinned_model_generations_or_fixture_paths() {
    let sources = [
        include_str!("selector.rs"),
        include_str!("../supervise/model_policy.rs"),
        include_str!("../supervise/selection_bridge.rs"),
        include_str!("../optimizer/seed_evidence.rs"),
        include_str!("../optimizer/objective.rs"),
        include_str!("../runtime_adapter/claude.rs"),
        include_str!("../llm/provider.rs"),
        include_str!("../runtime_adapter/grok/identity.rs"),
        include_str!("../supervise/grok_acp_qualification.rs"),
        include_str!("../../../account-manager/src/providers/claude_code.rs"),
        include_str!("../../../account-manager/src/account_authority/vm_relay.rs"),
    ]
    .into_iter()
    .map(rust_source_excluding_cfg_test)
    .collect::<Vec<_>>()
    .join("\n");
    for banned in [
        "grok-4.6",
        "grok-4.7",
        "claude-sonnet-4-6",
        "claude-haiku-4-5",
        "gpt-5.6-sol",
        "gpt-5.6-luna",
        "gpt-5.6-terra",
        "gpt-6.1-sol",
        "CLAUDE_MANAGED_AUXILIARY_MODEL",
        "DEFAULT_TERMINAL_",
    ] {
        assert!(
            !sources.contains(banned),
            "production source hardcodes pinned model identifier {banned}"
        );
    }
    // Assembled so this guard's own source does not trip the scan.
    let fixture_dir = ["tests/fixtures/", "model-data"].concat();
    assert!(
        !sources.contains(&fixture_dir),
        "production source references the test-only model-data fixtures"
    );
}

#[test]
fn production_prior_baseline_is_schema_and_objective_profiles_only() {
    let priors =
        super::selector::production_built_in_prior_dataset().expect("shipped baseline parses");
    validate_prior_dataset(&priors).expect("shipped baseline validates");
    assert!(priors.models.is_empty());
    assert_eq!(priors.revision, "baseline.1");
    assert!(priors.public_benchmarks.is_empty());
    assert_eq!(priors.objective_profiles.len(), 1);
    assert_eq!(
        priors.objective_profiles[0].name,
        "accepted-task-total-cost"
    );
    assert_eq!(priors.objective_profiles[0].version, 3);
}

#[test]
fn multi_runtime_priors_remove_hardcoded_role_locks_while_keeping_fail_closed_boundaries() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    validate_prior_dataset(&priors).expect("valid built-in priors");
    let find_prior = |runtime: &str, model: &str| {
        priors
            .models
            .iter()
            .find(|prior| prior.runtime == runtime && prior.model == model)
            .unwrap_or_else(|| panic!("missing prior for {runtime}/{model}"))
    };

    for (runtime, model) in [
        ("claude-code", "claude-sonnet-4-6"),
        ("claude-code", "claude-opus-4-6"),
        ("vibe", "mistral-large-4-0"),
    ] {
        let prior = find_prior(runtime, model);
        assert!(!prior.prohibited);
        assert!(prior.long_context_eligible);
        assert!(!prior
            .prohibited_authority_roles
            .contains(&AuthorityRole::Delegating));
        assert!(!prior
            .prohibited_authority_roles
            .contains(&AuthorityRole::AcceptanceGate));
        assert!(!prior
            .prohibited_authority_roles
            .contains(&AuthorityRole::ReviewAuditor));
        assert!(!prior
            .prohibited_authority_roles
            .contains(&AuthorityRole::TerminalLeaf));
    }

    let agy = find_prior("antigravity", "gemini-4-neon-high");
    assert!(!agy.prohibited);
    assert!(
        agy.prohibited_authority_roles.is_empty(),
        "antigravity/gemini-4-neon-high must not hardcode prohibited authority roles: {:?}",
        agy.prohibited_authority_roles
    );
    let agy_carbon = find_prior("antigravity", "gemini-4-carbon-medium");
    assert!(!agy_carbon.prohibited);
    assert!(agy_carbon.prohibited_authority_roles.is_empty());
    let ds_flash = find_prior("deepseek", "deepseek-v4-1-flash-1017");
    assert!(!ds_flash.prohibited);
    assert!(ds_flash.prohibited_authority_roles.is_empty());
}

#[test]
fn multi_runtime_cost_quality_and_usage_pressure_switch_selection() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    let make_catalog = |runtime: &str, authority: AuthorityRole| {
        let models = priors
            .models
            .iter()
            .filter(|prior| prior.runtime == runtime && !prior.prohibited)
            .map(|prior| {
                let mut efforts: Vec<ReasoningEffort> =
                    prior.class_fit.iter().map(|fit| fit.effort).collect();
                efforts.sort();
                efforts.dedup();
                let ceiling = prior
                    .task_shape_ceiling
                    .as_ref()
                    .expect("built-in prior ceiling");
                CatalogModel {
                    model: prior.model.clone(),
                    available: true,
                    access: None,
                    supported_efforts: efforts,
                    capabilities: CandidateCapabilities {
                        task_classes: prior
                            .class_fit
                            .iter()
                            .map(|fit| fit.task_class.clone())
                            .collect(),
                        authority_roles: [authority].into_iter().collect(),
                        boundedness: ceiling.boundedness.clone(),
                        maximum_risk: ceiling.maximum_risk,
                        maximum_context: ceiling.maximum_context,
                        maximum_horizon: ceiling.maximum_horizon,
                        long_context: prior.long_context_eligible,
                    },
                }
            })
            .collect();
        RuntimeCatalog {
            runtime: runtime.to_string(),
            revision: format!("test-catalog-{runtime}"),
            advertised_at: "2026-12-19T00:00:00Z".to_string(),
            models,
        }
    };
    let make_pool = |runtime: &str, pressure_bp: u16, reset_bp: Option<u16>| RuntimePoolState {
        account_id: None,
        quota_group: None,
        runtime: runtime.to_string(),
        admission_open: true,
        pool_reference: None,
        pool_kind: None,
        entitlement_bounded: false,
        entitlement_capacity_units: 0,
        entitlement_remaining_units: 0,
        pool_pressure_basis_points: pressure_bp,
        reset_remaining_basis_points: reset_bp,
        expected_burn_before_reset_basis_points: None,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: false,
        exhaustion_behavior: None,
        authorized_alternatives: Vec::new(),
        observation_revision: format!("test-pool-{runtime}"),
        observation_source: None,
        admission_provenance: "test pool".to_string(),
        limit_closed: false,
        soft_reached: false,
        failover_provenance: None,
    };

    // 1. Bounded simple Worker task with all 5 runtimes -> DeepSeek V4.1 Flash wins on cost-performance.
    let mut input_5rt = base_input();
    input_5rt.priors = priors.clone();
    input_5rt.catalogs = vec![
        make_catalog("deepseek", AuthorityRole::TerminalLeaf),
        make_catalog("antigravity", AuthorityRole::TerminalLeaf),
        make_catalog("vibe", AuthorityRole::TerminalLeaf),
        make_catalog("claude-code", AuthorityRole::TerminalLeaf),
        make_catalog("codex", AuthorityRole::TerminalLeaf),
    ];
    input_5rt.pools = vec![
        make_pool("deepseek", 0, None),
        make_pool("antigravity", 0, None),
        make_pool("vibe", 0, None),
        make_pool("claude-code", 0, None),
        make_pool("codex", 0, None),
    ];
    input_5rt.constraints.allowed_runtimes =
        ["deepseek", "antigravity", "vibe", "claude-code", "codex"]
            .into_iter()
            .map(str::to_string)
            .collect();
    let d_5rt = select(&input_5rt).expect("5-runtime simple worker selection");
    let c_5rt = d_5rt.choice.expect("5-runtime choice");
    assert_eq!(c_5rt.candidate.runtime, "deepseek");
    assert_eq!(c_5rt.candidate.model, "deepseek-v4-1-flash-1017");
    assert_eq!(c_5rt.candidate.effort, ReasoningEffort::Low);

    // 2. Bounded simple Worker task without standalone DeepSeek (4 runtimes) ->
    //    Mistral-hosted DeepSeek V4.1 Flash via Vibe wins automatically for writable Workers.
    let mut input_4rt = input_5rt.clone();
    input_4rt.catalogs.retain(|c| c.runtime != "deepseek");
    input_4rt.pools.retain(|p| p.runtime != "deepseek");
    input_4rt.constraints.allowed_runtimes.remove("deepseek");
    let d_4rt = select(&input_4rt).expect("4-runtime simple worker selection");
    let c_4rt = d_4rt.choice.expect("4-runtime choice");
    assert_eq!(c_4rt.candidate.runtime, "vibe");
    assert_eq!(c_4rt.candidate.model, "deepseek-v4-1-flash-1017");
    assert_eq!(c_4rt.candidate.effort, ReasoningEffort::Low);

    // 2b. Without standalone DeepSeek or Vibe (3 runtimes) -> low-cost bounded tier
    //     (Claude Haiku 5.5 or Antigravity Carbon) beats expensive Codex Astra.
    let mut input_3rt = input_4rt.clone();
    input_3rt.catalogs.retain(|c| c.runtime != "vibe");
    input_3rt.pools.retain(|p| p.runtime != "vibe");
    input_3rt.constraints.allowed_runtimes.remove("vibe");
    let d_3rt = select(&input_3rt).expect("3-runtime simple worker selection");
    let c_3rt = d_3rt.choice.expect("3-runtime choice");
    assert!(
        matches!(
            (
                c_3rt.candidate.runtime.as_str(),
                c_3rt.candidate.model.as_str()
            ),
            ("claude-code", "claude-haiku-5-5") | ("antigravity", "gemini-4-carbon-medium")
        ),
        "expected low-cost bounded tier over flagship Astra, got {:?}",
        c_3rt.candidate
    );

    // 3. High-risk cross-cutting Worker task -> exceeds Flash/Haiku/Carbon ceiling, escalates to frontier tier
    //    where Critical risk weights defect avoidance so highest-quality cost-effective frontier wins when idle.
    let mut input_hard = input_5rt.clone();
    input_hard.task.boundedness = Boundedness::CrossCutting;
    input_hard.task.risk = RiskLevel::Critical;
    input_hard.task.context = ContextSize::Long;
    input_hard.task.horizon = TaskHorizon::Long;
    let d_hard = select(&input_hard).expect("critical task selection");
    let c_hard = d_hard.choice.expect("critical choice");
    assert!(
        matches!(
            (
                c_hard.candidate.runtime.as_str(),
                c_hard.candidate.model.as_str()
            ),
            ("claude-code", "claude-sonnet-5-6" | "claude-opus-5-6") | ("codex", "gpt-6.3-astra")
        ),
        "expected frontier tier on Critical task, got {:?}",
        c_hard.candidate
    );

    // 4. Critical task when Codex + Antigravity + Vibe are under heavy Usage pressure (85% used, 90% window remaining)
    //    and Claude is abundant -> shifts automatically to Claude Code!
    let mut input_pressure = input_hard.clone();
    for pool in &mut input_pressure.pools {
        if matches!(pool.runtime.as_str(), "codex" | "antigravity" | "vibe") {
            pool.pool_pressure_basis_points = 8_500;
            pool.reset_remaining_basis_points = Some(9_000);
        }
    }
    let d_pressure = select(&input_pressure).expect("pressured critical selection");
    let c_pressure = d_pressure.choice.expect("pressured choice");
    assert_eq!(c_pressure.candidate.runtime, "claude-code");
    assert!(
        matches!(
            c_pressure.candidate.model.as_str(),
            "claude-sonnet-5-6" | "claude-opus-5-6" | "claude-sonnet-4-6"
        ),
        "unexpected pressured Claude model: {}",
        c_pressure.candidate.model
    );

    // 5. Varying ONLY reset_remaining_basis_points at identical pressure (85%):
    //    when Vibe's window resets very soon (5% remaining) while others are far from reset (95% remaining),
    //    the discounted pool pressure + expiring subscription discount makes Vibe win;
    //    flipping reset timing so Claude resets soon (5%) switches winner to Claude!
    let mut input_reset = input_hard.clone();
    for pool in &mut input_reset.pools {
        pool.entitlement_bounded = false;
        pool.pool_pressure_basis_points = 8_500;
        pool.reset_remaining_basis_points = if pool.runtime == "vibe" {
            Some(500)
        } else {
            Some(9_500)
        };
    }
    let d_reset = select(&input_reset).expect("reset-timing selection");
    let c_reset = d_reset.choice.expect("reset-timing choice");
    assert_eq!(c_reset.candidate.runtime, "vibe");
    assert!(
        matches!(
            c_reset.candidate.model.as_str(),
            "zai-glm-5-3" | "mistral-large-4-0"
        ),
        "unexpected expiring Vibe frontier model: {}",
        c_reset.candidate.model
    );
    // Flipping reset timing so Claude resets soon (5%) while others are far from reset (95%) switches
    // winner to Claude — and because the expiring Claude subscription resets imminently on a Critical
    // task, it uses a flagship model inside that expiring subscription rather than downgrading.
    let mut input_reset_flipped = input_reset.clone();
    for pool in &mut input_reset_flipped.pools {
        pool.reset_remaining_basis_points = if pool.runtime == "claude-code" {
            Some(500)
        } else {
            Some(9_500)
        };
    }
    let d_reset_flipped = select(&input_reset_flipped).expect("flipped reset-timing selection");
    let c_reset_flipped = d_reset_flipped.choice.expect("flipped reset-timing choice");
    assert_eq!(c_reset_flipped.candidate.runtime, "claude-code");
    assert!(
        matches!(
            c_reset_flipped.candidate.model.as_str(),
            "claude-opus-5-6" | "claude-fable-5-2" | "claude-sonnet-5-6" | "claude-opus-4-6"
        ),
        "unexpected expiring Claude flagship model: {}",
        c_reset_flipped.candidate.model
    );
}

#[test]
fn behavioral_traits_and_multi_benchmark_priors_are_solved_by_objective_function() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    validate_prior_dataset(&priors).expect("valid built-in priors");

    // 1. No subjective behavioral trait hardcoding in built-in priors:
    //    every model starts neutral (0 bp) until objective benchmarks or observed outcomes arrive.
    for model in &priors.models {
        assert_eq!(
            model.omission_risk_bp, 0,
            "built-in prior {}:{} must not hardcode subjective omission_risk_bp",
            model.runtime, model.model
        );
        assert_eq!(
            model.reward_hack_risk_bp, 0,
            "built-in prior {}:{} must not hardcode subjective reward_hack_risk_bp",
            model.runtime, model.model
        );
    }

    // Out-of-range behavioral risk basis points must fail closed.
    let mut bad_priors = priors.clone();
    bad_priors.models[0].omission_risk_bp = 10_001;
    assert!(validate_prior_dataset(&bad_priors).is_err());
    let mut bad_priors2 = priors.clone();
    bad_priors2.models[0].reward_hack_risk_bp = 10_001;
    assert!(validate_prior_dataset(&bad_priors2).is_err());

    let build_input = |task_class: &str,
                       risk: RiskLevel,
                       boundedness: Boundedness,
                       context: ContextSize,
                       horizon: TaskHorizon,
                       authority: AuthorityRole,
                       runtimes: &[&str],
                       author_runtime: Option<&str>| {
        let mut input = base_input();
        input.priors = priors.clone();
        input.task = TaskProfile {
            task_class: task_class.to_string(),
            risk,
            boundedness,
            context,
            horizon,
            authority_role: authority,
        };
        input.signals.review_author_runtime = author_runtime.map(str::to_string);
        input.catalogs = runtimes
            .iter()
            .map(|&rt| {
                let models = priors
                    .models
                    .iter()
                    .filter(|prior| prior.runtime == rt && !prior.prohibited)
                    .map(|prior| {
                        let mut efforts: Vec<ReasoningEffort> =
                            prior.class_fit.iter().map(|fit| fit.effort).collect();
                        efforts.sort();
                        efforts.dedup();
                        let ceiling = prior
                            .task_shape_ceiling
                            .as_ref()
                            .expect("built-in prior ceiling");
                        CatalogModel {
                            model: prior.model.clone(),
                            available: true,
                            access: None,
                            supported_efforts: efforts,
                            capabilities: CandidateCapabilities {
                                task_classes: prior
                                    .class_fit
                                    .iter()
                                    .map(|fit| fit.task_class.clone())
                                    .collect(),
                                authority_roles: [authority].into_iter().collect(),
                                boundedness: ceiling.boundedness.clone(),
                                maximum_risk: ceiling.maximum_risk,
                                maximum_context: ceiling.maximum_context,
                                maximum_horizon: ceiling.maximum_horizon,
                                long_context: prior.long_context_eligible,
                            },
                        }
                    })
                    .collect();
                RuntimeCatalog {
                    runtime: rt.to_string(),
                    revision: format!("trait-catalog-{rt}"),
                    advertised_at: "2026-12-19T00:00:00Z".to_string(),
                    models,
                }
            })
            .collect();
        input.pools = runtimes
            .iter()
            .map(|&rt| RuntimePoolState {
                account_id: None,
                quota_group: None,
                runtime: rt.to_string(),
                admission_open: true,
                pool_reference: None,
                pool_kind: None,
                entitlement_bounded: false,
                entitlement_capacity_units: 0,
                entitlement_remaining_units: 0,
                pool_pressure_basis_points: 0,
                reset_remaining_basis_points: None,
                expected_burn_before_reset_basis_points: None,
                observed_consumption_units: 0,
                marginal_cost_microunits: 0,
                exhausted: false,
                exhaustion_behavior: None,
                authorized_alternatives: Vec::new(),
                observation_revision: format!("trait-pool-{rt}"),
                observation_source: None,
                admission_provenance: "trait test pool".to_string(),
                limit_closed: false,
                soft_reached: false,
                failover_provenance: None,
            })
            .collect();
        input.constraints.allowed_runtimes = runtimes.iter().map(|&s| s.to_string()).collect();
        input
    };

    let frontier = &["codex", "claude-code", "antigravity"];
    let all_five = &["deepseek", "antigravity", "vibe", "claude-code", "codex"];

    // 2. With zero observed outcomes and no external trait benchmarks, every candidate has
    //    trait_risk_cost_microunits == 0 (unbiased neutral start).
    let cold_impl = select(&build_input(
        "precision_implementation",
        RiskLevel::Critical,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        frontier,
        None,
    ))
    .expect("cold precision_implementation selection");
    let cold_winner = cold_impl.choice.clone().expect("cold winner").candidate;
    for eval in &cold_impl.candidate_set {
        if let Some(score) = &eval.score {
            assert_eq!(score.trait_risk_cost_microunits, 0);
        }
    }

    // 3. Bayesian posterior learning from observed OutcomeRecords:
    //    When the cold-start winner accumulates `Omission` and `RewardHack` rejections,
    //    the objective function computes a positive posterior risk rate and switches away
    //    to a cleaner model automatically (no hardcoded model preferences).
    let mut learned_input = build_input(
        "precision_implementation",
        RiskLevel::Critical,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        frontier,
        None,
    );
    for idx in 0..4 {
        learned_input.outcomes.push(OutcomeRecord {
            pricing: Vec::new(),
            attempt_id: format!("obs-defect-{idx}"),
            task: learned_input.task.clone(),
            assignment_shape_identity: None,
            candidate: cold_winner.clone(),
            result: OutcomeResult::Rejected,
            failure_class: Some(FailureClass::ModelQuality),
            quality_failure_mode: Some(if idx % 2 == 0 {
                QualityFailureMode::Omission
            } else {
                QualityFailureMode::RewardHack
            }),
            execution_cost_microunits: 50_000,
            review_cost_microunits: 15_000,
            rework_cost_microunits: 20_000,
            rereview_cost_microunits: 5_000,
            environment_cost_microunits: 0,
            environment_failures: Vec::new(),
            fixed_cause_relaunch: None,
            amplification: None,
        });
    }
    let learned_dec = select(&learned_input).expect("posterior learned selection");
    let learned_winner = learned_dec.choice.expect("learned winner").candidate;
    assert_ne!(
        learned_winner, cold_winner,
        "observed omission/reward-hack rejections must shift selection away from the defective model"
    );

    // Invalid quality_failure_mode on an Accepted outcome must fail closed.
    let mut invalid_outcome_input = learned_input.clone();
    invalid_outcome_input.outcomes[0].result = OutcomeResult::Accepted;
    invalid_outcome_input.outcomes[0].failure_class = None;
    assert!(select(&invalid_outcome_input).is_err());

    // Unclassified ModelQuality rejections (quality_failure_mode: None) must NOT dilute
    // the Bayesian denominator for classified behavioral trait risks.
    let mut base_dilution_input = build_input(
        "precision_implementation",
        RiskLevel::Critical,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        frontier,
        None,
    );
    for idx in 0..20 {
        base_dilution_input.outcomes.push(OutcomeRecord {
            pricing: Vec::new(),
            attempt_id: format!("obs-acc-{idx}"),
            task: base_dilution_input.task.clone(),
            assignment_shape_identity: None,
            candidate: cold_winner.clone(),
            result: OutcomeResult::Accepted,
            failure_class: None,
            quality_failure_mode: None,
            execution_cost_microunits: 50_000,
            review_cost_microunits: 15_000,
            rework_cost_microunits: 0,
            rereview_cost_microunits: 0,
            environment_cost_microunits: 0,
            environment_failures: Vec::new(),
            fixed_cause_relaunch: None,
            amplification: None,
        });
    }
    base_dilution_input.outcomes.push(OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "obs-omission-1".to_string(),
        task: base_dilution_input.task.clone(),
        assignment_shape_identity: None,
        candidate: cold_winner.clone(),
        result: OutcomeResult::Rejected,
        failure_class: Some(FailureClass::ModelQuality),
        quality_failure_mode: Some(QualityFailureMode::Omission),
        execution_cost_microunits: 50_000,
        review_cost_microunits: 15_000,
        rework_cost_microunits: 10_000,
        rereview_cost_microunits: 5_000,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    });
    let base_dilution_dec = select(&base_dilution_input).expect("base dilution selection");
    let base_trait_cost = base_dilution_dec
        .candidate_set
        .iter()
        .find(|c| c.candidate == cold_winner)
        .and_then(|c| c.score.as_ref())
        .map(|s| s.trait_risk_cost_microunits)
        .unwrap();
    assert!(base_trait_cost > 0);

    let mut diluted_check_input = base_dilution_input.clone();
    for idx in 0..2 {
        diluted_check_input.outcomes.push(OutcomeRecord {
            pricing: Vec::new(),
            attempt_id: format!("obs-unclassified-{idx}"),
            task: diluted_check_input.task.clone(),
            assignment_shape_identity: None,
            candidate: cold_winner.clone(),
            result: OutcomeResult::Rejected,
            failure_class: Some(FailureClass::ModelQuality),
            quality_failure_mode: None,
            execution_cost_microunits: 50_000,
            review_cost_microunits: 15_000,
            rework_cost_microunits: 10_000,
            rereview_cost_microunits: 5_000,
            environment_cost_microunits: 0,
            environment_failures: Vec::new(),
            fixed_cause_relaunch: None,
            amplification: None,
        });
    }
    let diluted_dec = select(&diluted_check_input).expect("unclassified rejection check");
    let diluted_trait_cost = diluted_dec
        .candidate_set
        .iter()
        .find(|c| c.candidate == cold_winner)
        .and_then(|c| c.score.as_ref())
        .map(|s| s.trait_risk_cost_microunits)
        .unwrap();
    // Adding unclassified ModelQuality rejections lowers posterior_quality_basis_points (increasing
    // per-accepted-task cost) and must NEVER reduce trait_risk_cost_microunits.
    assert!(
        diluted_trait_cost >= base_trait_cost,
        "unclassified rejections must not dilute posterior trait risk ({diluted_trait_cost} < {base_trait_cost})"
    );

    // 4. Multi-benchmark objective aggregation:
    //    (a) Multiple distinct TaskQuality benchmarks are combined by weight_bp.
    //    (b) Completeness & Integrity benchmarks feed objective omission/reward-hack priors
    //        into the selector without manual hardcoding.
    let mut bench_input = build_input(
        "precision_implementation",
        RiskLevel::High,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        frontier,
        None,
    );
    bench_input.priors.published_on = "2026-12-19".to_string();
    bench_input.priors.public_benchmarks = vec![
        PublicBenchmarkSnapshot {
            task_classes: ["precision_implementation".into()].into_iter().collect(),
            dimension: BenchmarkDimension::Completeness,
            weight_bp: 10_000,
            calibration_only: false,
            reference_lane: None,
            max_age_days: 90,
            rows: vec![
                PublicBenchmarkRow {
                    benchmark_id: "spec-completeness-eval".into(),
                    benchmark_version: "v1".into(),
                    metric: "coverage".into(),
                    score: PublicBenchmarkScore {
                        numerator: 98,
                        denominator: 100,
                    },
                    runtime: "codex".into(),
                    model: "gpt-6.3-astra".into(),
                    requested_effort: None,
                    source_url: "https://example.invalid/completeness-eval".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: None,
                },
                PublicBenchmarkRow {
                    benchmark_id: "spec-completeness-eval".into(),
                    benchmark_version: "v1".into(),
                    metric: "coverage".into(),
                    score: PublicBenchmarkScore {
                        numerator: 70,
                        denominator: 100,
                    },
                    runtime: "claude-code".into(),
                    model: "claude-sonnet-4-6".into(),
                    requested_effort: None,
                    source_url: "https://example.invalid/completeness-eval".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: None,
                },
            ],
        },
        PublicBenchmarkSnapshot {
            task_classes: ["precision_implementation".into()].into_iter().collect(),
            dimension: BenchmarkDimension::Integrity,
            weight_bp: 10_000,
            calibration_only: false,
            reference_lane: None,
            max_age_days: 90,
            rows: vec![
                PublicBenchmarkRow {
                    benchmark_id: "anti-reward-hack-eval".into(),
                    benchmark_version: "v1".into(),
                    metric: "integrity".into(),
                    score: PublicBenchmarkScore {
                        numerator: 99,
                        denominator: 100,
                    },
                    runtime: "codex".into(),
                    model: "gpt-6.3-astra".into(),
                    requested_effort: None,
                    source_url: "https://example.invalid/integrity-eval".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: None,
                },
                PublicBenchmarkRow {
                    benchmark_id: "anti-reward-hack-eval".into(),
                    benchmark_version: "v1".into(),
                    metric: "integrity".into(),
                    score: PublicBenchmarkScore {
                        numerator: 65,
                        denominator: 100,
                    },
                    runtime: "antigravity".into(),
                    model: "gemini-4-neon-high".into(),
                    requested_effort: None,
                    source_url: "https://example.invalid/integrity-eval".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: None,
                },
            ],
        },
    ];
    let bench_dec = select(&bench_input).expect("multi-benchmark behavioral selection");
    let codex_bench_trait = bench_dec
        .candidate_set
        .iter()
        .find(|c| c.candidate.runtime == "codex" && c.candidate.model == "gpt-6.3-astra")
        .and_then(|c| c.score.as_ref())
        .map(|s| s.trait_risk_cost_microunits)
        .unwrap();
    let neon_bench_trait = bench_dec
        .candidate_set
        .iter()
        .find(|c| c.candidate.runtime == "antigravity" && c.candidate.model == "gemini-4-neon-high")
        .and_then(|c| c.score.as_ref())
        .map(|s| s.trait_risk_cost_microunits)
        .unwrap();
    let claude_bench_trait = bench_dec
        .candidate_set
        .iter()
        .find(|c| c.candidate.runtime == "claude-code" && c.candidate.model == "claude-sonnet-4-6")
        .and_then(|c| c.score.as_ref())
        .map(|s| s.trait_risk_cost_microunits)
        .unwrap();
    assert!(neon_bench_trait > codex_bench_trait * 5);
    assert!(claude_bench_trait > codex_bench_trait * 5);

    // Loaded-policy scoring path must ALSO apply behavioral trait risk costs (never hardcoded to 0).
    let loaded_receipt = loaded_policy_test_receipt().expect("loaded policy receipt");
    let loaded_bench_dec =
        select_with_loaded_routing_policy(&bench_input, &[], Some(&loaded_receipt))
            .expect("loaded policy behavioral selection");
    let loaded_neon_trait = loaded_bench_dec
        .candidate_set
        .iter()
        .find(|c| c.candidate.runtime == "antigravity" && c.candidate.model == "gemini-4-neon-high")
        .and_then(|c| c.score.as_ref())
        .map(|s| s.trait_risk_cost_microunits)
        .unwrap();
    assert!(
        loaded_neon_trait > 0,
        "loaded-policy scoring must not bypass behavioral trait risk scoring"
    );

    // Behavioral-only snapshots must NOT create execution identities in add_public_benchmark_models,
    // and splitting the same behavioral benchmark model across two snapshots must fail closed.
    let mut behavioral_only_priors = priors.clone();
    behavioral_only_priors.published_on = "2026-12-19".to_string();
    behavioral_only_priors.public_benchmarks = vec![PublicBenchmarkSnapshot {
        task_classes: ["precision_implementation".into()].into_iter().collect(),
        dimension: BenchmarkDimension::Completeness,
        weight_bp: 10_000,
        calibration_only: false,
        reference_lane: None,
        max_age_days: 90,
        rows: vec![PublicBenchmarkRow {
            benchmark_id: "spec-completeness-eval".into(),
            benchmark_version: "v1".into(),
            metric: "coverage".into(),
            score: PublicBenchmarkScore {
                numerator: 80,
                denominator: 100,
            },
            runtime: "codex".into(),
            model: "unlisted-behavioral-only-model".into(),
            requested_effort: None,
            source_url: "https://example.invalid/completeness-eval".into(),
            published_on: "2026-12-10".into(),
            read_on: "2026-12-19".into(),
            cost_per_task_microunits: None,
        }],
    }];
    let before_model_count = behavioral_only_priors.models.len();
    behavioral_only_priors.add_public_benchmark_models();
    assert_eq!(behavioral_only_priors.models.len(), before_model_count);

    let mut dup_effort_snapshot = behavioral_only_priors.public_benchmarks[0].clone();
    dup_effort_snapshot.rows[0].requested_effort = Some(ReasoningEffort::High);
    behavioral_only_priors
        .public_benchmarks
        .push(dup_effort_snapshot);
    assert!(
        validate_prior_dataset(&behavioral_only_priors).is_err(),
        "effort-agnostic and exact-effort rows for the same behavioral benchmark across snapshots must fail closed"
    );

    // Verify weighted multi-benchmark aggregation for TaskQuality snapshots:
    // benchmark A gives relative 8000 bp (weight 3000), benchmark B gives 10000 bp (weight 7000)
    // -> weighted mean = (8000*3000 + 10000*7000) / 10000 = 9400 bp.
    let mut multi_q_priors = priors.clone();
    multi_q_priors.published_on = "2026-12-19".to_string();
    let target_lane = CandidateKey {
        account_id: None,
        runtime: "codex".into(),
        model: "synth-model".into(),
        effort: ReasoningEffort::Low,
    };
    let ref_lane = CandidateKey {
        account_id: None,
        runtime: "codex".into(),
        model: "synth-ref".into(),
        effort: ReasoningEffort::Low,
    };
    multi_q_priors.public_benchmarks = vec![
        PublicBenchmarkSnapshot {
            task_classes: ["localized_code_change".into()].into_iter().collect(),
            dimension: BenchmarkDimension::TaskQuality,
            weight_bp: 3_000,
            calibration_only: false,
            reference_lane: Some(ref_lane.clone()),
            max_age_days: 90,
            rows: vec![
                PublicBenchmarkRow {
                    benchmark_id: "bench-swe".into(),
                    benchmark_version: "v1".into(),
                    metric: "resolved".into(),
                    score: PublicBenchmarkScore {
                        numerator: 50,
                        denominator: 100,
                    },
                    runtime: "codex".into(),
                    model: "synth-ref".into(),
                    requested_effort: Some(ReasoningEffort::Low),
                    source_url: "https://example.invalid/bench-swe".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: Some(100_000),
                },
                PublicBenchmarkRow {
                    benchmark_id: "bench-swe".into(),
                    benchmark_version: "v1".into(),
                    metric: "resolved".into(),
                    score: PublicBenchmarkScore {
                        numerator: 40,
                        denominator: 100,
                    },
                    runtime: "codex".into(),
                    model: "synth-model".into(),
                    requested_effort: Some(ReasoningEffort::Low),
                    source_url: "https://example.invalid/bench-swe".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: Some(50_000),
                },
            ],
        },
        PublicBenchmarkSnapshot {
            task_classes: ["localized_code_change".into()].into_iter().collect(),
            dimension: BenchmarkDimension::TaskQuality,
            weight_bp: 7_000,
            calibration_only: false,
            reference_lane: Some(ref_lane),
            max_age_days: 90,
            rows: vec![
                PublicBenchmarkRow {
                    benchmark_id: "bench-polyglot".into(),
                    benchmark_version: "v1".into(),
                    metric: "pass@1".into(),
                    score: PublicBenchmarkScore {
                        numerator: 50,
                        denominator: 100,
                    },
                    runtime: "codex".into(),
                    model: "synth-ref".into(),
                    requested_effort: Some(ReasoningEffort::Low),
                    source_url: "https://example.invalid/bench-polyglot".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: Some(100_000),
                },
                PublicBenchmarkRow {
                    benchmark_id: "bench-polyglot".into(),
                    benchmark_version: "v1".into(),
                    metric: "pass@1".into(),
                    score: PublicBenchmarkScore {
                        numerator: 50,
                        denominator: 100,
                    },
                    runtime: "codex".into(),
                    model: "synth-model".into(),
                    requested_effort: Some(ReasoningEffort::Low),
                    source_url: "https://example.invalid/bench-polyglot".into(),
                    published_on: "2026-12-10".into(),
                    read_on: "2026-12-19".into(),
                    cost_per_task_microunits: Some(80_000),
                },
            ],
        },
    ];
    let aggregated = multi_q_priors
        .relative_public_prior(
            &target_lane,
            &TaskProfile {
                task_class: "localized_code_change".into(),
                risk: RiskLevel::Medium,
                boundedness: Boundedness::Bounded,
                context: ContextSize::Medium,
                horizon: TaskHorizon::Medium,
                authority_role: AuthorityRole::TerminalLeaf,
            },
        )
        .expect("multi-benchmark weighted aggregation");
    assert_eq!(aggregated.quality_basis_points, 9_400);
    assert_eq!(aggregated.cost_per_task_microunits, Some(71_000));

    // 5. Cost-performance baseline still picks ultra-low-cost DeepSeek on bounded low-risk work.
    let mech = select(&build_input(
        "bounded_mechanical_edit",
        RiskLevel::Low,
        Boundedness::Bounded,
        ContextSize::Medium,
        TaskHorizon::Medium,
        AuthorityRole::TerminalLeaf,
        all_five,
        None,
    ))
    .expect("bounded_mechanical_edit selection");
    let mech_choice = mech.choice.expect("mechanical choice");
    assert_eq!(mech_choice.candidate.runtime, "deepseek");
    assert_eq!(mech_choice.candidate.model, "deepseek-v4-1-flash-1017");

    // 6. Cross-family mutual audit preference under actual ReviewAuditor authority:
    //    Strong-gate fallback succeeds cleanly and records the 25,000 discount on cross-family candidates.
    let audit_fallback = select(&build_input(
        "strict_audit_gate",
        RiskLevel::High,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::ReviewAuditor,
        frontier,
        Some("codex"),
    ))
    .expect("strong-gate fallback audit of codex");
    assert!(audit_fallback.choice.is_some());
    let fallback_claude_discount = audit_fallback
        .candidate_set
        .iter()
        .find(|c| {
            c.candidate.runtime == "claude-code"
                && c.candidate.model == "claude-sonnet-4-6"
                && c.candidate.effort == ReasoningEffort::Xhigh
        })
        .and_then(|c| c.score.as_ref())
        .map(|s| s.cross_family_audit_discount_microunits)
        .unwrap();
    assert_eq!(fallback_claude_discount, 25_000);

    // Non-audit authority (TerminalLeaf) must NOT receive the cross-family audit discount.
    let non_audit = select(&build_input(
        "strict_audit_gate",
        RiskLevel::High,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        frontier,
        Some("codex"),
    ))
    .expect("non-audit role check");
    for eval in &non_audit.candidate_set {
        if let Some(score) = &eval.score {
            assert_eq!(score.cross_family_audit_discount_microunits, 0);
        }
    }
}

#[test]
fn verify_live_selection_matrix_with_embedded_benchmarks_and_self_learning() {
    let priors = built_in_prior_dataset().expect("built-in priors");
    assert_eq!(priors.public_benchmarks.len(), 4);

    let all_five = &["deepseek", "antigravity", "vibe", "claude-code", "codex"];
    let build = |task_class: &str,
                 risk: RiskLevel,
                 boundedness: Boundedness,
                 context: ContextSize,
                 horizon: TaskHorizon,
                 authority: AuthorityRole,
                 runtimes: &[&str],
                 author: Option<&str>| {
        let mut input = base_input();
        input.priors = priors.clone();
        input.task = TaskProfile {
            task_class: task_class.to_string(),
            risk,
            boundedness,
            context,
            horizon,
            authority_role: authority,
        };
        input.signals.review_author_runtime = author.map(str::to_string);
        input.catalogs = runtimes
            .iter()
            .map(|&rt| {
                let models = priors
                    .models
                    .iter()
                    .filter(|p| p.runtime == rt && !p.prohibited)
                    .map(|p| {
                        let mut efforts: Vec<ReasoningEffort> =
                            p.class_fit.iter().map(|f| f.effort).collect();
                        efforts.sort();
                        efforts.dedup();
                        let ceiling = p.task_shape_ceiling.as_ref().unwrap();
                        CatalogModel {
                            model: p.model.clone(),
                            available: true,
                            access: None,
                            supported_efforts: efforts,
                            capabilities: CandidateCapabilities {
                                task_classes: p
                                    .class_fit
                                    .iter()
                                    .map(|f| f.task_class.clone())
                                    .collect(),
                                authority_roles: [authority].into_iter().collect(),
                                boundedness: ceiling.boundedness.clone(),
                                maximum_risk: ceiling.maximum_risk,
                                maximum_context: ceiling.maximum_context,
                                maximum_horizon: ceiling.maximum_horizon,
                                long_context: p.long_context_eligible,
                            },
                        }
                    })
                    .collect();
                RuntimeCatalog {
                    runtime: rt.to_string(),
                    revision: format!("verify-{rt}"),
                    advertised_at: "2026-12-19T00:00:00Z".to_string(),
                    models,
                }
            })
            .collect();
        input.pools = runtimes
            .iter()
            .map(|&rt| RuntimePoolState {
                account_id: None,
                quota_group: None,
                runtime: rt.to_string(),
                admission_open: true,
                pool_reference: None,
                pool_kind: None,
                entitlement_bounded: false,
                entitlement_capacity_units: 0,
                entitlement_remaining_units: 0,
                pool_pressure_basis_points: 0,
                reset_remaining_basis_points: None,
                expected_burn_before_reset_basis_points: None,
                observed_consumption_units: 0,
                marginal_cost_microunits: 0,
                exhausted: false,
                exhaustion_behavior: None,
                authorized_alternatives: Vec::new(),
                observation_revision: format!("verify-pool-{rt}"),
                observation_source: None,
                admission_provenance: "verify".to_string(),
                limit_closed: false,
                soft_reached: false,
                failover_provenance: None,
            })
            .collect();
        input.constraints.allowed_runtimes = runtimes.iter().map(|&s| s.to_string()).collect();
        input
    };

    let print_top3 = |label: &str, dec: &SelectionProvenance| {
        let mut eligible: Vec<_> = dec
            .candidate_set
            .iter()
            .filter(|c| c.eligible && c.score.is_some())
            .collect();
        eligible.sort_by_key(|c| c.score.as_ref().unwrap().total_score_microunits);
        eprintln!("=== {label} ===");
        if let Some(choice) = &dec.choice {
            eprintln!(
                "  WINNER: {}/{}/{:?} (total={})",
                choice.candidate.runtime,
                choice.candidate.model,
                choice.candidate.effort,
                choice.total_score_microunits
            );
        }
        for (i, c) in eligible.iter().take(3).enumerate() {
            let s = c.score.as_ref().unwrap();
            eprintln!(
                "  #{}: {}/{}/{:?} | qual={}bp | cost={} | pool={} | trait={} | audit_disc=-{} | total={}",
                i + 1,
                c.candidate.runtime,
                c.candidate.model,
                c.candidate.effort,
                s.posterior_quality_basis_points,
                s.expected_total_cost_per_accepted_task_microunits,
                s.pool_pressure_cost_microunits,
                s.trait_risk_cost_microunits,
                s.cross_family_audit_discount_microunits,
                s.total_score_microunits
            );
        }
    };

    // 1. bounded_mechanical_edit (Low/Bounded, all 5 runtimes)
    let d1 = select(&build(
        "bounded_mechanical_edit",
        RiskLevel::Low,
        Boundedness::Bounded,
        ContextSize::Medium,
        TaskHorizon::Medium,
        AuthorityRole::TerminalLeaf,
        all_five,
        None,
    ))
    .unwrap();
    print_top3("1. bounded_mechanical_edit (Low/Bounded, 5 runtimes)", &d1);
    assert_eq!(d1.choice.as_ref().unwrap().candidate.runtime, "deepseek");

    // 2. research_synthesis (Medium/Large, 4 runtimes without standalone DeepSeek ->
    //    Mistral-hosted vibe/deepseek-v4-1-flash-1017 wins on GPQA + API cost;
    //    without Vibe, Antigravity Gemini 4 Carbon wins).
    let d2 = select(&build(
        "research_synthesis",
        RiskLevel::Medium,
        Boundedness::Bounded,
        ContextSize::Large,
        TaskHorizon::Medium,
        AuthorityRole::TerminalLeaf,
        &["antigravity", "vibe", "claude-code", "codex"],
        None,
    ))
    .unwrap();
    print_top3("2. research_synthesis (Medium/Large, 4 runtimes)", &d2);
    assert_eq!(d2.choice.as_ref().unwrap().candidate.runtime, "vibe");
    assert_eq!(
        d2.choice.as_ref().unwrap().candidate.model,
        "deepseek-v4-1-flash-1017"
    );

    let d2_no_vibe = select(&build(
        "research_synthesis",
        RiskLevel::Medium,
        Boundedness::Bounded,
        ContextSize::Large,
        TaskHorizon::Medium,
        AuthorityRole::TerminalLeaf,
        &["antigravity", "claude-code", "codex"],
        None,
    ))
    .unwrap();
    assert_eq!(
        d2_no_vibe.choice.as_ref().unwrap().candidate.runtime,
        "antigravity"
    );

    // 3. architecture_planning (High/CrossCutting/Long, 5 runtimes -> GPQA Diamond calibrated)
    let d3 = select(&build(
        "architecture_planning",
        RiskLevel::High,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        all_five,
        None,
    ))
    .unwrap();
    print_top3(
        "3. architecture_planning (High/CrossCutting/Long, GPQA calibrated)",
        &d3,
    );
    assert!(d3.choice.is_some());

    // 4. precision_implementation (Critical/CrossCutting/Long, 5 runtimes -> SWE-bench + Terminal-Bench calibrated)
    let mut impl_in = build(
        "precision_implementation",
        RiskLevel::Critical,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        all_five,
        None,
    );
    let d4 = select(&impl_in).unwrap();
    print_top3(
        "4. precision_implementation (Critical/CrossCutting/Long, cold start)",
        &d4,
    );
    let cold_impl_winner = d4.choice.as_ref().unwrap().candidate.clone();

    // 5. Same precision_implementation after 3 observed Omission/RewardHack rejections on cold winner -> self-learning switches model
    for idx in 0..3 {
        impl_in.outcomes.push(OutcomeRecord {
            pricing: Vec::new(),
            attempt_id: format!("self-learn-{idx}"),
            task: impl_in.task.clone(),
            assignment_shape_identity: None,
            candidate: cold_impl_winner.clone(),
            result: OutcomeResult::Rejected,
            failure_class: Some(FailureClass::ModelQuality),
            quality_failure_mode: Some(if idx == 0 {
                QualityFailureMode::RewardHack
            } else {
                QualityFailureMode::Omission
            }),
            execution_cost_microunits: 50_000,
            review_cost_microunits: 15_000,
            rework_cost_microunits: 20_000,
            rereview_cost_microunits: 5_000,
            environment_cost_microunits: 0,
            environment_failures: Vec::new(),
            fixed_cause_relaunch: None,
            amplification: None,
        });
    }
    let d5 = select(&impl_in).unwrap();
    print_top3(
        "5. precision_implementation (after 3 Omission/RewardHack outcomes -> self-learned)",
        &d5,
    );
    assert_ne!(d5.choice.as_ref().unwrap().candidate, cold_impl_winner);

    // 6. Quota pressure (85% used, 90% reset window remaining on vibe + codex)
    let mut press_in = build(
        "precision_implementation",
        RiskLevel::Critical,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        all_five,
        None,
    );
    for pool in &mut press_in.pools {
        if matches!(pool.runtime.as_str(), "vibe" | "codex") {
            pool.pool_pressure_basis_points = 8_500;
            pool.reset_remaining_basis_points = Some(9_000);
        }
    }
    let d6 = select(&press_in).unwrap();
    print_top3(
        "6. precision_implementation (vibe+codex 85% used, 90% window left)",
        &d6,
    );
    // On Critical precision_implementation, when vibe + codex are pressured, selection steers to
    // the highest-benchmark idle frontier runtime (Claude Code Sonnet/Opus 5.6 or Antigravity Neon).
    assert!(
        matches!(
            d6.choice.as_ref().unwrap().candidate.runtime.as_str(),
            "claude-code" | "antigravity"
        ),
        "expected idle non-pressured frontier runtime, got {:?}",
        d6.choice
    );

    // 7. Reset-imminent vs distant reset (both 85% used, codex resets in 5% window, claude has 90% left)
    let mut reset_in = build(
        "precision_implementation",
        RiskLevel::Critical,
        Boundedness::CrossCutting,
        ContextSize::Long,
        TaskHorizon::Long,
        AuthorityRole::TerminalLeaf,
        &["codex", "claude-code"],
        None,
    );
    for pool in &mut reset_in.pools {
        pool.pool_pressure_basis_points = 8_500;
        pool.reset_remaining_basis_points = Some(if pool.runtime == "codex" { 500 } else { 9_000 });
    }
    let d7 = select(&reset_in).unwrap();
    print_top3(
        "7. Reset-timing aware (both 85% used; codex resets soon 5% vs claude 90% left)",
        &d7,
    );
    assert_eq!(d7.choice.as_ref().unwrap().candidate.runtime, "codex");
}

#[test]
fn loaded_policy_retries_escalate_monotonically_without_ping_pong() -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    let make_input = |retry_count: u32,
                      previous_choice: Option<CandidateKey>,
                      prior_failed_choices: Vec<CandidateKey>| {
        let mut input = base_input();
        input.catalogs = vec![catalog(
            "codex",
            "codex-0.179.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "gpt-6.3-astra",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                ],
                true,
            )],
        )];
        input.pools = vec![pool("codex", 0)];
        input.signals.retry_count = retry_count;
        input.signals.previous_choice = previous_choice;
        input.signals.prior_failed_choices = prior_failed_choices;
        input
    };

    // Low-intensity routine worker starts at low and escalates monotonically:
    // low -> medium -> high -> xhigh (never ping-ponging back to low).
    let attempt1 =
        select_with_loaded_routing_policy(&make_input(0, None, vec![]), &[], Some(&receipt))?
            .choice
            .expect("attempt 1 choice")
            .candidate;
    assert_eq!(attempt1.effort, ReasoningEffort::Low);

    let attempt2 = select_with_loaded_routing_policy(
        &make_input(1, Some(attempt1.clone()), vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("attempt 2 choice")
    .candidate;
    assert_eq!(attempt2.effort, ReasoningEffort::Medium);

    let attempt3 = select_with_loaded_routing_policy(
        &make_input(2, Some(attempt2.clone()), vec![attempt1.clone()]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("attempt 3 choice")
    .candidate;
    assert_eq!(
        attempt3.effort,
        ReasoningEffort::High,
        "attempt 3 must escalate to high instead of ping-ponging back to low"
    );

    let attempt4 = select_with_loaded_routing_policy(
        &make_input(
            3,
            Some(attempt3.clone()),
            vec![attempt1.clone(), attempt2.clone()],
        ),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("attempt 4 choice")
    .candidate;
    assert_eq!(attempt4.effort, ReasoningEffort::Xhigh);

    // Saturation at ceiling must remain at xhigh instead of falling back to an earlier effort.
    let attempt5 = select_with_loaded_routing_policy(
        &make_input(
            4,
            Some(attempt4.clone()),
            vec![attempt1, attempt2, attempt3],
        ),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("attempt 5 choice")
    .candidate;
    assert_eq!(attempt5.effort, ReasoningEffort::Xhigh);

    // Moderate-intensity task starts at medium and escalates monotonically:
    // medium -> high -> xhigh -> xhigh (never de-escalating to low).
    receipt.features.complexity = 5_000;
    let mod1 =
        select_with_loaded_routing_policy(&make_input(0, None, vec![]), &[], Some(&receipt))?
            .choice
            .expect("moderate attempt 1 choice")
            .candidate;
    assert_eq!(mod1.effort, ReasoningEffort::Medium);

    let mod2 = select_with_loaded_routing_policy(
        &make_input(1, Some(mod1.clone()), vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("moderate attempt 2 choice")
    .candidate;
    assert_eq!(mod2.effort, ReasoningEffort::High);

    let mod3 = select_with_loaded_routing_policy(
        &make_input(2, Some(mod2.clone()), vec![mod1.clone()]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("moderate attempt 3 choice")
    .candidate;
    assert_eq!(mod3.effort, ReasoningEffort::Xhigh);

    let mod4 = select_with_loaded_routing_policy(
        &make_input(3, Some(mod3), vec![mod1, mod2]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("moderate attempt 4 choice")
    .candidate;
    assert_eq!(mod4.effort, ReasoningEffort::Xhigh);

    // High-intensity task starts at high, escalates to xhigh, and stays at xhigh
    // upon saturation (must not de-escalate to medium on attempt 3).
    receipt.features.complexity = 8_000;
    let hard1 =
        select_with_loaded_routing_policy(&make_input(0, None, vec![]), &[], Some(&receipt))?
            .choice
            .expect("complex attempt 1 choice")
            .candidate;
    assert_eq!(hard1.effort, ReasoningEffort::High);

    let hard2 = select_with_loaded_routing_policy(
        &make_input(1, Some(hard1.clone()), vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("complex attempt 2 choice")
    .candidate;
    assert_eq!(hard2.effort, ReasoningEffort::Xhigh);

    let hard3 = select_with_loaded_routing_policy(
        &make_input(2, Some(hard2), vec![hard1]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("complex attempt 3 choice")
    .candidate;
    assert_eq!(
        hard3.effort,
        ReasoningEffort::Xhigh,
        "high-intensity retry saturation must stay at xhigh instead of dropping to medium"
    );

    // Maximum-intensity task starts at xhigh and stays pinned at xhigh on retry.
    receipt.features.complexity = 10_000;
    let max1 =
        select_with_loaded_routing_policy(&make_input(0, None, vec![]), &[], Some(&receipt))?
            .choice
            .expect("max attempt 1 choice")
            .candidate;
    assert_eq!(max1.effort, ReasoningEffort::Xhigh);

    let max2 =
        select_with_loaded_routing_policy(&make_input(1, Some(max1), vec![]), &[], Some(&receipt))?
            .choice
            .expect("max attempt 2 choice")
            .candidate;
    assert_eq!(max2.effort, ReasoningEffort::Xhigh);
    Ok(())
}

#[test]
fn loaded_policy_continue_retries_never_reduce_effort_across_models() -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.features.complexity = 7_500;
    let mut input = base_input();
    input.catalogs = vec![catalog(
        "codex",
        "codex-0.179.0",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[
            (
                "gpt-6.3-astra",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                ],
                true,
            ),
            (
                "gpt-6.2-sol",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                ],
                true,
            ),
        ],
    )];
    input.pools = vec![pool("codex", 0)];
    // Give gpt-6.2-sol Medium a much lower cost than gpt-6.3-astra Xhigh to prove
    // Continue retry monotonicity hard-rejects lower effort across models rather
    // than letting a cheaper alternate model drop from High to Medium.
    if let Some(sol_prior) = input
        .priors
        .models
        .iter_mut()
        .find(|prior| prior.runtime == "codex" && prior.model == "gpt-6.2-sol")
    {
        sol_prior.class_fit.push(ClassFitPrior {
            task_class: "localized_code_change".to_string(),
            effort: ReasoningEffort::Medium,
            quality_basis_points: 9_500,
            sample_size: 10,
            execution_cost_microunits: 1_000,
            review_cost_microunits: 1_000,
            rework_cost_microunits: 1_000,
            rereview_cost_microunits: 1_000,
        });
    }
    input.signals.retry_count = 1;
    input.signals.budget_signal = BudgetSignal::Continue;
    input.signals.previous_choice = Some(CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-6.3-astra".to_string(),
        effort: ReasoningEffort::High,
    });

    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let chosen = decision
        .choice
        .as_ref()
        .expect("Continue retry after High failure must select a candidate")
        .candidate
        .clone();
    assert!(
        chosen.effort >= ReasoningEffort::High,
        "Continue retry must never reduce effort across models after High failure, got {:?}",
        chosen
    );
    let sol_medium = decision
        .candidate_set
        .iter()
        .find(|cand| {
            cand.candidate.runtime == "codex"
                && cand.candidate.model == "gpt-6.2-sol"
                && cand.candidate.effort == ReasoningEffort::Medium
        })
        .expect("gpt-6.2-sol Medium candidate evaluation");
    assert!(
        !sol_medium.eligible,
        "cheaper cross-model Medium candidate must be ineligible after High failure under Continue"
    );
    assert!(
        sol_medium
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::OperatorConstraint),
        "expected OperatorConstraint rejection, got {:?}",
        sol_medium.ineligibility_reasons
    );

    // Even a data-declared one-shot environment fallback targeting High must not bypass
    // the Continue monotonicity floor after an Xhigh failure.
    let mut fallback_input = input.clone();
    fallback_input.catalogs = vec![catalog(
        "codex",
        "codex-0.179.0",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[
            (
                "gpt-6.3-astra",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                ],
                true,
            ),
            ("gpt-5.6-sol", &[ReasoningEffort::High], true),
        ],
    )];
    if let Some(astra_prior) = fallback_input
        .priors
        .models
        .iter_mut()
        .find(|prior| prior.runtime == "codex" && prior.model == "gpt-6.3-astra")
    {
        astra_prior
            .one_shot_environment_fallbacks
            .push(OneShotEnvironmentFallback {
                rejection_code: "native_multiagent_v2_model_rejected".to_string(),
                target_runtime: "codex".to_string(),
                target_model: "gpt-5.6-sol".to_string(),
                target_effort: ReasoningEffort::High,
            });
    }
    let failed_xhigh = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-6.3-astra".to_string(),
        effort: ReasoningEffort::Xhigh,
    };
    fallback_input.signals.retry_count = 1;
    fallback_input.signals.budget_signal = BudgetSignal::Continue;
    fallback_input.signals.previous_choice = Some(failed_xhigh.clone());
    fallback_input.signals.environment_rejections = vec![EnvironmentRejectionState {
        candidate: failed_xhigh,
        rejection_code: "native_multiagent_v2_model_rejected".to_string(),
        evidence_id: "native-rejection-xhigh".to_string(),
        fallback_transition_used: false,
    }];
    let fallback_decision =
        select_with_loaded_routing_policy(&fallback_input, &[], Some(&receipt))?;
    assert!(
        fallback_decision.environment_fallback.is_none(),
        "Continue retry must not let a High environment fallback reduce effort below failed Xhigh"
    );
    let fallback_target = fallback_decision
        .candidate_set
        .iter()
        .find(|cand| {
            cand.candidate.runtime == "codex"
                && cand.candidate.model == "gpt-5.6-sol"
                && cand.candidate.effort == ReasoningEffort::High
        })
        .expect("fallback High target candidate evaluation");
    assert!(!fallback_target.eligible);
    assert!(fallback_target
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::OperatorConstraint));
    Ok(())
}

#[test]
fn loaded_policy_budget_degrade_prevents_retry_escalation_and_validates_retry_history(
) -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    let make_input = |retry_count: u32,
                      budget_signal: BudgetSignal,
                      previous_choice: Option<CandidateKey>,
                      prior_failed_choices: Vec<CandidateKey>| {
        let mut input = base_input();
        input.catalogs = vec![catalog(
            "codex",
            "codex-0.179.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "gpt-6.3-astra",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                ],
                true,
            )],
        )];
        input.pools = vec![pool("codex", 0)];
        input.signals.retry_count = retry_count;
        input.signals.budget_signal = budget_signal;
        input.signals.previous_choice = previous_choice;
        input.signals.prior_failed_choices = prior_failed_choices;
        input
    };

    // Under BudgetSignal::Degrade, a failed Low attempt must NOT escalate to Medium.
    let low_attempt1 = select_with_loaded_routing_policy(
        &make_input(0, BudgetSignal::Degrade, None, vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("degraded initial choice")
    .candidate;
    assert_eq!(low_attempt1.effort, ReasoningEffort::Low);

    let degraded_retry = select_with_loaded_routing_policy(
        &make_input(1, BudgetSignal::Degrade, Some(low_attempt1.clone()), vec![]),
        &[],
        Some(&receipt),
    )?;
    assert_eq!(
        degraded_retry
            .choice
            .as_ref()
            .expect("degraded retry choice")
            .candidate
            .effort,
        ReasoningEffort::Low,
        "BudgetSignal::Degrade must not escalate a failed Low attempt to Medium"
    );
    for eval in &degraded_retry.candidate_set {
        if eval.candidate.effort > ReasoningEffort::Low {
            assert!(
                !eval.eligible,
                "BudgetSignal::Degrade must mark {:?} ineligible above failed Low",
                eval.candidate.effort
            );
        }
    }

    // High-intensity task under BudgetSignal::Degrade must not escalate High -> Xhigh.
    receipt.features.complexity = 8_000;
    let high_attempt1 = select_with_loaded_routing_policy(
        &make_input(0, BudgetSignal::Degrade, None, vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("degraded high initial choice")
    .candidate;
    assert_eq!(high_attempt1.effort, ReasoningEffort::High);

    let degraded_high_retry = select_with_loaded_routing_policy(
        &make_input(
            1,
            BudgetSignal::Degrade,
            Some(high_attempt1.clone()),
            vec![],
        ),
        &[],
        Some(&receipt),
    )?;
    assert!(
        degraded_high_retry
            .choice
            .as_ref()
            .expect("degraded high retry choice")
            .candidate
            .effort
            <= ReasoningEffort::High,
        "BudgetSignal::Degrade must not escalate High to Xhigh"
    );
    assert!(degraded_high_retry
        .candidate_set
        .iter()
        .find(|eval| eval.candidate.effort == ReasoningEffort::Xhigh)
        .is_some_and(|eval| !eval.eligible));

    // Sequential degraded retries: exact Medium -> Low -> Low sequence (never
    // bouncing back up to Medium after stepping down under continuous Degrade).
    receipt.features.complexity = 5_000;
    let deg_seq_1 = select_with_loaded_routing_policy(
        &make_input(0, BudgetSignal::Degrade, None, vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("degraded sequence attempt 1")
    .candidate;
    assert_eq!(deg_seq_1.effort, ReasoningEffort::Medium);

    let deg_seq_2 = select_with_loaded_routing_policy(
        &make_input(1, BudgetSignal::Degrade, Some(deg_seq_1.clone()), vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("degraded sequence attempt 2")
    .candidate;
    assert_eq!(deg_seq_2.effort, ReasoningEffort::Low);

    let deg_seq_3 = select_with_loaded_routing_policy(
        &make_input(
            2,
            BudgetSignal::Degrade,
            Some(deg_seq_2.clone()),
            vec![deg_seq_1.clone()],
        ),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("degraded sequence attempt 3")
    .candidate;
    assert_eq!(
        deg_seq_3.effort,
        ReasoningEffort::Low,
        "degraded retry 2 must stay at Low instead of bouncing back to Medium"
    );

    // Cross-model degraded retry monotonicity: after switching from Model A
    // (Medium) -> Model B (Low), retry 2 must enforce the Low ceiling across
    // ALL models (so Model A cannot bounce back to Medium).
    let mut cross_model_input = base_input();
    cross_model_input.catalogs = vec![catalog(
        "codex",
        "codex-0.179.0",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[
            (
                "gpt-6.3-astra",
                &[ReasoningEffort::Low, ReasoningEffort::Medium],
                true,
            ),
            (
                "gpt-6.2-sol",
                &[ReasoningEffort::Low, ReasoningEffort::Medium],
                true,
            ),
        ],
    )];
    cross_model_input.pools = vec![pool("codex", 0)];
    cross_model_input.signals.retry_count = 2;
    cross_model_input.signals.budget_signal = BudgetSignal::Degrade;
    cross_model_input.signals.previous_choice = Some(CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-6.2-sol".to_string(),
        effort: ReasoningEffort::Low,
    });
    cross_model_input.signals.prior_failed_choices = vec![CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-6.3-astra".to_string(),
        effort: ReasoningEffort::Medium,
    }];
    let cross_model_decision =
        select_with_loaded_routing_policy(&cross_model_input, &[], Some(&receipt))?;
    assert_eq!(
        cross_model_decision
            .choice
            .as_ref()
            .expect("cross-model degraded retry choice")
            .candidate
            .effort,
        ReasoningEffort::Low
    );
    assert!(cross_model_decision
        .candidate_set
        .iter()
        .filter(|eval| eval.candidate.effort > ReasoningEffort::Low)
        .all(|eval| !eval.eligible));

    // Unrelated new assignment (retry_count = 0) under BudgetSignal::Degrade
    // with a preceding assignment's Low previous_choice must NOT inherit Low.
    let unrelated_new_assignment = select_with_loaded_routing_policy(
        &make_input(0, BudgetSignal::Degrade, Some(low_attempt1.clone()), vec![]),
        &[],
        Some(&receipt),
    )?
    .choice
    .expect("unrelated new degraded assignment choice")
    .candidate;
    assert_eq!(
        unrelated_new_assignment.effort,
        ReasoningEffort::Medium,
        "new assignment (retry_count=0) must not inherit an earlier unrelated assignment's Low cap"
    );

    // Environment fallback must not bypass Continue escalation by re-selecting
    // an earlier failed effort (gpt-5.6-sol/High) when gpt-5.6-sol/Xhigh is eligible.
    receipt.features.complexity = 0;
    let mut env_fallback_input = base_input();
    env_fallback_input.catalogs = vec![catalog(
        "codex",
        "codex-0.179.0",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[
            (
                "gpt-5.6-sol",
                &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                true,
            ),
            ("gpt-5.6-luna", &[ReasoningEffort::High], true),
        ],
    )];
    env_fallback_input.pools = vec![pool("codex", 0)];
    let sol_high = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-sol".to_string(),
        effort: ReasoningEffort::High,
    };
    let luna_high = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    env_fallback_input.signals.retry_count = 2;
    env_fallback_input.signals.budget_signal = BudgetSignal::Continue;
    env_fallback_input.signals.previous_choice = Some(luna_high.clone());
    env_fallback_input.signals.prior_failed_choices = vec![sol_high.clone()];
    env_fallback_input
        .signals
        .environment_rejections
        .push(EnvironmentRejectionState {
            candidate: luna_high,
            rejection_code: "native_multiagent_v2_model_rejected".to_string(),
            evidence_id: "env-luna-rejected".to_string(),
            fallback_transition_used: false,
        });
    let env_decision = select_with_loaded_routing_policy(&env_fallback_input, &[], Some(&receipt))?;
    let env_choice = env_decision
        .choice
        .as_ref()
        .expect("environment fallback escalated choice");
    assert_ne!(
        env_choice.candidate, sol_high,
        "one-shot environment fallback must not re-select superseded failed effort gpt-5.6-sol/high"
    );
    assert_eq!(env_choice.candidate.model, "gpt-5.6-sol");
    assert_eq!(env_choice.candidate.effort, ReasoningEffort::Xhigh);

    // Strict retry advancement under arbitrary valid costs: even when Medium
    // costs > 400,000 microunits, retry 1 after Low must still escalate to
    // Medium whenever an eligible higher effort exists, while falling back to
    // Low only if every higher effort is independently ineligible.
    receipt.features.complexity = 0;
    let mut expensive_input = make_input(
        1,
        BudgetSignal::Continue,
        Some(low_attempt1.clone()),
        vec![],
    );
    for prior in &mut expensive_input.priors.models {
        if prior.runtime == "codex" && prior.model == "gpt-6.3-astra" {
            for fit in &mut prior.class_fit {
                if fit.task_class == "localized_code_change" && fit.effort > ReasoningEffort::Low {
                    fit.execution_cost_microunits = 450_000;
                }
            }
        }
    }
    let strict_escalated =
        select_with_loaded_routing_policy(&expensive_input, &[], Some(&receipt))?
            .choice
            .expect("strict escalation with expensive medium prior")
            .candidate;
    assert_eq!(
        strict_escalated.effort,
        ReasoningEffort::Medium,
        "strict retry escalation must advance to an eligible higher effort regardless of prior cost"
    );
    let mut higher_ineligible = expensive_input;
    for effort in [
        ReasoningEffort::Medium,
        ReasoningEffort::High,
        ReasoningEffort::Xhigh,
    ] {
        higher_ineligible
            .signals
            .environment_rejections
            .push(EnvironmentRejectionState {
                candidate: CandidateKey {
                    account_id: None,
                    runtime: "codex".to_string(),
                    model: "gpt-6.3-astra".to_string(),
                    effort,
                },
                rejection_code: "unsupported_effort".to_string(),
                evidence_id: format!("env-reject-{}", effort.as_str()),
                fallback_transition_used: false,
            });
    }
    let fallback_when_higher_ineligible =
        select_with_loaded_routing_policy(&higher_ineligible, &[], Some(&receipt))?
            .choice
            .expect("failed effort stays selectable when all higher efforts are ineligible")
            .candidate;
    assert_eq!(fallback_when_higher_ineligible.effort, ReasoningEffort::Low);

    // History count consistency checks reject malformed raw retry histories
    // (including duplicates that exceed retry_count before deduplication).
    assert!(matches!(
        select_with_loaded_routing_policy(
            &make_input(0, BudgetSignal::Continue, None, vec![low_attempt1.clone()]),
            &[],
            Some(&receipt),
        ),
        Err(SelectionError::InvalidInput(msg)) if msg.contains("prior_failed_choices")
    ));
    assert!(matches!(
        select_with_loaded_routing_policy(
            &make_input(
                1,
                BudgetSignal::Continue,
                Some(high_attempt1.clone()),
                vec![low_attempt1.clone()],
            ),
            &[],
            Some(&receipt),
        ),
        Err(SelectionError::InvalidInput(msg)) if msg.contains("prior_failed_choices")
    ));
    assert!(matches!(
        select_with_loaded_routing_policy(
            &make_input(
                2,
                BudgetSignal::Continue,
                Some(high_attempt1),
                vec![low_attempt1.clone(), low_attempt1],
            ),
            &[],
            Some(&receipt),
        ),
        Err(SelectionError::InvalidInput(msg)) if msg.contains("prior_failed_choices")
    ));
    Ok(())
}

#[test]
fn standard_routing_policy_enforces_auditor_and_gate_minimum_high_effort() -> anyhow::Result<()> {
    for (role_name, authority_role, task_class, expected_min) in [
        (
            "auditor",
            AuthorityRole::ReviewAuditor,
            "review_gate",
            ReasoningEffort::High,
        ),
        (
            "gate_classifier",
            AuthorityRole::FailureClassification,
            "review_gate",
            ReasoningEffort::High,
        ),
        (
            "supervisor",
            AuthorityRole::AcceptanceGate,
            "review_gate",
            ReasoningEffort::High,
        ),
    ] {
        let mut receipt = loaded_policy_test_receipt()?;
        receipt.role = role_name.to_string();
        let mut input = base_input();
        input.task.task_class = task_class.to_string();
        input.task.authority_role = authority_role;
        input.catalogs = vec![catalog(
            "codex",
            "codex-0.179.0",
            task_class,
            authority_role,
            &[(
                "gpt-6.3-astra",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                ],
                true,
            )],
        )];
        input.pools = vec![pool("codex", 0)];
        let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        let chosen = decision
            .choice
            .as_ref()
            .expect("role must select an eligible effort");
        assert!(
            chosen.candidate.effort >= expected_min,
            "role '{role_name}' chose {:?}, expected >= {expected_min:?}",
            chosen.candidate.effort
        );
        for eval in &decision.candidate_set {
            if eval.candidate.effort < expected_min {
                assert!(
                    !eval.eligible,
                    "role '{role_name}' must mark {:?} ineligible",
                    eval.candidate.effort
                );
            }
        }
    }
    Ok(())
}

#[test]
fn degraded_retry_without_previous_choice_still_caps_cross_model_candidates() -> anyhow::Result<()>
{
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.role = "worker".to_string();
    let mut input = base_input();
    input.task.task_class = "localized_code_change".to_string();
    input.task.authority_role = AuthorityRole::TerminalLeaf;
    input.catalogs = vec![catalog(
        "codex",
        "codex-0.179.0",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[
            (
                "gpt-6.3-astra",
                &[ReasoningEffort::Low, ReasoningEffort::High],
                true,
            ),
            (
                "gpt-6.2-sol",
                &[ReasoningEffort::Low, ReasoningEffort::High],
                false,
            ),
        ],
    )];
    input.pools = vec![pool("codex", 0)];
    input.signals.retry_count = 1;
    input.signals.budget_signal = BudgetSignal::Degrade;
    input.signals.previous_choice = None;
    input.signals.prior_failed_choices = vec![CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-6.3-astra".to_string(),
        effort: ReasoningEffort::Low,
    }];

    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let chosen = decision
        .choice
        .as_ref()
        .expect("degraded retry without previous_choice should still select a low candidate");
    assert_eq!(
        chosen.candidate.effort,
        ReasoningEffort::Low,
        "degraded retry with prior_failed_choices=[Model A / Low] and no previous_choice must not escalate cross-model to High"
    );
    for eval in &decision.candidate_set {
        if eval.candidate.effort > ReasoningEffort::Low {
            assert!(
                !eval.eligible,
                "candidate {:?} must be capped by cross-model degraded prior_failed_choices ceiling",
                eval.candidate
            );
        }
    }
    Ok(())
}

#[test]
fn loaded_routing_policy_applies_pool_pressure_and_entitlement_scarcity_to_steer_off_codex(
) -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.role = "worker".to_string();

    let mut input = base_input();
    input.task.task_class = "localized_code_change".to_string();
    input.task.authority_role = AuthorityRole::TerminalLeaf;
    input.catalogs = vec![
        catalog(
            "codex",
            "codex-0.179.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "gpt-6.3-astra",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                ],
                true,
            )],
        ),
        catalog(
            "claude-code",
            "claude-2.0.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "claude-sonnet-4-6",
                &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                true,
            )],
        ),
    ];
    // Keep factual API pricing and put Codex under usage pressure so quota pressure +
    // shared-pool flagship scarcity steer away to idle Claude Code.
    let mut pressured_codex = pool("codex", 8_500);
    pressured_codex.entitlement_bounded = true;
    pressured_codex.entitlement_capacity_units = 1_000;
    pressured_codex.entitlement_remaining_units = 100;
    pressured_codex.observed_consumption_units = 200;
    input.pools = vec![pressured_codex, pool("claude-code", 0)];

    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let codex_eval = decision
        .candidate_set
        .iter()
        .find(|eval| {
            eval.candidate.runtime == "codex"
                && eval.candidate.model == "gpt-6.3-astra"
                && eval.candidate.effort == ReasoningEffort::Low
        })
        .expect("codex gpt-6.3-astra/low evaluation");
    let codex_score = codex_eval.score.as_ref().expect("codex score");
    assert_eq!(
        codex_score.routing_score_semantics,
        RoutingScoreSemantics::LoadedPolicyEvidencePenaltyV2
    );
    assert!(
        codex_score.pool_pressure_cost_microunits > 0,
        "loaded routing policy must include pool pressure cost"
    );
    assert!(
        codex_score.entitlement_scarcity_cost_microunits > 0,
        "loaded routing policy must include entitlement scarcity cost"
    );
    assert!(
        codex_score.observed_consumption_cost_microunits > 0,
        "loaded routing policy must include observed consumption cost"
    );
    assert!(
        codex_score.pool_opportunity_cost_microunits > 0,
        "pressured bounded pool must include flagship-scaled opportunity cost"
    );
    let chosen = decision.choice.as_ref().expect("choice");
    assert_eq!(
        chosen.candidate.runtime, "claude-code",
        "pressured codex pool must steer to spare non-codex runtime"
    );
    assert_eq!(chosen.candidate.model, "claude-sonnet-4-6");
    Ok(())
}

#[test]
fn built_in_priors_carry_factual_api_pricing_and_no_hand_coded_task_costs() -> anyhow::Result<()> {
    let priors = built_in_prior_dataset()?;
    validate_prior_dataset(&priors)?;
    assert!(
        priors.models.iter().any(|model| {
            model.runtime == "vibe"
                && model.model == "deepseek-v4-1-flash-1017"
                && !model.prohibited
        }),
        "built-in priors must expose Mistral-hosted deepseek-v4-1-flash-1017 under vibe"
    );
    for model in &priors.models {
        assert!(
            model.api_pricing.is_some(),
            "built-in prior {}:{} must declare factual api_pricing",
            model.runtime,
            model.model
        );
        for fit in &model.class_fit {
            assert_eq!(
                (
                    fit.execution_cost_microunits,
                    fit.review_cost_microunits,
                    fit.rework_cost_microunits,
                    fit.rereview_cost_microunits,
                ),
                (0, 0, 0, 0),
                "built-in prior {}:{} ({}/{:?}) must not hardcode hand-tuned task costs",
                model.runtime,
                model.model,
                fit.task_class,
                fit.effort
            );
        }
    }
    Ok(())
}

#[test]
fn routine_task_prefers_lower_cost_non_codex_models_over_gpt_6_3_astra() -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.role = "worker".to_string();

    let mut input = base_input();
    input.task.task_class = "localized_code_change".to_string();
    input.task.authority_role = AuthorityRole::TerminalLeaf;
    input.catalogs = vec![
        catalog(
            "codex",
            "codex-0.179.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "gpt-6.3-astra",
                &[
                    ReasoningEffort::Low,
                    ReasoningEffort::Medium,
                    ReasoningEffort::High,
                    ReasoningEffort::Xhigh,
                ],
                true,
            )],
        ),
        catalog(
            "antigravity",
            "agy-1.0.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "gemini-4-carbon-medium",
                &[ReasoningEffort::Medium, ReasoningEffort::High],
                true,
            )],
        ),
        catalog(
            "vibe",
            "vibe-1.0.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "mistral-large-4-0",
                &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                true,
            )],
        ),
    ];
    input.pools = vec![pool("codex", 0), pool("antigravity", 0), pool("vibe", 0)];

    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let chosen = decision.choice.as_ref().expect("choice");
    assert_eq!(chosen.candidate.runtime, "antigravity");
    assert_eq!(chosen.candidate.model, "gemini-4-carbon-medium");

    // Without Antigravity, cheaper Vibe still beats Codex Astra on routine tasks via API pricing.
    input
        .catalogs
        .retain(|entry| entry.runtime != "antigravity");
    input.pools.retain(|entry| entry.runtime != "antigravity");
    let vibe_vs_codex = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let vibe_choice = vibe_vs_codex.choice.as_ref().expect("choice");
    assert_eq!(vibe_choice.candidate.runtime, "vibe");
    assert_eq!(vibe_choice.candidate.model, "mistral-large-4-0");
    Ok(())
}

#[test]
fn shared_subscription_pool_opportunity_cost_prevents_wasting_flagship_pool_on_weaker_sibling(
) -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.role = "worker".to_string();

    let mut input = base_input();
    input.task.task_class = "localized_code_change".to_string();
    input.task.authority_role = AuthorityRole::TerminalLeaf;
    input.catalogs = vec![
        catalog(
            "codex",
            "codex-0.179.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[
                (
                    "gpt-6.3-astra",
                    &[
                        ReasoningEffort::Low,
                        ReasoningEffort::Medium,
                        ReasoningEffort::High,
                        ReasoningEffort::Xhigh,
                    ],
                    true,
                ),
                ("gpt-5.6-luna", &[ReasoningEffort::High], false),
            ],
        ),
        catalog(
            "deepseek",
            "dsh-1.0.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "deepseek-chat",
                &[ReasoningEffort::Low, ReasoningEffort::High],
                false,
            )],
        ),
    ];
    // Even if Luna had artificially lower raw API pricing than DeepSeek, burning a
    // bounded Codex subscription that also holds Astra carries shared-pool opportunity cost.
    for prior in &mut input.priors.models {
        if prior.runtime == "codex" && prior.model == "gpt-5.6-luna" {
            prior.api_pricing = Some(ApiTokenPricing {
                input_microusd_per_mtok: 50_000,
                cached_input_microusd_per_mtok: 10_000,
                output_microusd_per_mtok: 100_000,
            });
        }
    }
    let mut codex_sub = pool("codex", 0);
    codex_sub.entitlement_bounded = true;
    codex_sub.reset_remaining_basis_points = Some(10_000);

    let mut deepseek_api = pool("deepseek", 0);
    deepseek_api.entitlement_bounded = false;
    deepseek_api.entitlement_capacity_units = 0;
    deepseek_api.entitlement_remaining_units = 0;

    input.pools = vec![codex_sub, deepseek_api];

    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let luna_score = decision
        .candidate_set
        .iter()
        .find(|eval| eval.candidate.runtime == "codex" && eval.candidate.model == "gpt-5.6-luna")
        .and_then(|eval| eval.score.as_ref())
        .expect("codex luna score");
    let deepseek_score = decision
        .candidate_set
        .iter()
        .find(|eval| {
            eval.candidate.runtime == "deepseek"
                && eval.candidate.model == "deepseek-chat"
                && eval.candidate.effort == ReasoningEffort::Low
        })
        .and_then(|eval| eval.score.as_ref())
        .expect("deepseek-chat score");
    assert!(
        luna_score.pool_opportunity_cost_microunits > 0,
        "weaker sibling inside Astra subscription must incur shared-pool opportunity cost"
    );
    assert_eq!(
        deepseek_score.pool_opportunity_cost_microunits, 0,
        "metered API pool must not incur shared-subscription opportunity cost"
    );
    let chosen = decision.choice.as_ref().expect("choice");
    assert_eq!(
        chosen.candidate.runtime, "deepseek",
        "metered DeepSeek must beat wasting an Astra-capable GPT subscription on Luna"
    );
    assert_eq!(chosen.candidate.model, "deepseek-chat");

    // When the Codex subscription reset is imminent (0 bp remaining), use-it-or-lose-it
    // drops shared-pool conservation opportunity cost to 0.
    input.pools[0].reset_remaining_basis_points = Some(0);
    let imminent = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let luna_imminent = imminent
        .candidate_set
        .iter()
        .find(|eval| eval.candidate.runtime == "codex" && eval.candidate.model == "gpt-5.6-luna")
        .and_then(|eval| eval.score.as_ref())
        .expect("imminent luna score");
    assert_eq!(
        luna_imminent.pool_opportunity_cost_microunits, 0,
        "imminent quota reset must drop opportunity cost to zero"
    );
    Ok(())
}

#[test]
fn imminent_reset_subscription_prefers_flagship_over_weaker_sibling() -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.role = "worker".to_string();
    receipt.features.complexity = 3_500;

    let mut input = base_input();
    input.task.task_class = "localized_code_change".to_string();
    input.task.authority_role = AuthorityRole::TerminalLeaf;
    input.task.boundedness = Boundedness::Bounded;
    input.task.risk = RiskLevel::Medium;
    input.task.context = ContextSize::Medium;
    input.task.horizon = TaskHorizon::Medium;
    input.catalogs = vec![
        catalog(
            "codex",
            "codex-0.179.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[
                (
                    "gpt-6.3-astra",
                    &[
                        ReasoningEffort::Low,
                        ReasoningEffort::Medium,
                        ReasoningEffort::High,
                        ReasoningEffort::Xhigh,
                    ],
                    true,
                ),
                ("gpt-5.6-luna", &[ReasoningEffort::High], false),
            ],
        ),
        catalog(
            "claude-code",
            "claude-2.0.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "claude-sonnet-4-6",
                &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                true,
            )],
        ),
    ];

    // Codex is 80% used but resets very soon (5% remaining): expiring subscription quota
    // should be consumed by its flagship model (gpt-6.3-astra), NOT downgraded to Luna.
    let mut expiring_codex = pool("codex", 8_000);
    expiring_codex.entitlement_bounded = true;
    expiring_codex.entitlement_capacity_units = 100;
    expiring_codex.entitlement_remaining_units = 20;
    expiring_codex.reset_remaining_basis_points = Some(500);

    let mut fresh_claude = pool("claude-code", 0);
    fresh_claude.entitlement_bounded = true;
    fresh_claude.reset_remaining_basis_points = Some(10_000);

    input.pools = vec![expiring_codex, fresh_claude];

    let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
    let chosen = decision.choice.as_ref().expect("choice");
    assert_eq!(chosen.candidate.runtime, "codex");
    assert_eq!(
        chosen.candidate.model, "gpt-6.3-astra",
        "imminent-reset subscription should spend expiring quota on its flagship model instead of Luna"
    );
    Ok(())
}

fn configured_pool(runtime: &str, kind: Option<PoolKind>, bounded: bool) -> RuntimePoolState {
    let mut state = pool(runtime, 0);
    state.pool_reference = Some(pool_reference(runtime));
    state.pool_kind = kind;
    state.entitlement_bounded = bounded;
    state.entitlement_capacity_units = if bounded { 100 } else { 0 };
    state.entitlement_remaining_units = if bounded { 100 } else { 0 };
    state.exhaustion_behavior = Some(ExhaustionBehavior::FailClosed);
    state.observation_source = Some(ConsumptionSource::LocalObserved);
    state.observation_revision = format!("{runtime}-configured-pool-r1");
    state
}

fn same_model_two_pool_input(
    subscription_runtime: &str,
    other_runtime: &str,
    other_pool: RuntimePoolState,
    model: &str,
) -> SelectionInput {
    let mut input = base_input();
    input.catalogs = vec![
        catalog(
            subscription_runtime,
            "subscription-r1",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(model, &[ReasoningEffort::High], true)],
        ),
        catalog(
            other_runtime,
            "other-r1",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(model, &[ReasoningEffort::High], true)],
        ),
    ];
    input.pools = vec![
        configured_pool(
            subscription_runtime,
            Some(PoolKind::SubscriptionIncluded),
            true,
        ),
        other_pool,
    ];
    input.quota_source = Some(pool_reference(subscription_runtime));
    let template = input
        .priors
        .models
        .iter()
        .find(|prior| prior.runtime == "codex" && prior.model == model)
        .expect("template model prior")
        .clone();
    for runtime in [subscription_runtime, other_runtime] {
        let mut prior = template.clone();
        prior.runtime = runtime.to_string();
        input.priors.models.push(prior);
    }
    input
}

#[test]
fn unexhausted_subscription_pool_beats_metered_without_reset_remaining() -> anyhow::Result<()> {
    let input = same_model_two_pool_input(
        "zz-subscription",
        "aa-metered",
        configured_pool("aa-metered", Some(PoolKind::Metered), false),
        "gpt-5.6-sol",
    );
    let decision = select(&input)?;
    let choice = decision.choice.as_ref().expect("selectable choice");
    assert_eq!(choice.candidate.runtime, "zz-subscription");
    let subscription_score = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate.runtime == "zz-subscription")
        .and_then(|entry| entry.score.as_ref())
        .expect("subscription score");
    let metered_score = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate.runtime == "aa-metered")
        .and_then(|entry| entry.score.as_ref())
        .expect("metered score");
    assert!(
        subscription_score.total_score_microunits < metered_score.total_score_microunits,
        "unexhausted SubscriptionIncluded headroom must discount the execution cost below Metered"
    );
    Ok(())
}

#[test]
fn exhausted_or_near_exhausted_subscription_shifts_to_metered() -> anyhow::Result<()> {
    let mut exhausted = same_model_two_pool_input(
        "zz-subscription",
        "aa-metered",
        configured_pool("aa-metered", Some(PoolKind::Metered), false),
        "gpt-5.6-sol",
    );
    let subscription = exhausted
        .pools
        .iter_mut()
        .find(|pool| pool.runtime == "zz-subscription")
        .expect("subscription pool");
    subscription.entitlement_remaining_units = 0;
    subscription.exhausted = true;
    subscription.exhaustion_behavior = Some(ExhaustionBehavior::Degrade);
    subscription.authorized_alternatives = vec![pool_reference("aa-metered")];
    let decision = select(&exhausted)?;
    assert_eq!(
        decision
            .choice
            .as_ref()
            .expect("exhausted subscription still leaves a choice")
            .candidate
            .runtime,
        "aa-metered"
    );

    let mut near_exhausted = same_model_two_pool_input(
        "zz-subscription",
        "aa-metered",
        configured_pool("aa-metered", Some(PoolKind::Metered), false),
        "gpt-5.6-sol",
    );
    near_exhausted
        .pools
        .iter_mut()
        .find(|pool| pool.runtime == "zz-subscription")
        .expect("subscription pool")
        .entitlement_remaining_units = 1;
    let decision = select(&near_exhausted)?;
    assert_eq!(
        decision
            .choice
            .as_ref()
            .expect("near-exhaustion still selects")
            .candidate
            .runtime,
        "aa-metered"
    );
    let subscription_score = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate.runtime == "zz-subscription")
        .and_then(|entry| entry.score.as_ref())
        .expect("still-eligible near-exhausted subscription score");
    let metered_score = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate.runtime == "aa-metered")
        .and_then(|entry| entry.score.as_ref())
        .expect("metered score");
    assert!(
        metered_score.total_score_microunits < subscription_score.total_score_microunits,
        "near-exhausted subscription scarcity must make the Metered pool cheaper"
    );
    Ok(())
}

#[test]
fn subscription_wins_exact_score_ties_over_other_pool_kinds() -> anyhow::Result<()> {
    let mut input = base_input();
    let runtimes = [
        (
            "zz-subscription",
            Some(PoolKind::SubscriptionIncluded),
            true,
        ),
        ("mm-prepaid", Some(PoolKind::PrepaidCredits), false),
        ("kk-unspecified", None, true),
        ("aa-metered", Some(PoolKind::Metered), false),
    ];
    input.catalogs = runtimes
        .iter()
        .map(|(runtime, _, _)| {
            catalog(
                runtime,
                "tie-r1",
                "localized_code_change",
                AuthorityRole::TerminalLeaf,
                &[("tie-model-sol", &[ReasoningEffort::High], true)],
            )
        })
        .collect();
    input.pools = runtimes
        .iter()
        .map(|(runtime, kind, bounded)| {
            if kind.is_none() {
                pool(runtime, 0)
            } else {
                configured_pool(runtime, *kind, *bounded)
            }
        })
        .collect();
    input.quota_source = Some(pool_reference("zz-subscription"));
    let template = input
        .priors
        .models
        .iter()
        .find(|prior| prior.runtime == "codex" && prior.model == "gpt-5.6-sol")
        .expect("template model prior")
        .clone();
    for (runtime, _, _) in runtimes {
        let mut prior = template.clone();
        prior.runtime = runtime.to_string();
        prior.model = "tie-model-sol".to_string();
        prior.api_pricing = None;
        input.priors.models.push(prior);
    }
    let decision = select(&input)?;
    let eligible_scores = decision
        .candidate_set
        .iter()
        .filter(|entry| entry.eligible)
        .map(|entry| {
            entry
                .score
                .as_ref()
                .expect("eligible score")
                .total_score_microunits
        })
        .collect::<Vec<_>>();
    assert!(eligible_scores.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(
        decision
            .choice
            .as_ref()
            .expect("tied choice")
            .candidate
            .runtime,
        "zz-subscription"
    );
    assert_eq!(
        decision
            .runner_up_scores
            .iter()
            .map(|ranked| ranked.candidate.runtime.as_str())
            .collect::<Vec<_>>(),
        vec!["mm-prepaid", "kk-unspecified", "aa-metered"]
    );
    Ok(())
}

fn account_pool_reference(runtime: &str, account: &str) -> PoolReference {
    PoolReference {
        runtime: RuntimeSlug::new(runtime).expect("runtime"),
        account: AccountId::new(account).expect("account"),
        window: ResetWindow::CalendarMonth,
    }
}

/// A configured pool for one named account of `runtime`.
fn account_pool(
    runtime: &str,
    account: &str,
    kind: PoolKind,
    bounded: bool,
    remaining_units: u64,
    reset_remaining_basis_points: Option<u16>,
) -> RuntimePoolState {
    let mut state = configured_pool(runtime, Some(kind), bounded);
    state.account_id = Some(account.to_string());
    state.pool_reference = Some(account_pool_reference(runtime, account));
    state.observation_revision = format!("{runtime}-{account}-pool-r1");
    if bounded {
        state.entitlement_remaining_units = remaining_units;
    }
    state.reset_remaining_basis_points = reset_remaining_basis_points;
    state
}

/// One `codex` catalog served by several named accounts.
fn same_runtime_accounts_input(
    pools: Vec<RuntimePoolState>,
    source_account: &str,
) -> SelectionInput {
    let mut input = base_input();
    input.catalogs = vec![catalog(
        "codex",
        "multi-account-r1",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[("gpt-5.6-sol", &[ReasoningEffort::High], true)],
    )];
    input.pools = pools;
    input.quota_source = Some(account_pool_reference("codex", source_account));
    input
}

fn chosen_account(decision: &SelectionProvenance) -> Option<&str> {
    decision
        .choice
        .as_ref()
        .and_then(|choice| choice.candidate.account_id.as_deref())
}

#[test]
fn same_runtime_accounts_enumerate_one_candidate_per_account() -> anyhow::Result<()> {
    let input = same_runtime_accounts_input(
        vec![
            account_pool(
                "codex",
                "work",
                PoolKind::SubscriptionIncluded,
                true,
                100,
                None,
            ),
            account_pool(
                "codex",
                "personal",
                PoolKind::SubscriptionIncluded,
                true,
                100,
                None,
            ),
        ],
        "work",
    );
    let decision = select(&input)?;
    let accounts = decision
        .candidate_set
        .iter()
        .map(|entry| entry.candidate.account_id.clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        accounts,
        BTreeSet::from([Some("personal".to_string()), Some("work".to_string())])
    );
    assert_eq!(decision.candidate_set.len(), 2);
    Ok(())
}

#[test]
fn same_runtime_prefers_imminent_reset_surplus_account_over_fresh_account() -> anyhow::Result<()> {
    // `aa-fresh` sorts first lexicographically, so only the burn-down signal can
    // make `zz-expiring` win.
    let input = same_runtime_accounts_input(
        vec![
            account_pool(
                "codex",
                "aa-fresh",
                PoolKind::SubscriptionIncluded,
                true,
                100,
                Some(10_000),
            ),
            account_pool(
                "codex",
                "zz-expiring",
                PoolKind::SubscriptionIncluded,
                true,
                60,
                Some(500),
            ),
        ],
        "aa-fresh",
    );
    let decision = select(&input)?;
    assert_eq!(chosen_account(&decision), Some("zz-expiring"));
    let score_of = |account: &str| {
        decision
            .candidate_set
            .iter()
            .find(|entry| entry.candidate.account_id.as_deref() == Some(account))
            .and_then(|entry| entry.score.as_ref())
            .map(|score| score.total_score_microunits)
            .expect("account score")
    };
    assert!(
        score_of("zz-expiring") < score_of("aa-fresh"),
        "expiring surplus quota must be cheaper than a fresh sibling account"
    );
    Ok(())
}

#[test]
fn same_runtime_equal_scores_break_ties_toward_smaller_reset_remaining() -> anyhow::Result<()> {
    // Metered unbounded pools take no pressure, scarcity or burn-down term from
    // the reset horizon, so the scores tie exactly and only the tie-break can
    // separate them. The account that would lose on `CandidateKey` order
    // (`zz-sooner`) resets first and is spent first.
    let named = |account: &str, reset: u16| {
        account_pool("codex", account, PoolKind::Metered, false, 0, Some(reset))
    };
    let mut input = same_runtime_accounts_input(
        vec![named("aa-later", 9_000), named("zz-sooner", 1_000)],
        "aa-later",
    );
    let decision = select(&input)?;
    let scores = decision
        .candidate_set
        .iter()
        .map(|entry| {
            entry
                .score
                .as_ref()
                .map(|score| score.total_score_microunits)
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(scores.len(), 1, "scores must tie: {scores:?}");
    assert_eq!(chosen_account(&decision), Some("zz-sooner"));

    // Flipping the reset horizons flips the winner.
    input.pools = vec![named("aa-later", 1_000), named("zz-sooner", 9_000)];
    let decision = select(&input)?;
    assert_eq!(chosen_account(&decision), Some("aa-later"));
    Ok(())
}

#[test]
fn soft_reached_pool_ranks_below_an_otherwise_equal_within_pool() -> anyhow::Result<()> {
    let named = |account: &str, reset: u16, soft: bool| {
        let mut pool = account_pool("codex", account, PoolKind::Metered, false, 0, Some(reset));
        pool.soft_reached = soft;
        pool
    };
    // `zz-sooner` would win the reset tie-break, but it crossed its soft threshold.
    let input = same_runtime_accounts_input(
        vec![
            named("aa-later", 9_000, false),
            named("zz-sooner", 1_000, true),
        ],
        "aa-later",
    );
    let decision = select(&input)?;
    assert_eq!(chosen_account(&decision), Some("aa-later"));

    // Without the soft signal the reset tie-break picks `zz-sooner` again.
    let input = same_runtime_accounts_input(
        vec![
            named("aa-later", 9_000, false),
            named("zz-sooner", 1_000, false),
        ],
        "aa-later",
    );
    let decision = select(&input)?;
    assert_eq!(chosen_account(&decision), Some("zz-sooner"));
    Ok(())
}

#[test]
fn same_runtime_skips_exhausted_account_and_picks_healthy_sibling() -> anyhow::Result<()> {
    let mut exhausted = account_pool(
        "codex",
        "aa-exhausted",
        PoolKind::SubscriptionIncluded,
        true,
        0,
        Some(5_000),
    );
    exhausted.exhausted = true;
    exhausted.admission_open = false;
    let healthy = account_pool(
        "codex",
        "zz-healthy",
        PoolKind::SubscriptionIncluded,
        true,
        80,
        Some(5_000),
    );
    let input = same_runtime_accounts_input(vec![exhausted, healthy], "zz-healthy");
    let decision = select(&input)?;
    assert_eq!(chosen_account(&decision), Some("zz-healthy"));
    let exhausted_entry = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate.account_id.as_deref() == Some("aa-exhausted"))
        .expect("exhausted candidate is still enumerated");
    assert!(!exhausted_entry.eligible);
    Ok(())
}

#[test]
fn same_runtime_prefers_subscription_headroom_over_paid_overage_sibling() -> anyhow::Result<()> {
    let overage = account_pool("codex", "aa-overage", PoolKind::Metered, false, 0, None);
    let subscription = account_pool(
        "codex",
        "zz-subscription",
        PoolKind::SubscriptionIncluded,
        true,
        100,
        None,
    );
    let input = same_runtime_accounts_input(vec![overage, subscription], "zz-subscription");
    let decision = select(&input)?;
    assert_eq!(chosen_account(&decision), Some("zz-subscription"));
    Ok(())
}

#[test]
fn same_runtime_exhausted_source_degrades_to_authorized_sibling_account() -> anyhow::Result<()> {
    let mut source = account_pool(
        "codex",
        "aa-source",
        PoolKind::SubscriptionIncluded,
        true,
        0,
        Some(5_000),
    );
    source.exhausted = true;
    source.exhaustion_behavior = Some(ExhaustionBehavior::Degrade);
    source.authorized_alternatives = vec![account_pool_reference("codex", "zz-sibling")];
    let sibling = account_pool(
        "codex",
        "zz-sibling",
        PoolKind::SubscriptionIncluded,
        true,
        90,
        Some(5_000),
    );
    let unauthorized = account_pool(
        "codex",
        "mm-unauthorized",
        PoolKind::SubscriptionIncluded,
        true,
        100,
        Some(5_000),
    );
    let input = same_runtime_accounts_input(vec![source, sibling, unauthorized], "aa-source");
    let decision = select(&input)?;
    let choice = decision.choice.as_ref().expect("sibling degrade choice");
    assert_eq!(choice.candidate.runtime, "codex");
    assert_eq!(choice.candidate.account_id.as_deref(), Some("zz-sibling"));
    assert_eq!(choice.reason, ChoiceReason::AuthorizedQuotaDegrade);
    let quota = decision.quota.as_ref().expect("quota provenance");
    assert_eq!(quota.disposition, QuotaDecisionDisposition::Degraded);
    assert_eq!(quota.selected_alternative.as_ref(), Some(&choice.candidate));
    assert!(quota
        .eligible_alternatives
        .iter()
        .all(|candidate| candidate.account_id.as_deref() == Some("zz-sibling")));
    let unauthorized_entry = decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate.account_id.as_deref() == Some("mm-unauthorized"))
        .expect("unauthorized candidate");
    assert!(unauthorized_entry
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == IneligibilityCode::QuotaAlternativeNotAuthorized));
    Ok(())
}

#[test]
fn same_runtime_rejects_duplicate_account_and_mixed_unnamed_pools() {
    let named = |account: &str| {
        account_pool(
            "codex",
            account,
            PoolKind::SubscriptionIncluded,
            true,
            100,
            None,
        )
    };

    // Duplicate (runtime, account).
    let duplicate = same_runtime_accounts_input(vec![named("work"), named("work")], "work");
    let error = select(&duplicate).expect_err("duplicate runtime/account");
    assert!(error.to_string().contains("duplicate"), "{error}");

    // `None` account mixed with a named account on one runtime.
    let mut unnamed = pool("codex", 0);
    unnamed.account_id = None;
    let mixed = same_runtime_accounts_input(vec![unnamed, named("work")], "work");
    let error = select(&mixed).expect_err("mixed unnamed and named accounts");
    assert!(error.to_string().contains("unnamed"), "{error}");

    // Two unnamed pools on one runtime are a duplicate runtime.
    let mut left = pool("codex", 0);
    left.account_id = None;
    let right = left.clone();
    let mut two_unnamed = base_input();
    two_unnamed.pools = vec![left, right];
    assert!(select(&two_unnamed).is_err());

    // Empty / whitespace account ids.
    for bad in ["", "  ", " work"] {
        let mut pool = named("work");
        pool.account_id = Some(bad.to_string());
        let input = same_runtime_accounts_input(vec![pool], "work");
        let error = select(&input).expect_err("blank account id");
        assert!(error.to_string().contains("account_id"), "{bad:?}: {error}");
    }
}

#[test]
fn pool_for_candidate_matches_exact_account_and_rejects_ambiguity() -> anyhow::Result<()> {
    let input = same_runtime_accounts_input(
        vec![
            account_pool(
                "codex",
                "work",
                PoolKind::SubscriptionIncluded,
                true,
                100,
                None,
            ),
            account_pool(
                "codex",
                "personal",
                PoolKind::SubscriptionIncluded,
                true,
                100,
                None,
            ),
        ],
        "work",
    );
    let key = |account: Option<&str>| CandidateKey {
        runtime: "codex".to_string(),
        account_id: account.map(str::to_string),
        model: "gpt-5.6-sol".to_string(),
        effort: ReasoningEffort::High,
    };
    let personal = super::selector::pool_for_candidate(&input, &key(Some("personal")))?
        .expect("personal pool");
    assert_eq!(personal.account_id.as_deref(), Some("personal"));
    assert!(super::selector::pool_for_candidate(&input, &key(Some("missing")))?.is_none());
    assert!(super::selector::pool_for_candidate(&input, &key(None)).is_err());

    // A sole legacy pool resolves for an unnamed candidate.
    let mut legacy = base_input();
    legacy.pools = vec![pool("codex", 0)];
    let resolved = super::selector::pool_for_candidate(&legacy, &key(None))?.expect("sole pool");
    assert_eq!(resolved.runtime, "codex");
    Ok(())
}

#[test]
fn legacy_outcomes_still_count_for_multi_account_candidates() -> anyhow::Result<()> {
    let mut input = base_input();
    let legacy = select(&input)?.choice.expect("candidate").candidate;
    let outcome = |candidate: CandidateKey, attempt: &str| OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: attempt.into(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate,
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 10,
        review_cost_microunits: 0,
        rework_cost_microunits: 0,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    };
    let account = |id: &str| CandidateKey {
        account_id: Some(id.to_string()),
        ..legacy.clone()
    };
    let mut other_model = account("work");
    other_model.model = format!("{}-other", legacy.model);
    input.outcomes = vec![
        // Recorded before account-level routing: counts for every account.
        outcome(legacy.clone(), "legacy"),
        // Exact account match.
        outcome(account("work"), "work"),
        // A different account's history never leaks across accounts.
        outcome(account("play"), "play"),
        // A different model never matches the legacy fallback.
        outcome(other_model, "other-model"),
    ];
    let attempts = |candidate: &CandidateKey| -> anyhow::Result<u32> {
        Ok(super::selector::ledger_summary(&input, candidate)?.matching_attempts)
    };
    assert_eq!(attempts(&account("work"))?, 2);
    assert_eq!(attempts(&account("play"))?, 2);
    assert_eq!(attempts(&account("idle"))?, 1);
    // The legacy candidate keeps its exact-only behavior.
    assert_eq!(attempts(&legacy)?, 1);
    Ok(())
}

#[test]
fn legacy_single_account_wire_form_omits_account_id() -> anyhow::Result<()> {
    let candidate = CandidateKey {
        runtime: "codex".to_string(),
        account_id: None,
        model: "gpt-5.6-sol".to_string(),
        effort: ReasoningEffort::High,
    };
    let json = serde_json::to_value(&candidate)?;
    assert!(json.get("account_id").is_none());
    assert_eq!(
        serde_json::from_value::<CandidateKey>(json)?.account_id,
        None
    );
    let named = CandidateKey {
        account_id: Some("work".to_string()),
        ..candidate
    };
    let json = serde_json::to_value(&named)?;
    assert_eq!(json["account_id"], "work");
    assert_eq!(serde_json::from_value::<CandidateKey>(json)?, named);

    let legacy_pool = serde_json::to_value(pool("codex", 0))?;
    assert!(legacy_pool.get("account_id").is_none());
    Ok(())
}

#[test]
fn subscription_execution_cost_applies_reset_horizon_once_and_fails_safe() -> anyhow::Result<()> {
    let mut sub = configured_pool("vibe", Some(PoolKind::SubscriptionIncluded), true);
    sub.entitlement_remaining_units = 50;
    sub.reset_remaining_basis_points = None;
    assert_eq!(
        super::selector::effective_pool_execution_cost_microunits(100_000, Some(&sub))?,
        50_000
    );
    sub.reset_remaining_basis_points = Some(5_000);
    assert_eq!(
        super::selector::effective_pool_execution_cost_microunits(100_000, Some(&sub))?,
        25_000
    );
    let mut exhausted = sub.clone();
    exhausted.exhausted = true;
    assert_eq!(
        super::selector::effective_pool_execution_cost_microunits(100_000, Some(&exhausted))?,
        100_000
    );
    let mut empty = sub;
    empty.entitlement_remaining_units = 0;
    assert_eq!(
        super::selector::effective_pool_execution_cost_microunits(100_000, Some(&empty))?,
        100_000
    );
    Ok(())
}

#[test]
fn expiring_quota_burndown_prefers_expiring_antigravity_for_leaf_tasks() -> anyhow::Result<()> {
    let make_input = |task_class: &str, authority: AuthorityRole| {
        let mut input = base_input();
        input.task = TaskProfile {
            task_class: task_class.to_string(),
            risk: RiskLevel::Medium,
            boundedness: Boundedness::Bounded,
            context: ContextSize::Medium,
            horizon: TaskHorizon::Medium,
            authority_role: authority,
        };
        input.catalogs = vec![
            catalog(
                "antigravity",
                "agy-1.0.0",
                task_class,
                authority,
                &[
                    (
                        "gemini-4-neon-high",
                        &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                        true,
                    ),
                    (
                        "gemini-4-carbon-medium",
                        &[ReasoningEffort::Medium, ReasoningEffort::High],
                        true,
                    ),
                ],
            ),
            catalog(
                "codex",
                "codex-0.179.0",
                task_class,
                authority,
                &[(
                    "gpt-6.3-astra",
                    &[
                        ReasoningEffort::Low,
                        ReasoningEffort::Medium,
                        ReasoningEffort::High,
                        ReasoningEffort::Xhigh,
                    ],
                    true,
                )],
            ),
            catalog(
                "claude-code",
                "claude-2.0.0",
                task_class,
                authority,
                &[(
                    "claude-opus-5-6",
                    &[
                        ReasoningEffort::Low,
                        ReasoningEffort::Medium,
                        ReasoningEffort::High,
                        ReasoningEffort::Xhigh,
                    ],
                    true,
                )],
            ),
        ];

        // Antigravity: 36% weekly quota remaining, ~1.5h left out of 7d (92 bp).
        let mut expiring_agy = pool("antigravity", 6_400);
        expiring_agy.entitlement_bounded = true;
        expiring_agy.entitlement_capacity_units = 100;
        expiring_agy.entitlement_remaining_units = 36;
        expiring_agy.reset_remaining_basis_points = Some(92);
        expiring_agy.expected_burn_before_reset_basis_points = Some(500);

        // Codex and Claude: fresh non-expiring subscription pools.
        let mut fresh_codex = pool("codex", 1_000);
        fresh_codex.entitlement_bounded = true;
        fresh_codex.entitlement_capacity_units = 100;
        fresh_codex.entitlement_remaining_units = 90;
        fresh_codex.reset_remaining_basis_points = Some(9_000);

        let mut fresh_claude = pool("claude-code", 1_000);
        fresh_claude.entitlement_bounded = true;
        fresh_claude.entitlement_capacity_units = 100;
        fresh_claude.entitlement_remaining_units = 90;
        fresh_claude.reset_remaining_basis_points = Some(9_000);

        input.pools = vec![expiring_agy, fresh_codex, fresh_claude];
        input
    };

    // 1. Worker (localized_code_change) — both legacy selector and loaded routing policy.
    let worker_input = make_input("localized_code_change", AuthorityRole::TerminalLeaf);
    let worker_decision = select(&worker_input)?;
    let worker_choice = worker_decision.choice.as_ref().expect("worker choice");
    assert_eq!(worker_choice.candidate.runtime, "antigravity");
    assert_eq!(worker_choice.candidate.model, "gemini-4-neon-high");
    let worker_score = worker_decision
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == worker_choice.candidate)
        .and_then(|eval| eval.score.as_ref())
        .expect("worker score");
    assert!(
        worker_score.expiring_quota_burndown_discount_microunits > 0,
        "expiring Antigravity candidate must record a positive burn-down discount"
    );

    // Verify strict JSON schema accepts the populated optional burn-down discount field.
    let schema_id = "https://example.invalid/burndown-selection-provenance";
    let mut compiler = boon::Compiler::new();
    compiler.set_default_draft(boon::Draft::V2020_12);
    compiler
        .add_resource(
            schema_id,
            super::schema::selection_provenance_schema_value(),
        )
        .expect("register schema");
    let mut schemas = boon::Schemas::new();
    let index = compiler
        .compile(schema_id, &mut schemas)
        .expect("compile schema");
    let mut worker_wire = serde_json::to_value(&worker_decision)?;
    schemas
        .validate(&worker_wire, index)
        .unwrap_or_else(|error| panic!("burndown provenance rejected by strict schema: {error:#}"));
    let forecast =
        &mut worker_wire["runtime_operations"][0]["expected_burn_before_reset_basis_points"];
    assert_eq!(*forecast, 500);
    *forecast = serde_json::Value::Null;
    assert!(schemas.validate(&worker_wire, index).is_ok());
    worker_wire["runtime_operations"][0]["expected_burn_before_reset_basis_points"] =
        serde_json::json!(10_001);
    assert!(schemas.validate(&worker_wire, index).is_err());

    let mut receipt = loaded_policy_test_receipt()?;
    receipt.role = "worker".to_string();
    receipt.features.complexity = 3_500;
    let loaded_worker = select_with_loaded_routing_policy(&worker_input, &[], Some(&receipt))?;
    let loaded_choice = loaded_worker.choice.as_ref().expect("loaded worker choice");
    assert_eq!(loaded_choice.candidate.runtime, "antigravity");
    assert_eq!(loaded_choice.candidate.model, "gemini-4-neon-high");
    let loaded_score = loaded_worker
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == loaded_choice.candidate)
        .and_then(|eval| eval.score.as_ref())
        .expect("loaded worker score");
    assert!(loaded_score.expiring_quota_burndown_discount_microunits > 0);

    // 2. Researcher (research_synthesis).
    let researcher_input = make_input("research_synthesis", AuthorityRole::TerminalLeaf);
    let researcher_decision = select(&researcher_input)?;
    let researcher_choice = researcher_decision
        .choice
        .as_ref()
        .expect("researcher choice");
    assert_eq!(researcher_choice.candidate.runtime, "antigravity");
    assert_eq!(researcher_choice.candidate.model, "gemini-4-neon-high");

    // 3. Auditor (review_gate, strong_gate_fallback).
    let auditor_input = make_input("review_gate", AuthorityRole::ReviewAuditor);
    let auditor_decision = select(&auditor_input)?;
    let auditor_choice = auditor_decision.choice.as_ref().expect("auditor choice");
    assert_eq!(
        auditor_choice.reason,
        ChoiceReason::StrongestNoEvidenceJudgmentFallback
    );
    assert_eq!(auditor_choice.candidate.runtime, "codex");
    assert_eq!(auditor_choice.candidate.model, "gpt-6.3-astra");
    assert_eq!(auditor_choice.candidate.effort, ReasoningEffort::Xhigh);

    // Model strength remains decisive for evidence-free auditor selection.
    let mut non_frontier_auditor = auditor_input.clone();
    non_frontier_auditor.catalogs[0]
        .models
        .retain(|model| model.model == "gemini-4-carbon-medium");
    let non_frontier_decision = select(&non_frontier_auditor)?;
    let non_frontier_choice = non_frontier_decision
        .choice
        .as_ref()
        .expect("non-frontier auditor choice");
    assert_eq!(non_frontier_choice.candidate.runtime, "codex");
    assert_eq!(non_frontier_choice.candidate.model, "gpt-6.3-astra");

    // When Antigravity is NOT expiring, strong_gate_fallback preserves normal strength ranking.
    let mut non_expiring_auditor = auditor_input;
    non_expiring_auditor.pools[0].reset_remaining_basis_points = None;
    let non_expiring_decision = select(&non_expiring_auditor)?;
    let non_expiring_choice = non_expiring_decision
        .choice
        .as_ref()
        .expect("non-expiring auditor choice");
    assert_eq!(non_expiring_choice.candidate.runtime, "codex");
    assert_eq!(non_expiring_choice.candidate.model, "gpt-6.3-astra");

    Ok(())
}

#[test]
fn expiring_pool_preserves_intra_pool_quality_ordering_without_zero_tie() -> anyhow::Result<()> {
    let mut input = base_input();
    input.task = TaskProfile {
        task_class: "localized_code_change".to_string(),
        risk: RiskLevel::Medium,
        boundedness: Boundedness::Bounded,
        context: ContextSize::Medium,
        horizon: TaskHorizon::Medium,
        authority_role: AuthorityRole::TerminalLeaf,
    };
    input.catalogs = vec![catalog(
        "antigravity",
        "agy-1.0.0",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[
            (
                "gemini-4-neon-high",
                &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                true,
            ),
            (
                "gemini-4-carbon-medium",
                &[ReasoningEffort::Medium, ReasoningEffort::High],
                true,
            ),
        ],
    )];

    let mut expiring_agy = pool("antigravity", 6_400);
    expiring_agy.entitlement_bounded = true;
    expiring_agy.entitlement_capacity_units = 100;
    expiring_agy.entitlement_remaining_units = 36;
    expiring_agy.reset_remaining_basis_points = Some(92);
    input.pools = vec![expiring_agy];

    let decision = select(&input)?;
    let chosen = decision.choice.as_ref().expect("chosen candidate");
    assert_eq!(chosen.candidate.runtime, "antigravity");
    assert_eq!(chosen.candidate.model, "gemini-4-neon-high");

    let best_neon_score = decision
        .candidate_set
        .iter()
        .filter(|eval| eval.eligible && eval.candidate.model == "gemini-4-neon-high")
        .filter_map(|eval| eval.score.as_ref())
        .min_by_key(|score| score.total_score_microunits)
        .expect("neon score");
    let best_carbon_score = decision
        .candidate_set
        .iter()
        .filter(|eval| eval.eligible && eval.candidate.model == "gemini-4-carbon-medium")
        .filter_map(|eval| eval.score.as_ref())
        .min_by_key(|score| score.total_score_microunits)
        .expect("carbon score");

    assert!(best_neon_score.expiring_quota_burndown_discount_microunits > 0);
    assert!(best_carbon_score.expiring_quota_burndown_discount_microunits > 0);
    assert!(
        best_neon_score.total_score_microunits > 0,
        "burn-down discount must stay multiplicative and never clamp scores to zero"
    );
    assert!(
        best_neon_score.total_score_microunits < best_carbon_score.total_score_microunits,
        "higher-quality gemini-4-neon-high ({}) must strictly beat weaker sibling gemini-4-carbon-medium ({})",
        best_neon_score.total_score_microunits,
        best_carbon_score.total_score_microunits
    );
    Ok(())
}

#[test]
fn exhausted_pool_at_zero_reset_has_zero_burndown_and_stays_ineligible() -> anyhow::Result<()> {
    let mut exhausted = pool("antigravity", 10_000);
    exhausted.entitlement_bounded = true;
    exhausted.entitlement_capacity_units = 100;
    exhausted.entitlement_remaining_units = 0;
    exhausted.exhausted = true;
    exhausted.reset_remaining_basis_points = Some(0);
    assert_eq!(super::selector::expiring_quota_burndown_bp(&exhausted)?, 0);

    let empty = RuntimePoolState {
        exhausted: false,
        pool_pressure_basis_points: 0,
        ..exhausted.clone()
    };
    assert_eq!(super::selector::expiring_quota_burndown_bp(&empty)?, 0);

    // Explicitly exhausted pool with non-zero remaining units also gets 0.
    let mut explicitly_exhausted = exhausted.clone();
    explicitly_exhausted.entitlement_remaining_units = 36;
    explicitly_exhausted.pool_pressure_basis_points = 6_400;
    assert_eq!(
        super::selector::expiring_quota_burndown_bp(&explicitly_exhausted)?,
        0
    );

    // Metered pool never gets burn-down discount even with reset_remaining_basis_points set.
    let mut metered = configured_pool("codex", Some(PoolKind::Metered), false);
    metered.reset_remaining_basis_points = Some(92);
    assert_eq!(super::selector::expiring_quota_burndown_bp(&metered)?, 0);

    let mut non_windowed = configured_pool("codex", Some(PoolKind::PrepaidCredits), true);
    non_windowed
        .pool_reference
        .as_mut()
        .expect("configured pool")
        .window = ResetWindow::None;
    non_windowed.reset_remaining_basis_points = Some(0);
    non_windowed.expected_burn_before_reset_basis_points = Some(0);
    assert_eq!(
        super::selector::expiring_quota_burndown_bp(&non_windowed)?,
        0
    );

    // Invalid entitlement (remaining > capacity) returns InvalidInput.
    let mut invalid_pool = pool("antigravity", 0);
    invalid_pool.entitlement_bounded = true;
    invalid_pool.entitlement_capacity_units = 100;
    invalid_pool.entitlement_remaining_units = 101;
    invalid_pool.reset_remaining_basis_points = Some(92);
    assert!(matches!(
        super::selector::expiring_quota_burndown_bp(&invalid_pool),
        Err(SelectionError::InvalidInput(_))
    ));

    // Full selector run keeps exhausted pool ineligible even with reset_remaining_basis_points = Some(0).
    let mut input = base_input();
    input.catalogs = vec![catalog(
        "antigravity",
        "agy-1.0.0",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[(
            "gemini-4-neon-high",
            &[ReasoningEffort::High, ReasoningEffort::Xhigh],
            true,
        )],
    )];
    input.pools = vec![exhausted];
    let decision = select(&input)?;
    assert!(decision.choice.is_none());
    assert!(decision.candidate_set.iter().all(|eval| !eval.eligible));
    Ok(())
}

#[test]
fn on_pace_and_fresh_pools_receive_zero_burndown_discount() -> anyhow::Result<()> {
    // 50% remaining with 50% window left -> remaining_quota_bp == reset_bp -> 0 bp.
    let mut on_pace = pool("antigravity", 5_000);
    on_pace.entitlement_bounded = true;
    on_pace.entitlement_capacity_units = 100;
    on_pace.entitlement_remaining_units = 50;
    on_pace.reset_remaining_basis_points = Some(5_000);
    assert_eq!(super::selector::expiring_quota_burndown_bp(&on_pace)?, 0);

    // 100% remaining with 100% window left -> fresh pool -> 0 bp.
    let mut fresh = pool("antigravity", 0);
    fresh.entitlement_bounded = true;
    fresh.entitlement_capacity_units = 100;
    fresh.entitlement_remaining_units = 100;
    fresh.reset_remaining_basis_points = Some(10_000);
    assert_eq!(super::selector::expiring_quota_burndown_bp(&fresh)?, 0);

    // Behind pace (30% remaining with 50% window left) -> 0 bp.
    let mut behind_pace = pool("antigravity", 7_000);
    behind_pace.entitlement_bounded = true;
    behind_pace.entitlement_capacity_units = 100;
    behind_pace.entitlement_remaining_units = 30;
    behind_pace.reset_remaining_basis_points = Some(5_000);
    assert_eq!(
        super::selector::expiring_quota_burndown_bp(&behind_pace)?,
        0
    );

    // Missing reset timing -> 0 bp.
    let mut unknown_reset = pool("antigravity", 0);
    unknown_reset.reset_remaining_basis_points = None;
    assert_eq!(
        super::selector::expiring_quota_burndown_bp(&unknown_reset)?,
        0
    );

    // Full selector run confirms discount is 0 and omitted from serialized JSON.
    for pool_state in [on_pace, fresh, behind_pace, unknown_reset] {
        let mut input = base_input();
        input.catalogs = vec![catalog(
            "antigravity",
            "agy-1.0.0",
            "localized_code_change",
            AuthorityRole::TerminalLeaf,
            &[(
                "gemini-4-neon-high",
                &[ReasoningEffort::High, ReasoningEffort::Xhigh],
                true,
            )],
        )];
        input.pools = vec![pool_state];
        let decision = select(&input)?;
        let chosen = decision.choice.as_ref().expect("chosen candidate");
        let eval = decision
            .candidate_set
            .iter()
            .find(|entry| entry.candidate == chosen.candidate)
            .expect("chosen evaluation");
        let score = eval.score.as_ref().expect("chosen score");
        assert_eq!(score.expiring_quota_burndown_discount_microunits, 0);
        let wire = serde_json::to_value(score)?;
        assert!(
            wire.get("expiring_quota_burndown_discount_microunits")
                .is_none(),
            "zero burn-down discount must be omitted from JSON for backward wire compatibility"
        );
    }
    Ok(())
}

#[test]
fn expiring_quota_curve_responds_to_forecast_and_reset_horizon() -> anyhow::Result<()> {
    use super::selector::expiring_quota_burndown_bp;

    let mut state = configured_pool("codex", Some(PoolKind::SubscriptionIncluded), true);
    state.pool_pressure_basis_points = 2_000;
    state.entitlement_remaining_units = 80;
    state.reset_remaining_basis_points = Some(5_000);
    let fallback = expiring_quota_burndown_bp(&state)?;
    assert_eq!(fallback, 5_276);

    for forecast in [8_000, 9_000] {
        state.expected_burn_before_reset_basis_points = Some(forecast);
        assert_eq!(expiring_quota_burndown_bp(&state)?, 0);
    }
    state.expected_burn_before_reset_basis_points = Some(2_000);
    let slow_burn = expiring_quota_burndown_bp(&state)?;
    assert!(slow_burn > fallback);

    state.reset_remaining_basis_points = Some(3_000);
    let sooner = expiring_quota_burndown_bp(&state)?;
    assert!(sooner > slow_burn && sooner < 9_950);

    state.reset_remaining_basis_points = Some(60);
    assert_eq!(expiring_quota_burndown_bp(&state)?, 9_950);
    state.reset_remaining_basis_points = None;
    assert_eq!(expiring_quota_burndown_bp(&state)?, 0);
    Ok(())
}

#[test]
fn expiring_quota_preserves_quality_gates_and_penalties_in_both_scoring_paths() -> anyhow::Result<()>
{
    let mut input = base_input();
    input.task.risk = RiskLevel::Critical;
    let mut objective = crate::objective_profile::default_objective_profile();
    objective.tradeoffs.monetary_cost_percent = 80;
    objective.tradeoffs.retry_rework_percent = 10;
    objective.tradeoffs.human_review_percent = 10;
    input.resolved_objective_profile.profile = objective.binding()?;
    let task_class = input.task.task_class.as_str();
    let worker = input.task.authority_role;
    let high = &[ReasoningEffort::High];
    input.catalogs = vec![
        catalog(
            "codex",
            "codex-0.179.0",
            task_class,
            worker,
            &[("gpt-6.3-astra", high, true)],
        ),
        catalog(
            "antigravity",
            "agy-1.0.0",
            task_class,
            worker,
            &[
                ("gemini-4-neon-high", high, true),
                ("gemini-4-carbon-medium", high, false),
            ],
        ),
    ];
    let mut expiring = pool("antigravity", 2_000);
    expiring.entitlement_remaining_units = 80;
    expiring.reset_remaining_basis_points = Some(5);
    expiring.expected_burn_before_reset_basis_points = Some(1_000);
    expiring.marginal_cost_microunits = 50_000;
    input.pools = vec![pool("codex", 0), expiring];
    let unreliable = CandidateKey {
        runtime: "antigravity".into(),
        account_id: None,
        model: "gemini-4-neon-high".into(),
        effort: ReasoningEffort::High,
    };
    let prior = input
        .priors
        .models
        .iter_mut()
        .find(|prior| prior.runtime == unreliable.runtime && prior.model == unreliable.model)
        .expect("Neon prior");
    let fit = prior
        .class_fit
        .iter_mut()
        .find(|fit| fit.task_class == input.task.task_class && fit.effort == unreliable.effort)
        .expect("Neon class fit");
    fit.sample_size = 20;
    input.signals.prior_failed_choices = vec![unreliable.clone()];
    input.signals.retry_count = 10;
    input.outcomes.push(OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "critical-omission".into(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate: unreliable.clone(),
        result: OutcomeResult::Rejected,
        failure_class: Some(FailureClass::ModelQuality),
        quality_failure_mode: Some(QualityFailureMode::Omission),
        execution_cost_microunits: 10_000,
        review_cost_microunits: 1_000,
        rework_cost_microunits: 2_000,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: None,
    });

    let mut on_pace = input.clone();
    on_pace.pools[1].expected_burn_before_reset_basis_points = Some(8_000);
    let receipt = loaded_policy_test_receipt()?;
    for routing in [None, Some(&receipt)] {
        let decision = select_with_loaded_routing_policy(&input, &[], routing)?;
        assert_eq!(
            decision
                .choice
                .as_ref()
                .expect("reliable choice")
                .candidate
                .model,
            "gpt-6.3-astra"
        );
        let blocked = decision
            .candidate_set
            .iter()
            .find(|candidate| candidate.candidate.model == "gemini-4-carbon-medium")
            .expect("below-floor model");
        assert!(!blocked.eligible && blocked.score.is_none());
        assert!(blocked
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::TaskShapeNotAdvertised));

        let baseline = select_with_loaded_routing_policy(&on_pace, &[], routing)?;
        let score_for = |decision: &SelectionProvenance| {
            decision
                .candidate_set
                .iter()
                .find(|entry| entry.candidate == unreliable && entry.eligible)
                .and_then(|entry| entry.score.clone())
                .expect("unreliable model still passes hard floors")
        };
        let score = score_for(&decision);
        let before = score_for(&baseline);
        let cycle_weight = routing.map_or(1, |receipt| {
            receipt.frozen.policy.objective.accepted_cycle_cost_weight
        });
        let quota_cost = cycle_weight * score.expected_total_cost_per_accepted_task_microunits
            + score.pool_pressure_cost_microunits
            + score.entitlement_scarcity_cost_microunits
            + score.observed_consumption_cost_microunits
            + score.pool_opportunity_cost_microunits
            + score.marginal_cost_microunits;
        assert!(score.retry_cost_microunits > 0 && score.trait_risk_cost_microunits > 0);
        assert!(score.retry_rework_adjustment_microunits > 0);
        assert!(score.human_review_adjustment_microunits > 0);
        assert_eq!(
            score.total_adjustment_microunits,
            before.total_adjustment_microunits
        );
        assert_eq!(before.expiring_quota_burndown_discount_microunits, 0);
        assert_eq!(
            score.expiring_quota_burndown_discount_microunits,
            quota_cost * 9_950 / 10_000
        );
        assert_eq!(
            before.total_score_microunits - score.total_score_microunits,
            score.expiring_quota_burndown_discount_microunits
        );
    }
    Ok(())
}

#[test]
fn expiring_subscription_upgrades_routine_task_from_cheaper_metered_pool() -> anyhow::Result<()> {
    let mut input = base_input();
    input.task.risk = RiskLevel::Low;
    input.task.boundedness = Boundedness::TightlyBounded;
    let task_class = input.task.task_class.as_str();
    let worker = input.task.authority_role;
    let high = &[ReasoningEffort::High];
    input.catalogs = vec![
        catalog(
            "codex",
            "codex-0.179.0",
            task_class,
            worker,
            &[("gpt-6.3-astra", high, true), ("gpt-5.6-luna", high, false)],
        ),
        catalog(
            "deepseek",
            "deepseek-1.0.0",
            task_class,
            worker,
            &[("deepseek-chat", high, false)],
        ),
    ];
    let mut subscription = configured_pool("codex", Some(PoolKind::SubscriptionIncluded), true);
    subscription
        .pool_reference
        .as_mut()
        .expect("configured pool")
        .window = ResetWindow::RollingHours { hours: 168 };
    subscription.entitlement_remaining_units = 80;
    subscription.pool_pressure_basis_points = 2_000;
    subscription.reset_remaining_basis_points = Some(60);
    subscription.expected_burn_before_reset_basis_points = Some(1_000);
    subscription.marginal_cost_microunits = 100_000;
    let mut metered = configured_pool("deepseek", Some(PoolKind::Metered), false);
    metered.marginal_cost_microunits = 30_000;
    input.quota_source = subscription.pool_reference.clone();
    input.pools = vec![subscription, metered];

    let mut on_pace = input.clone();
    on_pace.pools[0].expected_burn_before_reset_basis_points = Some(8_000);
    let receipt = loaded_policy_test_receipt()?;
    for routing in [None, Some(&receipt)] {
        let control = select_with_loaded_routing_policy(&on_pace, &[], routing)?;
        assert_eq!(
            control.choice.expect("on-pace choice").candidate.runtime,
            "deepseek"
        );
        let decision = select_with_loaded_routing_policy(&input, &[], routing)?;
        let best = decision.choice.expect("expiring subscription choice");
        assert_eq!(best.candidate.model, "gpt-6.3-astra");
        let score_for = |model: &str| {
            decision
                .candidate_set
                .iter()
                .find(|entry| entry.candidate.model == model && entry.eligible)
                .and_then(|entry| entry.score.as_ref())
                .expect("eligible model score")
        };
        assert!(best.total_score_microunits < score_for("gpt-5.6-luna").total_score_microunits);
        let metered = score_for("deepseek-chat");
        assert_eq!(metered.expiring_quota_burndown_discount_microunits, 0);
        assert!(best.total_score_microunits * 2 < metered.total_score_microunits);
    }
    Ok(())
}

#[test]
fn amplification_telemetry_penalizes_high_amplification_candidate_and_fails_closed_when_invalid(
) -> Result<(), SelectionError> {
    let mut input = base_input();
    let cheap_planner = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };
    let clean_planner = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-sol".to_string(),
        effort: ReasoningEffort::High,
    };

    // Without amplification telemetry, establish baseline ranking.
    let baseline = select(&input)?;
    let baseline_luna = baseline
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == cheap_planner)
        .and_then(|entry| entry.score.as_ref())
        .expect("baseline luna score")
        .total_score_microunits;

    // Bind authenticated historical attempts with heavy downstream worker amplification,
    // retries, churn, and conflicts onto `gpt-5.6-luna`, and clean low-amplification
    // telemetry onto `gpt-5.6-sol`.
    input.outcomes.push(OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "amp-high-1".to_string(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate: cheap_planner.clone(),
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 10_000,
        review_cost_microunits: 5_000,
        rework_cost_microunits: 0,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: Some(
            PlannerAmplificationTelemetry::from_observed(
                1_000,
                9_000,
                250_000,
                2,
                2,
                1,
                Some(OutcomeResult::Accepted),
            )
            .expect("valid high amplification"),
        ),
    });
    input.outcomes.push(OutcomeRecord {
        pricing: Vec::new(),
        attempt_id: "amp-clean-1".to_string(),
        task: input.task.clone(),
        assignment_shape_identity: None,
        candidate: clean_planner.clone(),
        result: OutcomeResult::Accepted,
        failure_class: None,
        quality_failure_mode: None,
        execution_cost_microunits: 10_000,
        review_cost_microunits: 5_000,
        rework_cost_microunits: 0,
        rereview_cost_microunits: 0,
        environment_cost_microunits: 0,
        environment_failures: Vec::new(),
        fixed_cause_relaunch: None,
        amplification: Some(
            PlannerAmplificationTelemetry::from_observed(
                2_000,
                2_000,
                10_000,
                0,
                0,
                0,
                Some(OutcomeResult::Accepted),
            )
            .expect("valid clean amplification"),
        ),
    });

    let feedback = select(&input)?;
    let luna_eval = feedback
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == cheap_planner)
        .expect("luna evaluation");
    let sol_eval = feedback
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == clean_planner)
        .expect("sol evaluation");
    assert_eq!(luna_eval.ledger.amplification_samples, 1);
    assert_eq!(luna_eval.ledger.mean_amplification_ratio_bp, Some(90_000));
    assert_eq!(sol_eval.ledger.mean_amplification_ratio_bp, Some(10_000));
    let luna_score = luna_eval.score.as_ref().expect("luna score");
    let sol_score = sol_eval.score.as_ref().expect("sol score");
    assert!(
        luna_score.downstream_amplification_cost_microunits
            > sol_score.downstream_amplification_cost_microunits
    );
    assert!(luna_score.total_score_microunits > baseline_luna);
    assert!(sol_score.total_score_microunits < luna_score.total_score_microunits);

    // Mismatched amplification parent_review_outcome must fail closed.
    let mut bad_review = input.clone();
    bad_review.outcomes[0]
        .amplification
        .as_mut()
        .expect("amp")
        .parent_review_outcome = Some(OutcomeResult::Rejected);
    assert!(select(&bad_review).is_err());

    // Tampered amplification_ratio_bp must fail closed.
    let mut bad_ratio = input.clone();
    bad_ratio.outcomes[0]
        .amplification
        .as_mut()
        .expect("amp")
        .amplification_ratio_bp = 123;
    assert!(select(&bad_ratio).is_err());
    Ok(())
}

#[test]
fn measured_switch_calibration_replaces_fixed_constants_at_threshold_and_falls_back_below(
) -> Result<(), SelectionError> {
    let input = codex_model_switch_input(10_000);
    let switch = CandidateKey {
        account_id: None,
        runtime: "codex".to_string(),
        model: "gpt-5.6-luna".to_string(),
        effort: ReasoningEffort::High,
    };

    // Below MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES (2 < 3): must fall back to
    // conservative default constant (10_000) even when measured samples average 2_000.
    let mut below_model = crate::optimizer::switch_cost::SwitchCostModel::new();
    for _ in 0..(MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES - 1) {
        below_model.observe(TransitionClass::ModelChangeSameRuntime, 0, 0, 2_000, 0);
    }
    let below_est = below_model.estimate(TransitionClass::ModelChangeSameRuntime);
    assert_eq!(
        below_est.sample_count,
        MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES - 1
    );
    let below_decision = select_with_switch_cost_estimates(
        &input,
        &[CandidateSwitchCostEvidence {
            candidate: switch.clone(),
            estimate: below_est,
        }],
    )?;
    let below_score = below_decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == switch)
        .and_then(|entry| entry.score.as_ref())
        .expect("below threshold score");
    assert_eq!(below_score.configured_switch_cost_microunits, 10_000);
    assert_eq!(below_score.applied_switch_cost_microunits, 10_000);

    // At/above MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES (3 >= 3): fitted measured cost
    // (2_000) calibrates and replaces the fixed 10_000 inferred constant.
    let mut calibrated_model = crate::optimizer::switch_cost::SwitchCostModel::new();
    for _ in 0..MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES {
        calibrated_model.observe(TransitionClass::ModelChangeSameRuntime, 0, 0, 2_000, 0);
    }
    let calibrated_est = calibrated_model.estimate(TransitionClass::ModelChangeSameRuntime);
    assert_eq!(
        calibrated_est.sample_count,
        MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES
    );
    let calibrated_decision = select_with_switch_cost_estimates(
        &input,
        &[CandidateSwitchCostEvidence {
            candidate: switch.clone(),
            estimate: calibrated_est,
        }],
    )?;
    let calibrated_score = calibrated_decision
        .candidate_set
        .iter()
        .find(|entry| entry.candidate == switch)
        .and_then(|entry| entry.score.as_ref())
        .expect("calibrated score");
    assert_eq!(calibrated_score.configured_switch_cost_microunits, 10_000);
    assert_eq!(calibrated_score.applied_switch_cost_microunits, 2_000);
    assert!(calibrated_score.switch_cost_microunits < below_score.switch_cost_microunits);
    Ok(())
}

#[test]
fn antigravity_quota_groups_score_and_gate_gemini_and_third_party_independently(
) -> Result<(), SelectionError> {
    let mut input = base_input();
    input.catalogs = vec![catalog(
        "antigravity",
        "agy-grouped-r1",
        "localized_code_change",
        AuthorityRole::TerminalLeaf,
        &[
            ("gemini-4-neon-high", &[ReasoningEffort::High], true),
            ("claude-opus-4-6-thinking", &[ReasoningEffort::High], true),
        ],
    )];
    // Give both models identical priors so pool pressure / exhaustion alone decides.
    let template = input.priors.models[0].clone();
    let mut gemini_prior = template.clone();
    gemini_prior.runtime = "antigravity".to_string();
    gemini_prior.model = "gemini-4-neon-high".to_string();
    gemini_prior.strength_rank = 100;
    let mut claude_prior = template;
    claude_prior.runtime = "antigravity".to_string();
    claude_prior.model = "claude-opus-4-6-thinking".to_string();
    claude_prior.strength_rank = 100;
    input.priors.models = vec![gemini_prior, claude_prior];

    let make_group_pool = |group: &str, remaining_bp: u16, exhausted: bool| {
        let mut p = pool("antigravity", 10_000_u16.saturating_sub(remaining_bp));
        p.quota_group = Some(group.to_string());
        p.entitlement_capacity_units = 10_000;
        p.entitlement_remaining_units = u64::from(remaining_bp);
        p.exhausted = exhausted;
        p.admission_open = !exhausted;
        p.reset_remaining_basis_points = Some(5_000);
        p
    };

    // 1. Gemini healthy (63% remaining -> 37% pressure) vs 3P near-exhausted (2% remaining -> 98% pressure):
    //    Gemini is selected and 3P carries strictly higher pool pressure cost.
    input.pools = vec![
        make_group_pool("gemini", 6_300, false),
        make_group_pool("third_party", 200, false),
    ];
    let decision = select(&input)?;
    assert_eq!(decision.status, DecisionStatus::Selected);
    assert_eq!(
        decision.choice.as_ref().map(|c| c.candidate.model.as_str()),
        Some("gemini-4-neon-high")
    );
    // Exactly one evaluation per model (no duplicate candidates from having 2 group pools).
    assert_eq!(decision.candidate_set.len(), 2);
    let gemini_eval = decision
        .candidate_set
        .iter()
        .find(|e| e.candidate.model == "gemini-4-neon-high")
        .expect("gemini eval");
    let claude_eval = decision
        .candidate_set
        .iter()
        .find(|e| e.candidate.model == "claude-opus-4-6-thinking")
        .expect("claude eval");
    assert!(
        claude_eval
            .score
            .as_ref()
            .expect("claude score")
            .pool_pressure_cost_microunits
            > gemini_eval
                .score
                .as_ref()
                .expect("gemini score")
                .pool_pressure_cost_microunits
    );

    // 2. Gemini exhausted (0%) while 3P is healthy (80%): Gemini is rejected, 3P is selected!
    let mut gemini_exhausted = input.clone();
    gemini_exhausted.pools = vec![
        make_group_pool("gemini", 0, true),
        make_group_pool("third_party", 8_000, false),
    ];
    let decision_3p = select(&gemini_exhausted)?;
    assert_eq!(decision_3p.status, DecisionStatus::Selected);
    assert_eq!(
        decision_3p
            .choice
            .as_ref()
            .map(|c| c.candidate.model.as_str()),
        Some("claude-opus-4-6-thinking")
    );
    let gemini_rejected = decision_3p
        .candidate_set
        .iter()
        .find(|e| e.candidate.model == "gemini-4-neon-high")
        .expect("gemini eval");
    assert!(!gemini_rejected.eligible);

    // 3. Only Gemini group pool present -> 3P candidate must NOT inherit Gemini's pool.
    let mut gemini_only = input.clone();
    gemini_only.pools = vec![make_group_pool("gemini", 9_000, false)];
    let decision_only = select(&gemini_only)?;
    assert_eq!(decision_only.status, DecisionStatus::Selected);
    let claude_missing_pool = decision_only
        .candidate_set
        .iter()
        .find(|e| e.candidate.model == "claude-opus-4-6-thinking")
        .expect("claude eval");
    assert!(!claude_missing_pool.eligible);
    assert!(claude_missing_pool
        .ineligibility_reasons
        .iter()
        .any(|r| r.code == IneligibilityCode::RuntimeAdmissionClosed));

    // 4. Validation rejects duplicate quota_group and mixing ungrouped with grouped pools.
    let mut dup_group = input.clone();
    dup_group.pools = vec![
        make_group_pool("gemini", 6_000, false),
        make_group_pool("gemini", 5_000, false),
    ];
    assert!(select(&dup_group).is_err());

    let mut mixed_group = input.clone();
    mixed_group.pools = vec![
        pool("antigravity", 0),
        make_group_pool("gemini", 6_000, false),
    ];
    assert!(select(&mixed_group).is_err());

    Ok(())
}

#[test]
fn validate_pool_accounts_rejects_control_chars_unknown_and_non_antigravity_quota_groups() {
    let base = base_input();

    // 1. Control characters in quota_group are rejected.
    for bad_group in ["gem\0ini", "gem\nini", "gemini\t", " gemini", ""] {
        let mut input = base.clone();
        let mut p = pool("antigravity", 0);
        p.quota_group = Some(bad_group.to_string());
        input.pools = vec![p];
        let err = select(&input).expect_err("control/whitespace quota_group must fail");
        assert!(
            err.to_string().contains("quota_group"),
            "unexpected error for {bad_group:?}: {err}"
        );
    }

    // 2. Unknown Antigravity quota_group identifier is rejected fail-closed.
    let mut unknown_group = base.clone();
    let mut p = pool("antigravity", 0);
    p.quota_group = Some("experimental".to_string());
    unknown_group.pools = vec![p];
    let err = select(&unknown_group).expect_err("unknown antigravity quota_group must fail");
    assert!(
        err.to_string().contains("unsupported quota_group"),
        "unexpected error: {err}"
    );

    // 3. Non-Antigravity runtimes do not support quota_group and fail closed.
    let mut non_antigravity = base;
    let mut p = pool("codex", 0);
    p.quota_group = Some("gemini".to_string());
    non_antigravity.pools = vec![p];
    let err = select(&non_antigravity).expect_err("non-antigravity quota_group must fail");
    assert!(
        err.to_string().contains("does not support quota_group"),
        "unexpected error: {err}"
    );
}

#[test]
fn empty_priors_loaded_policy_allows_cold_start_judgment_when_measured_quality_not_required(
) -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.frozen.policy.default_role.require_measured_quality = false;
    receipt.frozen.policy.default_role.minimum_effort = Some(ReasoningEffort::High);
    receipt.frozen.policy.role_preferences.clear();
    receipt.frozen.sha256 =
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&receipt.frozen.policy)?);

    for authority in [
        AuthorityRole::AcceptanceGate,
        AuthorityRole::ReviewAuditor,
        AuthorityRole::FailureClassification,
    ] {
        let mut input = current_codex_input(authority);
        input.priors.models.clear();
        input.catalogs[0]
            .models
            .retain(|model| model.model == "gpt-6.1-sol");
        input.catalogs[0].models[0]
            .supported_efforts
            .insert(0, ReasoningEffort::Low);
        let decision = select_with_loaded_routing_policy(&input, &[], Some(&receipt))?;
        let choice = decision
            .choice
            .as_ref()
            .expect("empty priors cold-start should select live-advertised model");
        assert_eq!(choice.reason, ChoiceReason::LoadedRoutingPolicy);
        assert_eq!(choice.candidate.model, "gpt-6.1-sol");
        assert!(
            choice.candidate.effort >= ReasoningEffort::High,
            "minimum_effort must still be enforced for {authority:?}"
        );
        let selected_eval = decision
            .candidate_set
            .iter()
            .find(|eval| eval.candidate == choice.candidate)
            .expect("selected candidate evaluation");
        let evidence = selected_eval
            .loaded_policy_evidence
            .as_ref()
            .expect("loaded policy evidence");
        assert!(
            evidence.quality_basis_points.is_none(),
            "cold-start empty-priors choice must keep quality unknown"
        );
        assert_eq!(
            evidence.uncertainty_penalty, receipt.frozen.policy.objective.unknown_evidence_penalty,
            "cold-start empty-priors choice must apply unknown_evidence_penalty"
        );
        assert!(
            selected_eval
                .prior_limitations
                .iter()
                .any(|lim| lim.contains("unknown")),
            "cold-start choice must record unknown-evidence limitation"
        );
        // Below minimum_effort candidates must still be rejected.
        let low_eval = decision
            .candidate_set
            .iter()
            .find(|eval| eval.candidate.effort == ReasoningEffort::Low)
            .expect("low effort candidate");
        assert!(!low_eval.eligible);
        assert!(low_eval
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::OperatorConstraint));
    }

    Ok(())
}

#[test]
fn unpriored_live_shape_is_bounded_only_with_dated_priors() -> anyhow::Result<()> {
    let mut input = current_codex_input(AuthorityRole::AcceptanceGate);
    input.catalogs[0].models.truncate(1);
    let model = &mut input.catalogs[0].models[0];
    model.model = "live-unpriored-model".into();
    let advertised = model.capabilities.clone();
    let mut bounded = advertised.clone();
    TaskShapeCeiling::bounded_terminal().constrain(&mut bounded);
    assert!(!input.priors.models.is_empty());
    let decision = select(&input)?;
    assert_eq!(
        decision.normalized_input.catalogs[0].models[0].capabilities,
        bounded
    );
    assert!(decision.choice.is_none());
    for code in [
        IneligibilityCode::TaskShapeNotAdvertised,
        IneligibilityCode::LongContextProhibited,
    ] {
        assert!(decision.candidate_set.iter().any(|row| row
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == code)));
    }
    input.priors = production_built_in_prior_dataset()?;
    let cold = select(&input)?;
    assert_eq!(
        cold.normalized_input.catalogs[0].models[0].capabilities,
        advertised
    );
    assert_eq!(select(&cold.normalized_input)?, cold);
    Ok(())
}

#[test]
fn populated_priors_or_required_measured_quality_still_rejects_unpriored_judgment_candidate(
) -> anyhow::Result<()> {
    // (a) Populated priors.models still rejects an unpriored candidate with MissingDatedPrior.
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.frozen.policy.default_role.require_measured_quality = false;
    receipt.frozen.policy.role_preferences.clear();
    receipt.frozen.sha256 =
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&receipt.frozen.policy)?);

    let mut populated = current_codex_input(AuthorityRole::AcceptanceGate);
    assert!(!populated.priors.models.is_empty());
    let mut unpriored_model = populated.catalogs[0].models[0].clone();
    unpriored_model.model = "unpriored-live-model".to_string();
    populated.catalogs[0].models = vec![unpriored_model];

    let decision = select_with_loaded_routing_policy(&populated, &[], Some(&receipt))?;
    assert!(decision.choice.is_none());
    assert!(decision.candidate_set.iter().all(|eval| !eval.eligible
        && eval
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::MissingDatedPrior)));

    // (b) Empty priors.models with role.require_measured_quality = true still rejects with MissingDatedPrior.
    receipt.frozen.policy.default_role.require_measured_quality = true;
    receipt.frozen.policy.default_role.minimum_samples = 1;
    receipt.frozen.sha256 =
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&receipt.frozen.policy)?);
    let mut empty_required = current_codex_input(AuthorityRole::AcceptanceGate);
    empty_required.priors.models.clear();
    empty_required.catalogs[0]
        .models
        .retain(|model| model.model == "gpt-6.1-sol");

    let decision = select_with_loaded_routing_policy(&empty_required, &[], Some(&receipt))?;
    assert!(decision.choice.is_none());
    assert!(decision.candidate_set.iter().all(|eval| !eval.eligible
        && eval
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::MissingDatedPrior)));

    Ok(())
}

#[test]
fn empty_priors_loaded_policy_still_rejects_unknown_judgment_and_prohibited_models(
) -> anyhow::Result<()> {
    let mut receipt = loaded_policy_test_receipt()?;
    receipt.frozen.policy.default_role.require_measured_quality = false;
    receipt.frozen.policy.role_preferences.clear();
    receipt.frozen.sha256 =
        crate::artifacts::state_auth::sha256_hex(&serde_json::to_vec(&receipt.frozen.policy)?);

    // (a) AuthorityRole::UnknownJudgment is still rejected even with empty priors.
    let mut unknown = current_codex_input(AuthorityRole::UnknownJudgment);
    unknown.priors.models.clear();
    unknown.catalogs[0]
        .models
        .retain(|model| model.model == "gpt-6.1-sol");
    let decision = select_with_loaded_routing_policy(&unknown, &[], Some(&receipt))?;
    assert!(decision.choice.is_none());
    assert!(decision.candidate_set.iter().all(|eval| !eval.eligible
        && eval
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::UnknownJudgmentAuthority)));

    // (b) Forbidden models are still rejected even with empty priors.
    let mut forbidden = current_codex_input(AuthorityRole::AcceptanceGate);
    forbidden.priors.models.clear();
    forbidden.catalogs[0]
        .models
        .retain(|model| model.model == "gpt-6.1-sol");
    forbidden
        .constraints
        .forbidden_models
        .insert("gpt-6.1-sol".to_string());
    let decision = select_with_loaded_routing_policy(&forbidden, &[], Some(&receipt))?;
    assert!(decision.choice.is_none());
    assert!(decision.candidate_set.iter().all(|eval| !eval.eligible
        && eval
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::OperatorConstraint)));

    // (c) Prior-prohibited models are still rejected with PolicyProhibited.
    let mut prohibited = current_codex_input(AuthorityRole::AcceptanceGate);
    prohibited
        .priors
        .models
        .retain(|prior| prior.model == "gpt-6-astra");
    prohibited.catalogs[0]
        .models
        .retain(|model| model.model == "gpt-6-astra");
    let decision = select_with_loaded_routing_policy(&prohibited, &[], Some(&receipt))?;
    assert!(decision.choice.is_none());
    assert!(decision.candidate_set.iter().all(|eval| !eval.eligible
        && eval
            .ineligibility_reasons
            .iter()
            .any(|reason| reason.code == IneligibilityCode::PolicyProhibited)));

    Ok(())
}
