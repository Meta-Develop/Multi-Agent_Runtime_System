use super::*;
use crate::selection;
use selection_bridge::tests::{bind_fixture_routing_policy, frozen_preflight_fixture};

#[cfg(target_os = "linux")]
#[test]
fn file_preflight_never_migrates_or_creates_account_files() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let root = tempfile::tempdir()?;
    let plan_file = root.path().join("plan.json");
    std::fs::write(&plan_file, serde_json::to_vec(&plan()?)?)?;
    let data = root.path().join("missing/data");
    crate::doctor::with_catalog_data_dir(&data, || {
        supervisor_selection_preflight_file(&plan_file, SupervisorRuntime::Codex, None)
    })?;
    assert!(!root.path().join("missing").exists());

    std::fs::create_dir_all(&data)?;
    crate::doctor::with_catalog_data_dir(&data, || {
        supervisor_selection_preflight_file(&plan_file, SupervisorRuntime::Codex, None)
    })?;
    assert_eq!(std::fs::read_dir(&data)?.count(), 0);
    let metadata = data.join("stored-accounts.json");
    let v1 = br#"{"schemaVersion":1,"accounts":[]}"#;
    std::fs::write(&metadata, v1)?;
    crate::doctor::with_catalog_data_dir(&data, || {
        supervisor_selection_preflight_file(&plan_file, SupervisorRuntime::Codex, None)
    })?;
    assert_eq!(std::fs::read(&metadata)?, v1);
    assert_eq!(std::fs::read_dir(&data)?.count(), 1);
    Ok(())
}

fn plan() -> Result<SupervisorPlan> {
    Ok(serde_json::from_value(json!({
        "task": "inspect bounded source input", "assignments": [{
            "id": "inspect", "phase": "execution", "role": "researcher", "role_category": "read_only_researcher",
            "assigned_paths": ["src/lib.rs"], "worker_assignments": []
        }],
        "role_models": {
            "researcher": {"model": "gpt-6.1-sol", "reasoning_effort": "high"},
            "auditor": {"model": "gpt-6.1-sol", "reasoning_effort": "high"}
        },
        "review_lenses": [{"id": "authored", "information_scope": "full_child_transcript",
            "backend": {"kind": "model", "backend_id": "codex", "model": "gpt-6.1-sol", "reasoning_effort": "high"}}]
    }))?)
}

#[test]
fn gemini_preflight_rejects_authored_auditor_role_and_lens_effort() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let inputs = frozen_preflight_fixture(&plan)?;
    let report =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::GeminiCli, inputs)?;
    for lens in [None, Some("authored")] {
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|entry| entry.role == AgentRole::Auditor && entry.lens_id.as_deref() == lens)
            .context("Gemini Auditor refusal")?;
        assert_eq!(
            diagnostic.rejection,
            Some(SelectionPreflightRejection::InvalidContract)
        );
        assert_eq!(
            diagnostic.message,
            crate::external_agent::gemini_bridge::UNSUPPORTED_EFFORT
        );
    }
    assert!(!report.compatible);
    Ok(())
}

#[test]
fn collects_researcher_auditor_and_lens_rejections_from_one_snapshot() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let before = plan.clone();
    let seals = crate::selection::routing_policy::captured_selected_authorizations();
    let inputs = frozen_preflight_fixture(&plan)?;
    let report = evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs)?;
    assert!(!report.compatible);
    for (role, lens) in [
        (AgentRole::Researcher, None),
        (AgentRole::Auditor, None),
        (AgentRole::Auditor, Some("authored")),
    ] {
        let diagnostic = report
            .diagnostics
            .iter()
            .find(|entry| entry.role == role && entry.lens_id.as_deref() == lens)
            .context("diagnostic")?;
        assert_eq!(
            diagnostic.status,
            SelectionPreflightStatus::Rejected,
            "{diagnostic:?}"
        );
        assert_eq!(
            diagnostic.rejection,
            Some(SelectionPreflightRejection::EffortIncompatible)
        );
        assert!(diagnostic
            .eligible_efforts
            .as_ref()
            .is_some_and(|efforts| efforts.contains(&selection::ReasoningEffort::Xhigh)));
        assert!(diagnostic.task.is_some());
        assert!(diagnostic
            .decision
            .as_ref()
            .is_some_and(|decision| !decision.input_digests.priors.value.is_empty()));
    }
    assert_eq!(plan, before);
    let mut dispatch_plan = plan.clone();
    let resolution = selection_bridge::tests::initialize_preflight_fixture(&mut dispatch_plan)?;
    let failure = resolution
        .selection_preflight_failure
        .context("aggregate refusal")?;
    assert!(failure.message.contains("researcher"));
    assert!(failure.message.contains("auditor"));
    assert!(failure.message.contains("authored"));
    assert_eq!(dispatch_plan, before);
    assert_eq!(
        seals,
        crate::selection::routing_policy::captured_selected_authorizations()
    );
    Ok(())
}

#[test]
fn frozen_preflight_reports_cache_timestamp_client_version_and_mismatch() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let mut inputs = frozen_preflight_fixture(&plan)?;
    let revision =
        "account-observe-sha256:abc;fetched_at=2026-12-03T00:00:00Z;client_version=0.162.0";
    for entry in inputs.roles.values_mut() {
        for catalog in entry
            .input
            .catalogs
            .iter_mut()
            .filter(|catalog| catalog.runtime == "codex")
        {
            catalog.revision = revision.into();
        }
    }
    let original = serde_json::to_vec(&inputs)?;
    let mut report =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs)?;
    selection_bridge::selection_preflight::annotate_current_catalog_version(
        &mut report,
        Some("0.200.0"),
    );
    assert_eq!(report.schema_version, 1);
    assert_eq!(serde_json::to_vec(&report.frozen_inputs)?, original);
    for diagnostic in &report.diagnostics {
        assert!(diagnostic
            .message
            .contains("fetched_at=2026-12-03T00:00:00Z"));
        assert!(diagnostic.message.contains("client_version=0.162.0"));
        assert!(diagnostic
            .message
            .contains("client_version_status=stale_or_mismatched"));
    }
    Ok(())
}

#[test]
fn unknown_catalog_does_not_launch_or_invent_efforts() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let mut inputs = frozen_preflight_fixture(&plan)?;
    let mut unknown_catalog = inputs.clone();
    unknown_catalog
        .roles
        .get_mut(&AgentRole::Researcher)
        .context("researcher")?
        .input
        .catalogs
        .clear();
    let unknown =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, unknown_catalog)?;
    let researcher = unknown
        .diagnostics
        .iter()
        .find(|entry| entry.role == AgentRole::Researcher)
        .context("researcher")?;
    assert_eq!(researcher.status, SelectionPreflightStatus::Unknown);
    assert!(researcher.eligible_efforts.is_none());
    inputs.roles.clear();
    let report = evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs)?;
    assert!(!report.compatible);
    assert!(report
        .diagnostics
        .iter()
        .all(|entry| entry.status == SelectionPreflightStatus::Unknown
            && entry.eligible_efforts.is_none()
            && entry.decision.is_none()));
    assert!(crate::selection::routing_policy::captured_selected_authorizations().is_empty());
    Ok(())
}

#[test]
fn compatible_selection_preserves_exact_choice_and_reachability() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let mut plan = plan()?;
    for value in plan.role_models.values_mut() {
        value.reasoning_effort = Some("xhigh".to_string());
    }
    if let ReviewLensBackendConfig::Model {
        reasoning_effort, ..
    } = &mut plan.review_lenses[0].backend
    {
        *reasoning_effort = Some("xhigh".to_string());
    }
    plan.role_models.insert(
        AgentRole::Worker,
        RoleModelSelection {
            model: Some("unavailable".to_string()),
            reasoning_effort: Some("low".to_string()),
            ..Default::default()
        },
    );
    let inputs = frozen_preflight_fixture(&plan)?;
    let report = evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs)?;
    assert!(report.compatible, "{:?}", report.diagnostics);
    assert!(!report
        .diagnostics
        .iter()
        .any(|entry| entry.role == AgentRole::Worker));
    for diagnostic in &report.diagnostics {
        if let Some(requested) = &diagnostic.requested {
            let choice = &diagnostic
                .decision
                .as_ref()
                .context("decision")?
                .choice
                .as_ref()
                .context("choice")?
                .candidate;
            assert_eq!(requested.model.as_deref(), Some(choice.model.as_str()));
            assert_eq!(requested.runtime, choice.runtime);
            assert_eq!(requested.effort.as_deref(), Some(choice.effort.as_str()));
        }
    }
    plan.role_models.clear();
    let automatic = evaluate_supervisor_selection_preflight(
        &plan,
        SupervisorRuntime::Codex,
        frozen_preflight_fixture(&plan)?,
    )?;
    assert!(automatic.compatible, "{:?}", automatic.diagnostics);
    assert!(crate::selection::routing_policy::captured_selected_authorizations().is_empty());
    Ok(())
}

#[test]
fn authored_role_model_override_binds_pinned_account_across_two_pools() -> Result<()> {
    use crate::optimizer::ids::RuntimeSlug;
    use crate::optimizer::quota_pools::{
        AccountId, ConsumptionSource, ExhaustionBehavior, PoolKind, PoolReference, ResetWindow,
    };

    let _policy = bind_fixture_routing_policy()?;
    let mut plan = plan()?;
    for value in plan.role_models.values_mut() {
        value.reasoning_effort = Some("xhigh".to_string());
    }
    if let ReviewLensBackendConfig::Model {
        reasoning_effort, ..
    } = &mut plan.review_lenses[0].backend
    {
        *reasoning_effort = Some("xhigh".to_string());
    }
    let mut inputs = frozen_preflight_fixture(&plan)?;
    for entry in inputs.roles.values_mut() {
        let Some(template) = entry
            .input
            .pools
            .iter()
            .find(|pool| pool.runtime == "codex")
            .cloned()
        else {
            continue;
        };
        entry.input.pools.retain(|pool| pool.runtime != "codex");
        for account in ["acct-a", "acct-b"] {
            let mut pool = template.clone();
            pool.account_id = Some(account.to_string());
            pool.pool_reference = Some(PoolReference {
                runtime: RuntimeSlug::new("codex")?,
                account: AccountId::new(account)?,
                window: ResetWindow::None,
            });
            pool.pool_kind = Some(PoolKind::SubscriptionIncluded);
            pool.exhaustion_behavior = Some(ExhaustionBehavior::FailClosed);
            pool.observation_source = Some(ConsumptionSource::LocalObserved);
            entry.input.pools.push(pool);
        }
        // The launch already resolved (pinned) `acct-a`; sibling `acct-b` is
        // merely configured.
        entry.input.quota_source = Some(PoolReference {
            runtime: RuntimeSlug::new("codex")?,
            account: AccountId::new("acct-a")?,
            window: ResetWindow::None,
        });
    }
    let report = evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs)?;
    assert!(report.compatible, "{:?}", report.diagnostics);
    let authored = report
        .diagnostics
        .iter()
        .filter(|entry| entry.requested.is_some() && entry.lens_id.is_none())
        .collect::<Vec<_>>();
    assert!(!authored.is_empty());
    for diagnostic in authored {
        let choice = &diagnostic
            .decision
            .as_ref()
            .context("decision")?
            .choice
            .as_ref()
            .context("choice")?
            .candidate;
        assert_eq!(choice.account_id.as_deref(), Some("acct-a"));
    }
    Ok(())
}

#[test]
fn distinguishes_model_availability_and_authority_rejection() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let mut plan = plan()?;
    plan.role_models
        .get_mut(&AgentRole::Researcher)
        .context("researcher")?
        .model = Some("absent-model".to_string());
    let mut inputs = frozen_preflight_fixture(&plan)?;
    let auditor = inputs
        .roles
        .get_mut(&AgentRole::Auditor)
        .context("auditor")?;
    let model = auditor
        .input
        .catalogs
        .iter_mut()
        .flat_map(|catalog| &mut catalog.models)
        .find(|model| model.model == "gpt-6.1-sol")
        .context("model")?;
    model
        .supported_efforts
        .push(selection::ReasoningEffort::High);
    for entry in inputs.roles.values_mut() {
        entry
            .input
            .priors
            .models
            .iter_mut()
            .find(|prior| prior.model == "gpt-6.1-sol")
            .context("model prior")?
            .prohibited_authority_roles
            .insert(selection::AuthorityRole::ReviewAuditor);
    }
    let report = evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs)?;
    assert_eq!(
        report
            .diagnostics
            .iter()
            .find(|entry| entry.role == AgentRole::Researcher)
            .context("researcher")?
            .rejection,
        Some(SelectionPreflightRejection::ModelUnavailable)
    );
    let auditor = report
        .diagnostics
        .iter()
        .find(|entry| entry.role == AgentRole::Auditor)
        .context("auditor")?;
    assert_eq!(
        auditor.rejection,
        Some(SelectionPreflightRejection::Eligibility)
    );
    assert!(auditor
        .ineligibility_reasons
        .iter()
        .any(|reason| reason.code == selection::IneligibilityCode::PolicyProhibited));
    Ok(())
}

#[test]
fn refuses_mixed_snapshot_revisions_and_plan_drift() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let mut inputs = frozen_preflight_fixture(&plan)?;
    let original = inputs.clone();
    inputs
        .roles
        .get_mut(&AgentRole::Researcher)
        .context("researcher")?
        .input
        .priors
        .revision
        .push_str("-changed");
    assert!(
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs).is_err()
    );
    let mut changed = plan.clone();
    changed.task.push_str(" changed");
    assert!(
        evaluate_supervisor_selection_preflight(&changed, SupervisorRuntime::Codex, original)
            .is_err()
    );
    Ok(())
}

#[test]
fn unobserved_auxiliary_catalog_preserves_observed_primary_selection() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let mut plan = plan()?;
    plan.role_models.clear();
    plan.review_lenses = default_supervisor_review_lenses();
    let mut inputs = frozen_preflight_fixture(&plan)?;
    for entry in inputs.roles.values_mut() {
        entry
            .switch_cost_evidence
            .retain(|evidence| evidence.candidate.runtime != "grok");
        entry
            .input
            .catalogs
            .retain(|catalog| catalog.runtime != "grok");
        entry.input.catalogs.push(selection::RuntimeCatalog {
            runtime: "grok".to_string(),
            revision: format!(
                "account-observe-models-unobserved-sha256:{}",
                "a".repeat(64)
            ),
            advertised_at: "2026-10-29T00:00:00Z".to_string(),
            models: Vec::new(),
        });
        if !entry.input.pools.iter().any(|pool| pool.runtime == "grok") {
            let mut pool = entry.input.pools[0].clone();
            pool.runtime = "grok".to_string();
            entry.input.pools.push(pool);
        }
        entry
            .input
            .constraints
            .allowed_runtimes
            .insert("grok".to_string());
    }
    let report = evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs)?;
    assert!(report.compatible);
    for diagnostic in &report.diagnostics {
        assert_eq!(diagnostic.status, SelectionPreflightStatus::Compatible);
        let decision = diagnostic.decision.as_ref().context("selector decision")?;
        assert_eq!(decision.status, selection::DecisionStatus::Selected);
        assert_eq!(
            decision
                .choice
                .as_ref()
                .context("choice")?
                .candidate
                .runtime,
            "codex"
        );
        assert!(decision
            .normalized_input
            .catalogs
            .iter()
            .any(|catalog| { catalog.runtime == "grok" && catalog.models.is_empty() }));
    }
    assert!(crate::selection::routing_policy::captured_selected_authorizations().is_empty());
    Ok(())
}

#[test]
fn failed_preflight_retains_selected_decisions_without_sealing_them() -> Result<()> {
    use super::scheduler::seal_successful_preflight_decisions;
    let _policy = bind_fixture_routing_policy()?;
    let mut plan = plan()?;
    let resolution = selection_bridge::tests::initialize_preflight_fixture(&mut plan)?;
    assert!(resolution.selection_preflight_failure.is_some());
    assert!(resolution
        .decisions
        .iter()
        .any(|event| event.provenance.status == selection::DecisionStatus::Selected));
    assert!(resolution
        .decisions
        .iter()
        .any(|event| event.provenance.status == selection::DecisionStatus::FailClosed));
    let before = crate::selection::routing_policy::captured_selected_authorizations();
    seal_successful_preflight_decisions(
        &resolution.decisions,
        resolution.selection_preflight_failure.as_ref(),
    )?;
    assert_eq!(
        before,
        crate::selection::routing_policy::captured_selected_authorizations()
    );

    plan.role_models.clear();
    plan.review_lenses = default_supervisor_review_lenses();
    let report = evaluate_supervisor_selection_preflight(
        &plan,
        SupervisorRuntime::Codex,
        frozen_preflight_fixture(&plan)?,
    )?;
    assert!(report.compatible);
    let decisions: Vec<_> = report
        .diagnostics
        .into_iter()
        .map(|entry| {
            Ok(SupervisorSelectionEvent {
                assignment_id: None,
                parent_assignment_id: None,
                attempt: 0,
                role: entry.role,
                primary_cause: SupervisorSelectionEventCause::Initial,
                provenance: entry.decision.context("selected decision")?,
            })
        })
        .collect::<Result<_>>()?;
    seal_successful_preflight_decisions(&decisions, None)?;
    let authorizations = crate::selection::routing_policy::captured_selected_authorizations();
    assert_eq!(authorizations.len(), decisions.len());
    for event in decisions {
        assert_eq!(
            authorizations.get(event.role.as_str()),
            event
                .provenance
                .choice
                .as_ref()
                .map(|choice| &choice.candidate)
        );
    }
    Ok(())
}

#[test]
fn override_mismatch_fails_closed_without_runtime_mismatch_classification() -> Result<()> {
    use selection_bridge::selection_preflight::selected_choice_rejection;
    let _policy = bind_fixture_routing_policy()?;
    let mut plan = plan()?;
    plan.role_models.clear();
    plan.review_lenses = default_supervisor_review_lenses();
    let report = evaluate_supervisor_selection_preflight(
        &plan,
        SupervisorRuntime::Codex,
        frozen_preflight_fixture(&plan)?,
    )?;
    let mut decision = report
        .diagnostics
        .into_iter()
        .find_map(|entry| entry.decision)
        .context("selected decision")?;
    let candidate = decision
        .choice
        .as_ref()
        .context("choice")?
        .candidate
        .clone();
    decision.normalized_input.debug_override = Some(selection::DebugOverride {
        candidate,
        requested_by: "test".to_string(),
        reason: "exact authored override".to_string(),
    });
    assert_eq!(selected_choice_rejection(&decision), None);
    decision.choice.as_mut().context("choice")?.candidate.model = "different-model".to_string();
    assert_eq!(
        selected_choice_rejection(&decision),
        Some(SelectionPreflightRejection::InvalidContract)
    );
    decision
        .choice
        .as_mut()
        .context("choice")?
        .candidate
        .runtime = "unexecutable-runtime".to_string();
    assert_eq!(
        selected_choice_rejection(&decision),
        Some(SelectionPreflightRejection::UnexecutableRuntime)
    );
    decision.choice = None;
    assert_eq!(
        selected_choice_rejection(&decision),
        Some(SelectionPreflightRejection::InvalidContract)
    );
    Ok(())
}

#[test]
fn frozen_lens_preflight_binds_the_launch_account_and_keeps_the_quota_source() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let mut inputs = frozen_preflight_fixture(&plan)?;
    let auditor = inputs
        .roles
        .get_mut(&AgentRole::Auditor)
        .context("frozen Auditor input")?;
    let template = auditor
        .input
        .pools
        .iter()
        .find(|pool| pool.runtime == "codex")
        .cloned()
        .context("codex pool")?;
    auditor.input.pools.retain(|pool| pool.runtime != "codex");
    for account in ["acct-a", "acct-b"] {
        let mut pool = template.clone();
        pool.account_id = Some(account.to_string());
        auditor.input.pools.push(pool);
    }
    let quota_source = auditor.input.quota_source.clone();
    let lens_decision = |report: &SupervisorSelectionPreflightReport| -> Result<Option<String>> {
        let decision = report
            .diagnostics
            .iter()
            .find(|entry| entry.lens_id.as_deref() == Some("authored"))
            .and_then(|entry| entry.decision.as_ref())
            .context("lens decision")?;
        // The launch account never rewrites the quota source (exhaustion routing).
        assert_eq!(decision.normalized_input.quota_source, quota_source);
        Ok(decision
            .normalized_input
            .debug_override
            .as_ref()
            .and_then(|request| request.candidate.account_id.clone()))
    };
    // The run launched on `acct-a`: the lens override names that account's key.
    let mut launched = inputs.clone();
    launched.launch_accounts = BTreeMap::from([("codex".to_string(), "acct-a".to_string())]);
    let report =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, launched)?;
    assert_eq!(lens_decision(&report)?.as_deref(), Some("acct-a"));
    // Without a frozen launch account two pools stay ambiguous (unbound).
    let legacy =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs.clone())?;
    assert_eq!(lens_decision(&legacy)?, None);
    // A launch account without a pool in the frozen input is refused, not rebound.
    let mut ghost_inputs = inputs;
    ghost_inputs.launch_accounts =
        BTreeMap::from([("codex".to_string(), "acct-ghost".to_string())]);
    let ghost =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, ghost_inputs)?;
    let diagnostic = ghost
        .diagnostics
        .iter()
        .find(|entry| entry.lens_id.as_deref() == Some("authored"))
        .context("lens diagnostic")?;
    assert_eq!(diagnostic.status, SelectionPreflightStatus::Rejected);
    assert!(diagnostic.message.contains("acct-ghost"));
    Ok(())
}

/// Frozen inputs whose Auditor has two named `codex` pools (`acct-a`,
/// `acct-b`) and whose run launched on `acct-b` (a non-default sibling).
fn two_account_lens_inputs(plan: &SupervisorPlan) -> Result<FrozenSupervisorSelectionInputs> {
    let mut inputs = frozen_preflight_fixture(plan)?;
    let auditor = inputs
        .roles
        .get_mut(&AgentRole::Auditor)
        .context("frozen Auditor input")?;
    let template = auditor
        .input
        .pools
        .iter()
        .find(|pool| pool.runtime == "codex")
        .cloned()
        .context("codex pool")?;
    auditor.input.pools.retain(|pool| pool.runtime != "codex");
    for account in ["acct-a", "acct-b"] {
        let mut pool = template.clone();
        pool.account_id = Some(account.to_string());
        auditor.input.pools.push(pool);
    }
    inputs.launch_accounts = BTreeMap::from([("codex".to_string(), "acct-b".to_string())]);
    Ok(inputs)
}

fn authored_lens_binding(
    report: &SupervisorSelectionPreflightReport,
) -> Result<(
    Option<String>,
    Option<crate::optimizer::quota_pools::PoolReference>,
)> {
    let decision = report
        .diagnostics
        .iter()
        .find(|entry| entry.lens_id.as_deref() == Some("authored"))
        .and_then(|entry| entry.decision.as_ref())
        .context("lens decision")?;
    Ok((
        decision
            .normalized_input
            .debug_override
            .as_ref()
            .and_then(|request| request.candidate.account_id.clone()),
        decision.normalized_input.quota_source.clone(),
    ))
}

#[test]
fn authored_role_override_binds_the_frozen_launch_account_in_selection_and_replay() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let inputs = two_account_lens_inputs(&plan)?;
    let quota_source = inputs
        .roles
        .get(&AgentRole::Auditor)
        .context("frozen Auditor input")?
        .input
        .quota_source
        .clone();
    let role_binding = |report: &SupervisorSelectionPreflightReport| -> Result<_> {
        let decision = report
            .diagnostics
            .iter()
            .find(|entry| entry.role == AgentRole::Auditor && entry.lens_id.is_none())
            .and_then(|entry| entry.decision.as_ref())
            .context("authored Auditor role decision")?;
        Ok((
            decision
                .normalized_input
                .debug_override
                .as_ref()
                .and_then(|request| request.candidate.account_id.clone()),
            decision.normalized_input.quota_source.clone(),
        ))
    };
    // Initial (in-memory) selection and a saved-snapshot replay both bind the
    // authored role override to the frozen launch account; the quota source
    // (exhaustion routing) is preserved independently.
    let saved: FrozenSupervisorSelectionInputs =
        serde_json::from_value(serde_json::to_value(&inputs)?)?;
    for frozen in [inputs.clone(), saved] {
        let report =
            evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, frozen)?;
        assert_eq!(
            role_binding(&report)?,
            (Some("acct-b".to_string()), quota_source.clone())
        );
    }
    // Without a frozen launch account two named pools stay unbound.
    let mut legacy = inputs.clone();
    legacy.launch_accounts.clear();
    let report = evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, legacy)?;
    assert_eq!(role_binding(&report)?.0, None);
    // An override that already names an account is never rebound.
    let mut named = inputs
        .roles
        .get(&AgentRole::Auditor)
        .context("frozen Auditor input")?
        .input
        .clone();
    named.debug_override = Some(selection::DebugOverride {
        candidate: selection::CandidateKey {
            runtime: "codex".to_string(),
            account_id: Some("acct-a".to_string()),
            model: "gpt-6.1-sol".to_string(),
            effort: selection::ReasoningEffort::High,
        },
        requested_by: "test".to_string(),
        reason: "explicit account".to_string(),
    });
    selection_bridge::selection_preflight::bind_role_override_to_launch_account(
        &mut named,
        &inputs.launch_accounts,
    )?;
    assert_eq!(
        named
            .debug_override
            .and_then(|request| request.candidate.account_id),
        Some("acct-a".to_string())
    );
    Ok(())
}

#[test]
fn saved_preflight_inputs_round_trip_the_launch_account_and_keep_the_quota_source() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let inputs = two_account_lens_inputs(&plan)?;
    let quota_source = inputs
        .roles
        .get(&AgentRole::Auditor)
        .context("frozen Auditor input")?
        .input
        .quota_source
        .clone();
    let in_memory =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, inputs.clone())?;
    // Serialization keeps the map; replaying the saved snapshot binds the lens
    // to the same launch account and leaves the quota source untouched.
    let saved = serde_json::to_value(&inputs)?;
    assert_eq!(saved["launch_accounts"]["codex"], "acct-b");
    let replayed: FrozenSupervisorSelectionInputs = serde_json::from_value(saved)?;
    assert_eq!(replayed.launch_accounts, inputs.launch_accounts);
    let replay =
        evaluate_supervisor_selection_preflight(&plan, SupervisorRuntime::Codex, replayed)?;
    assert_eq!(
        authored_lens_binding(&replay)?,
        (Some("acct-b".to_string()), quota_source.clone())
    );
    assert_eq!(
        authored_lens_binding(&replay)?,
        authored_lens_binding(&in_memory)?
    );
    // The report's own frozen inputs carry the map for a later file replay.
    assert_eq!(replay.frozen_inputs.launch_accounts, inputs.launch_accounts);

    // Older snapshots without the field still load (empty default) and an
    // empty map is not serialized.
    let mut legacy = serde_json::to_value(&inputs)?;
    legacy
        .as_object_mut()
        .context("snapshot object")?
        .remove("launch_accounts");
    let legacy: FrozenSupervisorSelectionInputs = serde_json::from_value(legacy)?;
    assert!(legacy.launch_accounts.is_empty());
    assert!(serde_json::to_value(&legacy)?
        .get("launch_accounts")
        .is_none());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn file_preflight_replays_the_saved_launch_account_and_quota_source() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let plan = plan()?;
    let inputs = two_account_lens_inputs(&plan)?;
    let quota_source = inputs
        .roles
        .get(&AgentRole::Auditor)
        .context("frozen Auditor input")?
        .input
        .quota_source
        .clone();
    let root = tempfile::tempdir()?;
    let plan_file = root.path().join("plan.json");
    std::fs::write(&plan_file, serde_json::to_vec(&plan)?)?;
    let inputs_file = root.path().join("frozen-inputs.json");
    std::fs::write(&inputs_file, serde_json::to_vec(&inputs)?)?;
    let data = root.path().join("data");
    std::fs::create_dir_all(&data)?;
    let report = crate::doctor::with_catalog_data_dir(&data, || {
        supervisor_selection_preflight_file(
            &plan_file,
            SupervisorRuntime::Codex,
            Some(&inputs_file),
        )
    })?;
    assert_eq!(
        authored_lens_binding(&report)?,
        (Some("acct-b".to_string()), quota_source)
    );
    assert_eq!(report.frozen_inputs.launch_accounts, inputs.launch_accounts);
    Ok(())
}
