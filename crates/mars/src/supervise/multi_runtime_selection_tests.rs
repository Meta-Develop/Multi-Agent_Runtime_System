// Controlled 4-runtime automatic model selection tests (Codex, Claude Code, Vibe, Antigravity).
use std::os::unix::fs::PermissionsExt;

fn bind_multi_runtime_programs(
    repo: &Path,
    extra_runtimes: &[SupervisorRuntime],
) -> Result<crate::supervise::runtime_executables::RuntimeExecutableGuard> {
    let primary = repo.join("codex-multi-bin");
    std::fs::write(&primary, "#!/bin/sh\nexit 0\n")?;
    std::fs::set_permissions(&primary, std::fs::Permissions::from_mode(0o700))?;
    let mut extras = Vec::with_capacity(extra_runtimes.len());
    for runtime in extra_runtimes {
        let path = repo.join(format!("{}-multi-bin", runtime.as_str()));
        std::fs::write(&path, "#!/bin/sh\nexit 0\n")?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
        extras.push((*runtime, path));
    }
    crate::supervise::runtime_executables::bind_new(
        repo,
        &RunId::new("multi-runtime-selection-test")?,
        SupervisorRuntime::Codex,
        &primary,
        &extras,
    )
}

fn bounded_worker_plan() -> Result<SupervisorPlan> {
    let mut plan = test_plan();
    plan.task = "Update one bounded helper".into();
    plan.assignments = vec![serde_json::from_value(json!({
        "id": "bounded-worker",
        "phase": "execution",
        "role": "worker",
        "assigned_paths": ["README.md"],
        "role_category": "non_delegating_terminal_worker",
        "worker_assignments": []
    }))?];
    Ok(plan)
}

fn bounded_researcher_plan() -> Result<SupervisorPlan> {
    let mut plan = test_plan();
    plan.task = "Inspect one bounded repository module".into();
    plan.assignments = vec![serde_json::from_value(json!({
        "id": "bounded-researcher",
        "phase": "execution",
        "role": "researcher",
        "assigned_paths": ["README.md"],
        "role_category": "read_only_researcher",
        "worker_assignments": []
    }))?];
    Ok(plan)
}

fn resolve_for_plan(plan: &mut SupervisorPlan) -> Result<SupervisorSelectionResolution> {
    initialize_supervisor_selection(
        plan,
        SupervisorRuntime::Codex,
        &codex_catalog()?,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
    )
}

fn decision_for(
    resolution: &SupervisorSelectionResolution,
    role: AgentRole,
) -> Result<&SelectionProvenance> {
    Ok(&resolution
        .decisions
        .iter()
        .find(|event| event.role == role)
        .with_context(|| format!("missing selection decision for role '{}'", role.as_str()))?
        .provenance)
}

fn bind_custom_prior_models(
    repo: &Path,
    models: Vec<selection::ModelPrior>,
) -> Result<crate::supervise::prior_input::OperatorPriorDataGuard> {
    let published_on = models
        .iter()
        .map(|model| model.observed_on.clone())
        .chain(std::iter::once(
            selection::built_in_prior_dataset()?.published_on,
        ))
        .max()
        .unwrap_or_else(|| "2026-12-22".to_string());
    std::fs::write(
        repo.join("multi-runtime-priors.json"),
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "dataset_id": "multi-runtime-controlled-fixture",
            "revision": "synthetic-v1",
            "published_on": published_on,
            "models": models,
            "capability_policy": default_model_capability_policy(),
        }))?,
    )?;
    crate::supervise::prior_input::bind_operator_prior_data(repo, "multi-runtime-priors.json")
}

#[test]
fn worker_selects_exact_cheapest_winner_across_vibe_claude_and_codex() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();

    // 1. Without a confirmed CAM account binding, Claude Code is NOT offered (preventing launch
    //    refusal for missing CAM account), while bound Vibe wins bounded Worker and Antigravity
    //    is excluded from Worker.
    {
        let _binding = bind_multi_runtime_programs(
            &repo,
            &[SupervisorRuntime::Vibe, SupervisorRuntime::ClaudeCode],
        )?;
        let mut plan = bounded_worker_plan()?;
        let resolution = resolve_for_plan(&mut plan)?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        let worker = decision_for(&resolution, AgentRole::Worker)?;
        let choice = worker.choice.as_ref().context("Worker choice")?;
        assert_eq!(choice.candidate.runtime, "vibe");
        assert_eq!(choice.candidate.model, "zai-glm-5-3");
        assert!(worker
            .candidate_set
            .iter()
            .all(|c| c.candidate.runtime != "claude-code"));
        assert!(worker
            .candidate_set
            .iter()
            .all(|c| c.candidate.runtime != "antigravity"));
    }

    // 2. With a confirmed CAM account observation for Claude Code + Codex, and Claude cheaper than
    //    Vibe and Codex, exact winner is claude-code:claude-sonnet-4-6.
    {
        let _binding = bind_multi_runtime_programs(
            &repo,
            &[
                SupervisorRuntime::Vibe,
                SupervisorRuntime::ClaudeCode,
                SupervisorRuntime::Antigravity,
            ],
        )?;
        let mut claude = selection::built_in_prior_dataset()?
            .models
            .into_iter()
            .find(|m| m.runtime == "claude-code" && m.model == "claude-sonnet-4-6")
            .context("built-in claude-code prior")?;
        for fit in &mut claude.class_fit {
            fit.execution_cost_microunits = 10_000;
            fit.review_cost_microunits = 5_000;
            fit.rework_cost_microunits = 1_000;
            fit.rereview_cost_microunits = 1_000;
        }
        let _priors = bind_custom_prior_models(&repo, vec![claude])?;
        let accounts = vec![
            (
                SupervisorRuntime::Codex,
                qualified_account_fixture("codex-cli", FRONTIER_PROFILE_MODEL, "xhigh"),
            ),
            (
                SupervisorRuntime::ClaudeCode,
                qualified_account_fixture("claude-code", "claude-sonnet-4-6", "high"),
            ),
        ];
        let mut plan = bounded_worker_plan()?;
        let (assessment, _, _) = fixture_task_assessment(&plan)?;
        let resolution = super::super::initialize_supervisor_selection_with_shapes(
            &mut plan,
            SupervisorRuntime::Codex,
            &codex_catalog()?,
            &test_admission(),
            &AdvertisedCatalogSet::empty(),
            Some(&default_resolved_profile()),
            SupervisorQuotaSelectionInput::default(),
            None,
            &accounts,
            Some(&assessment),
            &AssignmentSelectionShapes::default(),
        )?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        let choice = decision_for(&resolution, AgentRole::Worker)?
            .choice
            .as_ref()
            .context("Worker choice")?;
        assert_eq!(choice.candidate.runtime, "claude-code");
        assert_eq!(choice.candidate.model, "claude-sonnet-4-6");
    }

    // 3. When only Codex is bound, neither Vibe nor Claude Code is offered and Codex wins.
    {
        let _binding = bind_multi_runtime_programs(&repo, &[])?;
        let mut plan = bounded_worker_plan()?;
        let resolution = resolve_for_plan(&mut plan)?;
        assert!(
            resolution.selection_preflight_failure.is_none(),
            "{:?}",
            resolution.selection_preflight_failure
        );
        let worker = decision_for(&resolution, AgentRole::Worker)?;
        let choice = worker.choice.as_ref().context("Worker choice")?;
        assert_eq!(choice.candidate.runtime, "codex");
        assert!(worker.candidate_set.iter().all(|c| !matches!(
            c.candidate.runtime.as_str(),
            "vibe" | "claude-code" | "antigravity"
        )));
    }

    Ok(())
}

#[test]
fn researcher_selects_antigravity_automatically_while_authority_roles_stay_codex() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let _binding = bind_multi_runtime_programs(
        &repo,
        &[
            SupervisorRuntime::Vibe,
            SupervisorRuntime::ClaudeCode,
            SupervisorRuntime::Antigravity,
        ],
    )?;

    // With built-in priors and bound Vibe + Antigravity, Researcher selects the best
    // benchmark-to-cost Vibe lane (`zai-glm-5-3`).
    let mut plan = bounded_researcher_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let researcher = decision_for(&resolution, AgentRole::Researcher)?;
    let choice = researcher.choice.as_ref().context("Researcher choice")?;
    assert_eq!(choice.candidate.runtime, "vibe");
    assert_eq!(choice.candidate.model, "zai-glm-5-3");

    // Authority roles evaluate both Codex and Antigravity freely under the
    // objective function rather than hardcoding a single runtime.
    let supervisor_decision = decision_for(&resolution, AgentRole::Supervisor)?;
    let supervisor_choice = supervisor_decision
        .choice
        .as_ref()
        .context("Supervisor choice")?;
    assert!(
        matches!(
            supervisor_choice.candidate.runtime.as_str(),
            "codex" | "antigravity" | "claude-code" | "vibe"
        ),
        "unexpected Supervisor runtime: {}",
        supervisor_choice.candidate.runtime
    );
    assert!(supervisor_decision
        .candidate_set
        .iter()
        .any(|c| c.candidate.runtime == "codex"));
    assert!(supervisor_decision
        .candidate_set
        .iter()
        .any(|c| c.candidate.runtime == "antigravity"));
    for judgment_role in [AgentRole::GateClassifier, AgentRole::Auditor] {
        let decision = decision_for(&resolution, judgment_role)?;
        let judgment_choice = decision.choice.as_ref().context("judgment choice")?;
        assert!(
            matches!(
                judgment_choice.candidate.runtime.as_str(),
                "codex" | "antigravity" | "claude-code" | "vibe"
            ),
            "unexpected {judgment_role:?} runtime: {}",
            judgment_choice.candidate.runtime
        );
        assert!(decision
            .candidate_set
            .iter()
            .any(|c| c.candidate.runtime == "codex"));
        assert!(decision
            .candidate_set
            .iter()
            .any(|c| c.candidate.runtime == "antigravity"));
    }

    // When gemini-4-neon-high is strictly cheaper than carbon-medium, neon-high wins automatically.
    let mut neon = selection::built_in_prior_dataset()?
        .models
        .into_iter()
        .find(|m| m.runtime == "antigravity" && m.model == "gemini-4-neon-high")
        .context("built-in antigravity neon prior")?;
    for fit in &mut neon.class_fit {
        fit.execution_cost_microunits = 10_000;
        fit.review_cost_microunits = 5_000;
        fit.rework_cost_microunits = 1_000;
        fit.rereview_cost_microunits = 1_000;
    }
    let _priors = bind_custom_prior_models(&repo, vec![neon])?;
    let mut plan = bounded_researcher_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    let choice = decision_for(&resolution, AgentRole::Researcher)?
        .choice
        .as_ref()
        .context("Researcher choice")?;
    assert_eq!(choice.candidate.runtime, "antigravity");
    assert_eq!(choice.candidate.model, "gemini-4-neon-high");

    Ok(())
}

#[test]
fn antigravity_selects_worker_and_all_authority_roles_via_fallback() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let _binding = bind_multi_runtime_programs(&repo, &[SupervisorRuntime::Antigravity])?;

    // 1. Bound Antigravity wins bounded Worker automatically across initial selection & reselection.
    let mut plan = bounded_worker_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let worker = decision_for(&resolution, AgentRole::Worker)?;
    let worker_choice = worker.choice.as_ref().context("Worker choice")?;
    assert_eq!(worker_choice.candidate.runtime, "antigravity");
    assert!(worker_choice
        .candidate
        .model
        .starts_with("gemini-4-carbon-"));

    let mut state = resolution
        .automatic_state
        .context("automatic selection state")?;
    let reselected = reselect_assignment_from_supplied_catalog_snapshot(
        &mut state,
        SupervisorRuntime::Codex,
        &codex_catalog()?,
        &[AgentRole::Worker],
        1,
        BudgetSignal::Continue,
        &[],
        Some("bounded-worker"),
        None,
    )?;
    let (_, reselected_worker) = reselected
        .decisions
        .iter()
        .find(|(role, _)| *role == AgentRole::Worker)
        .context("reselected Worker decision")?;
    let reselected_choice = reselected_worker
        .choice
        .as_ref()
        .context("reselected Worker choice")?;
    assert_eq!(reselected_choice.candidate.runtime, "antigravity");
    assert!(reselected_choice
        .candidate
        .model
        .starts_with("gemini-4-carbon-"));

    // 2. Competing strong-gate fallback precedence: when a higher strength_rank fallback
    //    (codex/gpt-5.6-sol, rank 100) is present alongside gemini-4-neon-xhigh (rank 95),
    //    the higher strength_rank candidate wins; when stronger candidates are excluded,
    //    antigravity/gemini-4-neon-xhigh wins Auditor & GateClassifier via fallback.
    let priors = selection::built_in_prior_dataset()?;
    let profile = priors
        .objective_profiles
        .first()
        .context("objective profile")?;
    let make_judgment_input =
        |authority: AuthorityRole, include_stronger_codex: bool| -> Result<SelectionInput> {
            let task = TaskProfile {
                task_class: JUDGMENT_SELECTION_TASK_CLASS.to_string(),
                risk: RiskLevel::Critical,
                boundedness: Boundedness::CrossCutting,
                context: ContextSize::Long,
                horizon: TaskHorizon::Long,
                authority_role: authority,
            };
            let mut catalogs = Vec::new();
            let mut pools = Vec::new();
            let mut allowed_runtimes = BTreeSet::new();
            if include_stronger_codex {
                let mut codex_fallback_catalog =
                    runtime_catalog_from_priors("codex", &codex_catalog()?, &task, &priors)?;
                codex_fallback_catalog
                    .models
                    .retain(|model| model.model == "gpt-5.6-sol");
                catalogs.push(codex_fallback_catalog);
                pools.push(primary_pool_for_selection(
                    "codex",
                    &test_admission(),
                    None,
                )?);
                allowed_runtimes.insert("codex".to_string());
            }
            let agy_catalog = runtime_catalog_from_priors(
                "antigravity",
                &RuntimeModelCatalog::OperatorDeclared,
                &task,
                &priors,
            )?;
            catalogs.push(agy_catalog);
            pools.push(primary_pool_for_selection(
                "antigravity",
                &test_admission(),
                None,
            )?);
            allowed_runtimes.insert("antigravity".to_string());
            Ok(SelectionInput {
                task,
                assignment_shape_identity: None,
                catalogs,
                pools,
                quota_source: None,
                constraints: OperatorConstraints {
                    allowed_runtimes,
                    allowed_models: BTreeSet::new(),
                    forbidden_runtimes: BTreeSet::new(),
                    forbidden_models: BTreeSet::new(),
                    forbidden_candidates: BTreeSet::new(),
                    allow_debug_override: false,
                },
                priors: priors.clone(),
                objective_profile: ObjectiveProfileRef {
                    name: profile.name.clone(),
                    version: profile.version,
                    expected_digest: None,
                },
                resolved_objective_profile: default_resolved_profile(),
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
            })
        };

    for authority in [
        AuthorityRole::ReviewAuditor,
        AuthorityRole::FailureClassification,
        AuthorityRole::AcceptanceGate,
    ] {
        // Stronger rank-100 fallback outranks rank-45 Neon.
        let competing = selection::select(&make_judgment_input(authority, true)?)?;
        let competing_choice = competing.choice.as_ref().context("competing fallback")?;
        assert_eq!(competing_choice.candidate.runtime, "codex");
        assert_eq!(competing_choice.candidate.model, "gpt-5.6-sol");
        assert_eq!(
            competing_choice.reason,
            selection::ChoiceReason::StrongestNoEvidenceJudgmentFallback
        );

        // When stronger fallbacks and exact-evidence candidates are absent, Neon xhigh wins.
        let neon_fallback = selection::select(&make_judgment_input(authority, false)?)?;
        let neon_choice = neon_fallback.choice.as_ref().context("neon fallback")?;
        assert_eq!(neon_choice.candidate.runtime, "antigravity");
        assert_eq!(neon_choice.candidate.model, "gemini-4-neon-xhigh");
        assert_eq!(neon_choice.candidate.effort, SelectorEffort::Xhigh);
        assert_eq!(
            neon_choice.reason,
            selection::ChoiceReason::StrongestNoEvidenceJudgmentFallback
        );
    }

    // 3. Previously prohibited authorities now also admit Antigravity Neon xhigh
    //    when stronger exact-evidence Codex candidates are absent, while UnknownJudgment
    //    always fails closed for every runtime.
    for authority in [
        AuthorityRole::GitPublication,
        AuthorityRole::ConflictResolution,
        AuthorityRole::Delegating,
    ] {
        let decision = selection::select(&make_judgment_input(authority, false)?)?;
        let choice = decision
            .choice
            .as_ref()
            .with_context(|| format!("expected antigravity selection for {authority:?}"))?;
        assert_eq!(decision.status, selection::DecisionStatus::Selected);
        assert_eq!(choice.candidate.runtime, "antigravity");
        assert_eq!(choice.candidate.model, "gemini-4-neon-xhigh");
        assert_eq!(choice.candidate.effort, SelectorEffort::Xhigh);
    }
    let unknown_decision =
        selection::select(&make_judgment_input(AuthorityRole::UnknownJudgment, false)?)?;
    assert!(
        unknown_decision.choice.is_none(),
        "UnknownJudgment must always fail closed"
    );

    Ok(())
}

#[test]
fn researcher_with_declared_source_inputs_enforces_codex_only_over_antigravity_and_deepseek(
) -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let _binding = bind_multi_runtime_programs(
        &repo,
        &[SupervisorRuntime::Antigravity, SupervisorRuntime::DeepSeek],
    )?;

    // Supply an ultra-cheap eligible DeepSeek Researcher prior alongside built-in cheaper Antigravity.
    let mut deepseek = codex_prior_for(|_| true)?;
    deepseek.runtime = "deepseek".into();
    deepseek.model = "deepseek-reasoner".into();
    deepseek.observed_on = "2026-12-19".into();
    deepseek.source_id = "synthetic-cheap-deepseek-researcher".into();
    deepseek.prohibited_authority_roles = [
        AuthorityRole::Delegating,
        AuthorityRole::AcceptanceGate,
        AuthorityRole::ReviewAuditor,
        AuthorityRole::Audit,
        AuthorityRole::ConflictResolution,
        AuthorityRole::FailureClassification,
        AuthorityRole::GitPublication,
        AuthorityRole::UnknownJudgment,
    ]
    .into_iter()
    .collect();
    deepseek
        .class_fit
        .retain(|fit| fit.task_class == JUDGMENT_SELECTION_TASK_CLASS);
    for fit in &mut deepseek.class_fit {
        fit.effort = SelectorEffort::High;
        fit.quality_basis_points = 9900;
        fit.sample_size = 50;
        fit.execution_cost_microunits = 1;
        fit.review_cost_microunits = 1;
        fit.rework_cost_microunits = 1;
        fit.rereview_cost_microunits = 1;
    }
    deepseek.strong_gate_fallback_efforts.clear();
    let _priors = bind_custom_prior_models(&repo, vec![deepseek])?;

    let mut source_inputs = BTreeMap::new();
    source_inputs.insert(
        "bounded-researcher".to_string(),
        vec![
            crate::external_agent::researcher_inputs::ResearcherSourceInput {
                path: "README.md".to_string(),
                sha256: "0".repeat(64),
            },
        ],
    );
    let shapes = AssignmentSelectionShapes::default().with_researcher_source_inputs(&source_inputs);
    let mut plan = bounded_researcher_plan()?;
    let (assessment, _, _) = fixture_task_assessment(&plan)?;
    let resolution = super::super::initialize_supervisor_selection_with_shapes(
        &mut plan,
        SupervisorRuntime::Codex,
        &codex_catalog()?,
        &test_admission(),
        &AdvertisedCatalogSet::empty(),
        Some(&default_resolved_profile()),
        SupervisorQuotaSelectionInput::default(),
        None,
        &[],
        Some(&assessment),
        &shapes,
    )?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let researcher = decision_for(&resolution, AgentRole::Researcher)?;
    let researcher_runtime = researcher
        .choice
        .as_ref()
        .context("Researcher choice")?
        .candidate
        .runtime
        .as_str();
    assert!(
        matches!(researcher_runtime, "codex" | "antigravity"),
        "source_inputs Researcher must select a source-input-capable runtime, got {researcher_runtime}"
    );
    assert!(
        researcher
            .candidate_set
            .iter()
            .all(|c| c.candidate.runtime != "deepseek"),
        "source_inputs Researcher must exclude runtimes without verified snapshot confinement"
    );
    assert!(
        researcher
            .candidate_set
            .iter()
            .any(|c| c.candidate.runtime == "antigravity"),
        "source_inputs Researcher must retain source-input-capable non-Codex runtimes"
    );

    // Reselection for the same source_inputs Researcher must apply the same
    // source-input-capable runtime filter (excluding DeepSeek, retaining Codex/Antigravity).
    let mut state = resolution
        .automatic_state
        .context("automatic selection state")?;
    let reselected = reselect_assignment_from_supplied_catalog_snapshot(
        &mut state,
        SupervisorRuntime::Codex,
        &codex_catalog()?,
        &[AgentRole::Researcher],
        1,
        BudgetSignal::Continue,
        &[],
        Some("bounded-researcher"),
        None,
    )?;
    let (_, reselected_researcher) = reselected
        .decisions
        .iter()
        .find(|(role, _)| *role == AgentRole::Researcher)
        .context("reselected Researcher decision")?;
    let reselected_runtime = reselected_researcher
        .choice
        .as_ref()
        .context("reselected Researcher choice")?
        .candidate
        .runtime
        .as_str();
    assert!(
        matches!(reselected_runtime, "codex" | "antigravity"),
        "reselected source_inputs Researcher must select a source-input-capable runtime, got {reselected_runtime}"
    );
    assert!(
        reselected_researcher
            .candidate_set
            .iter()
            .all(|c| c.candidate.runtime != "deepseek"),
        "reselected source_inputs Researcher must exclude DeepSeek"
    );
    assert!(
        reselected_researcher
            .candidate_set
            .iter()
            .any(|c| c.candidate.runtime == "antigravity"),
        "reselected source_inputs Researcher must retain Antigravity"
    );
    Ok(())
}

#[test]
fn antigravity_research_catalog_deduplicates_and_respects_debug_override() -> Result<()> {
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let _binding = bind_multi_runtime_programs(&repo, &[SupervisorRuntime::Antigravity])?;
    let priors = selector_priors_with_terminal_worker_economics()?;
    let task = task_profile_for_role(AgentRole::Researcher);

    // Pre-existing antigravity catalog must not be duplicated.
    let existing = RuntimeCatalog {
        runtime: "antigravity".to_string(),
        revision: "existing-fixture".to_string(),
        advertised_at: "2026-12-18".to_string(),
        models: Vec::new(),
    };
    let mut catalogs = vec![existing];
    append_antigravity_catalog(
        &mut catalogs,
        AgentRole::Researcher,
        None,
        &task,
        &priors,
        None,
        None,
    )?;
    assert_eq!(catalogs.len(), 1);
    assert_eq!(catalogs[0].revision, "existing-fixture");

    // Both Supervisor (AcceptanceGate) and ChildOrchestrator (Delegating) are admitted.
    let mut supervisor_catalogs = Vec::new();
    let supervisor_task = task_profile_for_role(AgentRole::Supervisor);
    append_antigravity_catalog(
        &mut supervisor_catalogs,
        AgentRole::Supervisor,
        None,
        &supervisor_task,
        &priors,
        None,
        None,
    )?;
    assert_eq!(supervisor_catalogs.len(), 1);
    assert_eq!(supervisor_catalogs[0].runtime, "antigravity");

    let mut child_orch_catalogs = Vec::new();
    let child_orch_task = task_profile_for_role(AgentRole::ChildOrchestrator);
    append_antigravity_catalog(
        &mut child_orch_catalogs,
        AgentRole::ChildOrchestrator,
        None,
        &child_orch_task,
        &priors,
        None,
        None,
    )?;
    assert_eq!(child_orch_catalogs.len(), 1);
    assert_eq!(child_orch_catalogs[0].runtime, "antigravity");

    // Debug override pinning codex must suppress antigravity operator-declared catalog.
    let override_codex = DebugOverride {
        candidate: selection::CandidateKey {
            runtime: "codex".to_string(),
            account_id: None,
            model: FRONTIER_PROFILE_MODEL.to_string(),
            effort: SelectorEffort::High,
        },
        reason: "pin codex".to_string(),
        requested_by: "test".to_string(),
    };
    let mut overridden = Vec::new();
    append_antigravity_catalog(
        &mut overridden,
        AgentRole::Researcher,
        Some(&override_codex),
        &task,
        &priors,
        None,
        None,
    )?;
    assert!(overridden.is_empty());

    Ok(())
}

#[test]
fn outcome_ledger_calibration_shifts_selection_across_runtimes_on_failures_and_rework() -> Result<()>
{
    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let _binding = bind_multi_runtime_programs(
        &repo,
        &[SupervisorRuntime::Vibe, SupervisorRuntime::Antigravity],
    )?;

    // 1. Lower one Codex candidate's initial cost (with sample_size=1) and keep it
    //    as the sole TerminalLeaf Codex candidate so Codex wins initially as
    //    candidate A with fully attested parent evidence, while Vibe and Antigravity
    //    remain eligible alternatives to shift to across runtimes once candidate A
    //    degrades on failures and rework.
    let mut prior_models = selection::built_in_prior_dataset()?.models;
    let codex_prior = prior_models
        .iter_mut()
        .find(|m| {
            m.runtime == "codex"
                && crate::selection::runtime_model_policy::offered_by_codex_cli_0_162(&m.model)
                && m.class_fit.iter().any(|fit| {
                    fit.task_class == "localized_code_change"
                        && fit.effort == selection::ReasoningEffort::High
                })
        })
        .context("built-in codex prior offered by codex cli")?;
    let codex_prior_model = codex_prior.model.clone();
    codex_prior.class_fit.retain(|fit| {
        fit.task_class != "localized_code_change" || fit.effort == selection::ReasoningEffort::High
    });
    codex_prior.strong_gate_fallback_efforts.clear();
    for fit in &mut codex_prior.class_fit {
        if fit.task_class == "localized_code_change"
            && fit.effort == selection::ReasoningEffort::High
        {
            fit.sample_size = 1;
            fit.execution_cost_microunits = 5_000;
            fit.review_cost_microunits = 2_000;
            fit.rework_cost_microunits = 1_000;
            fit.rereview_cost_microunits = 1_000;
        }
    }
    for model in &mut prior_models {
        if model.runtime == "codex" && model.model != codex_prior_model {
            model
                .prohibited_authority_roles
                .insert(AuthorityRole::TerminalLeaf);
        }
    }
    let _priors = bind_custom_prior_models(&repo, prior_models)?;
    let mut plan = bounded_worker_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let initial_worker = decision_for(&resolution, AgentRole::Worker)?;
    let candidate_a = initial_worker
        .choice
        .as_ref()
        .context("initial Worker choice")?
        .candidate
        .clone();
    assert_eq!(candidate_a.runtime, "codex");
    assert_eq!(candidate_a.model, codex_prior_model);
    let baseline_posterior = initial_worker
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == candidate_a)
        .and_then(|eval| eval.score.as_ref())
        .map(|score| score.posterior_quality_basis_points)
        .context("baseline posterior quality")?;
    let worker_task = initial_worker.normalized_input.task.clone();
    let frozen_catalogs = initial_worker.normalized_input.catalogs.clone();

    let state = resolution
        .automatic_state
        .context("automatic selection state")?;
    let catalog = codex_catalog()?;
    let run_dir = tempfile::tempdir()?;
    let attempts_dir = run_dir
        .path()
        .join(super::super::outcome_history::ATTEMPT_EVIDENCE_DIR);
    std::fs::create_dir_all(&attempts_dir)?;

    let write_attempt_outcome = |file_name: &str,
                                 assignment_id: &str,
                                 attempt: usize,
                                 task: TaskProfile,
                                 result: selection::OutcomeResult,
                                 failure_class: Option<selection::FailureClass>,
                                 rework_cost_microunits: u64|
     -> Result<()> {
        // Drive the real production parent_attempt_observation() on attested Codex parent evidence.
        let effort_label = selector_effort_as_str(candidate_a.effort);
        let usage_line =
            r#"{"type":"turn.completed","usage":{"input_tokens":50000,"output_tokens":10000}}"#;
        let mut stdout = crate::external_agent::CapturedOutput::from_captured_bytes_for_test(
            &crate::process_runner::CapturedBytes::from_bytes_for_test(
                usage_line.as_bytes().to_vec(),
            ),
        );
        stdout.target_launch_attempted = true;
        let mut run = crate::external_agent::ExternalAgentRun {
            command: vec!["/usr/local/bin/codex".to_string()],
            cwd: repo.clone(),
            timeout_seconds: 30,
            exit_code: Some(0),
            duration_ms: 100,
            timed_out: false,
            process_tree: Some(crate::process_runner::ProcessTreeEvidence::VerifiedEmpty(
                crate::process_runner::ContainmentBackend::SystemdUserService,
            )),
            side_effects: Some(
                crate::process_runner::SideEffectConfinementEvidence::Verified(
                    crate::process_runner::SideEffectConfinementProfileKind::ExternalCodex,
                ),
            ),
            publishable: true,
            program_trust: crate::external_agent::ExternalProgramTrust::ExplicitCustom,
            codex_permissions: None,
            stdout,
            stderr: crate::external_agent::CapturedOutput::default(),
            error: None,
            output_last_message: Some(b"{\"status\":\"succeeded\"}".to_vec()),
            grok_stream_usage_evidence: None,
            grok_acp_parent_evidence: None,
            cursor_managed_parent_evidence: None,
            codex_parent_evidence: Some(crate::external_agent::CodexParentEvidence {
                codex_version: Some("0.144.4".to_string()),
                thread_id: Some(format!("parent-codex-{assignment_id}-{attempt}")),
                requested_model: Some(candidate_a.model.clone()),
                requested_effort: Some(effort_label.to_string()),
                rollout_model: crate::external_agent::CodexParentResolvedField::Known(
                    candidate_a.model.clone(),
                ),
                rollout_effort: crate::external_agent::CodexParentResolvedField::Known(
                    effort_label.to_string(),
                ),
                observed_model: crate::external_agent::CodexParentResolvedField::Known(
                    candidate_a.model.clone(),
                ),
                observed_effort: crate::external_agent::CodexParentResolvedField::Known(
                    effort_label.to_string(),
                ),
                server_rerouted_model: None,
                model_mismatch: false,
                turn_usage: crate::external_agent::CodexParentTurnUsage::Known {
                    input_tokens: 50_000,
                    output_tokens: 10_000,
                    cached_input_tokens: 0,
                    reasoning_output_tokens: 0,
                },
                resolution_status: crate::external_agent::CodexParentResolutionStatus::Complete
                    .label()
                    .to_string(),
            }),
        };
        run.retain_cli_parent_evidence_for_test(usage_line.as_bytes());
        let frozen_catalogs = frozen_catalogs.as_slice();
        // Without dated operator pricing, observed candidate is derived and cost stays honestly None.
        let (unpriced_obs, unpriced_cost) =
            super::super::outcome_history::parent_attempt_observation(
                Some(&run),
                AgentRole::Worker,
                &candidate_a.runtime,
                Some(&candidate_a.model),
                Some(effort_label),
                Some(frozen_catalogs),
                &BTreeMap::new(),
            );
        assert_eq!(unpriced_obs.as_ref(), Some(&candidate_a));
        assert_eq!(unpriced_cost, None);

        // With dated operator pricing, production observation computes attributable microunits.
        let mut dated_pricing = BTreeMap::new();
        dated_pricing.insert(
            candidate_a.model.clone(),
            crate::supervise::ModelPricing {
                input_usd_per_million_tokens: 0.75,
                output_usd_per_million_tokens: 3.0,
            },
        );
        let (observed_candidate, observed_exec_cost) =
            super::super::outcome_history::parent_attempt_observation(
                Some(&run),
                AgentRole::Worker,
                &candidate_a.runtime,
                Some(&candidate_a.model),
                Some(effort_label),
                Some(frozen_catalogs),
                &dated_pricing,
            );
        assert_eq!(observed_candidate.as_ref(), Some(&candidate_a));
        let execution_cost_microunits = observed_exec_cost.context("derived codex cost")?;

        let evidence = super::super::outcome_history::AttemptOutcomeEvidence {
            pricing: Vec::new(),
            version: super::super::outcome_history::ATTEMPT_EVIDENCE_VERSION,
            run_id: "calibration-e2e-run".to_string(),
            assignment_id: assignment_id.to_string(),
            attempt,
            verified_execution: true,
            selection: Some(super::super::outcome_history::AttemptSelectionBinding {
                role: AgentRole::Worker,
                event_assignment_id: None,
                event_attempt: 0,
                normalized_input_sha256: "calibration-digest".to_string(),
                task,
                assignment_shape_identity: None,
                requested_candidate: candidate_a.clone(),
            }),
            requested_runtime: candidate_a.runtime.clone(),
            requested_model: Some(candidate_a.model.clone()),
            requested_effort: Some(selector_effort_as_str(candidate_a.effort).to_string()),
            model_basis: None,
            effort_basis: None,
            observed_candidate,
            parent_result: None,
            parent_cause: None,
            failure_class: None,
            quality_failure_mode: None,
            costs: super::super::outcome_history::AttemptAttributableCosts {
                execution_cost_microunits: Some(execution_cost_microunits),
                review_cost_microunits: Some(25_000),
                rework_cost_microunits: Some(rework_cost_microunits),
                rereview_cost_microunits: Some(if rework_cost_microunits > 0 {
                    10_000
                } else {
                    0
                }),
                environment_cost_microunits: Some(0),
            },
            parent_phase_continuation: None,
        };
        let stamped = super::super::outcome_history::apply_parent_terminal_assignment_result(
            &evidence,
            result,
            failure_class,
        )?;
        std::fs::write(attempts_dir.join(file_name), serde_json::to_vec(&stamped)?)?;
        Ok(())
    };

    // 2. Parent-confirmed accepted outcome improves A's posterior and keeps A selected.
    write_attempt_outcome(
        "a1.attempt-1.json",
        "a1",
        1,
        worker_task.clone(),
        selection::OutcomeResult::Accepted,
        None,
        0,
    )?;
    let accepted_load =
        super::super::outcome_history::load_this_run_outcome_records(run_dir.path())?;
    assert_eq!(accepted_load.records.len(), 1);
    let mut accepted_state = state.clone();
    accepted_state.set_this_run_outcomes(accepted_load.records, accepted_load.exclusions);
    let accepted_reselect = reselect_roles_from_supplied_catalog_snapshot(
        &mut accepted_state,
        SupervisorRuntime::Codex,
        &catalog,
        &[AgentRole::Worker],
        0,
        BudgetSignal::Continue,
        &[],
    )?;
    let accepted_decision = &accepted_reselect.decisions[0].1;
    let accepted_posterior = accepted_decision
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == candidate_a)
        .and_then(|eval| eval.score.as_ref())
        .map(|score| score.posterior_quality_basis_points)
        .context("accepted posterior quality")?;
    assert!(
        accepted_posterior > baseline_posterior,
        "accepted outcome must improve posterior quality ({accepted_posterior} <= {baseline_posterior})"
    );
    assert_eq!(
        accepted_decision
            .choice
            .as_ref()
            .context("choice")?
            .candidate,
        candidate_a
    );

    // 3 & 4. Persisted failures & measured rework costs degrade A's posterior; reloading the
    //        ledger and reselecting under unchanged catalog/task/budget shifts to candidate B.
    for idx in 1..=3 {
        write_attempt_outcome(
            &format!("fail-{idx}.attempt-1.json"),
            &format!("fail-{idx}"),
            1,
            worker_task.clone(),
            selection::OutcomeResult::Rejected,
            Some(selection::FailureClass::ModelQuality),
            200_000,
        )?;
    }
    let failed_load = super::super::outcome_history::load_this_run_outcome_records(run_dir.path())?;
    assert_eq!(failed_load.records.len(), 4);
    let mut degraded_state = state.clone();
    degraded_state.set_this_run_outcomes(failed_load.records, failed_load.exclusions);
    let degraded_reselect = reselect_roles_from_supplied_catalog_snapshot(
        &mut degraded_state,
        SupervisorRuntime::Codex,
        &catalog,
        &[AgentRole::Worker],
        0,
        BudgetSignal::Continue,
        &[],
    )?;
    let degraded_decision = &degraded_reselect.decisions[0].1;
    let degraded_eval = degraded_decision
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == candidate_a)
        .context("degraded candidate evaluation")?;
    let degraded_posterior = degraded_eval
        .score
        .as_ref()
        .map(|score| score.posterior_quality_basis_points);
    if let Some(posterior) = degraded_posterior {
        assert!(
            posterior < baseline_posterior,
            "persisted failures must degrade posterior quality ({posterior} >= {baseline_posterior})"
        );
    } else {
        assert!(
            degraded_eval
                .ineligibility_reasons
                .iter()
                .any(|reason| reason.code == selection::IneligibilityCode::QualityBarNotMet),
            "persisted failures must either reduce scored posterior quality or drop candidate A below the quality bar: {:?}",
            degraded_eval.ineligibility_reasons
        );
    }
    let candidate_b = degraded_decision
        .choice
        .as_ref()
        .context("shifted Worker choice")?
        .candidate
        .clone();
    assert_ne!(
        candidate_b, candidate_a,
        "reselection must shift away from degraded candidate A"
    );
    assert!(
        matches!(candidate_b.runtime.as_str(), "vibe" | "antigravity"),
        "reselection must shift across runtimes away from codex: {}",
        candidate_b.runtime
    );

    // 5. Duplicate attempt records and unrelated task shapes do not alter the decision.
    write_attempt_outcome(
        "a1.attempt-1.duplicate.json",
        "a1",
        1,
        worker_task.clone(),
        selection::OutcomeResult::Accepted,
        None,
        0,
    )?;
    let unrelated_task = TaskProfile {
        task_class: JUDGMENT_SELECTION_TASK_CLASS.to_string(),
        ..worker_task
    };
    write_attempt_outcome(
        "unrelated.attempt-1.json",
        "unrelated",
        1,
        unrelated_task,
        selection::OutcomeResult::Accepted,
        None,
        0,
    )?;
    let noisy_load = super::super::outcome_history::load_this_run_outcome_records(run_dir.path())?;
    let mut noisy_state = state;
    noisy_state.set_this_run_outcomes(noisy_load.records, noisy_load.exclusions);
    let noisy_reselect = reselect_roles_from_supplied_catalog_snapshot(
        &mut noisy_state,
        SupervisorRuntime::Codex,
        &catalog,
        &[AgentRole::Worker],
        0,
        BudgetSignal::Continue,
        &[],
    )?;
    let noisy_decision = &noisy_reselect.decisions[0].1;
    assert_eq!(
        noisy_decision
            .choice
            .as_ref()
            .context("noisy choice")?
            .candidate,
        candidate_b
    );
    let noisy_eval = noisy_decision
        .candidate_set
        .iter()
        .find(|eval| eval.candidate == candidate_a)
        .context("noisy candidate evaluation")?;
    assert_eq!(
        noisy_eval
            .score
            .as_ref()
            .map(|score| score.posterior_quality_basis_points),
        degraded_posterior
    );
    assert_eq!(
        noisy_eval.ineligibility_reasons,
        degraded_eval.ineligibility_reasons
    );
    Ok(())
}

#[test]
fn antigravity_parent_auditor_review_lens_selection_and_bind_follow_frozen_executable() -> Result<()>
{
    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let binding = bind_multi_runtime_programs(&repo, &[SupervisorRuntime::Antigravity])?;

    let mut plan = bounded_worker_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let auditor_baseline = decision_for(&resolution, AgentRole::Auditor)?;
    assert!(
        super::super::frozen_review_account_binding(
            SupervisorRuntime::Antigravity,
            "run-agy-auditor",
        )?
        .is_none(),
        "Antigravity uses frozen-executable local-auth review without CAM account binding"
    );

    let lens = crate::review::ReviewLensConfig {
        id: "agy-auditor-lens".to_string(),
        backend: crate::review::ReviewLensBackendConfig::Model {
            backend_id: "antigravity".to_string(),
            model: "gemini-4-neon-high".to_string(),
            model_provider: None,
            reasoning_effort: Some("xhigh".to_string()),
        },
        information_scope: crate::review::ReviewInformationScope::DiffOnly,
    };
    let auditor_launch_catalog =
        super::super::assignment_execution::runtime_model_catalog_for_launch(
            &codex_catalog()?,
            SupervisorRuntime::Codex,
            SupervisorRuntime::Antigravity,
        )?;
    let selected = super::super::select_authored_review_lens(
        &lens,
        "xhigh",
        SupervisorRuntime::Antigravity,
        &auditor_launch_catalog,
        auditor_baseline,
        super::super::ReviewLensAccount::LocalAuth {
            run_id: "run-agy-auditor",
        },
        SupervisorQuotaSelectionInput::default(),
    )?;
    let (_guard, decision) = selected.bind()?;
    let choice = decision.choice.as_ref().context("bound lens choice")?;
    assert_eq!(choice.candidate.runtime, "antigravity");
    assert_eq!(choice.candidate.model, "gemini-4-neon-high");
    assert_eq!(choice.candidate.effort, SelectorEffort::Xhigh);

    // Dropping the frozen Antigravity executable binding must refuse both
    // frozen_review_account_binding and select_authored_review_lens fail-closed.
    drop(binding);
    let _empty_binding = bind_multi_runtime_programs(&repo, &[])?;
    assert!(super::super::frozen_review_account_binding(
        SupervisorRuntime::Antigravity,
        "run-agy-auditor",
    )
    .is_err());
    assert!(super::super::select_authored_review_lens(
        &lens,
        "xhigh",
        SupervisorRuntime::Antigravity,
        &RuntimeModelCatalog::OperatorDeclared,
        auditor_baseline,
        super::super::ReviewLensAccount::LocalAuth {
            run_id: "run-agy-auditor",
        },
        SupervisorQuotaSelectionInput::default(),
    )
    .is_err());

    Ok(())
}

#[test]
fn live_review_lens_override_binds_the_resolved_account_across_two_pools() -> Result<()> {
    live_review_lens_two_pool_binding(true)
}

#[test]
fn first_live_review_lens_launch_without_previous_choice_binds_frozen_quota_source() -> Result<()> {
    live_review_lens_two_pool_binding(false)
}

fn live_review_lens_two_pool_binding(with_previous_choice: bool) -> Result<()> {
    use crate::optimizer::ids::RuntimeSlug;
    use crate::optimizer::quota_pools::{
        AccountId, EntitlementDescriptor, ExhaustionBehavior, NominalCapacity, PoolKind,
        PoolReference, QuotaConfig, RateLimits, ResetWindow, QUOTA_CONFIG_VERSION,
    };

    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let _binding = bind_multi_runtime_programs(&repo, &[SupervisorRuntime::Antigravity])?;

    let mut plan = bounded_worker_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    let mut baseline = decision_for(&resolution, AgentRole::Auditor)?.clone();

    let pool = |runtime: &str, account: &str| -> Result<EntitlementDescriptor> {
        Ok(EntitlementDescriptor {
            runtime: RuntimeSlug::new(runtime)?,
            account: AccountId::new(account)?,
            pool_kind: PoolKind::SubscriptionIncluded,
            window: ResetWindow::None,
            nominal_capacity: NominalCapacity::Units(1_000),
            rate_limits: RateLimits::default(),
            priority_tier: None,
            exhaustion_behavior: ExhaustionBehavior::FailClosed,
            authorized_alternatives: Vec::new(),
            declared_list_price_microunits: None,
        })
    };
    let config = QuotaConfig {
        version: QUOTA_CONFIG_VERSION,
        pools: vec![
            pool("codex", "primary")?,
            pool("antigravity", "acct-a")?,
            pool("antigravity", "acct-b")?,
        ],
    };
    config.validate()?;
    let mut quota_ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
    quota_ledger.attach_quota_config(&repo, "two-pool-lens", &config)?;
    let context = LiveQuotaSelectionContext {
        repo: repo.clone(),
        relative_path: PathBuf::from("config/operator-quota.json"),
        config,
    };

    // The launch already resolved (pinned) `acct-a`; `acct-b` is merely
    // configured, so the lens override must follow the resolved account.
    let source = PoolReference {
        runtime: RuntimeSlug::new("antigravity")?,
        account: AccountId::new("acct-a")?,
        window: ResetWindow::None,
    };
    baseline.normalized_input.quota_source = Some(source);
    baseline.normalized_input.signals.previous_choice = with_previous_choice.then(|| CandidateKey {
        runtime: "antigravity".to_string(),
        account_id: Some("acct-a".to_string()),
        model: "gemini-4-neon-high".to_string(),
        effort: SelectorEffort::Xhigh,
    });

    let lens = crate::review::ReviewLensConfig {
        id: "two-pool-lens".to_string(),
        backend: crate::review::ReviewLensBackendConfig::Model {
            backend_id: "antigravity".to_string(),
            model: "gemini-4-neon-high".to_string(),
            model_provider: None,
            reasoning_effort: Some("xhigh".to_string()),
        },
        information_scope: crate::review::ReviewInformationScope::DiffOnly,
    };
    let launch_catalog = super::super::assignment_execution::runtime_model_catalog_for_launch(
        &codex_catalog()?,
        SupervisorRuntime::Codex,
        SupervisorRuntime::Antigravity,
    )?;
    let selected = super::super::select_authored_review_lens(
        &lens,
        "xhigh",
        SupervisorRuntime::Antigravity,
        &launch_catalog,
        &baseline,
        super::super::ReviewLensAccount::LocalAuth {
            run_id: "run-two-pool-lens",
        },
        SupervisorQuotaSelectionInput {
            context: Some(&context),
            ledger: Some(&quota_ledger),
        },
    )?;
    let (_guard, decision) = selected.bind()?;
    let choice = decision.choice.as_ref().context("bound lens choice")?;
    assert_eq!(choice.candidate.runtime, "antigravity");
    assert_eq!(choice.candidate.account_id.as_deref(), Some("acct-a"));
    Ok(())
}
