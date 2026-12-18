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
    std::fs::write(
        repo.join("multi-runtime-priors.json"),
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "dataset_id": "multi-runtime-controlled-fixture",
            "revision": "synthetic-v1",
            "published_on": "2026-12-18",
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
            &[
                SupervisorRuntime::Vibe,
                SupervisorRuntime::ClaudeCode,
                SupervisorRuntime::Antigravity,
            ],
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
        assert_eq!(choice.candidate.model, "mistral-large-4-0");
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
fn researcher_keeps_codex_automatically_and_admits_antigravity_only_on_explicit_override(
) -> Result<()> {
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

    // Automatic Researcher selection stays on Codex so Antigravity (which lacks parent-held
    // per-path custody) never displaces a working Codex Researcher.
    let mut plan = bounded_researcher_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let researcher = decision_for(&resolution, AgentRole::Researcher)?;
    let choice = researcher.choice.as_ref().context("Researcher choice")?;
    assert_eq!(choice.candidate.runtime, "codex");
    assert!(researcher
        .candidate_set
        .iter()
        .all(|c| c.candidate.runtime != "antigravity"));

    // Authority roles must remain Codex and never offer Antigravity, Claude Code, or Vibe.
    for authority_role in [
        AgentRole::Supervisor,
        AgentRole::GateClassifier,
        AgentRole::Auditor,
    ] {
        let decision = decision_for(&resolution, authority_role)?;
        let authority_choice = decision.choice.as_ref().context("authority choice")?;
        assert_eq!(authority_choice.candidate.runtime, "codex");
        assert!(decision.candidate_set.iter().all(|c| !matches!(
            c.candidate.runtime.as_str(),
            "antigravity" | "claude-code" | "vibe"
        )));
    }

    // When explicitly requested via debug_override for Researcher, Antigravity is exposed.
    let priors = selector_priors_with_terminal_worker_economics()?;
    let task = task_profile_for_role(AgentRole::Researcher);
    let override_agy = DebugOverride {
        candidate: selection::CandidateKey {
            runtime: "antigravity".to_string(),
            model: "gemini-4-neon-high".to_string(),
            effort: SelectorEffort::High,
        },
        reason: "explicit researcher override".to_string(),
        requested_by: "test".to_string(),
    };
    let mut catalogs = Vec::new();
    append_antigravity_research_catalog(
        &mut catalogs,
        AgentRole::Researcher,
        Some(&override_agy),
        &task,
        &priors,
    )?;
    assert_eq!(catalogs.len(), 1);
    assert_eq!(catalogs[0].runtime, "antigravity");
    assert!(catalogs[0]
        .models
        .iter()
        .any(|m| m.model == "gemini-4-neon-high"));

    Ok(())
}

#[test]
fn antigravity_is_excluded_from_worker_across_initial_and_reselection() -> Result<()> {
    let _policy = bind_fixture_routing_policy()?;
    let (_temporary, repo) = crate::supervise::tests::injected_repository();
    let _binding = bind_multi_runtime_programs(&repo, &[SupervisorRuntime::Antigravity])?;

    // Even if an operator prior artificially adds a ultra-cheap localized_code_change row for Antigravity,
    // the explicit Researcher-only allowlist keeps Antigravity out of Worker in initial selection and reselection.
    let mut fake_worker_agy = selection::built_in_prior_dataset()?
        .models
        .into_iter()
        .find(|m| m.runtime == "antigravity" && m.model == "gemini-4-carbon-medium")
        .context("built-in antigravity prior")?;
    fake_worker_agy.class_fit.push(selection::ClassFitPrior {
        task_class: AUTOMATIC_SELECTION_TASK_CLASS.to_string(),
        effort: SelectorEffort::High,
        quality_basis_points: 9900,
        sample_size: 100,
        execution_cost_microunits: 1,
        review_cost_microunits: 1,
        rework_cost_microunits: 1,
        rereview_cost_microunits: 1,
    });
    let _priors = bind_custom_prior_models(&repo, vec![fake_worker_agy])?;

    let mut plan = bounded_worker_plan()?;
    let resolution = resolve_for_plan(&mut plan)?;
    assert!(
        resolution.selection_preflight_failure.is_none(),
        "{:?}",
        resolution.selection_preflight_failure
    );
    let worker = decision_for(&resolution, AgentRole::Worker)?;
    assert!(worker
        .candidate_set
        .iter()
        .all(|c| c.candidate.runtime != "antigravity"));
    assert_eq!(
        worker
            .choice
            .as_ref()
            .context("Worker choice")?
            .candidate
            .runtime,
        "codex"
    );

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
    assert!(reselected_worker
        .candidate_set
        .iter()
        .all(|c| c.candidate.runtime != "antigravity"));
    assert_eq!(
        reselected_worker
            .choice
            .as_ref()
            .context("reselected Worker choice")?
            .candidate
            .runtime,
        "codex"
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
    assert_eq!(
        researcher
            .choice
            .as_ref()
            .context("Researcher choice")?
            .candidate
            .runtime,
        "codex"
    );
    assert!(researcher
        .candidate_set
        .iter()
        .all(|c| c.candidate.runtime == "codex"));

    // Reselection for the same source_inputs Researcher must also remain Codex-only.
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
    assert_eq!(
        reselected_researcher
            .choice
            .as_ref()
            .context("reselected Researcher choice")?
            .candidate
            .runtime,
        "codex"
    );
    assert!(reselected_researcher
        .candidate_set
        .iter()
        .all(|c| c.candidate.runtime == "codex"));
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
    append_antigravity_research_catalog(
        &mut catalogs,
        AgentRole::Researcher,
        None,
        &task,
        &priors,
    )?;
    assert_eq!(catalogs.len(), 1);
    assert_eq!(catalogs[0].revision, "existing-fixture");

    // Debug override pinning codex must suppress antigravity operator-declared catalog.
    let override_codex = DebugOverride {
        candidate: selection::CandidateKey {
            runtime: "codex".to_string(),
            model: FRONTIER_PROFILE_MODEL.to_string(),
            effort: SelectorEffort::High,
        },
        reason: "pin codex".to_string(),
        requested_by: "test".to_string(),
    };
    let mut overridden = Vec::new();
    append_antigravity_research_catalog(
        &mut overridden,
        AgentRole::Researcher,
        Some(&override_codex),
        &task,
        &priors,
    )?;
    assert!(overridden.is_empty());

    Ok(())
}
