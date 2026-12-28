use super::*;

fn contract_document() -> Value {
    json!({
        "max_child_assignments": 4,
        "task": "Freeze the shared interface and implement both consumers",
        "assignments": [
            {"id": "freeze", "role": "worker", "role_category": "non_delegating_terminal_worker", "phase": "execution", "task": "Define the interface", "assigned_paths": ["src/api.rs"]},
            {"id": "left", "role": "worker", "role_category": "non_delegating_terminal_worker", "phase": "execution", "task": "Implement left consumer", "assigned_paths": ["src/left.rs"]},
            {"id": "right", "role": "worker", "role_category": "non_delegating_terminal_worker", "phase": "execution", "task": "Implement right consumer", "assigned_paths": ["src/right.rs"]}
        ],
        "contract_first": {
            "contract_wave": "freeze",
            "parallel_impl_wave": {
                "left": [["sh", "src/api.rs", "left"]],
                "right": [["/usr/bin/true"]]
            },
            "frozen_contract_paths": ["src/api.rs"],
            "contract_checks": [["./test-api"]]
        }
    })
}

#[test]
fn contract_first_plan_and_goal_lowering_bind_the_same_explicit_waves() -> Result<()> {
    let (_temp, repo) = super::super::tests::injected_repository();
    let document = contract_document();
    let plan = plan_api::parse_supervisor_plan_with_consultant(&document.to_string())?;
    let input = format!("Coordinate the two callers.\n\n```mars-contract-first\n{document}\n```");
    let normalized = supervisor_plan_document_from_goal_spec(&repo, "", &input)?;
    assert_eq!(normalized["contract_first"], document["contract_first"]);
    assert!(plan
        .assignment_metadata
        .contract_check_assignments
        .contains("left"));
    assert!(crate::planning::contract_first_goal_document("Edit README.md")?.is_none());
    assert!(
        crate::planning::contract_first_goal_document("```mars-contract-first\n{}\n```").is_err()
    );
    Ok(())
}

#[test]
fn contract_first_validation_rejects_scope_and_check_changes() {
    let mut document = contract_document();
    document["assignments"][1]["assigned_paths"] = json!(["src/API.rs"]);
    let error = plan_api::parse_supervisor_plan_with_consultant(&document.to_string())
        .expect_err("frozen path cannot be claimed");
    assert!(error.to_string().contains("frozen contract path"));

    let mut document = contract_document();
    document["contract_first"]["parallel_impl_wave"]["left"] = json!([]);
    assert!(plan_api::parse_supervisor_plan_with_consultant(&document.to_string()).is_err());

    let mut document = contract_document();
    document["contract_first"]["parallel_impl_wave"]["left"] = json!([[]]);
    assert!(plan_api::parse_supervisor_plan_with_consultant(&document.to_string()).is_err());

    let mut document = contract_document();
    document["assignments"][1]["assigned_paths"] = json!(["src"]);
    assert!(plan_api::parse_supervisor_plan_with_consultant(&document.to_string()).is_err());
}

#[test]
fn contract_first_implementation_checks_require_frozen_executables_or_allowlisted_tools() {
    for (argv, expected_error) in [
        (vec!["./src/../src/LEFT.rs"], Some("lane writable path")),
        (vec!["./tests/check.sh"], Some("frozen_contract_paths")),
        (vec!["sh", "src/left.rs"], Some("lane writable path")),
        (
            vec!["/usr/bin/python3", "src/LEFT.rs"],
            Some("lane writable path"),
        ),
        (vec!["sh", "-c", "true"], Some("frozen script operand")),
        (vec!["env", "true"], Some("allowlisted tool")),
        (vec!["./tests/../src/api.rs"], None),
        (vec!["/usr/bin/python3", "./src/api.rs"], None),
        (vec!["grep", "expected", "src/left.rs"], None),
    ] {
        let mut document = contract_document();
        document["contract_first"]["parallel_impl_wave"]["left"] = json!([argv]);
        let parsed = plan_api::parse_supervisor_plan_with_consultant(&document.to_string());
        if let Some(reason) = expected_error {
            let error = parsed.expect_err("unsafe implementation check");
            assert!(format!("{error:#}").contains(reason), "{argv:?}: {error:#}");
        } else {
            assert!(parsed.is_ok(), "{argv:?}: {parsed:?}");
        }
    }
}

#[cfg(unix)]
#[test]
fn contract_first_runtime_check_rejects_frozen_script_alias_into_writable_lane() -> Result<()> {
    use std::os::unix::fs::symlink;

    let workspace = tempfile::tempdir()?;
    fs::create_dir(workspace.path().join("checks"))?;
    fs::create_dir(workspace.path().join("lane"))?;
    fs::write(workspace.path().join("lane/check.sh"), "exit 0\n")?;
    fs::write(workspace.path().join("checks/safe.sh"), "exit 0\n")?;
    symlink("../lane/check.sh", workspace.path().join("checks/alias.sh"))?;
    let validate = |script: &str| {
        validate_implementation_check(
            &["sh".into(), script.into()],
            &["checks".into()],
            &["lane".into()],
            Some(workspace.path()),
        )
    };
    validate("checks/safe.sh")?;
    let error = validate("checks/alias.sh").expect_err("writable target cannot be executed");
    assert!(format!("{error:#}").contains("lane writable path"));
    Ok(())
}

#[test]
fn contract_first_discovery_is_advisory_and_falls_back() -> Result<()> {
    let (_temp, repo) = super::super::tests::injected_repository();
    let mut document = contract_document();
    document["contract_first"]["discover_semantic_contracts"] = json!(true);
    let parse = || {
        plan_api::parse_supervisor_plan_with_consultant_in_repo(&document.to_string(), Some(&repo))
    };
    assert!(parse()?.plan_metadata.contract_semantic_hints.is_empty());

    fs::create_dir(repo.join("src"))?;
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(repo.join("src/lib.rs"), "mod api; mod left; mod right;")?;
    fs::write(repo.join("src/api.rs"), "pub struct Interface;")?;
    for lane in ["left", "right"] {
        fs::write(
            repo.join(format!("src/{lane}.rs")),
            "use crate::api::Interface;",
        )?;
    }
    let loaded = parse()?;
    let hint = loaded
        .plan_metadata
        .contract_semantic_hints
        .iter()
        .find(|hint| hint.contract_path == Path::new("src/api.rs"))
        .context("shared Rust interface should produce a hint")?;
    assert_eq!(
        hint.consumer_lanes,
        BTreeSet::from(["left".into(), "right".into()])
    );
    assert_eq!(
        loaded
            .plan_metadata
            .contract_first
            .context("contract")?
            .frozen_contract_paths,
        ["src/api.rs"].map(PathBuf::from)
    );
    Ok(())
}

#[test]
fn contract_first_revision_must_be_requested_by_a_lane_in_frozen_scope() -> Result<()> {
    let contract: ContractFirst =
        serde_json::from_value(contract_document()["contract_first"].clone())?;
    let mut proposal = EscalationProposal {
        proposal_id: "amend-interface".into(),
        origin_assignment_id: "left".into(),
        origin_role: AgentRole::Worker,
        kind: escalation::EscalationProposalKind::ArchitectureConflict,
        summary: "The shared interface omits error handling".into(),
        evidence: vec!["The left caller must report a recoverable error".into()],
        suggested_paths: vec!["src/api.rs".into()],
        blocking: true,
    };
    assert!(proposal.requests_contract_revision(&contract));
    assert!(dynamic_replan::validate_contract_revision_scope(
        &["src/unused/../API.rs".into()],
        &contract.frozen_contract_paths
    )
    .is_ok());
    assert!(dynamic_replan::validate_contract_revision_scope(
        &["src".into()],
        &contract.frozen_contract_paths
    )
    .is_err());
    proposal.origin_assignment_id = "freeze".into();
    assert!(!proposal.requests_contract_revision(&contract));
    Ok(())
}

#[test]
fn contract_first_materializes_exact_tree_without_touching_primary() -> Result<()> {
    let (_temp, repo_path) = super::super::tests::injected_repository();
    let repo = crate::git_repository::open(&repo_path)?;
    let primary = repo.head()?.peel_to_commit()?;
    let primary_index = fs::read(repo.path().join("index"))?;
    let patch = b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-baseline\n+frozen\n";
    let mut tree = repo.treebuilder(Some(&primary.tree()?))?;
    tree.insert("README.md", repo.blob(b"frozen\n")?, 0o100644)?;
    let expected = tree.write()?;
    let frozen =
        materialize_contract_base(&repo_path, primary.id(), primary.id(), expected, patch)?;
    assert_eq!(repo.find_commit(frozen)?.tree_id(), expected);
    assert_eq!(repo.find_commit(frozen)?.parent_id(0)?, primary.id());
    assert_eq!(repo.head()?.target(), Some(primary.id()));
    assert_eq!(fs::read(repo.path().join("index"))?, primary_index);
    assert_eq!(fs::read(repo_path.join("README.md"))?, b"baseline\n");
    assert!(materialize_contract_base(
        &repo_path,
        primary.id(),
        primary.id(),
        primary.tree_id(),
        patch
    )
    .is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn contract_first_freeze_binds_reviewed_patch_without_touching_primary() -> Result<()> {
    let (_temp, repo_path) = super::super::tests::injected_repository();
    let repo = crate::git_repository::open(&repo_path)?;
    let primary = repo.head()?.peel_to_commit()?;
    let primary_index = fs::read(repo.path().join("index"))?;
    let mut source = contract_document();
    source["contract_first"]["frozen_contract_paths"] = json!(["README.md"]);
    let contract: ContractFirst = serde_json::from_value(source["contract_first"].clone())?;
    let patch = b"diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n@@ -1 +1 @@\n-baseline\n+frozen\n";
    let expected_tree = {
        let mut tree = repo.treebuilder(Some(&primary.tree()?))?;
        tree.insert("README.md", repo.blob(b"frozen\n")?, 0o100644)?;
        tree.write()?
    };
    let run_id = RunId::new("contract-freeze-fixture")?;
    let mut writer = ArtifactRunWriter::reserve(
        &repo_path,
        RunArtifactFamily::Supervise,
        run_id,
        "supervise-test",
    )?;
    let binding = CandidateValidationBinding {
        version: VALIDATION_BINDING_VERSION,
        agent_id: "freeze".into(),
        primary_head: Some(primary.id().to_string()),
        agent_head: Some(primary.id().to_string()),
        merge_base: Some(primary.id().to_string()),
        diff_oid: Oid::hash_object(ObjectType::Blob, patch)?.to_string(),
    };
    writer.write_json(
        "reports/freeze.candidate.json",
        &json!({
            "candidate_tree": expected_tree.to_string(),
            "candidate_binding": binding,
            "base_commit": primary.id().to_string(),
        }),
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    writer.write_bytes(
        "reports/freeze.candidate.patch",
        patch,
        ArtifactFileDisposition::PrivateEvidence,
    )?;
    let mut kpis = AutonomyKpiCollector::default();
    let mut journal = None;
    let artifacts = Mutex::new(SharedSupervisorArtifacts {
        writer: &mut writer,
        journal: &mut journal,
        autonomy_kpis: &mut kpis,
        checkpoint: None,
    });
    let wave = WaveExecution {
        base: primary.id(),
        primary_head: primary.id(),
        plan: &contract,
        mode: WaveMode::Freeze,
    };
    let outcome = AssignmentExecutionOutcome {
        candidate_inspection: Some(SupervisorCandidateInspection {
            binding,
            changed_paths: vec!["README.md".into()],
        }),
        ..AssignmentExecutionOutcome::default()
    };
    let frozen = freeze(
        &artifacts,
        &repo_path,
        &wave,
        "freeze",
        "reports/contract-freeze.json",
        &outcome,
    )?;
    assert_eq!(repo.find_commit(frozen)?.tree_id(), expected_tree);
    assert_eq!(repo.find_commit(frozen)?.parent_id(0)?, primary.id());
    assert_eq!(repo.head()?.target(), Some(primary.id()));
    assert_eq!(fs::read(repo.path().join("index"))?, primary_index);
    assert_eq!(fs::read(repo_path.join("README.md"))?, b"baseline\n");
    assert!(!repo
        .references()?
        .filter_map(std::result::Result::ok)
        .any(|reference| reference.target() == Some(frozen)));
    let restored = resume_revision(&writer, &repo_path, &contract, "approved-revision")?;
    assert_eq!(restored.base, frozen);
    assert_eq!(restored.mode, WaveMode::Revision("approved-revision"));
    Ok(())
}

#[test]
fn contract_first_post_work_diff_rejects_frozen_paths() -> Result<()> {
    let (_temp, repo_path) = super::super::tests::injected_repository();
    let contract: ContractFirst =
        serde_json::from_value(contract_document()["contract_first"].clone())?;
    let base = current_head_oid(&repo_path)?;
    let wave = WaveExecution {
        base,
        primary_head: base,
        plan: &contract,
        mode: WaveMode::Implementation,
    };
    assert!(post_work_verification::check_frozen_paths(
        Some(&wave),
        "left",
        &["src/left.rs".into()]
    )
    .is_ok());
    assert!(post_work_verification::check_frozen_paths(
        Some(&wave),
        "left",
        &["src/api.rs".into()]
    )
    .is_err());
    assert!(
        post_work_verification::check_frozen_paths(Some(&wave), "left", &["src".into()]).is_err()
    );
    Ok(())
}

#[test]
fn contract_first_resumed_wave_keeps_unrelated_lane_checks_and_frozen_contract_guard() -> Result<()>
{
    let contract: ContractFirst =
        serde_json::from_value(contract_document()["contract_first"].clone())?;
    let base = Oid::hash_object(ObjectType::Blob, b"fixture base")?;
    let wave = WaveExecution {
        base,
        primary_head: base,
        plan: &contract,
        mode: WaveMode::Revision("approved-revision"),
    };
    let changed = ["src/API.rs".into()];
    assert_eq!(
        wave.commands("approved-revision")?,
        contract.contract_checks
    );
    post_work_verification::check_frozen_paths(Some(&wave), "approved-revision", &changed)?;
    assert_eq!(wave.mode_for("left"), WaveMode::Implementation);
    assert_eq!(wave.commands("left")?, contract.parallel_impl_wave["left"]);
    assert!(post_work_verification::check_frozen_paths(Some(&wave), "left", &changed).is_err());
    assert!(wave.commands("unexpected").is_err());
    Ok(())
}

#[test]
fn contract_first_revision_is_admitted_through_a_write_once_o2_artifact() -> Result<()> {
    use dynamic_replan::{DynamicO1AdmissionOutcome, DynamicO1ExpansionController};
    use escalation::{OperatorEscalationAction, OperatorEscalationDecision, RunEscalationLedger};
    let document = contract_document();
    let loaded = plan_api::parse_supervisor_plan_with_consultant(&document.to_string())?;
    let contract = loaded
        .plan_metadata
        .contract_first
        .context("contract-first plan")?;
    let proposal = EscalationProposal {
        proposal_id: "revise-api".into(),
        origin_assignment_id: "left".into(),
        origin_role: AgentRole::Worker,
        kind: escalation::EscalationProposalKind::ScopeExpansion,
        summary: "Expose an explicit error return".into(),
        evidence: Vec::new(),
        suggested_paths: vec!["src/api.rs".into()],
        blocking: true,
    };
    assert!(proposal.requests_contract_revision(&contract));
    let id = proposal.proposal_id.clone();
    let mut ledger = RunEscalationLedger::new();
    ledger.ingest_idempotent(proposal.clone())?;
    ledger.request_human_decision(&id, "Approve updating the frozen return type?".into())?;
    let decision = OperatorEscalationDecision {
        schema_version: escalation::OPERATOR_ESCALATION_DECISION_SCHEMA_VERSION,
        run_id: "contract-revision-fixture".into(),
        proposal_id: id.clone(),
        proposal_sha256: proposal.canonical_sha256()?,
        decided_by: "operator".into(),
        approval_note: "Return a typed error".into(),
        action: OperatorEscalationAction::ApproveReplan {
            override_paths: Vec::new(),
            additional_guidance: None,
        },
    };
    decision.validate_for(
        &decision.run_id,
        ledger.get(&id).context("awaiting proposal")?,
    )?;
    let mut controller = DynamicO1ExpansionController::new(
        DynamicO1ExpansionPolicy::default(),
        loaded.plan.max_child_assignments,
        loaded.plan.max_depth,
        &loaded.plan.assignments,
    )?;
    controller.record_assignment_completion("freeze", true, &mut ledger)?;
    let prior_ids = controller.tracked_assignment_ids();
    let assignment = dynamic_replan::synthesize_human_approved_o1_assignment(
        1, 1, &proposal, &decision, &prior_ids,
    )?;
    dynamic_replan::validate_contract_revision_scope(
        &assignment.assigned_paths,
        &contract.frozen_contract_paths,
    )?;
    let admission = controller.admit_o1_expansion(
        AgentRole::Supervisor,
        vec![id],
        vec![assignment],
        "Approve scoped contract revision".into(),
        &mut ledger,
        true,
        Some(&decision.approval_evidence_token()),
    )?;
    let DynamicO1AdmissionOutcome::Admitted {
        revision,
        admitted_assignments,
    } = admission
    else {
        bail!("approved revision did not earn O2 admission");
    };
    assert_eq!(revision.added_dependency_edges[0].1, "freeze");
    assert_eq!(
        admitted_assignments[0].assigned_paths,
        contract.frozen_contract_paths
    );
    #[cfg(target_os = "linux")]
    {
        let (_temp, repo) = super::super::tests::injected_repository();
        let mut writer = ArtifactRunWriter::reserve(
            &repo,
            RunArtifactFamily::Supervise,
            RunId::new(decision.run_id)?,
            "supervise-test",
        )?;
        dynamic_replan::persist_plan_revision_artifact(
            &mut writer,
            &revision,
            &admitted_assignments,
            &prior_ids,
        )?;
        let bytes = writer.read_authenticated(
            Path::new("assignments/plan-revision-1.json"),
            MAX_SUPERVISOR_REPORT_BYTES,
        )?;
        let artifact: dynamic_replan::PlanRevisionArtifact = serde_json::from_slice(&bytes)?;
        assert_eq!(artifact.revision, revision);
        assert!(dynamic_replan::persist_plan_revision_artifact(
            &mut writer,
            &revision,
            &admitted_assignments,
            &prior_ids
        )
        .is_err());
    }
    Ok(())
}
