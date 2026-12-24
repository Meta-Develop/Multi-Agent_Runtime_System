use super::*;
use crate::external_agent::codex_app_server::{CommandExecutionEvidence, TurnTerminalStatus};
use crate::external_agent::{
    CodexParentEvidence, CodexParentResolvedField, CodexParentTurnUsage, CodexPermissionEvidence,
};
use crate::process_runner::{CapturedBytes, ContainmentBackend, SideEffectConfinementProfileKind};
use crate::supervise_budget::{BudgetAccountIdentity, BudgetDispatchInvocation, RunBudgetLimits};

fn command(root: &Path) -> ExternalAgentCommand {
    let mut command = ExternalAgentCommand::codex(
        "codex",
        root,
        root.join("prompt"),
        root.join("log"),
        root.join("report"),
        Duration::from_secs(1),
    );
    command.model = Some("local-model".into());
    command.reasoning_effort = Some("medium".into());
    command
}

fn ledger() -> RunBudgetLedger {
    RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(1_000),
        ..Default::default()
    })
    .unwrap()
}

fn reserve(ledger: &RunBudgetLedger) -> DispatchBudgetReservation<'_> {
    let reservation = ledger
        .reserve(BudgetReservationRequest {
            role: AgentRole::Worker,
            tokens: 40,
            cost_usd: Some(0.4),
        })
        .unwrap()
        .reservation()
        .unwrap()
        .clone();
    let mut held = DispatchBudgetReservation {
        ledger,
        reservation,
        pricing: None,
        pricing_model: None,
        state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::Codex),
    };
    held.mark_invoked().unwrap();
    held
}

fn native_run(command: &ExternalAgentCommand, tokens: usize) -> ExternalAgentRun {
    let mut run = deterministic_fake_run(command, b"local report".to_vec());
    // Explicit held native evidence, independent of public/writable JSONL.
    run.stdout = crate::external_agent::CapturedOutput::from_captured_bytes_for_test(
        &CapturedBytes::from_bytes_for_test(
            format!(
                "{{\"type\":\"turn.completed\",\"usage\":{{\"input_tokens\":{tokens},\"output_tokens\":0}}}}\n"
            )
            .into_bytes(),
        ),
    );
    run.stdout.target_launch_attempted = true;
    run.process_tree = Some(ProcessTreeEvidence::VerifiedEmpty(
        ContainmentBackend::SystemdUserService,
    ));
    run.side_effects = Some(SideEffectConfinementEvidence::Verified(
        SideEffectConfinementProfileKind::ExternalCodex,
    ));
    run.program_trust = ExternalProgramTrust::TrustedSystemCodex;
    run.codex_permissions = Some(CodexPermissionEvidence {
        codex_version: "0.144.4".into(),
        minimum_version: "0.138.0".into(),
        permission_profile: "mars_external_codex".into(),
        workspace_access: command.workspace_access,
        network_enabled: false,
        argv_digest: "fixture".into(),
        executable_identity: "fixture".into(),
    });
    run.publishable = true;
    run.codex_parent_evidence = Some(CodexParentEvidence {
        codex_version: Some("0.144.4".into()),
        thread_id: Some("local-thread".into()),
        requested_model: command.model.clone(),
        requested_effort: command.reasoning_effort.clone(),
        rollout_model: CodexParentResolvedField::Unknown,
        rollout_effort: CodexParentResolvedField::Unknown,
        observed_model: CodexParentResolvedField::Unknown,
        observed_effort: CodexParentResolvedField::Unknown,
        server_rerouted_model: None,
        model_mismatch: false,
        turn_usage: CodexParentTurnUsage::Known {
            input_tokens: tokens as u64,
            output_tokens: 0,
            cached_input_tokens: 0,
            reasoning_output_tokens: 0,
        },
        resolution_status: "complete".into(),
    });
    run.set_codex_command_execution_evidence_for_test(CommandExecutionEvidence {
        thread_id: "local-thread".into(),
        turn_id: "local-turn".into(),
        turn_status: TurnTerminalStatus::Completed,
        observations: Vec::new(),
    });
    run.retain_app_server_parent_evidence_for_test();
    run
}

fn assert_uncertain(ledger: &RunBudgetLedger, tokens: usize) {
    let report = ledger.report().unwrap();
    assert_eq!(report.consumed.tokens, tokens);
    assert_eq!(report.reserved.tokens, 0);
    assert!(!report.usage_complete);
    assert!(!report.cost_complete);
    assert_eq!(report.consumed.cost_usd, None);
    assert!(!report.new_dispatch_allowed);
    assert!(ledger.dispatch_stopped());
    assert!(matches!(
        ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 1,
                cost_usd: Some(0.0),
            })
            .unwrap(),
        BudgetAdmission::Refused { .. }
    ));
}

#[test]
fn reliable_local_recapture_adds_to_peer_floor_and_stops_sibling_and_new_dispatch() {
    let root = tempfile::tempdir().unwrap();
    let command = command(root.path());
    let ledger = ledger();
    let mut held = reserve(&ledger);
    let mut sibling = reserve(&ledger);
    let sibling_grant = ledger
        .live_token_grant(sibling.reservation.id)
        .unwrap()
        .unwrap();
    let mut run = native_run(&command, 24);
    assert!(external_process_completed(&run, SupervisorRuntime::Codex));
    assert!(run.authenticated_codex_usage_complete());
    let before = run.clone();
    run.retain_ssh_candidate_remote_usage_unknown();
    assert_eq!(run.stdout_bytes(), before.stdout_bytes());
    assert_eq!(run.output_last_message(), before.output_last_message());
    assert_eq!(
        run.authenticated_codex_evidence(),
        before.authenticated_codex_evidence()
    );
    assert!(external_process_completed(&run, SupervisorRuntime::Codex));
    let settled = held.settle_bound_runtime(&run, &command).unwrap();
    assert_eq!(settled.observed_usage.unwrap().total_tokens, 24);
    assert_eq!(settled.reliability, DispatchUsageReliability::Estimated);
    assert!(settled.role_sample(AgentRole::Worker, None).is_none());
    assert!(settled.is_degraded());
    assert_eq!(settled.cost_usd, None);
    assert!(held.settle_bound_runtime(&run, &command).is_err());
    assert!(sibling_grant.stopped());
    sibling.settle_not_started().unwrap();
    assert_uncertain(&ledger, 64);
    let report = ledger.report().unwrap();
    assert_eq!(report.charges[0].tokens, 64);
    assert!(!report.charges[0].usage_complete);
    assert_eq!(
        report.charges[0].pricing.basis,
        ChargePricingBasis::ConservativeReservation
    );
}

#[test]
fn local_only_native_settlement_remains_exact_and_allows_more_work() {
    let root = tempfile::tempdir().unwrap();
    let command = command(root.path());
    let run = native_run(&command, 24);
    assert!(!run.ssh_candidate_remote_usage_unknown());
    let ledger = ledger();
    let mut held = reserve(&ledger);
    let settled = held.settle_bound_runtime(&run, &command).unwrap();
    assert_eq!(settled.reliability, DispatchUsageReliability::Reliable);
    assert_eq!(
        settled
            .role_sample(AgentRole::Worker, None)
            .unwrap()
            .usage
            .total_tokens,
        24
    );
    let report = ledger.report().unwrap();
    assert_eq!(report.consumed.tokens, 24);
    assert!(report.usage_complete && report.new_dispatch_allowed);
    drop(reserve(&ledger));
}

#[test]
fn local_prelaunch_refusal_after_peer_launch_never_refunds_peer_uncertainty() {
    let root = tempfile::tempdir().unwrap();
    let command = command(root.path());
    let mut run = deterministic_fake_run(&command, Vec::new());
    run.stdout.target_launch_attempted = false;
    run.error = Some("local launch cancelled before provider release".into());
    assert!(!external_dispatch_may_have_started(
        &run,
        SupervisorRuntime::Codex
    ));
    run.retain_ssh_candidate_remote_usage_unknown();
    assert!(run.authenticated_codex_evidence().is_none());
    assert!(!external_process_completed(&run, SupervisorRuntime::Codex));
    let ledger = ledger();
    let mut held = reserve(&ledger);
    let settled = held.settle_bound_runtime(&run, &command).unwrap();
    assert_eq!(settled.reliability, DispatchUsageReliability::Missing);
    assert!(settled.observed_usage.is_none() && settled.is_degraded());
    assert_uncertain(&ledger, 40);
}

#[test]
fn completion_error_keeps_actual_local_counters_and_combined_charge() {
    let root = tempfile::tempdir().unwrap();
    let command = command(root.path());
    let mut run = native_run(&command, 73);
    run.retain_ssh_candidate_remote_usage_unknown();
    run.publishable = false;
    run.error = Some("SSH completion requires reconciliation: cleanup receipt lost".into());
    let ledger = ledger();
    let mut held = reserve(&ledger);
    let settled = held.settle_bound_runtime(&run, &command).unwrap();
    assert_eq!(settled.observed_usage.unwrap().total_tokens, 73);
    assert_eq!(run.authenticated_codex_usage().unwrap().total_tokens, 73);
    assert!(!external_process_completed(&run, SupervisorRuntime::Codex));
    assert_uncertain(&ledger, 113);
}

#[cfg(unix)]
#[test]
fn local_recapture_settlement_cannot_release_the_shared_peer_account_hold() {
    let (root, store, mut route) = account_quota::tests::fixture(10);
    route.runtime = "codex".into();
    let _binding = account_quota::bind_shared_account_routes(vec![route]).unwrap();
    let command = command(root.path());
    let ledger = ledger();
    let mut metadata = AssignmentMetadata::new();
    metadata.executors.insert(
        ("assignment".into(), None),
        serde_json::from_value(json!({
            "kind": "ssh",
            "target": {"host_id": "test-host", "endpoint": "test.invalid", "user": "runner",
                       "port": 22, "helper": "/opt/test/helper", "root": "/srv/test/workspaces"}
        }))
        .unwrap(),
    );
    let mut held = account_quota::tests::prepare_ssh_budget(&ledger, &command, &metadata, None);
    held.claim_before_ssh_launch([7; 32], Some("codex"))
        .unwrap();
    let peer_tokens = held.reservation.tokens;
    let mut run = native_run(&command, 24);
    run.retain_ssh_candidate_remote_usage_unknown();
    held.settle_bound_runtime(&run, &command).unwrap();
    drop(held);
    assert_uncertain(&ledger, peer_tokens + 24);
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(crate::peer_quota::PeerQuotaError::QuotaExhausted),
    );
}

#[test]
fn recapture_cost_floor_adds_reserved_and_local_cost_but_never_reports_measured_total() {
    for (remote, local, expected) in [
        (Some(0.4), Some(0.25), Some(0.65)),
        (Some(0.4), None, Some(0.4)),
        (None, Some(0.25), Some(0.25)),
        (None, None, None),
    ] {
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(1_000),
            hard_cost_usd: remote.map(|_| 0.6),
            ..Default::default()
        })
        .unwrap();
        let reservation = ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 40,
                cost_usd: remote,
            })
            .unwrap()
            .reservation()
            .unwrap()
            .clone();
        let mut held = DispatchBudgetReservation {
            ledger: &ledger,
            reservation,
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Invoked(SupervisorRuntime::Codex),
        };
        // Exercise the cost combination independently of selected-account pricing.
        let measurement = held
            .ssh_recapture_measurement(
                Some(Usage {
                    input_tokens: 24,
                    output_tokens: 0,
                    total_tokens: 24,
                }),
                local,
            )
            .unwrap();
        assert_eq!(
            measurement,
            UsageMeasurement::Estimated {
                tokens: 64,
                cost_usd: expected
            }
        );
        ledger
            .reconcile_for_runtime_if_configured(held.reservation.id, measurement, Some("codex"))
            .unwrap();
        held.state = DispatchBudgetReservationState::Settled;
        assert_uncertain(&ledger, 64);
        if remote.is_some() && local.is_some() {
            let report = ledger.report().unwrap();
            assert!(report
                .reasons
                .contains(&crate::supervise_budget::BudgetReason::HardCostCeilingReached));
        }
    }
}

#[test]
fn recapture_arithmetic_overflow_fails_closed_without_wrapping_or_releasing_peer() {
    let root = tempfile::tempdir().unwrap();
    let command = command(root.path());
    let mut run = native_run(&command, usize::MAX);
    run.retain_ssh_candidate_remote_usage_unknown();
    let ledger = ledger();
    let mut held = reserve(&ledger);
    assert!(held.settle_bound_runtime(&run, &command).is_err());
    assert_eq!(held.state, DispatchBudgetReservationState::Settled);
    assert_eq!(
        run.authenticated_codex_usage().unwrap().total_tokens,
        usize::MAX
    );
    assert_uncertain(&ledger, 40);
    held.reservation.cost_usd = Some(f64::MAX);
    assert!(held
        .ssh_recapture_measurement(None, Some(f64::MAX))
        .is_err());
    assert!(held
        .ssh_recapture_measurement(None, Some(f64::INFINITY))
        .is_err());
    assert!(held.ssh_recapture_measurement(None, Some(-0.1)).is_err());
}

#[test]
fn serialized_recapture_cannot_restore_private_provenance_or_upgrade_bound_usage() {
    let root = tempfile::tempdir().unwrap();
    let command = command(root.path());
    let mut run = native_run(&command, 24);
    run.retain_ssh_candidate_remote_usage_unknown();
    assert!(run.clone().ssh_candidate_remote_usage_unknown());
    let mut wire = serde_json::to_value(&run).unwrap();
    assert!(wire.get("ssh_candidate_remote_usage_unknown").is_none());
    // Public JSON cannot mint either accounting restriction or native custody.
    wire["ssh_candidate_remote_usage_unknown"] = json!(true);
    wire["stdout"]["run_metadata"] = json!({"ssh_candidate_remote_usage_unknown": true});
    let restored: ExternalAgentRun = serde_json::from_value(wire).unwrap();
    assert!(!restored.ssh_candidate_remote_usage_unknown());
    assert!(restored.authenticated_codex_evidence().is_none());
    assert!(restored.live_budget_invocation().is_none());
    let ledger = ledger();
    let mut held = reserve(&ledger);
    let grant = ledger
        .live_token_grant(held.reservation.id)
        .unwrap()
        .unwrap();
    ledger
        .bind_dispatch(
            held.reservation.id,
            BudgetDispatchInvocation {
                run_id: "recapture-run".into(),
                assignment_id: "worker".into(),
                parent_id: None,
                attempt: 1,
                runtime: "codex".into(),
                account: BudgetAccountIdentity::LocalAuth,
                command_sha256: "held-command".into(),
            },
            &grant,
        )
        .unwrap();
    assert!(held.settle_bound_runtime(&restored, &command).is_err());
    assert_uncertain(&ledger, 40);
}

fn admission_plan() -> SupervisorPlan {
    serde_json::from_value(json!({})).unwrap()
}

fn admission_budget() -> SupervisorBudgetConfig {
    SupervisorBudgetConfig {
        role_token_reservations: BTreeMap::from([(AgentRole::Worker, 40)]),
        ..Default::default()
    }
}

fn admission_peer(ledger: &RunBudgetLedger) -> DispatchBudgetReservation<'_> {
    let reservation = ledger
        .reserve(BudgetReservationRequest {
            role: AgentRole::Worker,
            tokens: 40,
            cost_usd: None,
        })
        .unwrap()
        .reservation()
        .unwrap()
        .clone();
    // Simulate the already submitted peer, without allocating it a local grant.
    DispatchBudgetReservation {
        ledger,
        reservation,
        pricing: None,
        pricing_model: None,
        state: DispatchBudgetReservationState::Invoked(SupervisorRuntime::Codex),
    }
}

fn admission_command(root: &Path) -> ExternalAgentCommand {
    let mut command = admission_command_unfrozen(root);
    command.freeze_ssh_recapture_inputs().unwrap();
    command
}

fn admission_command_unfrozen(root: &Path) -> ExternalAgentCommand {
    use crate::mutation_taxonomy::{
        admit_assignment_child_process_intent, AssignmentProcessLaunchKind,
        ASSIGNMENT_CHILD_PROCESS_DUTY,
    };
    std::fs::write(root.join("prompt"), b"original local assignment\n").unwrap();
    let command = command(root)
        .with_workspace_access(WorkspaceAccess::ReadWrite)
        .with_writable_launch_target(
            crate::runtime_adapter::WritableLaunchTarget::ManagedChildWorktree,
        )
        .with_agent_lifecycle(root, "worker", "separate-recapture", "worker");
    let grant = admit_assignment_child_process_intent(
        "separate-recapture",
        "worker",
        1,
        Path::new("codex"),
        command.model.as_deref(),
        ASSIGNMENT_CHILD_PROCESS_DUTY,
    )
    .unwrap();
    command.with_assignment_process_launch(AssignmentProcessLaunchKind::AssignmentChild, grant)
}

fn record_admission(
    held: &DispatchBudgetReservation<'_>,
    command: &ExternalAgentCommand,
    settled: bool,
) -> Result<()> {
    if !settled {
        if let Some(invocation) = command
            .live_budget_invocation()
            .map_err(anyhow::Error::msg)?
        {
            held.ledger.bind_dispatch(
                held.reservation.id,
                invocation,
                command
                    .bound_live_token_grant()
                    .map_err(anyhow::Error::msg)?
                    .context("new grant")?,
            )?;
        }
    }
    Ok(())
}

#[test]
fn separate_admission_refuses_exhausted_run_before_local_release() {
    let root = tempfile::tempdir().unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(40),
        ..Default::default()
    })
    .unwrap();
    let mut peer = admission_peer(&ledger);
    let peer_id = peer.reservation.id;
    let error = peer
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &admission_command(root.path()),
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |_, _| panic!("exhausted run budget released a second provider"),
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("budget refused"));
    assert_eq!(peer.reservation.id, peer_id);
    assert_eq!(ledger.report().unwrap().reserved.tokens, 40);
    peer.settle_invoked_without_usage().unwrap();
    assert_uncertain(&ledger, 40);
}

#[cfg(unix)]
#[test]
fn separate_admission_refuses_exhausted_shared_account_before_local_release() {
    let (root, store, mut route) = account_quota::tests::fixture(10);
    route.runtime = "codex".into();
    let _binding = account_quota::bind_shared_account_routes(vec![route]).unwrap();
    let ledger = ledger();
    let mut peer = admission_peer(&ledger);
    peer.claim_before_ssh_launch([8; 32], Some("codex"))
        .unwrap();
    let peer_id = peer.reservation.id;
    let error = peer
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &admission_command(root.path()),
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |_, _| panic!("exhausted shared allowance released a second provider"),
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("account quota exhausted"));
    assert_eq!(peer.reservation.id, peer_id);
    assert_eq!(ledger.report().unwrap().active_reservations, 1);
    peer.settle_invoked_without_usage().unwrap();
    drop(peer);
    assert_uncertain(&ledger, 40);
    assert!(store.claimed_attempt(1, 11, [8; 32]).unwrap().is_some());
}

#[test]
fn separate_admission_keeps_exact_local_charge_and_actual_command_without_double_charge() {
    let root = tempfile::tempdir().unwrap();
    let ledger = ledger();
    let mut held = admission_peer(&ledger);
    let peer_id = held.reservation.id;
    let source = admission_command(root.path());
    let run = held
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &source,
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |admitted, _| {
                assert_eq!(ledger.report().unwrap().active_reservations, 2);
                assert_eq!(ledger.report().unwrap().consumed.tokens, 0);
                let mut run = native_run(admitted, 24);
                run.retain_live_budget_invocation_for_test(admitted);
                Ok(run)
            },
        )
        .unwrap();
    let (admitted, local_id) = run.ssh_local_recapture().unwrap();
    assert_ne!(local_id, peer_id.get());
    assert_eq!(local_id, held.reservation.id.get());
    assert!(source.bound_live_token_grant().unwrap().is_none());
    #[cfg(target_os = "linux")]
    {
        let grant = admitted.bound_live_token_grant().unwrap().unwrap();
        let binding = ledger.report().unwrap().dispatch_bindings.pop().unwrap();
        assert_eq!(binding.reservation_id, local_id);
        assert_eq!(binding.grant_id, grant.id());
        assert_ne!(
            admitted.live_budget_invocation().unwrap(),
            source.live_budget_invocation().unwrap()
        );
    }
    let settled = held.settle_bound_runtime(&run, admitted).unwrap();
    assert_eq!(settled.observed_usage.unwrap().total_tokens, 24);
    assert!(settled.is_degraded());
    assert_uncertain(&ledger, 64);
    let report = ledger.report().unwrap();
    assert_eq!(report.charges.len(), 2);
    assert!(
        !report
            .charges
            .iter()
            .find(|charge| charge.reservation_id == peer_id.get())
            .unwrap()
            .usage_complete
    );
    let local = report
        .charges
        .iter()
        .find(|charge| charge.reservation_id == local_id)
        .unwrap();
    assert!(local.usage_complete);
    assert_eq!(local.tokens, 24);
    assert!(held.settle_bound_runtime(&run, admitted).is_err());
    let restored: ExternalAgentRun =
        serde_json::from_value(serde_json::to_value(&run).unwrap()).unwrap();
    assert!(restored.ssh_local_recapture().is_none());
}

#[cfg(unix)]
#[test]
fn separate_admission_claims_both_account_holds_before_second_release() {
    let (root, store, mut route) = account_quota::tests::fixture(20);
    route.runtime = "codex".into();
    let _binding = account_quota::bind_shared_account_routes(vec![route]).unwrap();
    let ledger = ledger();
    let mut held = admission_peer(&ledger);
    held.claim_before_ssh_launch([9; 32], Some("codex"))
        .unwrap();
    let run = held
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &admission_command(root.path()),
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |admitted, _| {
                assert_eq!(
                    store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
                    Err(crate::peer_quota::PeerQuotaError::QuotaExhausted)
                );
                let mut run = native_run(admitted, 24);
                run.retain_live_budget_invocation_for_test(admitted);
                Ok(run)
            },
        )
        .unwrap();
    held.settle_bound_runtime(&run, run.ssh_local_recapture().unwrap().0)
        .unwrap();
    drop(held);
    assert_uncertain(&ledger, 64);
    assert!(store.claimed_attempt(1, 11, [9; 32]).unwrap().is_some());
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(crate::peer_quota::PeerQuotaError::QuotaExhausted)
    );
}

#[test]
fn separate_admission_local_prelaunch_refusal_refunds_only_the_local_reservation() {
    let root = tempfile::tempdir().unwrap();
    let ledger = ledger();
    let mut held = admission_peer(&ledger);
    let peer_id = held.reservation.id;
    let run = held
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &admission_command(root.path()),
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |admitted, _| {
                let mut run = crate::external_agent::refused_external_run_before_launch(
                    admitted,
                    "cancelled before local release".into(),
                );
                run.stdout.target_launch_attempted = false;
                run.retain_live_budget_invocation_for_test(admitted);
                Ok(run)
            },
        )
        .unwrap();
    let (command, local_id) = run.ssh_local_recapture().unwrap();
    assert_ne!(local_id, peer_id.get());
    let settled = held.settle_bound_runtime(&run, command).unwrap();
    assert!(settled.is_degraded());
    assert!(settled.observed_usage.is_none());
    assert_uncertain(&ledger, 40);
    assert_eq!(ledger.report().unwrap().charges.len(), 1);
}

#[test]
fn separate_admission_unknown_local_custody_retains_two_conservative_charges() {
    let root = tempfile::tempdir().unwrap();
    let ledger = ledger();
    let mut held = admission_peer(&ledger);
    let peer_id = held.reservation.id;
    let error = held
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &admission_command(root.path()),
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |_, _| bail!("local invocation reply lost"),
        )
        .unwrap_err();
    assert!(error.to_string().contains("reply lost"));
    assert_eq!(held.reservation.id, peer_id);
    assert_eq!(ledger.report().unwrap().consumed.tokens, 40);
    held.settle_invoked_without_usage().unwrap();
    assert_uncertain(&ledger, 80);
    assert_eq!(ledger.report().unwrap().charges.len(), 2);
}

#[test]
fn separate_admission_rejects_old_peer_live_grant_and_cancelled_release() {
    let root = tempfile::tempdir().unwrap();
    let ledger = ledger();
    let mut held = admission_peer(&ledger);
    let mut command = admission_command(root.path());
    command.bind_live_token_grant(ledger.live_token_grant(held.reservation.id).unwrap());
    assert!(held
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &command,
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |_, _| panic!("reused peer grant released a local provider"),
        )
        .is_err());
    command.bind_live_token_grant(None);
    let cancellation = ProcessCancellation::new();
    cancellation.cancel();
    assert!(held
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &command,
            &cancellation,
            Duration::from_secs(1),
            &record_admission,
            &mut |_, _| panic!("cancelled admission released a local provider"),
        )
        .is_err());
    assert_eq!(ledger.report().unwrap().active_reservations, 1);
    held.settle_invoked_without_usage().unwrap();
    assert_uncertain(&ledger, 40);
}

#[cfg(unix)]
#[test]
fn separate_admission_preparation_failure_rolls_back_only_unclaimed_local_hold() {
    let (root, store, mut route) = account_quota::tests::fixture(20);
    route.runtime = "codex".into();
    let _binding = account_quota::bind_shared_account_routes(vec![route]).unwrap();
    let ledger = ledger();
    let mut held = admission_peer(&ledger);
    held.claim_before_ssh_launch([10; 32], Some("codex"))
        .unwrap();
    assert!(held
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &admission_command(root.path()),
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &|_, _, _| bail!("admission persistence refused before release"),
            &mut |_, _| panic!("unpersisted admission released a provider"),
        )
        .is_err());
    assert_eq!(ledger.report().unwrap().active_reservations, 1);
    assert_eq!(ledger.report().unwrap().consumed.tokens, 0);
    let available = store
        .reserve(1, 12, 10, crate::budget_ledger::unix_now().unwrap())
        .unwrap();
    store
        .cancel_unclaimed(available, crate::budget_ledger::unix_now().unwrap())
        .unwrap();
    held.settle_invoked_without_usage().unwrap();
    drop(held);
    assert_uncertain(&ledger, 40);
    assert!(store.claimed_attempt(1, 11, [10; 32]).unwrap().is_some());
}

fn original_input_command(root: &Path) -> ExternalAgentCommand {
    let mut command = admission_command_unfrozen(root);
    std::fs::write(root.join("schema"), br#"{"type":"object"}"#).unwrap();
    std::fs::write(root.join("sibling"), b"original sibling schema").unwrap();
    std::fs::write(root.join("source"), b"original source input").unwrap();
    command.output_schema = Some(root.join("schema"));
    command.read_only_input_files = vec![root.join("sibling")];
    command.researcher_source_inputs = vec![
        crate::external_agent::researcher_inputs::ResearcherSourceInput {
            path: "source".into(),
            sha256: crate::artifacts::state_auth::sha256_hex(b"original source input"),
        },
    ];
    command.freeze_ssh_recapture_inputs().unwrap();
    command
}

#[test]
fn original_inputs_cannot_be_resealed_after_peer_changed_or_removed_them() {
    for path in ["prompt", "schema", "sibling", "source"] {
        for removed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let mut command = original_input_command(root.path());
            if removed {
                std::fs::remove_file(root.path().join(path)).unwrap();
            } else {
                std::fs::write(root.path().join(path), b"changed while SSH ran").unwrap();
            }
            assert!(
                command.freeze_ssh_recapture_inputs().is_err(),
                "{path}, removed={removed}"
            );
            let ledger = ledger();
            let mut peer = admission_peer(&ledger);
            let error = peer
                .admit_ssh_local_recapture(
                    &admission_plan(),
                    &admission_budget(),
                    &command,
                    &ProcessCancellation::new(),
                    Duration::from_secs(1),
                    &record_admission,
                    &mut |_, _| panic!("changed original inputs reached local provider"),
                )
                .unwrap_err();
            assert!(format!("{error:#}").contains("input"));
            assert_eq!(ledger.report().unwrap().active_reservations, 1);
            peer.settle_invoked_without_usage().unwrap();
            assert_uncertain(&ledger, 40);
        }
    }
}

#[test]
fn missing_original_input_receipts_refuse_without_minting_a_new_seal() {
    let root = tempfile::tempdir().unwrap();
    let mut command = admission_command_unfrozen(root.path());
    let ledger = ledger();
    let mut peer = admission_peer(&ledger);
    let error = peer
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &command,
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &record_admission,
            &mut |_, _| panic!("missing original receipts reached local provider"),
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("lacks original pre-dispatch input receipts"));
    std::fs::remove_file(&command.prompt).unwrap();
    assert!(command.freeze_ssh_recapture_inputs().is_err());
    assert!(command.verify_ssh_recapture_inputs().is_err());
    assert_eq!(ledger.report().unwrap().active_reservations, 1);
    peer.settle_invoked_without_usage().unwrap();
    assert_uncertain(&ledger, 40);
}

#[test]
fn actual_new_grant_receipts_must_match_original_even_after_input_is_restored() {
    let root = tempfile::tempdir().unwrap();
    let mut command = admission_command(root.path());
    let original = std::fs::read(&command.prompt).unwrap();
    command.verify_ssh_recapture_inputs().unwrap();
    let ledger = ledger();
    let mut peer = admission_peer(&ledger);
    let mut local = admission_peer(&ledger);
    assert_ne!(peer.reservation.id, local.reservation.id);
    // Race the precheck: the actual separately allocated grant captures B,
    // then the pathname has the original A again before release validation.
    std::fs::write(&command.prompt, b"different at grant binding").unwrap();
    command.bind_live_token_grant(ledger.live_token_grant(local.reservation.id).unwrap());
    std::fs::write(&command.prompt, original).unwrap();
    assert!(command
        .verify_ssh_recapture_inputs()
        .unwrap_err()
        .contains("resealed different"));
    assert!(command.bound_live_token_grant().is_err());
    local.settle_not_started().unwrap();
    peer.settle_invoked_without_usage().unwrap();
    assert_uncertain(&ledger, 40);
}

#[test]
fn input_change_after_new_grant_recording_refuses_before_local_release() {
    let root = tempfile::tempdir().unwrap();
    let command = admission_command(root.path());
    let ledger = ledger();
    let mut peer = admission_peer(&ledger);
    assert!(peer
        .admit_ssh_local_recapture(
            &admission_plan(),
            &admission_budget(),
            &command,
            &ProcessCancellation::new(),
            Duration::from_secs(1),
            &|held, admitted, settled| {
                record_admission(held, admitted, settled)?;
                if !settled {
                    std::fs::write(&admitted.prompt, b"raced after admission")?;
                }
                Ok(())
            },
            &mut |_, _| panic!("input changed after precheck reached local provider"),
        )
        .is_err());
    assert_eq!(ledger.report().unwrap().active_reservations, 1);
    assert_eq!(ledger.report().unwrap().consumed.tokens, 0);
    peer.settle_invoked_without_usage().unwrap();
    assert_uncertain(&ledger, 40);
}

#[test]
fn ungranted_original_ssh_reservation_still_propagates_sibling_budget_stop() {
    let root = tempfile::tempdir().unwrap();
    let repo = git2::Repository::init(root.path()).unwrap();
    let tree = repo
        .find_tree(repo.treebuilder(None).unwrap().write().unwrap())
        .unwrap();
    let signature = git2::Signature::now("Test", "test@example.invalid").unwrap();
    repo.commit(Some("HEAD"), &signature, &signature, "base", &tree, &[])
        .unwrap();
    let mut command = admission_command(root.path());
    let ledger = ledger();
    let mut peer = admission_peer(&ledger);
    peer.bind_ssh_dispatch_context(&mut command, &admission_budget())
        .unwrap();
    assert!(command.bound_live_token_grant().unwrap().is_none());
    let parent = ProcessCancellation::new();
    let running_peer_scope = command.live_cost_cancellation_scope(&parent).unwrap();
    assert!(!running_peer_scope.is_cancelled());
    let mut sibling = admission_peer(&ledger);
    sibling.settle_invoked_without_usage().unwrap();
    assert!(running_peer_scope.is_cancelled());
    assert!(!parent.is_cancelled());
    peer.settle_invoked_without_usage().unwrap();
    assert_uncertain(&ledger, 80);
}

#[test]
fn required_worker_live_token_limit_refuses_actual_direct_and_nested_ssh_executor() {
    let root = tempfile::tempdir().unwrap();
    let command = admission_command(root.path());
    #[cfg(target_os = "linux")]
    assert!(
        command.uses_live_app_server_budget(),
        "the local shape supports control; the peer executor does not"
    );
    let mut budget = admission_budget();
    budget.worker_live_token_limits.insert("worker".into(), 100);
    for worker in [None, Some("worker")] {
        let mut metadata = AssignmentMetadata::new();
        metadata.executors.insert(
            ("assignment".into(), worker.map(str::to_owned)),
            serde_json::from_value(json!({"kind":"ssh", "target": {
                "host_id":"test-host", "endpoint":"test.invalid", "user":"runner", "port":22,
                "helper":"/opt/test/helper", "root":"/srv/test/workspaces"
            }}))
            .unwrap(),
        );
        let ledger = ledger();
        let error = match reserve_dispatch_budget_cancellable(
            &admission_plan(),
            &budget,
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::Codex),
            &command,
            &metadata.executor("assignment", worker),
            &ProcessCancellation::new(),
        ) {
            Err(error) => error,
            Ok(_) => panic!("required native control admitted an unattested SSH executor"),
        };
        assert!(error
            .to_string()
            .contains("live token control is unsupported"));
        assert_eq!(ledger.report().unwrap().active_reservations, 0);
        let peer = admission_peer(&ledger);
        assert!(
            peer.bind_ssh_dispatch_context(&mut command.clone(), &budget)
                .is_err(),
            "prelaunch binding must independently refuse the required limit"
        );
    }
}
