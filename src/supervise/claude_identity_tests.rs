use super::*;
use crate::external_agent::record_claude_completion_for_test;

#[test]
fn managed_claude_requested_effort_preserves_reliable_settlement() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (command, run) =
        record_claude_completion_for_test(temp.path(), WorkspaceAccess::ReadWrite)?;
    assert!(command.uses_live_claude_managed_worker_budget());
    assert!(run.authenticated_claude_usage_complete());
    assert_eq!(run.authenticated_claude_model(), command.model.as_deref());
    assert_eq!(run.authenticated_claude_effort(), None);
    assert_eq!(run.exit_code, Some(0));
    assert!(run.error.is_none(), "{:?}", run.error);
    assert!(run.publishable);
    assert!(external_process_completed(
        &run,
        SupervisorRuntime::ClaudeCode
    ));
    assert!(external_safety_verified(
        &run,
        SupervisorRuntime::ClaudeCode
    ));

    let ledger = RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
        hard_tokens: Some(100),
        ..Default::default()
    })?;
    let reserved = ledger.reserve(BudgetReservationRequest {
        role: AgentRole::Worker,
        tokens: 10,
        cost_usd: None,
    })?;
    let mut reservation = DispatchBudgetReservation {
        ledger: &ledger,
        reservation: reserved.reservation().expect("admitted").clone(),
        pricing: None,
        pricing_model: None,
        state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::ClaudeCode),
    };
    reservation.mark_invoked_for_runtime(SupervisorRuntime::ClaudeCode)?;
    let settlement = reservation.settle_bound_runtime(&run, &command)?;
    assert_eq!(settlement.reliability, DispatchUsageReliability::Reliable);
    assert_eq!(settlement.observed_usage, run.authenticated_claude_usage());
    assert_eq!(
        settlement.cost_usd, None,
        "token custody does not attest provider billing"
    );
    let budget = ledger.report()?;
    assert_eq!(budget.consumed.tokens, 25);
    assert_eq!(budget.reserved.tokens, 0);
    assert!(budget.usage_complete && budget.new_dispatch_allowed);
    Ok(())
}

#[test]
fn incomplete_claude_usage_cannot_settle_as_reliable_or_allow_completion() -> Result<()> {
    let partial = [
        serde_json::json!({"type":"system","subtype":"init","session_id":"partial-session",
            "tools":["Read","Glob","Grep","Edit","Write"],"mcp_servers":[]}),
        serde_json::json!({"type":"stream_event","session_id":"partial-session","event":{
            "type":"message_start","message":{"id":"partial-message","model":"claude-sonnet-4-6",
                "usage":{"input_tokens":10,"cache_creation_input_tokens":5,"cache_read_input_tokens":3,
                    "output_tokens":2,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":3}}}}}),
    ].iter().map(serde_json::Value::to_string).collect::<Vec<_>>().join("\n").into_bytes();
    for (stream, reliability) in [
        (partial.as_slice(), DispatchUsageReliability::Estimated),
        (b"".as_slice(), DispatchUsageReliability::Missing),
    ] {
        let temp = tempfile::tempdir()?;
        let (command, mut run) =
            record_claude_completion_for_test(temp.path(), WorkspaceAccess::ReadWrite)?;
        run.set_claude_native_stream_for_test(stream, true, true);
        // Keep the other successful fixture flags: incomplete custody alone
        // must refuse completion and reliable settlement.
        assert!(run.publishable);
        assert!(!run.authenticated_claude_usage_complete());
        assert!(!external_process_completed(
            &run,
            SupervisorRuntime::ClaudeCode
        ));
        assert!(external_safety_verified(
            &run,
            SupervisorRuntime::ClaudeCode
        ));
        let ledger = RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
            hard_tokens: Some(100),
            ..Default::default()
        })?;
        let reserved = ledger.reserve(BudgetReservationRequest {
            role: AgentRole::Worker,
            tokens: 10,
            cost_usd: None,
        })?;
        let mut reservation = DispatchBudgetReservation {
            ledger: &ledger,
            reservation: reserved.reservation().expect("admitted").clone(),
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::ClaudeCode),
        };
        reservation.mark_invoked_for_runtime(SupervisorRuntime::ClaudeCode)?;
        let settlement = reservation.settle_bound_runtime(&run, &command)?;
        assert_eq!(settlement.reliability, reliability);
        assert_eq!(
            settlement.observed_usage,
            run.authenticated_claude_usage_lower_bound()
        );
        assert_eq!(settlement.cost_usd, None);
        let budget = ledger.report()?;
        assert_eq!(budget.reserved.tokens, 0);
        assert!(!budget.usage_complete && !budget.new_dispatch_allowed);
    }
    Ok(())
}

#[test]
fn claude_requested_effort_allows_contained_completion() -> Result<()> {
    let readonly_root = tempfile::tempdir()?;
    let (command, readonly) =
        record_claude_completion_for_test(readonly_root.path(), WorkspaceAccess::ReadOnly)?;
    assert_eq!(
        command.agent_lifecycle.as_ref().unwrap().role,
        AgentRole::Auditor.as_str()
    );
    assert!(readonly.authenticated_claude_usage_complete());
    assert_eq!(
        readonly.authenticated_claude_model(),
        command.model.as_deref()
    );
    assert_eq!(readonly.authenticated_claude_effort(), None);
    assert!(readonly.error.is_none(), "{:?}", readonly.error);
    assert!(readonly.publishable);
    assert!(external_process_completed(
        &readonly,
        SupervisorRuntime::ClaudeCode
    ));

    let writable_root = tempfile::tempdir()?;
    let (_, mut writable) =
        record_claude_completion_for_test(writable_root.path(), WorkspaceAccess::ReadWrite)?;
    assert!(writable.authenticated_claude_usage_complete());
    assert_eq!(writable.authenticated_claude_effort(), None);
    assert!(writable.error.is_none(), "{:?}", writable.error);
    assert!(writable.publishable);
    assert!(external_process_completed(
        &writable,
        SupervisorRuntime::ClaudeCode
    ));
    // Isolate the completion call site from the independently enforced publication gate.
    writable.publishable = true;
    assert!(external_process_completed(
        &writable,
        SupervisorRuntime::ClaudeCode
    ));
    Ok(())
}

#[test]
fn direct_claude_managed_worker_binds_confinement_before_live_reservation() -> Result<()> {
    use crate::external_agent::{
        inject_admitted_claude_identity_for_test, replace_worktree_confinement_for_test,
        selected_claude_managed_worker_for_test, verify_claude_managed_worker_launch_for_test,
    };
    let temp = tempfile::tempdir()?;
    let _identity = inject_admitted_claude_identity_for_test();
    let (selected, admission) = selected_claude_managed_worker_for_test(temp.path())?;
    assert!(selected.uses_live_claude_managed_worker_budget());
    let ledger = RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
        hard_tokens: Some(50_000),
        ..Default::default()
    })?;
    let reserved = ledger.reserve(BudgetReservationRequest {
        role: AgentRole::Worker,
        tokens: 10_000,
        cost_usd: None,
    })?;
    let reservation = DispatchBudgetReservation {
        ledger: &ledger,
        reservation: reserved
            .reservation()
            .context("Claude reservation fixture was refused")?
            .clone(),
        pricing: None,
        pricing_model: None,
        state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::ClaudeCode),
    };

    // The production direct-dispatch seal binds both the confinement proof and
    // the live Claude reservation, and both process-boundary checks accept it.
    let mut sealed = selected.clone();
    assignment_execution::bind_direct_dispatch_confinement_and_live_budget(
        &mut sealed,
        &reservation,
        Some(admission.clone()),
        true,
    )?;
    assert!(verify_claude_managed_worker_launch_for_test(&sealed)?);

    // A missing confinement admission still fails closed at reservation binding.
    let mut unconfined = selected.clone();
    let error = assignment_execution::bind_direct_dispatch_confinement_and_live_budget(
        &mut unconfined,
        &reservation,
        None,
        true,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Claude managed-Worker confinement binding is missing"),
        "{error:#}"
    );

    // The former ordering (reservation before confinement) is still refused, so
    // a proof attached after binding can never be silently adopted.
    let mut reversed = selected.clone();
    assert!(
        assignment_execution::bind_final_dispatch_live_budget(&mut reversed, &reservation)
            .unwrap_err()
            .to_string()
            .contains("Claude managed-Worker confinement binding is missing")
    );

    // Post-binding confinement substitution invalidates the held reservation.
    let mut substitute = admission.clone();
    substitute.claims.token = substitute.claims.token.saturating_add(1);
    let substituted = replace_worktree_confinement_for_test(sealed.clone(), substitute);
    assert!(verify_claude_managed_worker_launch_for_test(&substituted)
        .unwrap_err()
        .to_string()
        .contains("Claude managed-Worker claim/auth/reservation/deadline binding changed"));

    // Post-binding launch mutations invalidate both the proof and the reservation.
    let mut lengthened = sealed.clone();
    lengthened.timeout = lengthened.timeout.saturating_add(Duration::from_secs(1));
    assert!(verify_claude_managed_worker_launch_for_test(&lengthened).is_err());
    let mut redirected = sealed.clone();
    redirected.prompt = temp.path().join("other-prompt.md");
    assert!(verify_claude_managed_worker_launch_for_test(&redirected).is_err());
    let mut remodeled = sealed;
    remodeled.model = Some("claude-opus-4-1".to_string());
    assert!(verify_claude_managed_worker_launch_for_test(&remodeled).is_err());
    Ok(())
}

#[test]
fn attached_parent_readonly_binds_live_budget_without_writable_confinement() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let (mut command, _) =
        record_claude_completion_for_test(temp.path(), WorkspaceAccess::ReadOnly)?;
    assert!(!command.uses_live_claude_managed_worker_budget());
    assert!(command.live_budget_stop.is_none());

    let ledger = RunBudgetLedger::new(crate::supervise_budget::RunBudgetLimits {
        hard_tokens: Some(50_000),
        ..Default::default()
    })?;
    let reserved = ledger.reserve(BudgetReservationRequest {
        role: AgentRole::ChildOrchestrator,
        tokens: 10_000,
        cost_usd: None,
    })?;
    let reservation = DispatchBudgetReservation {
        ledger: &ledger,
        reservation: reserved
            .reservation()
            .context("ChildOrchestrator reservation fixture was refused")?
            .clone(),
        pricing: None,
        pricing_model: None,
        state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::ClaudeCode),
    };

    assignment_execution::bind_direct_dispatch_confinement_and_live_budget(
        &mut command,
        &reservation,
        None,
        true,
    )?;
    assert!(command.live_budget_stop.is_some());
    Ok(())
}
