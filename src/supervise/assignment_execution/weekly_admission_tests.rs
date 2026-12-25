use super::*;
#[cfg(unix)]
use crate::account_admission::WeeklyAllowanceExhausted;

#[cfg(unix)]
#[test]
fn stale_shared_alias_retains_continuation_checkpoint_without_authorizing_fallback() -> Result<()> {
    let (_directory, _store, mut source) = account_quota::tests::fixture(100);
    source.runtime = "codex".into();
    let mut alias = source.clone();
    alias.runtime = "grok".into();
    let _guard = account_quota::bind_shared_account_routes(vec![source, alias])?;
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default())?;
    let now = crate::budget_ledger::unix_now()?;
    for reset in [None, Some(now + 30)] {
        ledger.shared_account.record_weekly_exhaustion(
            "codex",
            WeeklyAllowanceExhausted {
                observed_at_secs: now - account_quota::WEEKLY_NOTICE_MAX_AGE_SECS - 1,
                reset_at_secs: reset,
            },
            now,
        );
        assert!(ledger
            .shared_account
            .weekly_exhaustion("grok", now)
            .is_none());
        let mut outcome = AssignmentExecutionOutcome::default();
        let refusal = unconfirmed_weekly_continuation_refusal(
            &ledger.shared_account,
            &mut outcome,
            SupervisorRuntime::Grok,
            AgentRole::ChildOrchestrator,
            2,
            now,
        )
        .context("stale allowance must retain the checkpoint-stop marker")?;
        assert!(refusal.is::<WeeklyContinuationBlocked>());
        assert_eq!(
            refusal.downcast_ref::<crate::peer_quota::PeerQuotaError>(),
            Some(&crate::peer_quota::PeerQuotaError::LedgerStale)
        );
        assert!(outcome.assignment_failed);
        assert!(outcome.selection_decisions.is_empty());
        assert_eq!(outcome.findings.len(), 1);
        let warning = &outcome.findings[0];
        assert_eq!(warning.severity, FindingSeverity::Warning);
        assert!(warning.message.contains("unknown or stale"));
        assert!(warning.message.contains("after attempt 2"));
        assert!(warning.message.contains("retained its verified checkpoint"));
        assert!(!warning
            .message
            .starts_with(account_quota::WEEKLY_WARNING_PREFIX));
    }
    // A known reset clears the notice fence. Authority admission must still
    // obtain fresh capacity; this helper does not grant or reserve anything.
    let mut outcome = AssignmentExecutionOutcome::default();
    assert!(unconfirmed_weekly_continuation_refusal(
        &ledger.shared_account,
        &mut outcome,
        SupervisorRuntime::Grok,
        AgentRole::ChildOrchestrator,
        2,
        now + 30,
    )
    .is_none());
    assert!(outcome.findings.is_empty());
    Ok(())
}

#[test]
fn missing_weekly_notice_does_not_fabricate_exhaustion_or_checkpoint_failure() {
    let shared = account_quota::SharedAccountDispatch::default();
    let mut outcome = AssignmentExecutionOutcome::default();
    assert!(unconfirmed_weekly_continuation_refusal(
        &shared,
        &mut outcome,
        SupervisorRuntime::Codex,
        AgentRole::ChildOrchestrator,
        2,
        1_000,
    )
    .is_none());
    assert!(!outcome.assignment_failed);
    assert!(outcome.findings.is_empty());
}

#[cfg(unix)]
#[test]
fn separate_workspaces_charge_coordinator_children_and_review_to_one_authority() -> Result<()> {
    use crate::peer_quota::{authority::PeerQuotaClient, PeerQuotaError, PeerUsageSettlement};

    let (directory, store, mut route) = account_quota::tests::fixture(30);
    route.runtime = "codex".into();
    let mut alias = route.clone();
    alias.runtime = "grok".into();
    alias.admission = crate::account_admission::CoordinatorAccountAdmission::new(
        PeerQuotaClient::CoordinatorLocal(store.clone()),
        1,
        12,
        10,
    )?;
    let first = {
        let _guard = account_quota::bind_shared_account_routes(vec![route.clone()])?;
        RunBudgetLedger::new(RunBudgetLimits::default())?
    };
    let second = {
        let _guard = account_quota::bind_shared_account_routes(vec![alias])?;
        RunBudgetLedger::new(RunBudgetLimits::default())?
    };
    let plan = SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task: "cross-workspace role accounting".into(),
        task_file: None,
        max_depth: 2,
        max_child_assignments: 1,
        max_child_retries: 0,
        max_gate_corrections: 0,
        child_timeout_seconds: 10,
        semantic_coordination: SemanticCoordinationMode::Off,
        role_models: BTreeMap::new(),
        model_pricing: BTreeMap::new(),
        review_lenses: Vec::new(),
        review_lens_correlation: Default::default(),
        review_aggregation_policy: ReviewAggregationPolicy::AllMustAccept,
        assignments: Vec::new(),
    };
    let budget = SupervisorBudgetConfig {
        role_token_reservations: BTreeMap::from([
            (AgentRole::Supervisor, 100),
            (AgentRole::ChildOrchestrator, 100),
            (AgentRole::Worker, 100),
            (AgentRole::Auditor, 100),
        ]),
        ..Default::default()
    };
    let first_workspace = directory.path().join("workspace-a");
    let second_workspace = directory.path().join("workspace-b");
    fs::create_dir(&first_workspace)?;
    fs::create_dir(&second_workspace)?;
    let command = |workspace: &Path| {
        ExternalAgentCommand::codex(
            "never-invoke",
            workspace,
            "prompt",
            "events",
            "report",
            Duration::ZERO,
        )
    };
    for (index, ledger, role, runtime, host, tokens, units) in [
        (
            1,
            &first,
            AgentRole::Supervisor,
            SupervisorRuntime::Codex,
            11,
            13,
            4,
        ),
        (
            2,
            &second,
            AgentRole::ChildOrchestrator,
            SupervisorRuntime::Grok,
            12,
            17,
            5,
        ),
        (
            3,
            &second,
            AgentRole::Worker,
            SupervisorRuntime::Grok,
            12,
            23,
            6,
        ),
        (
            4,
            &first,
            AgentRole::Auditor,
            SupervisorRuntime::Codex,
            11,
            29,
            7,
        ),
    ] {
        let workspace = if host == 11 {
            &first_workspace
        } else {
            &second_workspace
        };
        let command = command(workspace);
        let DispatchBudgetAdmission::Admitted(mut held) =
            reserve_dispatch_budget(&plan, &budget, ledger, (role, runtime), &command)?
        else {
            bail!("providerless role fixture must be admitted");
        };
        let attempt = [index; 32];
        ledger.shared_account.claim_for_provider_release(
            held.reservation.id.get(),
            runtime_name(runtime),
            Some(attempt),
        )?;
        held.state = DispatchBudgetReservationState::Invoked(runtime);
        let request = store
            .claimed_attempt(1, host, attempt)?
            .context("authority claim")?;
        store.record_observed_usage(
            PeerUsageSettlement {
                account_id: 1,
                host_id: host,
                reservation_id: request.reservation_id,
                actual_units: units,
            },
            crate::budget_ledger::unix_now()?,
        )?;
        ledger.reconcile(
            held.reservation.id,
            UsageMeasurement::Reliable {
                tokens,
                cost_usd: None,
            },
        )?;
        held.state = DispatchBudgetReservationState::Settled;
        drop(held); // Reconciles independently observed allowance, not token usage.
        let report = ledger.report()?;
        assert_eq!(
            report
                .roles
                .iter()
                .find(|entry| entry.role == role)
                .context("separate role accounting")?
                .consumed
                .tokens,
            tokens
        );
        assert_eq!(report.active_reservations, 0);
        assert!(report.usage_complete);
        assert!(!report.cost_complete);
    }
    assert_eq!(first.report()?.consumed.tokens, 42);
    assert_eq!(second.report()?.consumed.tokens, 40);
    // 22 observed allowance units remain charged across a new run/host.
    // Complete token accounting (82 tokens) never becomes subscription units.
    let now = crate::budget_ledger::unix_now()?;
    let remaining = store.reserve(1, 13, 8, now)?;
    assert_eq!(
        store.reserve(1, 14, 1, now),
        Err(PeerQuotaError::QuotaExhausted)
    );
    store.cancel_unclaimed(remaining, now)?;
    let _guard = account_quota::bind_shared_account_routes(vec![route])?;
    let restarted = RunBudgetLedger::new(RunBudgetLimits::default())?;
    assert!(reserve_dispatch_budget(
        &plan,
        &budget,
        &restarted,
        (AgentRole::Auditor, SupervisorRuntime::Codex),
        &command(&first_workspace)
    )
    .is_err());
    assert_eq!(restarted.report()?.active_reservations, 0);
    Ok(())
}
