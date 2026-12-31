use super::*;
use crate::supervise::*;

#[cfg(unix)]
pub(in crate::supervise) fn fixture(
    limit: u64,
) -> (
    tempfile::TempDir,
    crate::peer_quota::authority::PeerQuotaStore,
    SharedAccountRoute,
) {
    fixture_with_staleness(limit, 60)
}

#[cfg(unix)]
pub(in crate::supervise) fn fixture_with_staleness(
    limit: u64,
    max_staleness_secs: u64,
) -> (
    tempfile::TempDir,
    crate::peer_quota::authority::PeerQuotaStore,
    SharedAccountRoute,
) {
    use crate::peer_quota::{authority::*, AccountQuotaState, SharedQuotaLedger};
    use std::{os::unix::fs::PermissionsExt, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 7,
            generation: 1,
        },
        Duration::from_secs(1),
    )
    .unwrap();
    store
        .provision(
            SharedQuotaLedger::new(
                max_staleness_secs,
                2,
                BTreeMap::from([(
                    1,
                    AccountQuotaState::new(limit, 0, crate::budget_ledger::unix_now().unwrap()),
                )]),
            )
            .unwrap(),
        )
        .unwrap();
    let admission = CoordinatorAccountAdmission::new(
        PeerQuotaClient::CoordinatorLocal(store.clone()),
        1,
        11,
        10,
    )
    .unwrap();
    (
        directory,
        store,
        SharedAccountRoute {
            runtime: "fake".into(),
            admission,
        },
    )
}

pub(in crate::supervise) fn plan() -> SupervisorPlan {
    SupervisorPlan {
        version: SUPERVISOR_SCHEMA_VERSION,
        task: "shared account admission fixture".into(),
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
    }
}

pub(in crate::supervise) fn budget() -> SupervisorBudgetConfig {
    SupervisorBudgetConfig {
        limits: RunBudgetLimits::default(),
        worker_live_token_limits: BTreeMap::new(),
        role_token_reservations: BTreeMap::from([
            (AgentRole::Worker, 1),
            (AgentRole::Auditor, 1),
            (AgentRole::ChildOrchestrator, 1),
        ]),
    }
}

fn command(path: &std::path::Path) -> ExternalAgentCommand {
    ExternalAgentCommand::codex(
        "never-invoke",
        path,
        "prompt",
        "events",
        "report",
        std::time::Duration::from_secs(1),
    )
}

#[cfg(unix)]
fn ssh_metadata(worker_id: Option<&str>) -> AssignmentMetadata {
    let mut metadata = AssignmentMetadata::new();
    metadata.executors.insert(
        ("assignment".into(), worker_id.map(str::to_string)),
        serde_json::from_value(serde_json::json!({
            "kind": "ssh",
            "target": {"host_id": "test-host", "endpoint": "test.invalid", "user": "runner",
                       "port": 22, "helper": "/opt/test/helper", "root": "/srv/test/workspaces"}
        }))
        .unwrap(),
    );
    metadata
}

#[cfg(unix)]
pub(in crate::supervise) fn prepare_ssh_budget<'a>(
    ledger: &'a RunBudgetLedger,
    command: &ExternalAgentCommand,
    metadata: &AssignmentMetadata,
    worker_id: Option<&str>,
) -> DispatchBudgetReservation<'a> {
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget_cancellable(
        &plan(),
        &budget(),
        ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        command,
        &metadata.executor("assignment", worker_id),
        &ProcessCancellation::new(),
    )
    .unwrap() else {
        panic!("run budget must permit entry into SSH dispatch")
    };
    held.mark_invoked_for_executor(SupervisorRuntime::Codex, metadata, "assignment", worker_id)
        .unwrap();
    held
}

#[cfg(unix)]
#[test]
fn production_dispatch_reserves_claims_and_exhausts_same_account_after_run_restart() {
    let (directory, store, route) = fixture(10);
    let guard = bind_shared_account_routes(vec![route.clone()]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    drop(guard);
    // The run captures its route once; scheduler threads do not need ambient
    // bindings. No provider executable is launched anywhere in this fixture.
    let path = directory.path().to_path_buf();
    std::thread::spawn(move || {
        let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
            &plan(),
            &budget(),
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::Fake),
            &command(&path),
        )
        .unwrap() else {
            panic!("first dispatch must be admitted")
        };
        held.mark_invoked_for_runtime(SupervisorRuntime::Fake)
            .unwrap();
        drop(held); // interruption/unknown allowance usage retains the hold
    })
    .join()
    .unwrap();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let restarted = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let result = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &restarted,
        (AgentRole::Auditor, SupervisorRuntime::Fake),
        &command(directory.path()),
    );
    assert!(matches!(result, Err(error)
        if error.downcast_ref::<PeerQuotaError>() == Some(&PeerQuotaError::QuotaExhausted)
            && error.downcast_ref::<WeeklyReservationRefused>().is_none()));
    assert_eq!(restarted.report().unwrap().active_reservations, 0);
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn invoked_missing_usage_charges_budget_and_keeps_shared_account_claim() {
    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("dispatch must be admitted");
    };
    let tokens = held.reservation.tokens;
    held.mark_invoked_for_runtime(SupervisorRuntime::Codex)
        .unwrap();
    held.settle_invoked_without_usage().unwrap();
    assert_eq!(held.state, DispatchBudgetReservationState::Settled);
    drop(held);
    let report = ledger.report().unwrap();
    assert_eq!(report.active_reservations, 0);
    assert_eq!(report.consumed.tokens, tokens);
    assert!(!report.usage_complete);
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn terminal_run_reconciles_authority_usage_even_when_token_capture_is_missing() {
    use crate::peer_quota::PeerUsageSettlement;

    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("dispatch must be admitted")
    };
    held.mark_invoked_for_runtime(SupervisorRuntime::Codex)
        .unwrap();
    let shared = &ledger.shared_account;
    assert_eq!(shared.finish(held.reservation.id.get()).unwrap(), None);
    let request = {
        let reservations = shared.lock().unwrap();
        let (_, DispatchClaim::Attempted(request)) = &reservations[&held.reservation.id.get()]
        else {
            panic!("expected a durable claim")
        };
        *request
    };
    let now = crate::budget_ledger::unix_now().unwrap();
    store
        .record_observed_usage(
            PeerUsageSettlement {
                account_id: request.account_id,
                host_id: request.host_id,
                reservation_id: request.reservation_id,
                actual_units: 3,
            },
            now,
        )
        .unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, now),
        Err(PeerQuotaError::QuotaExhausted)
    );
    held.settle_invoked_without_usage().unwrap();
    drop(held);
    assert!(!ledger.report().unwrap().usage_complete);
    let now = crate::budget_ledger::unix_now().unwrap();
    store.reserve(1, 12, 7, now).unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, now),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn placed_model_dispatch_requires_authority_for_the_exact_runtime() {
    let (directory, _store, route) = fixture(10);
    for routes in [Vec::new(), vec![route]] {
        let _guard = bind_shared_account_routes(routes).unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let mut held = prepare_ssh_budget(
            &ledger,
            &command(directory.path()),
            &ssh_metadata(None),
            None,
        );
        let key = [1; 32];
        assert!(held
            .claim_before_ssh_launch(key, Some("fake"))
            .unwrap_err()
            .to_string()
            .contains("runtime does not match"));
        let error = held
            .claim_before_ssh_launch(key, Some("codex"))
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<PeerQuotaError>(),
            Some(&PeerQuotaError::LedgerUnavailable)
        );
        held.settle_not_started().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn direct_ssh_reserves_shared_quota_only_at_the_launch_hook() {
    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let metadata = ssh_metadata(None);
    let command = command(directory.path());
    let key = [1; 32];
    let mut held = prepare_ssh_budget(&ledger, &command, &metadata, None);
    assert!(ledger.shared_account.lock().unwrap().is_empty());
    assert_eq!(store.claimed_attempt(1, 11, key).unwrap(), None);
    held.claim_before_ssh_launch(key, None).unwrap();
    assert!(store.claimed_attempt(1, 11, key).unwrap().is_some());
    held.settle_invoked_without_usage().unwrap();
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn direct_ssh_can_launch_without_a_shared_route_for_its_runtime() {
    let (directory, _store, other_runtime_route) = fixture(10);
    let command = command(directory.path());
    let metadata = ssh_metadata(None);
    for routes in [Vec::new(), vec![other_runtime_route]] {
        let _guard = bind_shared_account_routes(routes).unwrap();
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let mut held = prepare_ssh_budget(&ledger, &command, &metadata, None);
        held.claim_before_ssh_launch([1; 32], None).unwrap();
        held.settle_invoked_without_usage().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn placed_ssh_rollback_after_claim_keeps_authority_hold_without_observation() {
    let (directory, store, mut route) = fixture(10);
    route.runtime = "codex".into();
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let mut held = prepare_ssh_budget(
        &ledger,
        &command(directory.path()),
        &ssh_metadata(None),
        None,
    );
    let key = [1; 32];
    held.claim_before_ssh_launch(key, Some("codex")).unwrap();
    held.settle_not_started().unwrap();
    drop(held);
    assert_eq!(ledger.report().unwrap().active_reservations, 0);
    assert!(store.claimed_attempt(1, 11, key).unwrap().is_some());
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn preparation_failure_refunds_only_never_claimed_shared_reservation() {
    let (directory, _store, route) = fixture(10);
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    for role in [
        AgentRole::ChildOrchestrator,
        AgentRole::Auditor,
        AgentRole::Worker,
    ] {
        let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
        let DispatchBudgetAdmission::Admitted(held) = reserve_dispatch_budget(
            &plan(),
            &budget(),
            &ledger,
            (role, SupervisorRuntime::Fake),
            &command(directory.path()),
        )
        .unwrap() else {
            panic!("unclaimed preparation should refund prior hold")
        };
        drop(held);
        assert_eq!(ledger.report().unwrap().active_reservations, 0);
    }
}

#[cfg(unix)]
#[test]
fn authority_removed_between_reservation_and_launch_prevents_invocation() {
    let (directory, _store, route) = fixture(10);
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Fake),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("reservation")
    };
    let state = directory.path().join("peer-quota-authority.json");
    std::fs::rename(&state, directory.path().join("offline.json")).unwrap();
    assert!(held
        .mark_invoked_for_runtime(SupervisorRuntime::Fake)
        .is_err());
    assert_eq!(
        held.state,
        DispatchBudgetReservationState::Reserved(SupervisorRuntime::Fake)
    );
    drop(held);
    assert!(
        !state.exists(),
        "dispatch must not create a replacement authority"
    );
}

#[cfg(unix)]
#[test]
fn runtime_change_or_replayed_claim_cannot_bypass_original_account_hold() {
    let (_directory, _store, route) = fixture(20);
    let _guard = bind_shared_account_routes(vec![route]).unwrap();
    let dispatch = capture().unwrap().unwrap();
    dispatch.reserve(1, "fake").unwrap();
    assert_eq!(
        dispatch.claim(1, "codex"),
        Err(PeerQuotaError::ReservationConflict)
    );
    dispatch.claim(1, "fake").unwrap();
    assert_eq!(
        dispatch.claim(1, "fake"),
        Err(PeerQuotaError::AlreadyClaimed)
    );
    assert_eq!(
        dispatch.claim(1, "codex"),
        Err(PeerQuotaError::ReservationConflict)
    );
    assert_eq!(dispatch.finish(1).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn two_runtime_routes_share_the_same_entitlement_and_cannot_refill_each_other() {
    let (directory, _store, route) = fixture(10);
    let second = SharedAccountRoute {
        runtime: "codex".into(),
        ..route.clone()
    };
    let _guard = bind_shared_account_routes(vec![route, second]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let DispatchBudgetAdmission::Admitted(mut first) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Fake),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("first reservation")
    };
    first
        .mark_invoked_for_runtime(SupervisorRuntime::Fake)
        .unwrap();
    assert!(reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path())
    )
    .is_err());
}

#[test]
fn unconfigured_dispatch_keeps_existing_local_admission() {
    let _guard = bind_shared_account_routes(Vec::new()).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    assert!(ledger.shared_account.routes.is_empty());
    let directory = tempfile::tempdir().unwrap();
    let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Fake),
        &command(directory.path()),
    )
    .unwrap() else {
        panic!("existing local admission")
    };
    held.mark_invoked_for_runtime(SupervisorRuntime::Fake)
        .unwrap();
}

#[cfg(unix)]
#[test]
fn fresh_weekly_observation_after_precheck_marks_the_reservation_refusal() {
    let (directory, _store, source) = fixture(100);
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    assert!(weekly_launch_refusal(&ledger, AgentRole::Worker, SupervisorRuntime::Codex).is_none());
    let now = crate::budget_ledger::unix_now().unwrap();
    ledger.shared_account.record_weekly_exhaustion(
        "fake",
        WeeklyAllowanceExhausted {
            observed_at_secs: now,
            reset_at_secs: Some(now + 3_600),
        },
        now,
    );
    let result = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    );
    assert!(matches!(result, Err(error)
        if error.downcast_ref::<PeerQuotaError>() == Some(&PeerQuotaError::QuotaExhausted)
            && error.downcast_ref::<WeeklyReservationRefused>().is_some()));
    assert_eq!(ledger.report().unwrap().active_reservations, 0);
}

#[cfg(unix)]
#[test]
fn weekly_prelaunch_observation_blocks_an_alias_before_coordinator_reserve() {
    let (directory, _store, mut source) = fixture(100);
    let now = crate::budget_ledger::unix_now().unwrap();
    source.admission = source
        .admission
        .with_weekly_exhaustion(Some(WeeklyAllowanceExhausted {
            observed_at_secs: now,
            reset_at_secs: Some(now + 3_600),
        }));
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let result = reserve_dispatch_budget(
        &plan(),
        &budget(),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::Codex),
        &command(directory.path()),
    );
    assert!(matches!(result, Err(error)
        if error.downcast_ref::<PeerQuotaError>() == Some(&PeerQuotaError::QuotaExhausted)));
    let dispatch = &ledger.shared_account;
    let observed = dispatch.weekly_exhaustion("codex", now).unwrap();
    let warning = weekly_finding(
        observed,
        "codex",
        "worker",
        ExhaustionStage::PreLaunch,
        None,
        None,
    );
    assert_eq!(warning.severity, FindingSeverity::Warning);
    assert!(warning.message.contains("runtime codex, role worker"));
    assert!(warning.message.contains(&format!("Reset: {}", now + 3_600)));
    assert!(warning.message.contains("Withheld the launch"));
}

#[cfg(unix)]
#[test]
fn weekly_mid_execution_observation_blocks_a_pending_claim_and_keeps_reset_unknown() {
    let (_directory, _store, source) = fixture(100);
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let dispatch = capture().unwrap().unwrap();
    dispatch.reserve(1, "fake").unwrap();
    dispatch.reserve(2, "codex").unwrap();
    dispatch.claim(1, "fake").unwrap();
    let now = crate::budget_ledger::unix_now().unwrap();
    let observed = WeeklyAllowanceExhausted {
        observed_at_secs: now,
        reset_at_secs: None,
    };
    dispatch.record_weekly_exhaustion("fake", observed, now);
    assert_eq!(
        dispatch.claim(2, "codex"),
        Err(PeerQuotaError::QuotaExhausted)
    );
    assert_eq!(dispatch.weekly_exhaustion("fake", now - 1), None);
    assert_eq!(
        dispatch.weekly_exhaustion("fake", now + WEEKLY_NOTICE_MAX_AGE_SECS + 1),
        None
    );
    assert_eq!(
        dispatch.weekly_admission_error("codex", now + WEEKLY_NOTICE_MAX_AGE_SECS + 1),
        Some(PeerQuotaError::LedgerStale)
    );
    assert_eq!(dispatch.weekly_exhaustion("grok", now), None);
    let warning = weekly_finding(
        observed,
        "fake",
        "worker",
        ExhaustionStage::MidExecution,
        None,
        None,
    );
    assert!(warning.message.contains("Reset: unknown."));
    assert!(warning
        .message
        .contains("reconcile a verified restart point"));
    assert_eq!(dispatch.finish(2).unwrap(), None);
    assert_eq!(dispatch.finish(1).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn weekly_exhaustion_during_coordinator_claim_refuses_provider_release() {
    use std::{sync::mpsc::sync_channel, time::Duration};

    let (directory, store, source) = fixture(10);
    let alias = SharedAccountRoute {
        runtime: "codex".into(),
        admission: source.admission.clone(),
    };
    let _guard = bind_shared_account_routes(vec![source, alias]).unwrap();
    let ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    let (claim_entered, entered) = sync_channel(0);
    let (resume_claim, resume) = sync_channel(0);
    std::thread::scope(|scope| {
        let ledger = &ledger;
        let path = directory.path();
        let dispatch = scope.spawn(move || {
            let DispatchBudgetAdmission::Admitted(mut held) = reserve_dispatch_budget(
                &plan(),
                &budget(),
                ledger,
                (AgentRole::Worker, SupervisorRuntime::Codex),
                &command(path),
            )
            .unwrap() else {
                panic!("dispatch must reserve before the notice");
            };
            crate::peer_quota::authority::set_claim_hook_for_test(move || {
                claim_entered.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(5)).unwrap();
            });
            let error = held
                .mark_invoked_for_runtime(SupervisorRuntime::Codex)
                .expect_err("a completed claim must still pass the provider release fence");
            assert_eq!(
                error.downcast_ref::<PeerQuotaError>(),
                Some(&PeerQuotaError::QuotaExhausted)
            );
            assert_eq!(
                held.state,
                DispatchBudgetReservationState::Reserved(SupervisorRuntime::Codex)
            );
        });
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        let now = crate::budget_ledger::unix_now().unwrap();
        assert!(observe_weekly_exhaustion(
            ledger,
            AgentRole::Worker,
            SupervisorRuntime::Fake,
            Some(WeeklyAllowanceExhausted {
                observed_at_secs: now,
                reset_at_secs: None,
            }),
        )
        .is_some());
        resume_claim.send(()).unwrap();
        dispatch.join().unwrap();
    });
    let report = ledger.report().unwrap();
    assert_eq!(report.active_reservations, 0);
    assert!(report.charges.is_empty());
    assert_eq!(
        store.reserve(1, 12, 1, crate::budget_ledger::unix_now().unwrap()),
        Err(PeerQuotaError::QuotaExhausted),
        "the durable claim remains charged to the shared allowance"
    );
}

#[cfg(unix)]
#[test]
fn weekly_selector_excludes_shared_unfunded_and_already_closed_routes() {
    use crate::optimizer::{
        ids::RuntimeSlug,
        quota_pools::{
            AccountId, ConsumptionSource, ExhaustionBehavior, PoolKind, PoolReference, ResetWindow,
        },
    };
    use crate::selection::RuntimePoolState;

    let (_directory, store, primary) = fixture(100);
    let route = |runtime: &str, account_id| SharedAccountRoute {
        runtime: runtime.to_owned(),
        admission: CoordinatorAccountAdmission::new(
            crate::peer_quota::authority::PeerQuotaClient::CoordinatorLocal(store.clone()),
            account_id,
            11,
            10,
        )
        .unwrap(),
    };
    let _guard = bind_shared_account_routes(vec![
        primary,
        route("codex", 1),
        route("cursor", 2),
        route("grok", 3),
        route("claude-code", 4),
    ])
    .unwrap();
    let dispatch = capture().unwrap().unwrap();
    let now = 1_000;
    dispatch.record_weekly_exhaustion(
        "fake",
        WeeklyAllowanceExhausted {
            observed_at_secs: now,
            reset_at_secs: Some(now + 30),
        },
        now,
    );
    let pool = |runtime: &str, account: &str, kind, open| RuntimePoolState {
        account_id: None,
        quota_group: None,
        runtime: runtime.to_owned(),
        admission_open: open,
        pool_reference: Some(PoolReference {
            runtime: RuntimeSlug::new(runtime).unwrap(),
            account: AccountId::new(account).unwrap(),
            window: ResetWindow::CalendarMonth,
        }),
        pool_kind: Some(kind),
        entitlement_bounded: true,
        entitlement_capacity_units: 100,
        entitlement_remaining_units: 100,
        pool_pressure_basis_points: 0,
        reset_remaining_basis_points: None,
        expected_burn_before_reset_basis_points: None,
        observed_consumption_units: 0,
        marginal_cost_microunits: 0,
        exhausted: false,
        exhaustion_behavior: Some(ExhaustionBehavior::FailClosed),
        authorized_alternatives: Vec::new(),
        observation_revision: "fixture".to_owned(),
        observation_source: Some(ConsumptionSource::LocalObserved),
        admission_provenance: "fixture".to_owned(),
        limit_closed: false,
        soft_reached: false,
        failover_provenance: None,
    };
    let mut pools = [
        pool("fake", "one", PoolKind::SubscriptionIncluded, true),
        pool("codex", "alias", PoolKind::SubscriptionIncluded, true),
        pool("cursor", "two", PoolKind::PrepaidCredits, true),
        pool("grok", "three", PoolKind::Metered, true),
        pool("claude-code", "four", PoolKind::SubscriptionIncluded, false),
        pool("deepseek", "unbound", PoolKind::SubscriptionIncluded, true),
    ];
    let source = pools[0].pool_reference.clone();
    pools[0].exhaustion_behavior = Some(ExhaustionBehavior::Degrade);
    let authorized = pools[1..]
        .iter()
        .filter_map(|pool| pool.pool_reference.clone())
        .collect();
    pools[0].authorized_alternatives = authorized;
    let mut expired = pools.clone();
    dispatch.constrain_weekly_pools(&mut expired, source.as_ref(), "fake", now + 30);
    assert_eq!(expired, pools);
    dispatch.constrain_weekly_pools(&mut pools, source.as_ref(), "fake", now);
    assert_eq!(
        pools.map(|pool| pool.admission_open),
        [false, false, true, false, false, false]
    );
}

#[cfg(unix)]
#[test]
fn stale_weekly_source_cannot_select_an_otherwise_eligible_paid_runtime() {
    use crate::optimizer::{
        ids::RuntimeSlug,
        quota_pools::{
            AccountId, ConsumptionSource, ExhaustionBehavior, PoolKind, PoolReference, ResetWindow,
        },
    };
    use crate::selection::{select, selection_test_base_input};

    let (_directory, store, mut source) = fixture(100);
    source.runtime = "codex".into();
    let paid = SharedAccountRoute {
        runtime: "grok".into(),
        admission: CoordinatorAccountAdmission::new(
            crate::peer_quota::authority::PeerQuotaClient::CoordinatorLocal(store),
            2,
            11,
            10,
        )
        .unwrap(),
    };
    let _guard = bind_shared_account_routes(vec![source, paid]).unwrap();
    let dispatch = capture().unwrap().unwrap();
    let observed_at = 1_000;
    let reset_at = 1_600;
    dispatch.record_weekly_exhaustion(
        "codex",
        WeeklyAllowanceExhausted {
            observed_at_secs: observed_at,
            reset_at_secs: Some(reset_at),
        },
        observed_at,
    );

    let mut input = selection_test_base_input();
    input.catalogs.retain(|catalog| catalog.runtime != "cursor");
    input.pools.retain(|pool| pool.runtime != "cursor");
    for pool in &mut input.pools {
        let source = pool.runtime == "codex";
        pool.pool_reference = Some(PoolReference {
            runtime: RuntimeSlug::new(&pool.runtime).unwrap(),
            account: AccountId::new(if source { "subscription" } else { "paid" }).unwrap(),
            window: ResetWindow::CalendarMonth,
        });
        pool.pool_kind = Some(if source {
            PoolKind::SubscriptionIncluded
        } else {
            PoolKind::Metered
        });
        pool.exhaustion_behavior = Some(ExhaustionBehavior::FailClosed);
        pool.observation_source = Some(ConsumptionSource::LocalObserved);
        if source {
            input.quota_source.clone_from(&pool.pool_reference);
            input.constraints.forbidden_runtimes.insert("codex".into());
        } else {
            pool.entitlement_bounded = false;
            pool.entitlement_capacity_units = 0;
            pool.entitlement_remaining_units = 0;
            pool.marginal_cost_microunits = 5;
        }
    }
    assert_eq!(
        select(&input).unwrap().choice.unwrap().candidate.runtime,
        "grok"
    );
    let mut stale = input.clone();
    let now = observed_at + WEEKLY_NOTICE_MAX_AGE_SECS + 1;
    assert_eq!(dispatch.weekly_exhaustion("codex", now), None);
    assert_eq!(
        dispatch.weekly_admission_error("codex", now),
        Some(PeerQuotaError::LedgerStale)
    );
    // The paid runtime can be the previous choice during ordinary replay.
    let source = dispatch
        .fenced_quota_source(&stale, now)
        .unwrap_or("grok")
        .to_owned();
    dispatch.constrain_weekly_selection(&mut stale, &source, now);
    let decision = select(&stale).unwrap();
    assert!(decision.choice.is_none());
    assert!(!decision.quota.unwrap().source_exhausted);
    dispatch.constrain_weekly_selection(&mut input, "codex", reset_at);
    assert_eq!(
        select(&input).unwrap().choice.unwrap().candidate.runtime,
        "grok"
    );
}

#[test]
fn weekly_continuation_status_names_the_verified_checkpoint_and_action() {
    let observed = WeeklyAllowanceExhausted {
        observed_at_secs: 10,
        reset_at_secs: None,
    };
    let retained = weekly_finding(
        observed,
        "codex",
        "child_orchestrator",
        ExhaustionStage::MidExecution,
        None,
        Some(3),
    );
    assert!(retained
        .message
        .contains("Withheld the continuation after attempt 3"));
    assert!(retained
        .message
        .contains("retained its verified checkpoint"));
    let selected = weekly_finding(
        observed,
        "codex",
        "child_orchestrator",
        ExhaustionStage::MidExecution,
        Some("grok"),
        Some(3),
    );
    assert!(selected.message.contains("selected authorized route grok"));
    assert!(selected
        .message
        .contains("verified continuation after attempt 3"));
}

#[cfg(unix)]
fn requester_at(
    store: &crate::peer_quota::authority::PeerQuotaStore,
    host: u64,
) -> SharedAccountDispatch {
    let admission = CoordinatorAccountAdmission::new(
        crate::peer_quota::authority::PeerQuotaClient::CoordinatorLocal(store.clone()),
        1,
        host,
        10,
    )
    .unwrap();
    let _guard = bind_shared_account_routes(vec![SharedAccountRoute {
        runtime: "fake".into(),
        admission,
    }])
    .unwrap();
    capture().unwrap().unwrap()
}

#[cfg(unix)]
fn observe_attempt(
    store: &crate::peer_quota::authority::PeerQuotaStore,
    host: u64,
    attempt: QuotaAttempt,
    actual_units: u64,
) {
    let claim = store.claimed_attempt(1, host, attempt).unwrap().unwrap();
    store
        .record_observed_usage(
            crate::peer_quota::PeerUsageSettlement {
                account_id: claim.account_id,
                host_id: claim.host_id,
                reservation_id: claim.reservation_id,
                actual_units,
            },
            crate::budget_ledger::unix_now().unwrap(),
        )
        .unwrap();
}

#[cfg(unix)]
fn quota_error(error: &anyhow::Error) -> Option<PeerQuotaError> {
    error.downcast_ref::<PeerQuotaError>().copied()
}

#[cfg(unix)]
#[test]
fn two_requesters_share_limits_and_recover_exact_settlement_by_attempt_after_restart() {
    let (directory, store, _route) = fixture(25);
    let state = directory.path().join("peer-quota-authority.json");
    let (key_a, key_b) = ([1; 32], [2; 32]);
    let (a, b) = (requester_at(&store, 11), requester_at(&store, 12));
    a.reserve_and_claim_for_ssh(1, "fake", key_a, true).unwrap();
    b.reserve_and_claim_for_ssh(1, "fake", key_b, true).unwrap();
    let third = requester_at(&store, 13);
    assert_eq!(
        quota_error(&third.reserve(1, "fake").unwrap_err()),
        Some(PeerQuotaError::QuotaExhausted),
        "combined limit: two identities cannot hold two per-host ceilings"
    );

    // Coordinator restart: neither requester retains a reservation ID.
    drop((a, b));
    let (a, b) = (requester_at(&store, 11), requester_at(&store, 12));
    let published = std::fs::read(&state).unwrap();
    assert_eq!(
        a.settle_attempt(key_a),
        Ok(SshSettlement::AwaitingObservation)
    );
    assert_eq!(
        b.settle_attempt(key_b),
        Ok(SshSettlement::AwaitingObservation)
    );
    assert_eq!(a.settle_attempt(key_b), Ok(SshSettlement::NoClaim));
    assert_eq!(b.settle_attempt(key_a), Ok(SshSettlement::NoClaim));
    assert_eq!(a.settle_attempt([9; 32]), Ok(SshSettlement::NoClaim));
    assert_eq!(
        std::fs::read(&state).unwrap(),
        published,
        "recovery never reserves, claims or cancels"
    );
    assert_eq!(
        quota_error(&third.reserve(2, "fake").unwrap_err()),
        Some(PeerQuotaError::QuotaExhausted),
        "a delayed observation keeps both holds"
    );

    observe_attempt(&store, 11, key_a, 3);
    let Ok(SshSettlement::Settled(receipt)) = a.settle_attempt(key_a) else {
        panic!("trusted observation must settle the bound attempt");
    };
    assert_eq!(receipt.settlement.actual_units, 3);
    assert_eq!(receipt.combined_used_units, 3);
    assert_eq!(receipt.remaining_reserved_units, 10, "B's hold remains");
    let settled = std::fs::read(&state).unwrap();
    assert_eq!(a.settle_attempt(key_a), Ok(SshSettlement::Settled(receipt)));
    assert_eq!(std::fs::read(&state).unwrap(), settled, "exact replay");
    assert_eq!(
        b.settle_attempt(key_b),
        Ok(SshSettlement::AwaitingObservation)
    );

    third.reserve(3, "fake").unwrap();
    assert_eq!(
        quota_error(&third.reserve(4, "fake").unwrap_err()),
        Some(PeerQuotaError::QuotaExhausted),
        "3 used + 10 held by B + 10 reserved leaves no further margin"
    );

    // An observed overrun is recorded in full and stops following admission.
    observe_attempt(&store, 12, key_b, 30);
    let Ok(SshSettlement::Settled(overrun)) = b.settle_attempt(key_b) else {
        panic!("overrun observation must settle");
    };
    assert_eq!(overrun.settlement.actual_units, 30);
    assert_eq!(overrun.combined_used_units, 33);
    assert_eq!(
        quota_error(&requester_at(&store, 14).reserve(5, "fake").unwrap_err()),
        Some(PeerQuotaError::QuotaExhausted)
    );
}

#[cfg(unix)]
#[test]
fn settling_by_attempt_retires_the_in_process_claim_and_never_double_settles() {
    let (_directory, store, _route) = fixture(25);
    let key = [4; 32];
    let held = requester_at(&store, 11);
    held.reserve_and_claim_for_ssh(7, "fake", key, true)
        .unwrap();
    assert_eq!(held.finish(7), Ok(None), "no observation yet");
    assert!(held.lock().unwrap().contains_key(&7));
    observe_attempt(&store, 11, key, 2);
    let Ok(SshSettlement::Settled(receipt)) = held.settle_attempt(key) else {
        panic!("observed attempt must settle");
    };
    assert!(held.lock().unwrap().is_empty());
    assert_eq!(held.finish(7), Ok(None));
    assert_eq!(
        held.settle_attempt(key),
        Ok(SshSettlement::Settled(receipt))
    );
}

#[cfg(unix)]
#[test]
fn settlement_recovery_refuses_unreachable_authority_and_keeps_the_hold() {
    use std::os::unix::fs::PermissionsExt;

    let (directory, store, _route) = fixture(25);
    let key = [5; 32];
    let first = requester_at(&store, 11);
    first
        .reserve_and_claim_for_ssh(1, "fake", key, true)
        .unwrap();
    drop(first);
    let recovered = requester_at(&store, 11);

    // An unusable authority is neither "settled" nor "no claim".
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        recovered.settle_attempt(key),
        Err(PeerQuotaError::LedgerUnavailable)
    );
    assert_eq!(
        quota_error(&recovered.reserve(2, "fake").unwrap_err()),
        Some(PeerQuotaError::LedgerUnavailable)
    );
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        recovered.settle_attempt(key),
        Ok(SshSettlement::AwaitingObservation),
        "the hold survived the outage"
    );
    assert_eq!(
        store
            .claimed_attempt(1, 11, key)
            .unwrap()
            .map(|request| request.reserved_units),
        Some(10)
    );
}

#[cfg(unix)]
#[test]
fn stale_authority_refuses_every_requester_without_minting_claims() {
    use crate::peer_quota::{authority::*, AccountQuotaState, SharedQuotaLedger};
    use std::{os::unix::fs::PermissionsExt, time::Duration};

    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = PeerQuotaStore::new(
        directory.path(),
        AuthorityIdentity {
            authority_id: 7,
            generation: 1,
        },
        Duration::from_secs(1),
    )
    .unwrap();
    let stale = crate::budget_ledger::unix_now().unwrap() - 1_000;
    store
        .provision(
            SharedQuotaLedger::new(
                60,
                2,
                BTreeMap::from([(1, AccountQuotaState::new(25, 0, stale))]),
            )
            .unwrap(),
        )
        .unwrap();
    let state = directory.path().join("peer-quota-authority.json");
    let before = std::fs::read(&state).unwrap();
    for host in [11_u64, 12] {
        let requester = requester_at(&store, host);
        let key = [host as u8; 32];
        let error = requester
            .reserve_and_claim_for_ssh(1, "fake", key, true)
            .unwrap_err();
        assert_eq!(quota_error(&error), Some(PeerQuotaError::LedgerStale));
        assert_eq!(requester.settle_attempt(key), Ok(SshSettlement::NoClaim));
    }
    assert_eq!(std::fs::read(&state).unwrap(), before);
}

/// Enroll `primary` as a complete registered account of `codex-cli` under
/// `data_dir`; the durable writers only persist registered accounts.
#[cfg(unix)]
fn register_primary(data_dir: &std::path::Path) -> String {
    use coding_agent_manager_lib::model::{AuthKind, StoredAccountMaterial};
    coding_agent_manager_lib::account_authority::StoredAccountRegistry::new(
        coding_agent_manager_lib::paths::stored_accounts_path(data_dir),
    )
    .enroll_complete_under_lock(
        "codex-cli",
        "primary",
        AuthKind::OAuth,
        StoredAccountMaterial::VendorHome,
        |_| Ok(Some("Primary".to_owned())),
    )
    .unwrap()
    .unwrap()
}

#[cfg(unix)]
#[test]
fn production_coordinator_route_records_holds_in_the_durable_account_ledger() {
    use crate::account_admission::{SharedAllowanceKey, WeeklyAllowanceExhausted};
    use crate::account_usage_sink::{AccountManagerUsageSink, DurableAccountBinding};

    let (_directory, _store, route) = fixture(100);
    let data = tempfile::tempdir().unwrap();
    let incarnation = register_primary(data.path());
    let sink = AccountManagerUsageSink::with_frozen_binding(
        data.path(),
        DurableAccountBinding {
            provider_id: "codex-cli".to_owned(),
            account_id: "primary".to_owned(),
            account_incarnation: incarnation,
        },
    );
    let now = crate::budget_ledger::unix_now().unwrap();
    let reset = now + 3_600;
    let admission = route
        .admission
        .with_weekly_exhaustion(Some(WeeklyAllowanceExhausted {
            observed_at_secs: now,
            reset_at_secs: Some(reset),
        }))
        .with_durable_usage(
            std::sync::Arc::new(sink),
            SharedAllowanceKey::new("codex-cli", "primary", "coordinator", "shared").unwrap(),
        );
    let usage_path = coding_agent_manager_lib::paths::account_usage_path(data.path());
    let holds = |path: &std::path::Path| -> usize {
        let raw = std::fs::read_to_string(path).unwrap_or_default();
        serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|document| document["reservations"].as_array().map(Vec::len))
            .unwrap_or(0)
    };

    let reservation = admission.reserve().unwrap();
    assert_eq!(
        holds(&usage_path),
        1,
        "the production path wrote a durable hold"
    );
    let raw = std::fs::read_to_string(&usage_path).unwrap();
    assert!(raw.contains("allowance_units"), "{raw}");
    assert!(
        raw.contains("\"integrity\""),
        "the ledger is authenticated: {raw}"
    );
    assert!(
        raw.contains("\"windowResetsAt\""),
        "the known weekly reset boundary is recorded: {raw}"
    );

    // An unclaimed reservation that is dropped releases the durable hold too.
    drop(reservation);
    assert_eq!(holds(&usage_path), 0, "release reached the durable ledger");
}

#[cfg(unix)]
#[test]
fn a_hold_that_cannot_be_recorded_refuses_the_dispatch_and_returns_the_coordinator_hold() {
    use crate::account_admission::SharedAllowanceKey;
    use crate::account_usage_sink::AccountManagerUsageSink;

    // Capacity for exactly one dispatch (10 units): a leaked coordinator hold
    // would turn the second attempt into `QuotaExhausted`.
    let (_directory, _store, route) = fixture(10);
    let data = tempfile::tempdir().unwrap();
    // The registered account was replaced: its frozen binding no longer resolves.
    let sink = AccountManagerUsageSink::new(data.path(), |_| None);
    let admission = route.admission.with_durable_usage(
        std::sync::Arc::new(sink),
        SharedAllowanceKey::new("codex-cli", "primary", "coordinator", "shared").unwrap(),
    );
    let error = admission
        .reserve()
        .expect_err("a dispatch whose usage cannot be recorded must not start");
    assert_eq!(error, PeerQuotaError::LedgerUnavailable);
    assert!(!coding_agent_manager_lib::paths::account_usage_path(data.path()).exists());
    // The coordinator hold was handed back, so the allowance is still free and
    // the second attempt fails on the durable ledger again, not on capacity.
    let later = admission
        .reserve()
        .expect_err("still refused while the binding is unresolved");
    assert_eq!(later, PeerQuotaError::LedgerUnavailable);
}

/// A configured hard ceiling is a fraction of the weekly window, so it can only
/// be evaluated when the route declares that window's capacity: without it the
/// bound dispatch fails closed, with it the ceiling is enforced truthfully.
#[cfg(unix)]
#[test]
fn a_hard_ceiling_is_evaluated_against_the_declared_weekly_capacity() {
    use crate::account_admission::SharedAllowanceKey;
    use crate::account_usage_sink::{AccountManagerUsageSink, DurableAccountBinding};
    use coding_agent_manager_lib::account_limits::{AccountLimits, AccountLimitsStore};

    let data = tempfile::tempdir().unwrap();
    let incarnation = register_primary(data.path());
    AccountLimitsStore::load(data.path())
        .unwrap()
        .set(
            "codex-cli",
            "primary",
            &incarnation,
            AccountLimits {
                hard_threshold: Some(0.5),
                ..AccountLimits::default()
            },
        )
        .unwrap();
    let bind = |route: SharedAccountRoute, capacity: Option<u64>| {
        let sink = AccountManagerUsageSink::with_frozen_binding(
            data.path(),
            DurableAccountBinding {
                provider_id: "codex-cli".to_owned(),
                account_id: "primary".to_owned(),
                account_incarnation: incarnation.clone(),
            },
        );
        route
            .admission
            .with_weekly_capacity_units(capacity)
            .with_durable_usage(
                std::sync::Arc::new(sink),
                SharedAllowanceKey::new("codex-cli", "primary", "coordinator", "shared").unwrap(),
            )
    };

    // Unknown capacity: the ceiling cannot be evaluated, so the dispatch is refused.
    let (_directory, _store, route) = fixture(1_000);
    let blind = bind(route, None);
    assert_eq!(
        blind.reserve().expect_err("fails closed"),
        PeerQuotaError::LedgerUnavailable
    );

    // 100 weekly units at a 50% ceiling admit five dispatches of 10 units.
    let (_directory, _store, route) = fixture(1_000);
    let known = bind(route, Some(100));
    let admitted: Vec<_> = (0..5)
        .map(|_| known.reserve().expect("under the ceiling"))
        .collect();
    assert_eq!(
        known.reserve().expect_err("the sixth passes the ceiling"),
        PeerQuotaError::LedgerUnavailable
    );
    drop(admitted);
}

/// A Claude dispatch has no live grant and binds no account, so only the
/// admission-time check can stop it: its current usage (100) is below the
/// 500-token ceiling (50% of 1000) but the proposed spend is not.
#[cfg(target_os = "linux")]
#[test]
fn claude_dispatch_over_the_account_ceiling_with_its_proposed_spend_is_refused() {
    use crate::supervise_budget::account_ceiling_fixture::fixture;
    let fx = fixture(
        SupervisorRuntime::ClaudeCode.as_str(),
        "claude-code",
        "work",
        1_000,
        100.0,
    );
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    git2::Repository::init(&repo).unwrap();
    let mut ledger = RunBudgetLedger::new(RunBudgetLimits::default()).unwrap();
    ledger
        .attach_quota_config(&repo, "claude-run", &fx.multi_pool_config())
        .unwrap();
    ledger
        .freeze_pool_for_test(fx.pool.clone(), fx.binding.clone(), fx.data.path())
        .unwrap();
    // The launch's own managed account is the one the pool is bound to.
    let claude_command = |path: &std::path::Path| {
        ExternalAgentCommand::claude_consultant(
            "never-invoke",
            path,
            "prompt",
            "events",
            "report",
            std::time::Duration::from_secs(1),
        )
        .with_claude_run_account_binding(Some(
            crate::account_authority::FrozenClaudeSelectedBinding {
                authority_socket: None,
                authority_id: Some("authority".to_owned()),
                provider_id: "claude-code".to_owned(),
                account_id: "work".to_owned(),
                account_incarnation: fx.binding.account_incarnation.clone(),
                selection_revision: 1,
            },
        ))
    };
    let sized = |tokens: usize| SupervisorBudgetConfig {
        role_token_reservations: BTreeMap::from([(AgentRole::Worker, tokens)]),
        ..budget()
    };
    let refused = reserve_dispatch_budget(
        &plan(),
        &sized(450),
        &ledger,
        (AgentRole::Worker, SupervisorRuntime::ClaudeCode),
        &claude_command(temp.path()),
    );
    let Err(error) = refused else {
        panic!("a dispatch whose proposed spend passes the ceiling must be refused");
    };
    assert!(
        format!("{error:#}").contains("would be exceeded"),
        "{error:#}"
    );
    assert_eq!(ledger.report().unwrap().active_reservations, 0);
    // The same dispatch with a spend that fits is admitted.
    assert!(matches!(
        reserve_dispatch_budget(
            &plan(),
            &sized(300),
            &ledger,
            (AgentRole::Worker, SupervisorRuntime::ClaudeCode),
            &claude_command(temp.path()),
        )
        .unwrap(),
        DispatchBudgetAdmission::Admitted(_)
    ));
}
