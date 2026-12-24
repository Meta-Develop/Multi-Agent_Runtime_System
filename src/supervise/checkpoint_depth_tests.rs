use super::*;
use crate::optimizer::depth_decision::{DepthBudgetSplit, DepthLevelBudget, DepthLevelRole};
use crate::supervise_budget::{DepthBudgetScope, DepthRuntimeBudget};

struct Fixture {
    _temp: tempfile::TempDir,
    repo: PathBuf,
    run_id: RunId,
    writer: ArtifactRunWriter,
    checkpoint: SupervisorCheckpointWriter,
    ledger: RunBudgetLedger,
}

impl Fixture {
    fn snapshot(&self) -> Result<SupervisorCheckpointSnapshot> {
        analyze_checkpoint_records(self.checkpoint.journal.records(), &self.run_id)
    }
}

fn fixture(case: &str) -> Result<Fixture> {
    let (temp, repo) = super::super::tests::injected_repository();
    let run_id = RunId::new(format!("depth-recovery-{case}"))?;
    let plan: SupervisorPlan = serde_json::from_value(json!({
        "max_depth":3,
        "assignments":[{"id":"parent", "role":"child_orchestrator", "phase":"execution",
            "assigned_paths":["README.md"], "worker_assignments":[
                {"id":"w1", "role":"worker", "assigned_paths":["README.md"]},
                {"id":"w2", "role":"worker", "assigned_paths":["other.md"]}]}]
    }))?;
    let ledger = RunBudgetLedger::new(RunBudgetLimits {
        hard_tokens: Some(100),
        ..Default::default()
    })?;
    ledger.configure_depth_budget(DepthRuntimeBudget {
        split: DepthBudgetSplit {
            depth: 2,
            parent_budget_tokens: 100,
            required_tokens: 90,
            reserve_tokens: 10,
            levels: vec![
                DepthLevelBudget {
                    level: 1,
                    role: DepthLevelRole::Coordinator,
                    nodes: 1,
                    auditors: 1,
                    tokens_per_node: 20,
                    tokens_per_auditor: 10,
                    level_tokens: 30,
                },
                DepthLevelBudget {
                    level: 2,
                    role: DepthLevelRole::Worker,
                    nodes: 2,
                    auditors: 0,
                    tokens_per_node: 30,
                    tokens_per_auditor: 0,
                    level_tokens: 60,
                },
            ],
        },
        scopes: vec![
            DepthBudgetScope {
                level: 1,
                role: AgentRole::ChildOrchestrator,
                task_ids: vec!["parent".into()],
                parent_id: None,
                tokens: 20,
            },
            DepthBudgetScope {
                level: 1,
                role: AgentRole::Auditor,
                task_ids: vec![
                    "parent-review-auditor".into(),
                    "parent-review-auditor-lens-0".into(),
                ],
                parent_id: Some("parent".into()),
                tokens: 10,
            },
            DepthBudgetScope {
                level: 2,
                role: AgentRole::Worker,
                task_ids: vec!["w1".into()],
                parent_id: Some("parent".into()),
                tokens: 30,
            },
            DepthBudgetScope {
                level: 2,
                role: AgentRole::Worker,
                task_ids: vec!["w2".into()],
                parent_id: Some("parent".into()),
                tokens: 30,
            },
        ],
        reservations: BTreeMap::new(),
    })?;
    let writer = ArtifactRunWriter::reserve(
        &repo,
        RunArtifactFamily::Supervise,
        run_id.clone(),
        "depth-probe",
    )?;
    let mut checkpoint = SupervisorCheckpointWriter::create(
        &repo,
        SupervisorCheckpointPreparation::new(
            &run_id,
            &current_head_oid(&repo)?,
            "a".repeat(64),
            1,
            &plan,
            writer.resume_binding()?,
            ledger.report()?,
        ),
    )?;
    checkpoint.assignment_started(
        &plan.assignments[0],
        0,
        Some(writer.resume_binding()?),
        ledger.report()?,
    )?;
    Ok(Fixture {
        _temp: temp,
        repo,
        run_id,
        writer,
        checkpoint,
        ledger,
    })
}

fn reserve<'a>(
    ledger: &'a RunBudgetLedger,
    role: AgentRole,
    task: &str,
    runtime: SupervisorRuntime,
) -> Result<DispatchBudgetReservation<'a>> {
    let parent = (task != "parent").then_some("parent");
    let BudgetAdmission::Admitted { reservation, .. } = ledger
        .reserve_dispatch_waiting_for_live_grants(
            BudgetReservationRequest {
                role,
                tokens: 2,
                cost_usd: None,
            },
            Some((task, parent)),
            Duration::ZERO,
            || false,
        )?
    else {
        bail!("depth fixture refused");
    };
    Ok(DispatchBudgetReservation {
        ledger,
        reservation,
        pricing: None,
        pricing_model: None,
        state: DispatchBudgetReservationState::Reserved(runtime),
    })
}

fn append(
    f: &mut SupervisorCheckpointWriter,
    reservation: &DispatchBudgetReservation<'_>,
    subject: &str,
    attempt: usize,
    runtime: SupervisorRuntime,
    settled: bool,
) -> Result<()> {
    record_depth_budget_checkpoint_locked(f, reservation, subject, attempt, runtime, settled)
}

fn settle(reservation: &mut DispatchBudgetReservation<'_>, tokens: usize) -> Result<()> {
    reservation.ledger.reconcile(
        reservation.reservation.id,
        UsageMeasurement::Reliable {
            tokens,
            cost_usd: Some(0.0),
        },
    )?;
    reservation.state = DispatchBudgetReservationState::Settled;
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux authenticated state"
)]
fn all_adapters_recover_coordinator_auditor_and_nested_worker_without_live_receipts() -> Result<()>
{
    for runtime in [
        SupervisorRuntime::Codex,
        SupervisorRuntime::Grok,
        SupervisorRuntime::Cursor,
        SupervisorRuntime::ClaudeCode,
        SupervisorRuntime::GeminiCli,
        SupervisorRuntime::Antigravity,
        SupervisorRuntime::Vibe,
        SupervisorRuntime::Fake,
    ] {
        let mut f = fixture(runtime_name(runtime))?;
        let mut reservations = Vec::new();
        for (role, task, grant) in [
            (AgentRole::ChildOrchestrator, "parent", false),
            (AgentRole::Auditor, "parent-review-auditor-lens-0", true),
            (AgentRole::Worker, "w1", true),
        ] {
            let reservation = reserve(&f.ledger, role, task, runtime)?;
            if grant {
                f.ledger.live_token_grant(reservation.reservation.id)?;
            }
            append(&mut f.checkpoint, &reservation, task, 1, runtime, false)?;
            reservations.push(reservation);
        }
        let mut snapshot = f.snapshot()?;
        assert!(snapshot.run_budget.dispatch_bindings.is_empty());
        assert_eq!(snapshot.run_budget.active_reservations, 3);
        assert!(snapshot.reconcile_live_budget(&mut f.checkpoint)?);
        let recovered = snapshot.run_budget.clone();
        assert_eq!(recovered.consumed.tokens, 6);
        assert_eq!(recovered.reserved.tokens, 0);
        assert_eq!(recovered.reserved.cost_usd, Some(0.0));
        assert_eq!(recovered.active_reservations, 0);
        assert_eq!(recovered.charges.len(), 3);
        assert_eq!(
            recovered.depth_budget.as_ref().unwrap().reservations.len(),
            3
        );
        for role in [
            AgentRole::ChildOrchestrator,
            AgentRole::Auditor,
            AgentRole::Worker,
        ] {
            let role = recovered
                .roles
                .iter()
                .find(|report| report.role == role)
                .unwrap();
            assert_eq!(role.consumed.tokens, 2);
            assert_eq!(role.reserved.tokens, 0);
            assert!(!role.usage_complete);
        }
        assert!(recovered.charges.iter().all(|charge| !charge.usage_complete
            && charge.pricing.runtime.as_deref() == Some(runtime_name(runtime))));
        assert!(!recovered.new_dispatch_allowed);
        assert_eq!(
            recovered.action,
            crate::supervise_budget::BudgetAction::OwnerEscalation
        );
        assert!(RunBudgetLedger::from_paused_report(
            Default::default(),
            Default::default(),
            None,
            None,
            &recovered
        )
        .is_err());
        assert!(!snapshot.reconcile_live_budget(&mut f.checkpoint)?);
        let mut replay = f.snapshot()?;
        assert_eq!(replay.run_budget, recovered);
        assert!(!replay.reconcile_live_budget(&mut f.checkpoint)?);
        // The real fixture ledger remains isolated from terminal recovery.
        for reservation in &mut reservations {
            reservation.settle_not_started()?;
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux authenticated state"
)]
fn settled_source_and_interrupted_continuation_preserve_independent_scope_membership() -> Result<()>
{
    let mut f = fixture("continuation")?;
    let runtime = SupervisorRuntime::Grok;
    let mut source = reserve(&f.ledger, AgentRole::ChildOrchestrator, "parent", runtime)?;
    append(&mut f.checkpoint, &source, "parent", 1, runtime, false)?;
    settle(&mut source, 7)?;
    append(&mut f.checkpoint, &source, "parent", 1, runtime, true)?;
    let mut continuation = reserve(
        &f.ledger,
        AgentRole::ChildOrchestrator,
        "parent",
        SupervisorRuntime::Cursor,
    )?;
    f.ledger.live_token_grant(continuation.reservation.id)?;
    append(
        &mut f.checkpoint,
        &continuation,
        "parent",
        2,
        SupervisorRuntime::Cursor,
        false,
    )?;
    let mut snapshot = f.snapshot()?;
    assert_eq!(snapshot.run_budget.charges[0].tokens, 7);
    assert!(snapshot.reconcile_live_budget(&mut f.checkpoint)?);
    assert_eq!(snapshot.run_budget.consumed.tokens, 9);
    assert_eq!(snapshot.run_budget.charges.len(), 2);
    assert_eq!(
        snapshot.run_budget.charges[0],
        f.ledger.report()?.charges[0]
    );
    let depth = snapshot.run_budget.depth_budget.as_ref().unwrap();
    assert_eq!(
        depth.reservations[&source.reservation.id.get()],
        depth.reservations[&continuation.reservation.id.get()]
    );
    continuation.settle_not_started()?;
    drop(f.checkpoint);
    drop(f.writer);
    let report = super::super::plan_api::resume_supervisor_run(&f.repo, f.run_id)?;
    assert!(report.budget_reconciled_from_checkpoint);
    assert_eq!(report.run_budget, Some(snapshot.run_budget));
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux authenticated state"
)]
fn codex_worker_live_receipt_overlap_is_recovered_once() -> Result<()> {
    let mut f = fixture("overlap")?;
    let mut worker = reserve(&f.ledger, AgentRole::Worker, "w1", SupervisorRuntime::Codex)?;
    let grant = f.ledger.live_token_grant(worker.reservation.id)?.unwrap();
    let binding = f.ledger.bind_dispatch(
        worker.reservation.id,
        crate::supervise_budget::BudgetDispatchInvocation {
            run_id: f.run_id.as_str().into(),
            assignment_id: "w1".into(),
            parent_id: Some("parent".into()),
            attempt: 1,
            runtime: "codex".into(),
            account: crate::supervise_budget::BudgetAccountIdentity::Unspecified,
            command_sha256: "b".repeat(64),
        },
        &grant,
    )?;
    f.checkpoint.append(
        PHASE_LIVE_BUDGET_ADMITTED,
        Some("w1"),
        &LiveBudgetCheckpoint {
            binding,
            budget: f.ledger.report()?,
            reservation: worker.reservation.clone(),
        },
    )?;
    append(
        &mut f.checkpoint,
        &worker,
        "w1",
        1,
        SupervisorRuntime::Codex,
        false,
    )?;
    let mut snapshot = f.snapshot()?;
    assert!(snapshot.reconcile_live_budget(&mut f.checkpoint)?);
    assert_eq!(snapshot.run_budget.charges.len(), 1);
    assert_eq!(snapshot.run_budget.consumed.tokens, 2);
    assert_eq!(snapshot.run_budget.reserved.tokens, 0);
    assert_eq!(
        snapshot.run_budget.dispatch_bindings[0].state,
        crate::supervise_budget::BudgetDispatchState::Settled
    );
    assert_eq!(f.snapshot()?.run_budget, snapshot.run_budget);
    worker.settle_not_started()?;
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux authenticated state"
)]
fn not_started_release_remains_charge_free_and_pause_hydratable() -> Result<()> {
    let mut f = fixture("not-started")?;
    let mut reservation = reserve(
        &f.ledger,
        AgentRole::Auditor,
        "parent-review-auditor",
        SupervisorRuntime::GeminiCli,
    )?;
    f.ledger.live_token_grant(reservation.reservation.id)?;
    {
        let mut journal = None;
        let mut kpis = AutonomyKpiCollector::default();
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut f.writer,
            journal: &mut journal,
            autonomy_kpis: &mut kpis,
            checkpoint: Some(&mut f.checkpoint),
        });
        record_dispatch_checkpoint(
            &artifacts,
            true,
            false,
            "parent-review-auditor",
            1,
            &reservation,
            SupervisorRuntime::GeminiCli,
        )?;
        install_checkpoint_failure(f.run_id.as_str(), PHASE_DEPTH_BUDGET_SETTLED);
        settle_unstarted_dispatch(
            &artifacts,
            &mut reservation,
            "parent-review-auditor",
            1,
            SupervisorRuntime::GeminiCli,
        )?;
    }
    let mut snapshot = f.snapshot()?;
    assert!(snapshot.run_budget.charges.is_empty());
    assert_eq!(snapshot.run_budget.active_reservations, 0);
    assert!(!snapshot.reconcile_live_budget(&mut f.checkpoint)?);
    let restored = RunBudgetLedger::from_paused_report(
        Default::default(),
        Default::default(),
        None,
        None,
        &snapshot.run_budget,
    )?;
    assert_eq!(
        restored.report()?.depth_budget,
        snapshot.run_budget.depth_budget
    );
    assert_eq!(restored.effective_limits().hard_tokens, Some(100));
    let resumed = reserve(
        &restored,
        AgentRole::Auditor,
        "parent-review-auditor",
        SupervisorRuntime::GeminiCli,
    )?;
    assert!(resumed.reservation.id.get() > reservation.reservation.id.get());
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux authenticated state"
)]
fn failed_auditor_admission_closes_the_unstarted_dispatch() -> Result<()> {
    let mut f = fixture("auditor-refusal")?;
    let subject = "parent-review-auditor";
    let runtime = SupervisorRuntime::GeminiCli;
    let mut reservation = reserve(&f.ledger, AgentRole::Auditor, subject, runtime)?;
    let mut journal = None;
    let mut kpis = AutonomyKpiCollector::default();
    {
        let artifacts = Mutex::new(SharedSupervisorArtifacts {
            writer: &mut f.writer,
            journal: &mut journal,
            autonomy_kpis: &mut kpis,
            checkpoint: Some(&mut f.checkpoint),
        });
        install_checkpoint_failure(f.run_id.as_str(), PHASE_DEPTH_BUDGET_ADMITTED);
        assert!(record_dispatch_checkpoint(
            &artifacts,
            true,
            false,
            subject,
            1,
            &reservation,
            runtime,
        )
        .is_err());
        settle_unstarted_dispatch(&artifacts, &mut reservation, subject, 1, runtime)?;
    }
    assert_eq!(f.ledger.report()?.active_reservations, 0);
    assert!(f.snapshot()?.run_budget.charges.is_empty());
    assert!(f.checkpoint.journal.records().iter().any(|record| {
        record.phase == PHASE_AUDITOR_DISPATCH_COMPLETED
            && record.subject.as_deref() == Some(subject)
    }));
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux authenticated state"
)]
fn admission_settlement_and_recovery_append_interruptions_are_conservative_and_idempotent(
) -> Result<()> {
    for phase in [
        PHASE_DEPTH_BUDGET_ADMITTED,
        PHASE_DEPTH_BUDGET_SETTLED,
        PHASE_LIVE_BUDGET_RECOVERED,
    ] {
        for after in [false, true] {
            let mut f = fixture(&format!("append-{phase}-{after}"))?;
            let mut reservation = reserve(
                &f.ledger,
                AgentRole::ChildOrchestrator,
                "parent",
                SupervisorRuntime::Grok,
            )?;
            let hook = if after {
                format!("after:{phase}")
            } else {
                phase.to_owned()
            };
            if phase == PHASE_DEPTH_BUDGET_ADMITTED {
                install_checkpoint_failure(f.run_id.as_str(), &hook);
                assert!(append(
                    &mut f.checkpoint,
                    &reservation,
                    "parent",
                    1,
                    SupervisorRuntime::Grok,
                    false
                )
                .is_err());
            } else {
                append(
                    &mut f.checkpoint,
                    &reservation,
                    "parent",
                    1,
                    SupervisorRuntime::Grok,
                    false,
                )?;
                if phase == PHASE_DEPTH_BUDGET_SETTLED {
                    settle(&mut reservation, 7)?;
                    install_checkpoint_failure(f.run_id.as_str(), &hook);
                    assert!(append(
                        &mut f.checkpoint,
                        &reservation,
                        "parent",
                        1,
                        SupervisorRuntime::Grok,
                        true
                    )
                    .is_err());
                } else {
                    let mut snapshot = f.snapshot()?;
                    install_checkpoint_failure(f.run_id.as_str(), &hook);
                    assert!(snapshot.reconcile_live_budget(&mut f.checkpoint).is_err());
                }
            }
            drop(f.checkpoint);
            let (mut writer, mut snapshot) = open_supervisor_checkpoint(&f.repo, &f.run_id)?;
            snapshot.reconcile_live_budget(&mut writer)?;
            let expected = if phase == PHASE_DEPTH_BUDGET_ADMITTED && !after {
                0
            } else if phase == PHASE_DEPTH_BUDGET_SETTLED && after {
                7
            } else {
                2
            };
            assert_eq!(snapshot.run_budget.consumed.tokens, expected, "{hook}");
            assert_eq!(
                snapshot.run_budget.charges.len(),
                usize::from(expected != 0)
            );
            assert_eq!(snapshot.run_budget.active_reservations, 0);
            assert!(!snapshot.reconcile_live_budget(&mut writer)?);
            drop(writer);
            assert_eq!(
                open_supervisor_checkpoint(&f.repo, &f.run_id)?.1.run_budget,
                snapshot.run_budget
            );
            if reservation.state != DispatchBudgetReservationState::Settled {
                reservation.settle_not_started()?;
            }
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux authenticated state"
)]
fn replay_rejects_changed_scope_identity_membership_and_settled_charge() -> Result<()> {
    let mut f = fixture("tampering")?;
    let mut reservation = reserve(
        &f.ledger,
        AgentRole::Auditor,
        "parent-review-auditor",
        SupervisorRuntime::ClaudeCode,
    )?;
    append(
        &mut f.checkpoint,
        &reservation,
        "parent-review-auditor",
        1,
        SupervisorRuntime::ClaudeCode,
        false,
    )?;
    settle(&mut reservation, 5)?;
    append(
        &mut f.checkpoint,
        &reservation,
        "parent-review-auditor",
        1,
        SupervisorRuntime::ClaudeCode,
        true,
    )?;
    for pointer in [
        "/admission/reservation/id",
        "/admission/reservation/role",
        "/admission/reservation/tokens",
        "/admission/held_tokens",
        "/admission/scope",
        "/admission/subject",
        "/admission/attempt",
        "/admission/runtime",
        "/budget/depth_budget/scopes/1/tokens",
        "/budget/depth_budget/reservations",
        "/budget/charges/0/role",
    ] {
        let mut records = f.checkpoint.journal.records().to_vec();
        let record = records
            .iter_mut()
            .find(|record| record.phase == PHASE_DEPTH_BUDGET_SETTLED)
            .unwrap();
        let field = record.payload.pointer_mut(pointer).unwrap();
        *field = if field.is_number() {
            json!(field.as_u64().unwrap() + 1)
        } else if field.is_object() {
            json!({})
        } else {
            json!("worker")
        };
        assert!(
            analyze_checkpoint_records(&records, &f.run_id).is_err(),
            "accepted {pointer}"
        );
    }
    // A later ordinary snapshot cannot erase or rewrite the settled charge.
    let mut budget = f.ledger.report()?;
    budget.charges[0].tokens += 1;
    f.checkpoint
        .scheduler_closed(f.writer.resume_binding()?, budget)?;
    assert!(analyze_checkpoint_records(f.checkpoint.journal.records(), &f.run_id).is_err());
    Ok(())
}
