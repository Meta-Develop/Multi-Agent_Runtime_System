// Included beside the existing transport fixtures; no provider or network calls.
#[cfg(target_os = "linux")]
struct RevisionOneShotCoordinator(Arc<Coordinator>, bool);

#[cfg(target_os = "linux")]
impl SupervisedSshCoordinator for RevisionOneShotCoordinator {
    fn prepare(&self, command: &ExternalAgentCommand) -> Result<SupervisedSshInputs> {
        self.0.prepare(command)
    }

    fn import_candidate(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<()> {
        self.0.import_candidate(command, result)
    }

    fn revalidate_candidate_from_inputs(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        self.0
            .revalidate_candidate_from_inputs(command, result, manifest)
    }

    fn recapture(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<ExternalAgentRun> {
        self.0.recapture(command, result)
    }

    fn recapture_starts_native_invocation(&self) -> bool {
        true
    }

    fn validate_recapture_from_inputs(
        &self,
        _command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        assert_eq!(manifest.digest(), result.identity().staged_digest());
        if self.1 {
            bail!("frozen context preflight refused");
        }
        Ok(())
    }
    fn cleanup_after_candidate_import(&self) -> bool {
        true
    }
}

#[cfg(target_os = "linux")]
fn revision_one_shot_host(fixture: &Fixture) -> Result<SupervisedSshHost> {
    SupervisedSshHost::configure(
        ExecutorSelection::ssh(target()),
        Some(trust(&fixture._temp)),
        |_| Ok(fixture.transport.clone()),
        Arc::new(RevisionOneShotCoordinator(
            fixture.coordinator.clone(),
            false,
        )),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn collection_cancel_is_durable_before_failed_import_and_fresh_token_reentry() -> Result<()> {
    for checkpoint_failure in [false, true] {
        let fixture = Fixture::new();
        let host = revision_one_shot_host(&fixture)?;
        let cancellation = ProcessCancellation::new();
        fixture.transport.0.lock().unwrap().cancel_on_collect = Some(cancellation.clone());
        if checkpoint_failure {
            FAIL_PHASE.with(|slot| slot.replace(Some("before_import".into())));
        } else {
            fixture
                .coordinator
                .state
                .lock()
                .unwrap()
                .fail_import_after_effect = true;
        }
        let denied_release = |_: &ExternalAgentCommand,
                              _: &ProcessCancellation,
                              _: Duration,
                              _: &mut dyn FnMut(
            &ExternalAgentCommand,
            &ProcessCancellation,
        ) -> Result<ExternalAgentRun>|
         -> Result<ExternalAgentRun> {
            panic!("persisted collection cancellation released a local provider")
        };
        let dispatch = |token: &ProcessCancellation| {
            host.dispatch_with_recapture_admission(
                &fixture.repo,
                fixture.identity(),
                &[PathBuf::from("src")],
                &fixture.command,
                token,
                &|_| Ok(()),
                Some(&denied_release),
            )
        };
        let first = dispatch(&cancellation).unwrap_err();
        assert!(launch_may_have_started(&first));
        assert!(cancellation.is_cancelled());
        {
            let journal = fixture.journal();
            let (_, replay) = replay_journal(&journal)?;
            assert!(replay.cancelled && replay.collection.is_some());
            assert!(!replay.imported && !replay.recapture_started);
            let commit = journal
                .records()
                .iter()
                .find(|record| record.phase == "collection_committed")
                .context("collection checkpoint")?;
            assert_eq!(commit.payload["cancelled"], true);
            assert!(journal
                .records()
                .iter()
                .any(|record| record.phase == "collection_cancelled"));
        }
        let fresh = ProcessCancellation::new();
        let second = dispatch(&fresh).unwrap_err();
        assert!(format!("{second:#}").contains("cancelled"), "{second:#}");
        let (_, replay) = replay_journal(&fixture.journal())?;
        assert!(replay.cancelled && replay.imported && replay.cleaned);
        assert!(!replay.recapture_started && !replay.recaptured);
        let capture = fixture.coordinator.state.lock().unwrap();
        assert_eq!(capture.imports, if checkpoint_failure { 1 } else { 2 });
        assert_eq!(capture.recaptures, 0);
        let transport = fixture.transport.0.lock().unwrap();
        assert_eq!(transport.launches.len(), 1);
        assert_eq!(transport.collections.len(), 1);
        assert_eq!(transport.cleanups, 1);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn one_shot_embedding_without_separate_supervisor_admission_never_runs_locally() -> Result<()> {
    let fixture = Fixture::new();
    let host = revision_one_shot_host(&fixture)?;
    let error = host
        .dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("separate supervisor budget and account admission"));
    assert_eq!(fixture.coordinator.state.lock().unwrap().recaptures, 0);
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.imported && replay.cleaned && !replay.recapture_started);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn frozen_context_preflight_precedes_local_admission_and_native_intent() -> Result<()> {
    let fixture = Fixture::new();
    let host = SupervisedSshHost::configure(
        ExecutorSelection::ssh(target()),
        Some(trust(&fixture._temp)),
        |_| Ok(fixture.transport.clone()),
        Arc::new(RevisionOneShotCoordinator(
            fixture.coordinator.clone(),
            true,
        )),
    )?;
    let no_admission = |_: &ExternalAgentCommand,
                        _: &ProcessCancellation,
                        _: Duration,
                        _: &mut dyn FnMut(
        &ExternalAgentCommand,
        &ProcessCancellation,
    ) -> Result<ExternalAgentRun>|
     -> Result<ExternalAgentRun> {
        panic!("invalid frozen report reached local admission")
    };
    let error = host
        .dispatch_with_recapture_admission(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            &|_| Ok(()),
            Some(&no_admission),
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("frozen context preflight refused"));
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.imported && replay.cleaned && !replay.recapture_started);
    assert_eq!(fixture.coordinator.state.lock().unwrap().recaptures, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn deadline_during_local_admission_is_persisted_before_fresh_token_retry() -> Result<()> {
    let _clock = AssignmentTestClock::start();
    let fixture = Fixture::new();
    let host = revision_one_shot_host(&fixture)?;
    let calls = Cell::new(0);
    let expires = |_: &ExternalAgentCommand,
                   _: &ProcessCancellation,
                   _: Duration,
                   _: &mut dyn FnMut(
        &ExternalAgentCommand,
        &ProcessCancellation,
    ) -> Result<ExternalAgentRun>|
     -> Result<ExternalAgentRun> {
        calls.set(calls.get() + 1);
        advance_assignment_clock(Duration::from_secs(61));
        bail!("local admission deadline elapsed")
    };
    let dispatch = || {
        host.dispatch_with_recapture_admission(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            &|_| Ok(()),
            Some(&expires),
        )
    };
    assert!(dispatch().is_err());
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.cancelled && replay.cleaned && !replay.recapture_started);
    assert!(dispatch().is_err());
    assert_eq!(calls.get(), 1);
    assert_eq!(fixture.coordinator.state.lock().unwrap().recaptures, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
struct InspectionAction {
    cancellation: Option<ProcessCancellation>,
    deadline: bool,
    fail: bool,
    fail_latch: bool,
}

#[cfg(target_os = "linux")]
struct InspectionCoordinator {
    inner: Arc<Coordinator>,
    during_import: Mutex<Option<InspectionAction>>,
    during_revalidation: Mutex<Option<InspectionAction>>,
}

#[cfg(target_os = "linux")]
fn run_inspection_action(action: &Mutex<Option<InspectionAction>>) -> Result<()> {
    if let Some(action) = action.lock().unwrap().take() {
        if let Some(cancellation) = action.cancellation {
            cancellation.cancel();
        }
        if action.deadline {
            advance_assignment_clock(Duration::from_secs(61));
        }
        if action.fail_latch {
            FAIL_PHASE.with(|slot| slot.replace(Some("collection_cancelled".into())));
        }
        if action.fail {
            bail!("storage failure inside candidate inspection");
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
impl SupervisedSshCoordinator for InspectionCoordinator {
    fn prepare(&self, command: &ExternalAgentCommand) -> Result<SupervisedSshInputs> {
        self.inner.prepare(command)
    }
    fn import_candidate(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
    ) -> Result<()> {
        self.inner.import_candidate(command, result)?;
        run_inspection_action(&self.during_import)
    }
    fn revalidate_candidate_from_inputs(
        &self,
        command: &ExternalAgentCommand,
        result: &CollectedResult,
        manifest: &InputManifest,
    ) -> Result<()> {
        self.inner
            .revalidate_candidate_from_inputs(command, result, manifest)?;
        run_inspection_action(&self.during_revalidation)
    }
    fn recapture(&self, _: &ExternalAgentCommand, _: &CollectedResult) -> Result<ExternalAgentRun> {
        panic!("cancelled/uncertain candidate inspection released a native provider")
    }
    fn recapture_starts_native_invocation(&self) -> bool {
        true
    }
    fn cleanup_after_candidate_import(&self) -> bool {
        true
    }
}

#[cfg(target_os = "linux")]
fn inspection_host(
    fixture: &Fixture,
    import: Option<InspectionAction>,
    revalidate: Option<InspectionAction>,
) -> Result<SupervisedSshHost> {
    SupervisedSshHost::configure(
        ExecutorSelection::ssh(target()),
        Some(trust(&fixture._temp)),
        |_| Ok(fixture.transport.clone()),
        Arc::new(InspectionCoordinator {
            inner: fixture.coordinator.clone(),
            during_import: Mutex::new(import),
            during_revalidation: Mutex::new(revalidate),
        }),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn importer_cancellation_or_deadline_with_storage_failure_survives_fresh_token() -> Result<()> {
    for deadline in [false, true] {
        let _clock = AssignmentTestClock::start();
        let fixture = Fixture::new();
        let cancellation = ProcessCancellation::new();
        let host = inspection_host(
            &fixture,
            Some(InspectionAction {
                cancellation: (!deadline).then(|| cancellation.clone()),
                deadline,
                fail: true,
                fail_latch: false,
            }),
            None,
        )?;
        let dispatch = |token: &ProcessCancellation| {
            host.dispatch(
                &fixture.repo,
                fixture.identity(),
                &[PathBuf::from("src")],
                &fixture.command,
                token,
            )
        };
        let error = dispatch(&cancellation).unwrap_err();
        assert!(format!("{error:#}").contains("storage failure inside candidate inspection"));
        let (_, replay) = replay_journal(&fixture.journal())?;
        assert!(replay.cancelled && !replay.inspection_pending && !replay.imported);
        assert!(!replay.recapture_started);
        assert!(dispatch(&ProcessCancellation::new()).is_err());
        let (_, replay) = replay_journal(&fixture.journal())?;
        assert!(replay.cancelled && replay.imported && replay.cleaned);
        assert!(!replay.recapture_started);
        assert_eq!(fixture.coordinator.state.lock().unwrap().imports, 2);
        assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn revalidation_cancellation_and_deadline_are_latched_on_failure_and_success() -> Result<()> {
    for deadline in [false, true] {
        for fail in [false, true] {
            let _clock = AssignmentTestClock::start();
            let fixture = Fixture::new();
            // Import once without any authority to start a local provider.
            assert!(revision_one_shot_host(&fixture)?
                .dispatch(
                    &fixture.repo,
                    fixture.identity(),
                    &[PathBuf::from("src")],
                    &fixture.command,
                    &ProcessCancellation::new()
                )
                .is_err());
            let token = ProcessCancellation::new();
            let host = inspection_host(
                &fixture,
                None,
                Some(InspectionAction {
                    cancellation: (!deadline).then(|| token.clone()),
                    deadline,
                    fail,
                    fail_latch: false,
                }),
            )?;
            let dispatch = |cancellation: &ProcessCancellation| {
                host.dispatch(
                    &fixture.repo,
                    fixture.identity(),
                    &[PathBuf::from("src")],
                    &fixture.command,
                    cancellation,
                )
            };
            let error = dispatch(&token).unwrap_err();
            assert!(format!("{error:#}").contains(if fail {
                "storage failure"
            } else {
                "cancelled"
            }));
            let (_, replay) = replay_journal(&fixture.journal())?;
            assert!(replay.cancelled && !replay.inspection_pending && !replay.recapture_started);
            assert!(dispatch(&ProcessCancellation::new()).is_err());
            let (_, replay) = replay_journal(&fixture.journal())?;
            assert!(replay.cancelled && !replay.recapture_started);
            assert_eq!(fixture.coordinator.state.lock().unwrap().imports, 1);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn failed_cancellation_persistence_leaves_durable_inspection_fence_and_submitted_replay(
) -> Result<()> {
    let fixture = Fixture::new();
    let token = ProcessCancellation::new();
    let host = inspection_host(
        &fixture,
        Some(InspectionAction {
            cancellation: Some(token.clone()),
            deadline: false,
            fail: true,
            fail_latch: true,
        }),
        None,
    )?;
    let dispatch = |cancellation: &ProcessCancellation| {
        host.dispatch(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            cancellation,
        )
    };
    let error = dispatch(&token).unwrap_err();
    assert!(format!("{error:#}").contains("publication failure: collection_cancelled"));
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.inspection_pending && !replay.cancelled && !replay.recapture_started);
    let error = dispatch(&ProcessCancellation::new()).unwrap_err();
    assert!(format!("{error:#}").contains("inspection was interrupted"));
    assert_eq!(
        error.downcast_ref::<LaunchCustody>(),
        Some(&LaunchCustody::Submitted)
    );
    assert!(replay_journal(&fixture.journal())?.1.inspection_pending);
    assert_eq!(fixture.coordinator.state.lock().unwrap().imports, 1);
    let transport = fixture.transport.0.lock().unwrap();
    assert_eq!(transport.launches.len(), 1);
    assert_eq!(transport.collections.len(), 1);
    assert_eq!(transport.cleanups, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn failed_native_intent_publication_preserves_unresolved_custody_on_replay() -> Result<()> {
    for phase in ["before_native_recapture", "published_native_intent"] {
        let fixture = Fixture::new();
        let host = revision_one_shot_host(&fixture)?;
        let admissions = Cell::new(0);
        let admission = |command: &ExternalAgentCommand,
                         cancellation: &ProcessCancellation,
                         _: Duration,
                         invoke: &mut dyn FnMut(
            &ExternalAgentCommand,
            &ProcessCancellation,
        ) -> Result<ExternalAgentRun>|
         -> Result<ExternalAgentRun> {
            admissions.set(admissions.get() + 1);
            FAIL_PHASE.with(|slot| slot.replace(Some(phase.into())));
            invoke(command, cancellation)
        };
        let dispatch = || {
            host.dispatch_with_recapture_admission(
                &fixture.repo,
                fixture.identity(),
                &[PathBuf::from("src")],
                &fixture.command,
                &ProcessCancellation::new(),
                &|_| Ok(()),
                Some(&admission),
            )
        };
        let error = dispatch().unwrap_err();
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        let (_, replay) = replay_journal(&fixture.journal())?;
        assert_eq!(
            replay.inspection_pending,
            phase == "before_native_recapture"
        );
        assert_eq!(replay.recapture_started, phase == "published_native_intent");
        let error = dispatch().unwrap_err();
        assert_eq!(
            error.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        replay_journal(&fixture.journal())?;
        assert_eq!(admissions.get(), 1);
        assert_eq!(fixture.coordinator.state.lock().unwrap().recaptures, 0);
        assert_eq!(fixture.transport.0.lock().unwrap().launches.len(), 1);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct BudgetStoppingTransport {
    inner: FakeTransport,
    ledger: RunBudgetLedger,
    sibling: Arc<Mutex<Option<crate::supervise_budget::BudgetReservationId>>>,
}

#[cfg(target_os = "linux")]
impl SshTransport for BudgetStoppingTransport {
    fn validate_trust_without_spawn(&self) -> ExecutorResult<()> {
        self.inner.validate_trust_without_spawn()
    }
    fn preflight(&self) -> ExecutorResult<()> {
        self.inner.preflight()
    }
    fn stage(&self, request: StageTransportRequest) -> TransportCall<StageTransportReceipt> {
        self.inner.stage(request)
    }
    fn launch(&self, request: LaunchTransportRequest) -> TransportCall<LaunchReceipt> {
        self.inner.launch(request)
    }
    fn status(&self, request: StatusTransportRequest) -> TransportCall<StatusReceipt> {
        self.inner.status(request)
    }
    fn wait(&self, request: WaitTransportRequest) -> TransportCall<WaitReceipt> {
        if let Some(sibling) = self.sibling.lock().unwrap().take() {
            assert_eq!(self.inner.0.lock().unwrap().launches.len(), 1);
            self.ledger
                .reconcile_for_runtime_if_configured(
                    sibling,
                    UsageMeasurement::Missing,
                    Some("codex"),
                )
                .unwrap();
            self.inner
                .0
                .lock()
                .unwrap()
                .outcomes
                .push_front(WaitOutcome::RunningAtDeadline);
        }
        self.inner.wait(request)
    }
    fn control(&self, request: ControlTransportRequest) -> TransportCall<ControlReceipt> {
        self.inner.control(request)
    }
    fn collect(&self, request: CollectionTransportRequest) -> TransportCall<CollectionReceipt> {
        self.inner.collect(request)
    }
    fn cleanup(&self, request: CleanupTransportRequest) -> TransportCall<CleanupReceipt> {
        self.inner.cleanup(request)
    }
    fn discard_stage(&self, request: StageTransportRequest) -> TransportCall<DiscardStageReceipt> {
        self.inner.discard_stage(request)
    }
    fn discard_confirmed_stage(
        &self,
        request: ConfirmedStageDiscardRequest,
    ) -> TransportCall<DiscardStageReceipt> {
        self.inner.discard_confirmed_stage(request)
    }
}

#[cfg(target_os = "linux")]
#[test]
fn running_direct_and_nested_peer_observe_original_budget_stop_without_local_grant() -> Result<()> {
    for nested in [false, true] {
        let mut fixture = Fixture::new();
        fs::write(&fixture.command.prompt, b"original peer prompt")?;
        let ledger = RunBudgetLedger::new(RunBudgetLimits {
            hard_tokens: Some(1_000),
            ..Default::default()
        })?;
        let reservation = ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 40,
                cost_usd: None,
            })?
            .reservation()
            .context("peer reservation")?
            .clone();
        let sibling = ledger
            .reserve(BudgetReservationRequest {
                role: AgentRole::Worker,
                tokens: 40,
                cost_usd: None,
            })?
            .reservation()
            .context("sibling reservation")?
            .id;
        let mut owner = DispatchBudgetReservation {
            ledger: &ledger,
            reservation,
            pricing: None,
            pricing_model: None,
            state: DispatchBudgetReservationState::Reserved(SupervisorRuntime::Codex),
        };
        let worker = nested.then_some("assignment-4");
        let mut metadata = AssignmentMetadata::default();
        metadata.executors.insert(
            ("assignment-4".into(), worker.map(str::to_owned)),
            ExecutorSelection::ssh(target()),
        );
        owner
            .bind_ssh_dispatch_context(&mut fixture.command, &SupervisorBudgetConfig::default())?;
        owner.mark_invoked_for_executor(
            SupervisorRuntime::Codex,
            &metadata,
            "assignment-4",
            worker,
        )?;
        assert!(fixture
            .command
            .bound_live_token_grant()
            .map_err(anyhow::Error::msg)?
            .is_none());
        let transport = BudgetStoppingTransport {
            inner: fixture.transport.clone(),
            ledger: ledger.clone(),
            sibling: Arc::new(Mutex::new(Some(sibling))),
        };
        let host = SupervisedSshHost::configure(
            ExecutorSelection::ssh(target()),
            Some(trust(&fixture._temp)),
            |_| Ok(transport.clone()),
            Arc::new(RevisionOneShotCoordinator(
                fixture.coordinator.clone(),
                false,
            )),
        )?;
        let mut identity = fixture.identity();
        identity.worker_id = worker.map(str::to_owned);
        let token = ProcessCancellation::new();
        let error = host
            .dispatch_with_launch_admission(
                &fixture.repo,
                identity,
                &[PathBuf::from("src")],
                &fixture.command,
                &token,
                &|attempt| owner.claim_before_ssh_launch(attempt, None),
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("cancelled"), "{error:#}");
        assert!(ledger.dispatch_stopped());
        let observed = fixture.transport.0.lock().unwrap();
        assert_eq!(observed.launches.len(), 1);
        assert!(observed
            .controls
            .iter()
            .any(|request| request.signal == ControlSignal::Term));
        assert_eq!(fixture.coordinator.state.lock().unwrap().recaptures, 0);
        drop(observed);
        owner.settle_invoked_without_usage()?;
        assert_eq!(ledger.report()?.consumed.tokens, 80);
        assert!(!ledger.report()?.usage_complete);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn pinned_recapture_custody_is_private_attempt_bound_and_disjoint_from_worktree() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let root = recapture_custody_root(&journal, &fixture.command)?;
    assert_eq!(
        root.path(),
        journal
            .authenticator()
            .common_root()
            .path()
            .join("maco")
            .join("ssh-recapture-custody")
            .join(journal.instance_id())
    );
    assert_eq!(
        fs::metadata(root.path())?.permissions().mode() & 0o777,
        0o700
    );
    verify_recapture_custody(&root, &fixture.command)?;
    let reopened = recapture_custody_root(&journal, &fixture.command)?;
    assert_eq!(root.identity(), reopened.identity());
    let mut inside = fixture.command.clone();
    inside.cwd = root
        .open_or_create_direct_child_directory_pinned("worktree")?
        .path()
        .to_path_buf();
    assert!(verify_recapture_custody(&root, &inside).is_err());
    inside.cwd = root
        .path()
        .parent()
        .context("custody parent")?
        .to_path_buf();
    assert!(verify_recapture_custody(&root, &inside).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn overlapping_or_symlinked_custody_root_refuses_before_local_admission() -> Result<()> {
    let fixture = Fixture::new();
    let journal = fixture.journal();
    let mut primary = fixture.command.clone();
    primary.cwd = fixture.repo.clone();
    assert!(recapture_custody_root(&journal, &primary).is_err());
    let storage = candidate_storage_parent(journal.authenticator())?;
    let custody = storage.path().join(RECAPTURE_CUSTODY_DIRECTORY);
    assert!(
        !custody.exists(),
        "overlap refusal must precede custody creation in the writable tree"
    );
    std::os::unix::fs::symlink(&fixture.command.cwd, &custody)?;
    assert!(recapture_custody_root(&journal, &fixture.command).is_err());
    assert_eq!(fs::read(fixture.command.cwd.join("src/lib.rs"))?, b"old\n");
    assert_eq!(fixture.coordinator.state.lock().unwrap().recaptures, 0);
    Ok(())
}
