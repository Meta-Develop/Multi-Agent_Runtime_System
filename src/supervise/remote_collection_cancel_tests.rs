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
fn admitted_revision_fixture() -> Result<Fixture> {
    let mut fixture = Fixture::new();
    Repository::init(&fixture.command.cwd)?;
    fs::write(&fixture.command.prompt, b"original local prompt")?;
    fixture
        .command
        .freeze_ssh_local_admission()
        .map_err(anyhow::Error::msg)?;
    Ok(fixture)
}

#[cfg(target_os = "linux")]
#[test]
fn collection_cancel_is_durable_before_failed_import_and_fresh_token_reentry() -> Result<()> {
    for checkpoint_failure in [false, true] {
        let fixture = admitted_revision_fixture()?;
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
    let fixture = admitted_revision_fixture()?;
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
    let fixture = admitted_revision_fixture()?;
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
        let fixture = admitted_revision_fixture()?;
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
#[test]
fn cancelled_collect_with_chunk_commit_or_latch_failure_only_reconciles_on_reentry() -> Result<()> {
    for (failure, expected_latch) in [
        ("collection_chunk", true),
        ("collection_committed", true),
        ("collection_chunk_and_latch", false),
        ("lost_reply", true),
    ] {
        let fixture = admitted_revision_fixture()?;
        let token = ProcessCancellation::new();
        {
            let mut transport = fixture.transport.0.lock().unwrap();
            transport.cancel_on_collect = Some(token.clone());
            transport.lost_collect = failure == "lost_reply";
        }
        if failure != "lost_reply" {
            FAIL_PHASE.with(|slot| slot.replace(Some(failure.into())));
        }
        let forbidden = |_: &ExternalAgentCommand,
                         _: &ProcessCancellation,
                         _: Duration,
                         _: &mut dyn FnMut(
            &ExternalAgentCommand,
            &ProcessCancellation,
        ) -> Result<ExternalAgentRun>|
         -> Result<ExternalAgentRun> {
            panic!("interrupted collection reached local admission")
        };
        let dispatch = |token: &ProcessCancellation| {
            revision_one_shot_host(&fixture)?.dispatch_with_recapture_admission(
                &fixture.repo,
                fixture.identity(),
                &[PathBuf::from("src")],
                &fixture.command,
                token,
                &|_| Ok(()),
                Some(&forbidden),
            )
        };
        let first = dispatch(&token).unwrap_err();
        assert!(token.is_cancelled());
        assert_eq!(
            first.downcast_ref::<LaunchCustody>(),
            Some(&LaunchCustody::Submitted)
        );
        {
            let journal = fixture.journal();
            let (intent, replay) = replay_journal(&journal)?;
            assert!(intent.original_admission.is_some());
            assert!(replay.collection_pending && replay.collection.is_none());
            assert!(!replay.inspection_pending && !replay.recapture_started);
            assert_eq!(replay.cancelled, expected_latch);
            assert_eq!(replay.launch_custody(&intent), LaunchCustody::Submitted);
            if failure == "lost_reply" {
                assert!(replay.pending_collection.is_none());
                assert!(!journal
                    .records()
                    .iter()
                    .any(|record| record.phase == "collection_retryable"));
            } else {
                let (prefix, chunks) = replay
                    .pending_collection
                    .as_ref()
                    .context("partial collection")?;
                assert_eq!(!prefix.is_empty(), failure == "collection_committed");
                assert_eq!(*chunks != 0, failure == "collection_committed");
            }
        }
        let retry = dispatch(&ProcessCancellation::new()).unwrap_err();
        assert!(format!("{retry:#}").contains("cancelled"), "{retry:#}");
        let (_, replay) = replay_journal(&fixture.journal())?;
        assert!(replay.cancelled && replay.imported && replay.cleaned);
        assert!(!replay.collection_pending && !replay.recapture_started);
        let transport = fixture.transport.0.lock().unwrap();
        assert_eq!(transport.launches.len(), 1);
        assert_eq!(transport.collections.len(), 2);
        assert_eq!(transport.collections[0].key, transport.collections[1].key);
        assert_eq!(transport.cleanups, 1);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn original_elapsed_deadline_survives_fresh_host_and_token_after_lost_launch() -> Result<()> {
    let _clock = AssignmentTestClock::start();
    let fixture = admitted_revision_fixture()?;
    fixture.transport.0.lock().unwrap().lost_launch = true;
    let forbidden = |_: &ExternalAgentCommand,
                     _: &ProcessCancellation,
                     _: Duration,
                     _: &mut dyn FnMut(
        &ExternalAgentCommand,
        &ProcessCancellation,
    ) -> Result<ExternalAgentRun>|
     -> Result<ExternalAgentRun> {
        panic!("reentry renewed an expired assignment deadline")
    };
    let dispatch = || {
        revision_one_shot_host(&fixture)?.dispatch_with_recapture_admission(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            &|_| Ok(()),
            Some(&forbidden),
        )
    };
    assert!(launch_may_have_started(&dispatch().unwrap_err()));
    let original_intent = fixture.journal().records()[0].payload.clone();
    assert!(original_intent["original_admission"]["deadline"].is_object());
    advance_assignment_clock(fixture.command.timeout + Duration::from_secs(1));
    let retry = dispatch().unwrap_err();
    assert!(format!("{retry:#}").contains("cancelled"), "{retry:#}");
    let journal = fixture.journal();
    let (_, replay) = replay_journal(&journal)?;
    assert_eq!(journal.records()[0].payload, original_intent);
    assert!(replay.cancelled && replay.cleaned && !replay.recapture_started);
    let transport = fixture.transport.0.lock().unwrap();
    assert_eq!(transport.launches.len(), 1);
    assert!(transport
        .controls
        .iter()
        .any(|request| request.signal == ControlSignal::Term));
    assert_eq!(transport.collections.len(), 1);
    Ok(())
}

#[test]
fn deadline_rejects_another_epoch_backward_ticks_or_a_different_timeout() -> Result<()> {
    let timeout = Duration::from_nanos(20);
    let original = AssignmentDeadline::new("a".repeat(64), 100, timeout)?;
    original.validate()?;
    assert_eq!(
        original.remaining_at(&"a".repeat(64), 107, timeout),
        Duration::from_nanos(13)
    );
    assert!(original
        .remaining_at(&"a".repeat(64), 120, timeout)
        .is_zero());
    assert!(original
        .remaining_at(&"a".repeat(64), 99, timeout)
        .is_zero());
    assert!(original
        .remaining_at(&"b".repeat(64), 107, timeout)
        .is_zero());
    assert!(original
        .remaining_at(&"a".repeat(64), 107, Duration::from_nanos(21))
        .is_zero());
    assert!(AssignmentDeadline::new("a".repeat(64), u64::MAX, timeout).is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn collect_crosses_original_deadline_then_commit_fails() -> Result<()> {
    let _clock = AssignmentTestClock::start();
    let fixture = admitted_revision_fixture()?;
    let transport = RevisionTransport {
        inner: fixture.transport.clone(),
        budget_stop: None,
        advance_during_collect: Some(fixture.command.timeout + Duration::from_secs(1)),
    };
    let dispatch = |transport: RevisionTransport| {
        SupervisedSshHost::configure(
            ExecutorSelection::ssh(target()),
            Some(trust(&fixture._temp)),
            |_| Ok(transport),
            Arc::new(RevisionOneShotCoordinator(
                fixture.coordinator.clone(),
                false,
            )),
        )?
        .dispatch_with_recapture_admission(
            &fixture.repo,
            fixture.identity(),
            &[PathBuf::from("src")],
            &fixture.command,
            &ProcessCancellation::new(),
            &|_| Ok(()),
            Some(&|_, _, _, _| panic!("elapsed collection deadline reached local admission")),
        )
    };
    FAIL_PHASE.with(|slot| slot.replace(Some("collection_committed".into())));
    let error = dispatch(transport).unwrap_err();
    assert!(format!("{error:#}").contains("publication failure: collection_committed"));
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.collection_pending && replay.cancelled && !replay.recapture_started);
    assert_eq!(fixture.transport.0.lock().unwrap().collections.len(), 1);
    let retry = dispatch(RevisionTransport {
        inner: fixture.transport.clone(),
        budget_stop: None,
        advance_during_collect: None,
    })
    .unwrap_err();
    assert!(format!("{retry:#}").contains("cancelled"));
    let (_, replay) = replay_journal(&fixture.journal())?;
    assert!(replay.cleaned && replay.cancelled && !replay.recapture_started);
    let transport = fixture.transport.0.lock().unwrap();
    assert_eq!(transport.launches.len(), 1);
    assert_eq!(transport.collections.len(), 2);
    assert_eq!(transport.collections[0].key, transport.collections[1].key);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn restart_rejects_same_translated_prompt_or_changed_cam_account() -> Result<()> {
    use crate::account_authority::install_pricing_account_fixture;
    use crate::mutation_taxonomy::{
        admit_assignment_child_process_intent, AssignmentProcessLaunchKind,
        ASSIGNMENT_CHILD_PROCESS_DUTY,
    };
    use crate::supervise::remote_cli::CandidateCoordinator;

    for change in [
        "unchanged",
        "prompt",
        "account",
        "missing_seal",
        "missing_proof",
    ] {
        let (fixture, _) = candidate_fixture()?;
        let run_id = format!("ssh-r4-restart-{}", random_identifier()?);
        let mut identity = fixture.identity();
        identity.run_id.clone_from(&run_id);
        let make_command = |freeze: bool| -> Result<ExternalAgentCommand> {
            let grant = admit_assignment_child_process_intent(
                &run_id,
                "assignment-4",
                3,
                Path::new("codex"),
                None,
                ASSIGNMENT_CHILD_PROCESS_DUTY,
            )?;
            let mut command = fixture
                .command
                .clone()
                .with_agent_lifecycle(&fixture.repo, "worker", &run_id, "assignment-4")
                .with_assignment_process_launch(
                    AssignmentProcessLaunchKind::AssignmentChild,
                    grant,
                );
            if freeze {
                command
                    .freeze_ssh_local_admission()
                    .map_err(anyhow::Error::msg)?;
            }
            Ok(command)
        };
        install_pricing_account_fixture(&run_id, "original-cam-account");
        fs::write(
            &fixture.command.prompt,
            b"edit the source\n- Run artifact root: /original\n",
        )?;
        let original = make_command(change != "missing_proof")?;
        let scopes = [PathBuf::from("src")];
        let manifest = CandidateCoordinator
            .prepare_for_scopes(&original, &scopes)?
            .manifest;
        let admissions = Cell::new(0);
        let admission = |_: &ExternalAgentCommand,
                         _: &ProcessCancellation,
                         _: Duration,
                         _: &mut dyn FnMut(
            &ExternalAgentCommand,
            &ProcessCancellation,
        ) -> Result<ExternalAgentRun>|
         -> Result<ExternalAgentRun> {
            admissions.set(admissions.get() + 1);
            bail!("matching original local proof reached the admission probe")
        };
        let dispatch = |command: &ExternalAgentCommand, admit: bool| {
            configure_candidate_fixture(&fixture, Arc::new(CandidateCoordinator))?
                .dispatch_with_recapture_admission(
                    &fixture.repo,
                    identity.clone(),
                    &scopes,
                    command,
                    &ProcessCancellation::new(),
                    &|_| Ok(()),
                    admit.then_some(&admission as &LocalRecaptureAdmission<'_>),
                )
        };
        fixture.transport.0.lock().unwrap().lost_launch = true;
        assert!(launch_may_have_started(
            &dispatch(&original, change != "missing_proof").unwrap_err()
        ));
        assert_eq!(admissions.get(), 0);
        let mut journal = RemoteJournal::open_or_initialize(
            repository_auth_writer(&fixture.repo)?.into_authenticator()?,
            &identity.journal_id()?,
        )?;
        let (intent, replay) = replay_journal(&journal)?;
        let recorded = intent.original_admission.context("durable local proof")?;
        assert_eq!(
            recorded.local_digest.as_ref().map(Digest::as_str),
            original.ssh_local_admission_digest().ok()
        );
        let wire = serde_json::to_string(&journal.records()[0].payload)?;
        assert!(!wire.contains("original-cam-account") && !wire.contains("/original"));
        assert!(!replay.collection_pending && !replay.recapture_started);
        drop(journal);
        drop(original);

        if change == "prompt" {
            fs::write(
                &fixture.command.prompt,
                b"edit the source\n- Run artifact root: /different\n",
            )?;
        }
        if change == "account" {
            install_pricing_account_fixture(&run_id, "different-cam-account");
        }
        let restarted = make_command(change != "missing_seal")?;
        assert_eq!(
            CandidateCoordinator
                .prepare_for_scopes(&restarted, &scopes)?
                .manifest
                .digest(),
            manifest.digest()
        );
        let retry = dispatch(&restarted, true).unwrap_err();
        let expected = match change {
            "unchanged" => "matching original local proof reached the admission probe",
            "missing_seal" => "lacks original pre-dispatch input receipts",
            "missing_proof" => "lacks a durable original local admission proof",
            _ => "original local admission differs",
        };
        assert!(
            format!("{retry:#}").contains(expected),
            "{change}: {retry:#}"
        );
        assert_eq!(admissions.get(), usize::from(change == "unchanged"));
        journal = RemoteJournal::open_or_initialize(
            repository_auth_writer(&fixture.repo)?.into_authenticator()?,
            &identity.journal_id()?,
        )?;
        let (_, replay) = replay_journal(&journal)?;
        assert!(replay.imported && replay.cleaned && !replay.recapture_started);
        let transport = fixture.transport.0.lock().unwrap();
        assert_eq!(transport.launches.len(), 1);
        assert_eq!(transport.cleanups, 1);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct RevisionTransport {
    inner: FakeTransport,
    budget_stop: Option<Arc<SiblingBudgetStop>>,
    advance_during_collect: Option<Duration>,
}

#[cfg(target_os = "linux")]
struct SiblingBudgetStop {
    ledger: RunBudgetLedger,
    sibling: Mutex<Option<crate::supervise_budget::BudgetReservationId>>,
}

#[cfg(target_os = "linux")]
impl SshTransport for RevisionTransport {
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
        if let Some(stop) = &self.budget_stop {
            let Some(sibling) = stop.sibling.lock().unwrap().take() else {
                return self.inner.wait(request);
            };
            assert_eq!(self.inner.0.lock().unwrap().launches.len(), 1);
            stop.ledger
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
        let receipt = self.inner.collect(request);
        if let Some(delay) = self.advance_during_collect {
            advance_assignment_clock(delay);
        }
        receipt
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
        let mut fixture = admitted_revision_fixture()?;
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
        let transport = RevisionTransport {
            inner: fixture.transport.clone(),
            budget_stop: Some(Arc::new(SiblingBudgetStop {
                ledger: ledger.clone(),
                sibling: Mutex::new(Some(sibling)),
            })),
            advance_during_collect: None,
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
