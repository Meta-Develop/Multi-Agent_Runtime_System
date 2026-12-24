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
