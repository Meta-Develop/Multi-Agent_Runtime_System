use super::*;

fn spec(project: &str, agent: &str, cwd: &Path) -> SessionSpec {
    SessionSpec {
        project: project.to_owned(),
        agent_id: agent.to_owned(),
        run_id: Some("run-1".to_owned()),
        cwd: cwd.to_path_buf(),
        argv: vec!["sh".to_owned(), "-c".to_owned(), "cat".to_owned()],
        env: BTreeMap::new(),
        containment: Containment::None,
    }
}

fn handle(agent: &str, target: &str, pid: Option<u32>) -> Session {
    Session {
        project: "proj".to_owned(),
        agent_id: agent.to_owned(),
        run_id: Some("run-1".to_owned()),
        backend: BackendKind::Tmux,
        instance: "tmux-test".to_owned(),
        target: target.to_owned(),
        pid,
        state: SessionState::Running,
        generation: Some("g-test".to_owned()),
    }
}

#[test]
fn identifiers_are_restricted_to_a_target_safe_alphabet() {
    for valid in ["a", "agent-01", "A_b-9", "0abc"] {
        assert!(validate_identifier("id", valid).is_ok(), "{valid}");
    }
    for invalid in [
        "", "-a", "_a", "a b", "a:b", "a.b", "a|b", "a;b", "a/b", "é", "a\n", "=a", "%1",
    ] {
        assert!(validate_identifier("id", invalid).is_err(), "{invalid:?}");
    }
    assert!(validate_identifier("id", &"a".repeat(MAX_ID_BYTES)).is_ok());
    assert!(validate_identifier("id", &"a".repeat(MAX_ID_BYTES + 1)).is_err());
}

#[test]
fn spec_validation_rejects_unsafe_commands_and_environment() {
    let directory = tempfile::tempdir().unwrap();
    let base = spec("proj", "agent", directory.path());
    assert!(base.validate().is_ok());

    let mut relative = base.clone();
    relative.cwd = PathBuf::from("relative");
    assert!(relative.validate().is_err());

    let mut missing = base.clone();
    missing.cwd = directory.path().join("missing");
    assert!(missing.validate().is_err());

    let mut empty = base.clone();
    empty.argv.clear();
    assert!(empty.validate().is_err());

    let mut flag = base.clone();
    flag.argv = vec!["-c".to_owned()];
    assert!(flag.validate().is_err());

    let mut nul = base.clone();
    nul.argv.push("a\0b".to_owned());
    assert!(nul.validate().is_err());

    let mut env_name = base.clone();
    env_name.env.insert("BAD-NAME".to_owned(), "x".to_owned());
    assert!(env_name.validate().is_err());

    let mut env_value = base.clone();
    env_value.env.insert("GOOD".to_owned(), "a\0".to_owned());
    assert!(env_value.validate().is_err());

    let mut bad_agent = base;
    bad_agent.agent_id = "a:b".to_owned();
    assert!(bad_agent.validate().is_err());
}

#[test]
fn backend_and_key_names_parse_with_clear_errors() {
    assert_eq!("tmux".parse::<BackendKind>().unwrap(), BackendKind::Tmux);
    for planned in ["native-pty", "container"] {
        let error = planned.parse::<BackendKind>().unwrap_err().to_string();
        assert!(error.contains("planned but not implemented"), "{error}");
    }
    assert!("screen"
        .parse::<BackendKind>()
        .unwrap_err()
        .to_string()
        .contains("unknown execution backend"));
    assert_eq!("Ctrl-C".parse::<SessionKey>().unwrap(), SessionKey::CtrlC);
    assert_eq!("esc".parse::<SessionKey>().unwrap(), SessionKey::Escape);
    assert!("F12".parse::<SessionKey>().is_err());
    assert!("C-a ; kill-server".parse::<SessionKey>().is_err());
}

#[test]
fn input_validation_bounds_size_and_rejects_nul() {
    assert!(SessionInput::line("ok").validate().is_ok());
    assert!(SessionInput::default().validate().is_err());
    assert!(SessionInput::line("a\0b").validate().is_err());
    assert!(SessionInput::line("x".repeat(MAX_INPUT_BYTES + 1))
        .validate()
        .is_err());
    let keys_only = SessionInput {
        text: String::new(),
        keys: vec![SessionKey::CtrlC],
    };
    assert!(keys_only.validate().is_ok());
}

#[test]
fn terminal_text_loses_control_sequences_but_keeps_layout() {
    assert_eq!(
        sanitize_terminal_text("a\u{1b}[31mred\u{7}\tb\r\n\u{9b}c\u{0}"),
        "a[31mred\tb\nc"
    );
}

#[test]
fn project_ids_are_stable_valid_and_distinguish_same_named_checkouts() {
    let root = tempfile::tempdir().unwrap();
    let first = root.path().join("one").join("My Repo!");
    let second = root.path().join("two").join("My Repo!");
    std::fs::create_dir_all(&first).unwrap();
    std::fs::create_dir_all(&second).unwrap();
    let first_id = project_id_for_repo(&first).unwrap();
    assert_eq!(first_id, project_id_for_repo(&first).unwrap());
    assert_ne!(first_id, project_id_for_repo(&second).unwrap());
    assert!(first_id.starts_with("my-repo-"), "{first_id}");
    validate_identifier("project", &first_id).unwrap();
    assert!(project_id_for_repo(&root.path().join("missing")).is_err());
}

#[test]
fn attach_command_is_shell_quoted_for_ssh_use() {
    let plan = AttachPlan {
        program: PathBuf::from("/usr/bin/tmux"),
        args: vec!["-L".to_owned(), "it's mine".to_owned(), ";".to_owned()],
        remove_env: vec![],
        clear_env: false,
        env: Vec::new(),
    };
    assert_eq!(
        plan.display_command(),
        "/usr/bin/tmux -L 'it'\\''s mine' ';'"
    );
}

#[test]
fn store_round_trips_and_refuses_active_overwrite_and_foreign_projects() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let store = SessionStore::new(root.path().join("sessions"), "proj").unwrap();
    assert!(store.list().unwrap().is_empty());
    assert!(store.load("a1").unwrap().is_none());

    let record = SessionRecord::launched(
        &spec("proj", "a1", cwd.path()),
        &handle("a1", "%1", Some(42)),
        "tmux-test".to_owned(),
        7,
    );
    store.insert_new(&record).unwrap();
    assert_eq!(store.load("a1").unwrap().unwrap(), record);
    assert!(store.insert_new(&record).is_err(), "active record is kept");

    let mut stopped = record.clone();
    stopped.status = RecordStatus::Stopped;
    store.save(&stopped).unwrap();
    store.insert_new(&record).unwrap();

    let other = SessionStore::new(root.path().join("sessions"), "other").unwrap();
    assert!(other.save(&record).is_err());
    assert!(store.load("../escape").is_err());
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn store_rejects_corrupt_and_misplaced_records() {
    let root = tempfile::tempdir().unwrap();
    let store = SessionStore::new(root.path(), "proj").unwrap();
    std::fs::create_dir_all(store.dir()).unwrap();
    std::fs::write(store.dir().join("bad.json"), "{not json").unwrap();
    assert!(store.load("bad").is_err());
    assert!(store.list().is_err());

    let cwd = tempfile::tempdir().unwrap();
    let record = SessionRecord::launched(
        &spec("proj", "real", cwd.path()),
        &handle("real", "%1", None),
        "tmux-test".to_owned(),
        1,
    );
    std::fs::write(
        store.dir().join("alias.json"),
        serde_json::to_string(&record).unwrap(),
    )
    .unwrap();
    let error = store.load("alias").unwrap_err().to_string();
    assert!(error.contains("does not match its location"), "{error}");

    let mut unknown: serde_json::Value = serde_json::to_value(&record).unwrap();
    unknown["surprise"] = serde_json::Value::Bool(true);
    std::fs::write(store.dir().join("extra.json"), unknown.to_string()).unwrap();
    assert!(store.load("extra").is_err());
}

#[cfg(unix)]
#[test]
fn store_does_not_follow_symlinked_records() {
    let root = tempfile::tempdir().unwrap();
    let store = SessionStore::new(root.path(), "proj").unwrap();
    std::fs::create_dir_all(store.dir()).unwrap();
    let outside = root.path().join("outside.json");
    std::fs::write(&outside, "{}").unwrap();
    std::os::unix::fs::symlink(&outside, store.dir().join("link.json")).unwrap();
    assert!(store.load("link").is_err());
}

#[cfg(unix)]
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    Arc, Mutex,
};

#[cfg(unix)]
#[derive(Default)]
struct FakeBackend {
    next_generation: AtomicU32,
    fail_terminate: AtomicBool,
    replace_after_list: AtomicBool,
    sessions: Mutex<BTreeMap<String, Session>>,
    terminated: Mutex<Vec<String>>,
    sent: Mutex<Vec<(String, SessionInput)>>,
    store: Mutex<Option<SessionStore>>,
    observed_launch: Mutex<Option<SessionRecord>>,
    block_record_on_spawn: AtomicBool,
}

#[cfg(unix)]
impl FakeBackend {
    fn insert(&self, agent: &str, state: SessionState) {
        self.sessions.lock().unwrap().insert(
            agent.to_owned(),
            Session {
                project: "proj".to_owned(),
                agent_id: agent.to_owned(),
                run_id: None,
                backend: BackendKind::Tmux,
                instance: "tmux-test".to_owned(),
                target: "%9".to_owned(),
                pid: Some(TEST_ABSENT_PID),
                state,
                generation: Some(format!(
                    "g{}",
                    self.next_generation.fetch_add(1, Ordering::SeqCst)
                )),
            },
        );
    }
}

#[cfg(unix)]
impl ExecutionBackend for Arc<FakeBackend> {
    fn kind(&self) -> BackendKind {
        BackendKind::Tmux
    }

    fn instance_id(&self) -> Result<String> {
        Ok("tmux-test".to_owned())
    }

    fn tmux_socket_path(&self) -> Result<Option<PathBuf>> {
        Ok(Some(PathBuf::from("/private-test/mars.sock")))
    }

    fn spawn_with_generation(
        &self,
        spec: &SessionSpec,
        generation: &SessionGeneration,
    ) -> Result<Session> {
        ensure!(
            !self.sessions.lock().unwrap().contains_key(&spec.agent_id),
            "agent exists"
        );
        self.insert(&spec.agent_id, SessionState::Running);
        if let Some(store) = self.store.lock().unwrap().as_ref() {
            *self.observed_launch.lock().unwrap() = store.load(&spec.agent_id)?;
            if self.block_record_on_spawn.load(Ordering::SeqCst) {
                std::fs::create_dir_all(store.dir().join(format!("{}.json", spec.agent_id)))?;
            }
        }
        let mut sessions = self.sessions.lock().unwrap();
        let session = sessions.get_mut(&spec.agent_id).unwrap();
        session.run_id.clone_from(&spec.run_id);
        session.generation = Some(generation.as_str().to_owned());
        Ok(session.clone())
    }

    fn send(&self, id: &str, input: &SessionInput) -> Result<()> {
        self.sent
            .lock()
            .unwrap()
            .push((id.to_owned(), input.clone()));
        Ok(())
    }

    fn capture(&self, _id: &str, _lines: usize) -> Result<String> {
        Ok("out\n".to_owned())
    }

    fn terminate(&self, id: &str) -> Result<()> {
        self.terminated.lock().unwrap().push(id.to_owned());
        ensure!(
            !self.fail_terminate.load(Ordering::SeqCst),
            "terminate refused"
        );
        self.sessions.lock().unwrap().remove(id);
        Ok(())
    }

    fn terminate_session(&self, expected: &Session) -> Result<()> {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.get(&expected.agent_id) != Some(expected) {
            return Ok(());
        }
        self.terminated
            .lock()
            .unwrap()
            .push(expected.agent_id.clone());
        ensure!(
            !self.fail_terminate.load(Ordering::SeqCst),
            "terminate refused"
        );
        sessions.remove(&expected.agent_id);
        Ok(())
    }

    fn inspect(&self, id: &str) -> Result<Option<Session>> {
        Ok(self.sessions.lock().unwrap().get(id).cloned())
    }

    fn list(&self) -> Result<Vec<Session>> {
        let snapshot: Vec<_> = self.sessions.lock().unwrap().values().cloned().collect();
        if self.replace_after_list.swap(false, Ordering::SeqCst) {
            self.insert("a1", SessionState::Running);
        }
        Ok(snapshot)
    }

    fn attach_plan(&self, _id: &str, _read_only: bool) -> Result<AttachPlan> {
        bail!("not attachable in tests")
    }
}

#[cfg(unix)]
fn manager(root: &Path) -> (SessionManager, Arc<FakeBackend>) {
    let backend = Arc::new(FakeBackend::default());
    let store = SessionStore::new(root.join("sessions"), "proj").unwrap();
    let manager = SessionManager::new(Box::new(backend.clone()), store).unwrap();
    *backend.store.lock().unwrap() = Some(manager.store().clone());
    (manager, backend)
}

#[cfg(unix)]
#[test]
fn manager_reconciles_live_lost_stopped_and_unrecorded_sessions() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    for agent in ["alive", "vanished", "finished"] {
        manager.start(&spec("proj", agent, cwd.path())).unwrap();
    }
    manager.stop("finished").unwrap();
    // The backend restarts and forgets `vanished`; a stray session appears.
    backend.sessions.lock().unwrap().remove("vanished");
    backend.insert("stray", SessionState::Running);

    let rows = manager.list(false).unwrap();
    let state_of = |agent: &str| {
        rows.iter()
            .find(|row| row.agent_id == agent)
            .map(|row| (row.state.label(), row.recorded))
    };
    assert_eq!(state_of("alive"), Some(("running", true)));
    assert_eq!(state_of("vanished"), Some(("lost", true)));
    assert_eq!(state_of("stray"), Some(("running", false)));
    assert_eq!(state_of("finished"), None);

    let all = manager.list(true).unwrap();
    assert!(all
        .iter()
        .any(|row| row.agent_id == "finished" && row.state == SessionState::Stopped));
    let json = serde_json::to_value(&all).unwrap();
    assert!(json
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["agent_id"] == "vanished" && row["state"] == "lost"));
}

#[cfg(unix)]
#[test]
fn manager_stop_marks_record_and_is_idempotent_for_known_agents() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    manager.stop("a1").unwrap();
    manager.stop("a1").unwrap();
    assert_eq!(backend.terminated.lock().unwrap().len(), 1);
    assert!(manager.stop("never-existed").is_err());
    // A stopped agent id may be started again.
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    assert_eq!(manager.list(false).unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
fn manager_relaunches_an_agent_whose_session_was_lost() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    backend.sessions.lock().unwrap().clear();
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    assert_eq!(manager.list(false).unwrap()[0].state, SessionState::Running);
}

#[cfg(unix)]
#[test]
fn manager_terminates_a_session_it_cannot_record() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    backend.block_record_on_spawn.store(true, Ordering::SeqCst);
    let error = manager
        .start(&spec("proj", "a1", cwd.path()))
        .unwrap_err()
        .to_string();
    assert!(error.contains("could not be saved"), "{error}");
    assert_eq!(*backend.terminated.lock().unwrap(), vec!["a1".to_owned()]);
    assert!(backend.sessions.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn manager_reports_a_failed_cleanup_after_a_failed_record_write() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    backend.block_record_on_spawn.store(true, Ordering::SeqCst);
    backend.fail_terminate.store(true, Ordering::SeqCst);
    let error = format!(
        "{:#}",
        manager.start(&spec("proj", "a1", cwd.path())).unwrap_err()
    );
    assert!(error.contains("could not be saved"), "{error}");
    assert!(error.contains("could not be terminated"), "{error}");
    assert!(error.contains("may still be running"), "{error}");
}

#[cfg(unix)]
#[test]
fn stop_surfaces_termination_and_record_failures() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    backend.fail_terminate.store(true, Ordering::SeqCst);
    assert!(manager.stop("a1").is_err());
    // A refused termination must not mark the record stopped.
    assert_eq!(manager.list(false).unwrap()[0].state, SessionState::Running);
}

#[cfg(unix)]
#[test]
fn record_updates_are_fenced_to_the_session_generation() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, _backend) = manager(root.path());
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    let store = manager.store();
    let first = store.load("a1").unwrap().unwrap();
    // The agent is restarted: a newer incarnation replaces the record.
    let mut newer = first.clone();
    newer.generation = Some("g-newer".to_owned());
    store.save(&newer).unwrap();
    // A stale stop (which read the first incarnation) must not overwrite it.
    let error = store
        .update_fenced(&first, |record| {
            record.status = RecordStatus::Stopped;
        })
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("no longer matches the expected session"),
        "{error}"
    );
    assert_eq!(
        store.load("a1").unwrap().unwrap().status,
        RecordStatus::Active
    );
    store
        .update_fenced(&newer, |record| record.stopped_ms = Some(1))
        .unwrap();
    let mut legacy = newer;
    legacy.generation = None;
    store.save(&legacy).unwrap();
    assert!(store
        .update_fenced(&legacy, |record| record.stopped_ms = Some(2))
        .is_err());
}

#[cfg(unix)]
#[test]
fn concurrent_start_and_stop_never_leave_a_stopped_record_over_a_live_session() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    let manager = Arc::new(manager);
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    let workers: Vec<_> = (0..4)
        .map(|worker| {
            let manager = Arc::clone(&manager);
            let cwd = cwd.path().to_path_buf();
            std::thread::spawn(move || {
                for _ in 0..25 {
                    if worker % 2 == 0 {
                        let _ = manager.stop("a1");
                    } else {
                        let _ = manager.start(&spec("proj", "a1", &cwd));
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    let record = manager.store().load("a1").unwrap().unwrap();
    let live = backend.sessions.lock().unwrap().get("a1").cloned();
    match live {
        Some(session) => {
            assert_eq!(record.status, RecordStatus::Active);
            assert_eq!(record.generation, session.generation);
        }
        None => assert_eq!(record.status, RecordStatus::Stopped),
    }
}

#[cfg(unix)]
#[test]
fn manager_surfaces_an_unsupported_pause_or_resume() {
    let root = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    backend.insert("a1", SessionState::Running);
    assert!(manager
        .pause("a1")
        .unwrap_err()
        .to_string()
        .contains("does not support pause"));
    backend.insert("a1", SessionState::Paused);
    assert!(manager
        .resume("a1")
        .unwrap_err()
        .to_string()
        .contains("does not support resume"));
}

#[cfg(unix)]
fn managed(root: &Path) -> (ManagedSessions, Arc<FakeBackend>) {
    git2::Repository::init(root).unwrap();
    let registry = crate::agent_lifecycle::AgentRegistry::open(root).unwrap();
    let (manager, backend) = manager(&root.join(".sessions-test"));
    (ManagedSessions::new(registry, manager), backend)
}

#[cfg(unix)]
#[test]
fn reattach_classifies_every_kind_of_session_without_adopting_strangers() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().canonicalize().unwrap();
    let (sessions, backend) = managed(&repo);
    let manager = sessions.manager();
    for agent in ["plain", "vanished"] {
        manager.start(&spec("proj", agent, &repo)).unwrap();
    }
    backend.sessions.lock().unwrap().remove("vanished");
    backend.insert("done", SessionState::Exited { exit_code: Some(0) });
    backend.insert("stranger", SessionState::Running);

    let report = sessions.reattach().unwrap();
    let outcome = |agent: &str| {
        let session = report
            .sessions
            .iter()
            .find(|session| session.agent_id == agent)
            .unwrap_or_else(|| panic!("{agent} missing from {report:?}"));
        serde_json::to_value(&session.outcome).unwrap()["outcome"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(outcome("plain"), "unmanaged");
    assert_eq!(outcome("vanished"), "lost");
    assert_eq!(outcome("done"), "exited");
    assert_eq!(outcome("stranger"), "unrecorded");
    // A stranger is reported, never recorded or registered.
    assert!(manager.store().load("stranger").unwrap().is_none());
    assert_eq!(report.failures().count(), 0);
}

#[cfg(unix)]
#[test]
fn a_managed_launch_is_torn_down_when_it_cannot_be_registered() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().canonicalize().unwrap();
    let (sessions, backend) = managed(&repo);
    let metadata =
        crate::agent_lifecycle::AgentLaunchMetadata::new(&repo, "worker", "run-1", "task-1")
            .unwrap();
    // The fake workload PID does not exist, so registration cannot identify it.
    let launch = ManagedLaunch {
        metadata,
        agent_id: "m1".to_owned(),
        cwd: repo.clone(),
        argv: vec!["sleep".to_owned(), "60".to_owned()],
        env: BTreeMap::new(),
        containment: Containment::None,
    };
    let error = format!("{:#}", sessions.launch(&launch).unwrap_err());
    assert!(error.contains("agent registry"), "{error}");
    assert!(
        backend.sessions.lock().unwrap().is_empty(),
        "session was left running"
    );
    assert_eq!(
        backend
            .terminated
            .lock()
            .unwrap()
            .contains(&"m1".to_owned()),
        cfg!(target_os = "linux")
    );
    // Nothing active remains recorded.
    assert!(sessions.manager().list(false).unwrap().is_empty());

    // Refusals happen before anything is spawned.
    let outside = tempfile::tempdir().unwrap();
    let mut escaping = launch.clone();
    escaping.cwd = outside.path().to_path_buf();
    assert!(sessions
        .launch(&escaping)
        .unwrap_err()
        .to_string()
        .contains("inside the repository"));
    let mut bad_run = launch;
    bad_run.metadata.run_id = "run with spaces".to_owned();
    assert!(sessions.launch(&bad_run).is_err());
}

#[cfg(unix)]
#[test]
fn a_recovery_candidate_does_not_adopt_a_replacement_generation() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().canonicalize().unwrap();
    let (sessions, backend) = managed(&repo);
    let manager = sessions.manager();
    manager.start(&spec("proj", "a1", &repo)).unwrap();
    let mut old = manager.store().load("a1").unwrap().unwrap();
    old.managed = Some(ManagedBinding {
        role: "worker".to_owned(),
        task_id: "task-1".to_owned(),
        parent: None,
        registered_pid: Some(TEST_ABSENT_PID),
        registered_start_time: Some("old-token".to_owned()),
    });
    manager.store().save(&old).unwrap();
    backend.replace_after_list.store(true, Ordering::SeqCst);
    let report = sessions.reattach().unwrap();
    let replacement = backend.inspect("a1").unwrap().unwrap();
    assert_ne!(replacement.generation, old.generation);
    assert_eq!(report.sessions[0].outcome, ReattachOutcome::Unrecorded);
    assert_eq!(manager.store().load("a1").unwrap(), Some(old.clone()));
    manager.stop("a1").unwrap();
    assert_eq!(manager.store().load("a1").unwrap(), Some(old));
}

#[cfg(unix)]
#[test]
fn a_managed_cwd_cannot_escape_through_a_symlink() {
    let root = tempfile::tempdir().unwrap();
    let repo = root.path().canonicalize().unwrap();
    let (sessions, backend) = managed(&repo);
    let outside = tempfile::tempdir().unwrap();
    let link = repo.join("escape");
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();
    let metadata =
        crate::agent_lifecycle::AgentLaunchMetadata::new(&repo, "worker", "run-1", "task-1")
            .unwrap();
    let result = sessions.launch(&ManagedLaunch {
        metadata,
        agent_id: "a1".to_owned(),
        cwd: link,
        argv: vec!["cat".to_owned()],
        env: BTreeMap::new(),
        containment: Containment::None,
    });
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("inside the repository"));
    assert_eq!(backend.next_generation.load(Ordering::SeqCst), 0);
}

#[cfg(unix)]
#[test]
fn a_managed_generation_is_durable_before_backend_activation() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    let binding = ManagedBinding {
        role: "worker".to_owned(),
        task_id: "task-1".to_owned(),
        parent: None,
        registered_pid: None,
        registered_start_time: None,
    };
    let _guard = manager.lock("a1").unwrap();
    let (session, record) = manager
        .start_locked(&spec("proj", "a1", cwd.path()), Some(binding))
        .unwrap();
    let observed = backend.observed_launch.lock().unwrap();
    let pending = observed.as_ref().unwrap();
    assert_eq!(pending.status, RecordStatus::Launching);
    assert!(pending.target.is_empty());
    assert!(pending.socket_path.is_some());
    assert!(pending.matches(&session, manager.instance()));
    assert_eq!(record.status, RecordStatus::Active);
    assert_eq!(record.target, session.target);
    assert_eq!(record.generation, pending.generation);
    let mut different = session;
    different.generation = Some("different".to_owned());
    assert!(!pending.matches(&different, manager.instance()));
}

#[cfg(target_os = "linux")]
#[test]
fn a_lost_managed_record_with_a_live_workload_blocks_replacement() -> Result<()> {
    let root = tempfile::tempdir()?;
    let cwd = tempfile::tempdir()?;
    let (manager, backend) = manager(root.path());
    let spec = spec("proj", "a1", cwd.path());
    let pid = std::process::id();
    let mut record = SessionRecord::launched(
        &spec,
        &handle("a1", "%1", Some(pid)),
        manager.instance().to_owned(),
        1,
    );
    record.managed = Some(ManagedBinding {
        role: "worker".to_owned(),
        task_id: "task-1".to_owned(),
        parent: None,
        registered_pid: Some(pid),
        registered_start_time: Some(crate::agent_lifecycle::process_start_time(pid)?),
    });
    manager.store().save(&record)?;
    assert!(manager
        .start(&spec)
        .unwrap_err()
        .to_string()
        .contains("registered live workload"));
    assert_eq!(manager.store().load("a1")?, Some(record));
    assert!(backend.list()?.is_empty());
    Ok(())
}
