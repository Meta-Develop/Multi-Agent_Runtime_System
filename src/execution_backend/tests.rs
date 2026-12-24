use super::*;
use std::sync::Mutex;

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
        BackendKind::Tmux,
        "%1",
        Some(42),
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
        BackendKind::Tmux,
        "%1",
        None,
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

#[derive(Default)]
struct FakeBackend {
    sessions: Mutex<BTreeMap<String, Session>>,
    terminated: Mutex<Vec<String>>,
    sent: Mutex<Vec<(String, SessionInput)>>,
}

impl FakeBackend {
    fn insert(&self, agent: &str, state: SessionState) {
        self.sessions.lock().unwrap().insert(
            agent.to_owned(),
            Session {
                project: "proj".to_owned(),
                agent_id: agent.to_owned(),
                run_id: None,
                backend: BackendKind::Tmux,
                target: "%9".to_owned(),
                pid: Some(99),
                state,
            },
        );
    }
}

impl ExecutionBackend for std::sync::Arc<FakeBackend> {
    fn kind(&self) -> BackendKind {
        BackendKind::Tmux
    }

    fn spawn(&self, spec: &SessionSpec) -> Result<Session> {
        ensure!(
            !self.sessions.lock().unwrap().contains_key(&spec.agent_id),
            "agent exists"
        );
        self.insert(&spec.agent_id, SessionState::Running);
        Ok(self.sessions.lock().unwrap()[&spec.agent_id].clone())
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
        self.sessions.lock().unwrap().remove(id);
        Ok(())
    }

    fn inspect(&self, id: &str) -> Result<Option<Session>> {
        Ok(self.sessions.lock().unwrap().get(id).cloned())
    }

    fn list(&self) -> Result<Vec<Session>> {
        Ok(self.sessions.lock().unwrap().values().cloned().collect())
    }

    fn attach_plan(&self, _id: &str, _read_only: bool) -> Result<AttachPlan> {
        bail!("not attachable in tests")
    }
}

fn manager(root: &Path) -> (SessionManager, std::sync::Arc<FakeBackend>) {
    let backend = std::sync::Arc::new(FakeBackend::default());
    let store = SessionStore::new(root.join("sessions"), "proj").unwrap();
    (
        SessionManager::new(Box::new(backend.clone()), store),
        backend,
    )
}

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

#[test]
fn manager_stop_marks_record_and_is_idempotent_for_known_agents() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    manager.stop("a1").unwrap();
    manager.stop("a1").unwrap();
    assert_eq!(backend.terminated.lock().unwrap().len(), 2);
    assert!(manager.stop("never-existed").is_err());
    // A stopped agent id may be started again.
    manager.start(&spec("proj", "a1", cwd.path())).unwrap();
    assert_eq!(manager.list(false).unwrap().len(), 1);
}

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

#[test]
fn manager_terminates_a_session_it_cannot_record() {
    let root = tempfile::tempdir().unwrap();
    let cwd = tempfile::tempdir().unwrap();
    // A regular file where the project directory must go makes saving fail.
    std::fs::write(root.path().join("sessions"), "blocker").unwrap();
    let (manager, backend) = manager(root.path());
    let error = manager
        .start(&spec("proj", "a1", cwd.path()))
        .unwrap_err()
        .to_string();
    assert!(error.contains("could not be saved"), "{error}");
    assert_eq!(*backend.terminated.lock().unwrap(), vec!["a1".to_owned()]);
    assert!(backend.sessions.lock().unwrap().is_empty());
}

#[test]
fn manager_pause_and_resume_check_the_observed_state() {
    let root = tempfile::tempdir().unwrap();
    let (manager, backend) = manager(root.path());
    backend.insert("a1", SessionState::Paused);
    assert!(manager
        .pause("a1")
        .unwrap_err()
        .to_string()
        .contains("it is paused"));
    backend.insert("a1", SessionState::Running);
    assert!(manager
        .resume("a1")
        .unwrap_err()
        .to_string()
        .contains("it is running"));
    backend.insert("a1", SessionState::Exited { exit_code: Some(1) });
    assert!(manager.pause("a1").is_err());
    assert!(manager.pause("missing").is_err());
    // The fake backend uses the trait defaults, which report no support.
    backend.insert("a1", SessionState::Running);
    assert!(manager
        .pause("a1")
        .unwrap_err()
        .to_string()
        .contains("does not support pause"));
}
