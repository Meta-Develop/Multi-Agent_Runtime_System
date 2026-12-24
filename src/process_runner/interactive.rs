//! Interactive launch through an [`ExecutionBackend`](crate::execution_backend)
//! under the same admission rules as [`run_process`](super::run_process).
//!
//! `run_process` is the only path that can establish verified containment.
//! An interactive terminal session cannot, so this entry point accepts a
//! [`ProcessSpec`] only when the caller has explicitly chosen the
//! trusted-compatibility policy, never the default
//! [`ContainmentPolicy::Required`], and it passes the spec's lifecycle
//! identity through the managed-session path (role/model admission, agent
//! registry registration, durable audit record, supervisor reattachment).

use super::{
    ContainmentPolicy, EnvironmentMode, ProcessCommand, ProcessSpec, SideEffectConfinementProfile,
    StdinMode,
};
use crate::execution_backend::{Containment, ManagedLaunch, ManagedSessions, SessionListing};
use anyhow::{bail, ensure, Context, Result};
use std::collections::BTreeMap;

/// Launch `spec` as a managed interactive session named `agent_id`.
///
/// Refused unless:
/// * `spec.containment` is [`ContainmentPolicy::TrustedBestEffort`] (the
///   caller accepts that tmux provides no containment),
/// * the command is a direct program invocation (no shell string),
/// * the environment is an explicit `ClearAndSet` map (the caller's own
///   environment is never inherited into the terminal),
/// * `spec.agent_lifecycle` carries the run/task/role identity.
///
/// The session outlives this call and is completed by its operator. Deadlines,
/// captured stdin/output files, private runtime projections and other contained
/// runner capabilities cannot be transferred to this contract.
pub fn launch_interactive_session(
    spec: &ProcessSpec,
    agent_id: &str,
    sessions: &ManagedSessions,
) -> Result<SessionListing> {
    ensure!(
        spec.containment == ContainmentPolicy::TrustedBestEffort,
        "interactive sessions cannot provide the verified containment that ContainmentPolicy::Required demands; \
         choose ContainmentPolicy::TrustedBestEffort explicitly or use run_process"
    );
    ensure!(
        spec.side_effects == SideEffectConfinementProfile::TrustedCompatibility,
        "interactive sessions cannot enforce a side-effect confinement profile"
    );
    ensure!(
        spec.timeout.is_none()
            && spec.absolute_deadline.is_none()
            && spec.active_session_wall_deadline.is_none()
            && spec.active_session_unix_deadline_millis.is_none(),
        "interactive sessions require operator-managed completion, not a captured-runner deadline"
    );
    ensure!(
        matches!(spec.stdin, StdinMode::Inherit)
            && spec.stdout.tee_path.is_none()
            && spec.stderr.tee_path.is_none()
            && spec.nested_usage.is_none(),
        "interactive sessions use terminal I/O, not captured stdin, output files or usage journals"
    );
    ensure!(
        !spec.private_runtime_home
            && !spec.private_runtime_codex_home
            && !spec.private_runtime_grok_home
            && !spec.private_runtime_cursor_home
            && !spec.grok_worker_continuation
            && spec.staged_codex_home.is_none()
            && spec.read_only_input_snapshots.is_empty()
            && spec.pinned_direct.is_none()
            && spec.mechanical_executor_proof.is_none(),
        "interactive sessions cannot transfer contained-runner capabilities"
    );
    #[cfg(target_os = "linux")]
    ensure!(
        spec.private_runtime_files.is_empty(),
        "interactive sessions cannot project private runtime files"
    );
    ensure!(
        !spec.active_session_low_load
            && spec.active_session_gate_config.is_none()
            && spec.active_session_gate_run_dir.is_none(),
        "interactive sessions cannot enforce contained-runner active-session monitoring"
    );
    let metadata = spec
        .agent_lifecycle
        .clone()
        .context("an interactive session requires agent lifecycle identity")?;
    let argv = match &spec.command {
        ProcessCommand::Direct { program, args } => std::iter::once(program.as_os_str())
            .chain(args.iter().map(|argument| argument.as_os_str()))
            .map(|argument| {
                argument
                    .to_str()
                    .map(str::to_owned)
                    .context("interactive command arguments must be UTF-8")
            })
            .collect::<Result<Vec<_>>>()?,
        ProcessCommand::Shell { .. } => {
            bail!("interactive sessions run a program directly, never a shell string")
        }
    };
    let mut environment = spec.environment.clone();
    super::stamp_agent_lifecycle_environment(&mut environment, &metadata);
    let env: BTreeMap<String, String> = match &environment {
        EnvironmentMode::ClearAndSet(variables) => variables.clone(),
        EnvironmentMode::Inherit | EnvironmentMode::InheritAndSet(_) => {
            bail!("interactive sessions start from a minimal environment; use EnvironmentMode::ClearAndSet")
        }
    };
    sessions.launch(&ManagedLaunch {
        metadata,
        agent_id: agent_id.to_owned(),
        cwd: spec.current_dir.clone(),
        argv,
        env,
        containment: Containment::None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent_lifecycle::{AgentLaunchMetadata, AgentRegistry},
        execution_backend::{
            AttachPlan, BackendKind, ExecutionBackend, Session, SessionGeneration, SessionInput,
            SessionManager, SessionSpec, SessionStore,
        },
    };

    /// Backend that must never be reached: every refusal happens before spawn.
    struct Unreachable(std::path::PathBuf);

    impl ExecutionBackend for Unreachable {
        fn kind(&self) -> BackendKind {
            BackendKind::Tmux
        }
        fn instance_id(&self) -> Result<String> {
            Ok("interactive-unit-fixture".into())
        }
        fn tmux_socket_path(&self) -> Result<Option<std::path::PathBuf>> {
            Ok(Some(self.0.clone()))
        }
        fn spawn_with_generation(
            &self,
            spec: &SessionSpec,
            _generation: &SessionGeneration,
        ) -> Result<Session> {
            assert_eq!(spec.run_id.as_deref(), Some("run-1"));
            assert_eq!(spec.argv, ["sh", "-c", "cat"]);
            assert_eq!(spec.containment, Containment::None);
            assert_eq!(spec.env[crate::agent_lifecycle::MARS_RUN_ID_ENV], "run-1");
            assert_eq!(spec.env[crate::agent_lifecycle::MARS_TASK_ID_ENV], "task-1");
            bail!("spawn must not be reached")
        }
        fn send(&self, _id: &str, _input: &SessionInput) -> Result<()> {
            bail!("unreachable")
        }
        fn capture(&self, _id: &str, _lines: usize) -> Result<String> {
            bail!("unreachable")
        }
        fn terminate(&self, _id: &str) -> Result<()> {
            Ok(())
        }
        fn terminate_session(&self, _expected: &Session) -> Result<()> {
            bail!("unreachable")
        }
        fn inspect(&self, _id: &str) -> Result<Option<Session>> {
            Ok(None)
        }
        fn list(&self) -> Result<Vec<Session>> {
            Ok(Vec::new())
        }
        fn attach_plan(&self, _id: &str, _read_only: bool) -> Result<AttachPlan> {
            bail!("unreachable")
        }
    }

    fn sessions(repo: &std::path::Path) -> ManagedSessions {
        git2::Repository::init(repo).unwrap();
        let registry = AgentRegistry::open(repo).unwrap();
        let store = SessionStore::new(repo.join("sessions"), "proj").unwrap();
        ManagedSessions::new(
            registry,
            SessionManager::new(Box::new(Unreachable(repo.join("fixture.sock"))), store).unwrap(),
        )
    }

    fn spec(repo: &std::path::Path) -> ProcessSpec {
        let metadata = AgentLaunchMetadata::new(repo, "worker", "run-1", "task-1").unwrap();
        ProcessSpec::direct("interactive", "sh", ["-c", "cat"], repo, 1024)
            .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
            .with_agent_lifecycle(metadata)
            .with_containment(ContainmentPolicy::TrustedBestEffort)
    }

    fn refusal(spec: &ProcessSpec, sessions: &ManagedSessions) -> String {
        format!(
            "{:#}",
            crate::external_agent::launch_external_agent_interactive(spec, "agent-1", sessions)
                .unwrap_err()
        )
    }

    #[test]
    fn interactive_launch_is_refused_unless_every_precondition_is_explicit() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().canonicalize().unwrap();
        let sessions = sessions(&repo);

        let mut required = spec(&repo);
        required.containment = ContainmentPolicy::Required;
        assert!(refusal(&required, &sessions).contains("verified containment"));

        let mut no_identity = spec(&repo);
        no_identity.agent_lifecycle = None;
        assert!(refusal(&no_identity, &sessions).contains("lifecycle identity"));

        let mut shell = spec(&repo);
        shell.command = ProcessCommand::Shell {
            shell: super::super::Shell::UnixSh,
            command: "cat".to_owned(),
        };
        assert!(refusal(&shell, &sessions).contains("never a shell string"));

        let inherited = spec(&repo).with_environment(EnvironmentMode::Inherit);
        assert!(refusal(&inherited, &sessions).contains("minimal environment"));
    }

    #[test]
    fn a_repository_mismatch_is_refused_before_spawn() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().canonicalize().unwrap();
        let sessions = sessions(&repo);
        let other = tempfile::tempdir().unwrap();
        git2::Repository::init(other.path()).unwrap();
        let other = other.path().canonicalize().unwrap();
        let message = refusal(&spec(&other), &sessions);
        assert!(
            message.contains("does not match registry repository"),
            "{message}"
        );
    }

    #[test]
    fn captured_runner_capabilities_are_never_silently_dropped() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().canonicalize().unwrap();
        let sessions = sessions(&repo);
        let base = spec(&repo);

        let timed = base
            .clone()
            .with_timeout(Some(std::time::Duration::from_secs(1)));
        assert!(refusal(&timed, &sessions).contains("operator-managed completion"));
        for stdin in [
            StdinMode::Null,
            StdinMode::Bytes(vec![1]),
            StdinMode::Interactive,
        ] {
            let mut captured = base.clone();
            captured.stdin = stdin;
            assert!(refusal(&captured, &sessions).contains("terminal I/O"));
        }
        let mut tee = base.clone();
        tee.stdout.tee_path = Some(repo.join("output.txt"));
        assert!(refusal(&tee, &sessions).contains("terminal I/O"));
        let mut private = base.clone();
        private.private_runtime_home = true;
        assert!(refusal(&private, &sessions).contains("contained-runner capabilities"));
        let mut confined = base;
        confined.side_effects = SideEffectConfinementProfile::StrictOfflineWorkspace(
            super::super::StrictOfflineWorkspaceProfile::read_write(&repo),
        );
        assert!(refusal(&confined, &sessions).contains("side-effect confinement"));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_command_arguments_are_refused_without_lossy_substitution() {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().canonicalize().unwrap();
        let sessions = sessions(&repo);
        let mut command = spec(&repo);
        if let ProcessCommand::Direct { args, .. } = &mut command.command {
            args.push(OsString::from_vec(vec![0xff]));
        }
        assert!(refusal(&command, &sessions).contains("must be UTF-8"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn valid_explicit_contract_reaches_existing_managed_admission() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().canonicalize().unwrap();
        let sessions = sessions(&repo);
        // This test reaches the fake backend through the production external
        // entry point, without launching a process or contacting tmux.
        let command = spec(&repo).with_environment(EnvironmentMode::ClearAndSet(BTreeMap::from([
            (
                crate::agent_lifecycle::MARS_RUN_ID_ENV.into(),
                "wrong-run".into(),
            ),
            (
                crate::agent_lifecycle::MARS_TASK_ID_ENV.into(),
                "wrong-task".into(),
            ),
        ])));
        let error = refusal(&command, &sessions);
        assert!(error.contains("spawn must not be reached"), "{error}");
        let _overlay = crate::supervise::install_test_fixture_models(&[(
            "interactive-weak-fixture",
            crate::supervise::ModelCapabilityClass::WeakMechanical,
        )])
        .unwrap();
        let mut weak_model = spec(&repo);
        weak_model.command = ProcessCommand::Direct {
            program: "codex".into(),
            args: ["--model", "interactive-weak-fixture"]
                .into_iter()
                .map(Into::into)
                .collect(),
        };
        let error = refusal(&weak_model, &sessions);
        assert!(
            error.contains("consumed assignment-child mechanical executor proof"),
            "{error}"
        );
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unsupported_managed_host_is_refused_before_backend_spawn() {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().canonicalize().unwrap();
        let sessions = sessions(&repo);
        let error = refusal(&spec(&repo), &sessions);
        assert!(
            error.contains("Linux process incarnation identity"),
            "{error}"
        );
    }
}
