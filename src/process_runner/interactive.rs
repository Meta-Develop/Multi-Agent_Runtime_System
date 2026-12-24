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

use super::{ContainmentPolicy, EnvironmentMode, ProcessCommand, ProcessSpec};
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
    let metadata = spec
        .agent_lifecycle
        .clone()
        .context("an interactive session requires agent lifecycle identity")?;
    let argv = match &spec.command {
        ProcessCommand::Direct { .. } => spec.command.lifecycle_argv(),
        ProcessCommand::Shell { .. } => {
            bail!("interactive sessions run a program directly, never a shell string")
        }
    };
    let env: BTreeMap<String, String> = match &spec.environment {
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
            AttachPlan, BackendKind, ExecutionBackend, Session, SessionInput, SessionManager,
            SessionSpec, SessionStore,
        },
    };

    /// Backend that must never be reached: every refusal happens before spawn.
    struct Unreachable;

    impl ExecutionBackend for Unreachable {
        fn kind(&self) -> BackendKind {
            BackendKind::Tmux
        }
        fn spawn(&self, _spec: &SessionSpec) -> Result<Session> {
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
        ManagedSessions::new(registry, SessionManager::new(Box::new(Unreachable), store))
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
            launch_interactive_session(spec, "agent-1", sessions).unwrap_err()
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
}
