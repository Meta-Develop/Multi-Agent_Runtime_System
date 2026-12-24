//! Managed interactive execution: the supervisor-facing path that launches an
//! interactive child through an [`ExecutionBackend`] while keeping the rules
//! that govern every other MARS child.
//!
//! * **Admission.** The launch must pass the same role/model admission as a
//!   `process_runner` child (`authorize_process_launch_before_spawn`) before
//!   anything is spawned, and is refused when its repository or working
//!   directory does not match the registry's checkout.
//! * **Lifecycle identity.** The workload PID and incarnation are registered in
//!   the [`AgentRegistry`], so `mars agents list|stop`, stale-PID pruning and
//!   run/assignment stops see the interactive child like any other agent.
//! * **Containment.** Interactive sessions have none; the caller must say so
//!   ([`Containment::None`]) and it is recorded durably. Callers that require
//!   verified containment must use `process_runner` instead.
//! * **Audit.** Each launch leaves a [`SessionRecord`] holding the argv, cwd,
//!   containment, run/task identity and registry binding.
//! * **Recovery.** [`ManagedSessions::reattach`] lets a restarted supervisor
//!   rediscover surviving sessions from the backend and re-register them. It
//!   never adopts a live session MARS has no record of.
//!
//! Registration needs the Linux process-incarnation identity; on other hosts a
//! managed launch fails closed and tears the session down again.

use super::{
    manager::SessionListing, validate_identifier, Containment, ManagedBinding, RecordStatus,
    SessionManager, SessionSpec, SessionState,
};
use crate::agent_lifecycle::{
    authorize_process_launch_before_spawn, AgentLaunchMetadata, AgentListFilter,
    AgentProcessRecord, AgentRegistry,
};
use anyhow::{anyhow, ensure, Context, Result};
use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf};

/// Everything needed to launch one managed interactive child.
#[derive(Debug, Clone)]
pub struct ManagedLaunch {
    /// Role, run, task, parent and repository identity of the launch.
    pub metadata: AgentLaunchMetadata,
    /// Backend agent identifier (letters, digits, `_`, `-`).
    pub agent_id: String,
    pub cwd: PathBuf,
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    /// Must be stated explicitly; interactive sessions are uncontained.
    pub containment: Containment,
}

/// What happened to one session during [`ManagedSessions::reattach`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReattachOutcome {
    /// The registry already held this exact workload incarnation.
    AlreadyRegistered,
    /// The workload survived; it was admitted again and re-registered.
    Reregistered,
    /// The session was live but is not a managed launch (no binding); left alone.
    Unmanaged,
    /// A live session MARS holds no record of; reported, never adopted.
    Unrecorded,
    /// The workload exited; its terminal is retained until stopped.
    Exited,
    /// The backend no longer has the session.
    Lost,
    /// Re-registration was refused or failed.
    Failed { error: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReattachedSession {
    pub agent_id: String,
    pub run_id: Option<String>,
    pub pid: Option<u32>,
    #[serde(flatten)]
    pub outcome: ReattachOutcome,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReattachReport {
    pub sessions: Vec<ReattachedSession>,
}

impl ReattachReport {
    pub fn failures(&self) -> impl Iterator<Item = &ReattachedSession> {
        self.sessions
            .iter()
            .filter(|session| matches!(session.outcome, ReattachOutcome::Failed { .. }))
    }
}

/// A backend session manager joined to the agent registry of one checkout.
pub struct ManagedSessions {
    registry: AgentRegistry,
    manager: SessionManager,
}

impl ManagedSessions {
    pub fn new(registry: AgentRegistry, manager: SessionManager) -> Self {
        Self { registry, manager }
    }

    pub fn manager(&self) -> &SessionManager {
        &self.manager
    }

    pub fn into_manager(self) -> SessionManager {
        self.manager
    }

    pub fn registry(&self) -> &AgentRegistry {
        &self.registry
    }

    /// Admit, launch, and register one interactive child. On any failure after
    /// the session was started it is torn down again; a failing teardown is
    /// reported in the error.
    pub fn launch(&self, launch: &ManagedLaunch) -> Result<SessionListing> {
        let metadata = &launch.metadata;
        ensure!(
            launch.containment == Containment::None,
            "interactive sessions provide no containment"
        );
        ensure!(
            metadata.repo() == self.registry.repo(),
            "managed launch repository {} does not match registry repository {}",
            metadata.repo().display(),
            self.registry.repo().display()
        );
        ensure!(
            launch.cwd.starts_with(self.registry.repo()),
            "managed launch directory {} is outside the repository {}",
            launch.cwd.display(),
            self.registry.repo().display()
        );
        validate_identifier("run id", metadata.run_id())?;
        // Existing admission (role/model/authority) before anything is spawned.
        authorize_process_launch_before_spawn(metadata, &launch.argv, &launch.cwd, None)?;

        let spec = SessionSpec {
            project: self.manager.project().to_owned(),
            agent_id: launch.agent_id.clone(),
            run_id: Some(metadata.run_id().to_owned()),
            cwd: launch.cwd.clone(),
            argv: launch.argv.clone(),
            env: launch.env.clone(),
            containment: launch.containment,
        };
        spec.validate()?;
        let binding = ManagedBinding {
            role: metadata.role().to_owned(),
            task_id: metadata.task_id().to_owned(),
            parent: metadata.parent().map(str::to_owned),
            registered_pid: None,
            registered_start_time: None,
        };

        let _guard = self.manager.lock(&launch.agent_id)?;
        let (session, record) = self.manager.start_locked(&spec, Some(binding))?;
        let registered = session
            .pid
            .context("the started session reported no workload PID")
            .and_then(|pid| {
                self.registry
                    .register(metadata, pid, launch.argv.clone())
                    .context("failed to register the interactive child with the agent registry")
            });
        let process = match registered {
            Ok(process) => process,
            Err(error) => {
                return Err(match self.manager.stop_locked(&launch.agent_id) {
                    Ok(()) => error.context("the session was torn down"),
                    Err(cleanup) => anyhow!(
                        "{error:#}; tearing the session down also failed ({cleanup:#}); agent {} may still be running",
                        launch.agent_id
                    ),
                });
            }
        };
        let update = self.manager.store().update_fenced(
            &launch.agent_id,
            record.generation.as_deref(),
            |current| {
                if let Some(binding) = current.managed.as_mut() {
                    binding.registered_pid = Some(process.pid);
                    binding.registered_start_time = Some(process.process_start_time.clone());
                }
            },
        );
        if let Err(error) = update {
            let _ = self
                .registry
                .unregister(process.pid, &process.process_start_time);
            return Err(match self.manager.stop_locked(&launch.agent_id) {
                Ok(()) => error.context("the session was torn down"),
                Err(cleanup) => anyhow!(
                    "{error:#}; tearing the session down also failed ({cleanup:#}); agent {} may still be running",
                    launch.agent_id
                ),
            });
        }
        self.manager
            .list(false)?
            .into_iter()
            .find(|row| row.agent_id == launch.agent_id)
            .context("the session vanished right after it was launched")
    }

    /// Stop a session and remove its registry entry.
    pub fn stop(&self, agent_id: &str) -> Result<()> {
        let _guard = self.manager.lock(agent_id)?;
        let binding = self
            .manager
            .store()
            .load(agent_id)?
            .and_then(|record| record.managed);
        self.manager.stop_locked(agent_id)?;
        if let Some(ManagedBinding {
            registered_pid: Some(pid),
            registered_start_time: Some(start_time),
            ..
        }) = binding
        {
            self.registry
                .unregister(pid, &start_time)
                .context("session stopped but its agent registry entry could not be removed")?;
        }
        Ok(())
    }

    /// Supervisor recovery: rediscover surviving sessions from the backend and
    /// bring the agent registry back in line with them.
    pub fn reattach(&self) -> Result<ReattachReport> {
        // Read lazily: only managed sessions need the registry, and listing it
        // (which prunes dead entries) is unavailable on hosts without process
        // incarnation identity.
        let mut registered: Option<Vec<AgentProcessRecord>> = None;
        let mut report = ReattachReport::default();
        for row in self.manager.list(false)? {
            let _guard = self.manager.lock(&row.agent_id)?;
            let outcome = match (row.state, row.recorded) {
                (SessionState::Lost, _) => ReattachOutcome::Lost,
                (SessionState::Exited { .. }, _) => ReattachOutcome::Exited,
                (_, false) => ReattachOutcome::Unrecorded,
                (SessionState::Running | SessionState::Paused, true) => {
                    self.reattach_live(&row, &mut registered)?
                }
                (SessionState::Stopped, _) => continue,
            };
            report.sessions.push(ReattachedSession {
                agent_id: row.agent_id.clone(),
                run_id: row.run_id.clone(),
                pid: row.pid,
                outcome,
            });
        }
        Ok(report)
    }

    fn reattach_live(
        &self,
        row: &SessionListing,
        registered: &mut Option<Vec<AgentProcessRecord>>,
    ) -> Result<ReattachOutcome> {
        let store = self.manager.store();
        let Some(record) = store.load(&row.agent_id)? else {
            return Ok(ReattachOutcome::Unrecorded);
        };
        if record.status != RecordStatus::Active {
            return Ok(ReattachOutcome::Unrecorded);
        }
        let (Some(binding), Some(pid), Some(run_id)) =
            (record.managed.clone(), row.pid, record.run_id.clone())
        else {
            return Ok(ReattachOutcome::Unmanaged);
        };
        if registered.is_none() {
            match self.registry.list(&AgentListFilter::default()) {
                Ok(list) => *registered = Some(list),
                Err(error) => {
                    return Ok(ReattachOutcome::Failed {
                        error: format!("agent registry unavailable: {error:#}"),
                    })
                }
            }
        }
        let known = registered.as_deref().unwrap_or_default();
        if let Some(entry) = known.iter().find(|entry| entry.pid == pid) {
            // The registry prunes reused PIDs, so a surviving entry with this
            // PID is this incarnation unless its recorded token differs.
            let current = crate::agent_lifecycle::process_start_time(pid).ok();
            if current.as_deref() == Some(entry.process_start_time.as_str()) {
                return Ok(ReattachOutcome::AlreadyRegistered);
            }
        }
        let outcome = (|| -> Result<ReattachOutcome> {
            let mut metadata = AgentLaunchMetadata::new(
                self.registry.repo(),
                binding.role.clone(),
                run_id,
                binding.task_id.clone(),
            )?;
            if let Some(parent) = &binding.parent {
                metadata = metadata.with_parent(parent.clone())?;
            }
            ensure!(
                metadata.repo() == self.registry.repo(),
                "recorded repository does not match the registry"
            );
            authorize_process_launch_before_spawn(&metadata, &record.argv, &record.cwd, None)?;
            let process = self
                .registry
                .register(&metadata, pid, record.argv.clone())?;
            store.update_fenced(&row.agent_id, record.generation.as_deref(), |current| {
                if let Some(binding) = current.managed.as_mut() {
                    binding.registered_pid = Some(process.pid);
                    binding.registered_start_time = Some(process.process_start_time.clone());
                }
            })?;
            Ok(ReattachOutcome::Reregistered)
        })();
        Ok(outcome.unwrap_or_else(|error| ReattachOutcome::Failed {
            error: format!("{error:#}"),
        }))
    }
}
