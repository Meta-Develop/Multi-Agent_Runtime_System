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
//! managed launch is refused before spawning.

use super::{
    manager::{listing, SessionListing},
    project_id_for_repo, validate_identifier, Containment, InteractiveProcess, ManagedBinding,
    RecordStatus, Session, SessionManager, SessionRecord, SessionSpec, SessionState, SessionStore,
    TmuxBackend, TmuxConfig,
};
use crate::agent_lifecycle::{
    authorize_process_launch_before_spawn, process_incarnation_is_live, process_start_time,
    AgentLaunchMetadata, AgentListFilter, AgentProcessRecord, AgentRegistry,
};
use anyhow::{anyhow, ensure, Context, Result};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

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

    pub fn open_tmux(registry: AgentRegistry, config: TmuxConfig) -> Result<Self> {
        let project = project_id_for_repo(registry.repo())?;
        let store = SessionStore::new(registry.sibling_state_dir("sessions")?, &project)?;
        let backend = TmuxBackend::new(config, &project)?;
        Ok(Self::new(
            registry,
            SessionManager::new(Box::new(backend), store)?,
        ))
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
        let cwd = self.canonical_cwd(&launch.cwd)?;
        validate_identifier("run id", metadata.run_id())?;
        ensure_managed_host()?;
        authorize_process_launch_before_spawn(metadata, &launch.argv, &cwd, None)?;

        let spec = SessionSpec {
            project: self.manager.project().to_owned(),
            agent_id: launch.agent_id.clone(),
            run_id: Some(metadata.run_id().to_owned()),
            cwd,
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
        let result = (|| {
            let identity = self.observe_workload(&session)?;
            // Write the exact incarnation before creating the registry entry.
            // Recovery can finish a launch interrupted between these two writes.
            self.manager.store().update_fenced(&record, |current| {
                if let Some(binding) = current.managed.as_mut() {
                    binding.registered_pid = Some(identity.0);
                    binding.registered_start_time = Some(identity.1.clone());
                }
            })?;
            self.register(metadata, &session, &identity, &spec.cwd, &spec.argv)?;
            Ok(listing(&session, Some(&record)))
        })();
        result.map_err(|error: anyhow::Error| {
            if let Err(cleanup) = self.manager.terminate_resolved(&session) {
                return anyhow!(
                    "{error:#}; tearing the session down also failed ({cleanup:#}); agent {} may still be running",
                    launch.agent_id
                );
            }
            let retire = self.manager.store().load(&session.agent_id).and_then(|current| {
                let matching = current.filter(|current| current.matches(&session, self.manager.instance()));
                self.manager.stop_resolved(None, matching)
            });
            match retire {
                Ok(_) => error.context("the session was torn down"),
                Err(retire_error) => anyhow!("{error:#}; session torn down but its record could not be retired ({retire_error:#})"),
            }
        })
    }

    fn canonical_cwd(&self, cwd: &Path) -> Result<PathBuf> {
        ensure!(
            cwd.is_absolute(),
            "managed launch working directory must be absolute"
        );
        let canonical = cwd.canonicalize().with_context(|| {
            format!(
                "failed to resolve managed launch directory {}",
                cwd.display()
            )
        })?;
        ensure!(
            canonical.is_dir() && canonical.starts_with(self.registry.repo()),
            "managed launch directory {} is not a directory inside the repository {}",
            canonical.display(),
            self.registry.repo().display()
        );
        Ok(canonical)
    }

    fn require_same_workload(&self, session: &Session) -> Result<()> {
        let current = self.manager.backend().inspect(&session.agent_id)?;
        ensure!(
            current.is_some_and(|current| {
                current.state.is_live()
                    && current.instance == session.instance
                    && current.generation == session.generation
                    && current.pid == session.pid
                    && current.target == session.target
                    && current.run_id == session.run_id
            }),
            "interactive workload changed before registration"
        );
        Ok(())
    }

    fn observe_workload(&self, session: &Session) -> Result<(u32, String)> {
        let pid = session.pid.context("session reported no workload PID")?;
        let start_time = process_start_time(pid)
            .context("failed to identify the interactive workload for the agent registry")?;
        self.require_same_workload(session)?;
        Ok((pid, start_time))
    }

    fn registration_link(&self, session: &Session) -> Result<InteractiveProcess> {
        Ok(InteractiveProcess {
            socket_path: self
                .manager
                .backend()
                .tmux_socket_path()?
                .context("managed execution requires a recoverable tmux endpoint")?,
            instance: self.manager.instance().to_owned(),
            agent_id: session.agent_id.clone(),
            generation: session
                .generation
                .clone()
                .context("session has no generation")?,
            target: session.target.clone(),
        })
    }

    fn register(
        &self,
        metadata: &AgentLaunchMetadata,
        session: &Session,
        identity: &(u32, String),
        cwd: &Path,
        argv: &[String],
    ) -> Result<()> {
        let link = self.registration_link(session)?;
        self.registry
            .register_interactive(
                metadata,
                (identity.0, &identity.1),
                argv.to_vec(),
                cwd,
                link.clone(),
            )
            .context("failed to register the interactive child with the agent registry")?;
        if let Err(error) = self.require_same_workload(session) {
            self.registry
                .unregister_interactive(identity.0, &identity.1, &link)
                .context("session changed and its stale registry entry could not be removed")?;
            return Err(error);
        }
        Ok(())
    }

    /// Stop a session and remove its matching registry entry.
    pub fn stop(&self, agent_id: &str) -> Result<()> {
        let _guard = self.manager.lock(agent_id)?;
        let live = self.manager.backend().inspect(agent_id)?;
        let record = self.manager.store().load(agent_id)?;
        ensure!(
            live.is_some() || record.is_some(),
            "unknown session for agent {agent_id}"
        );
        let missing_binding = record
            .as_ref()
            .filter(|record| {
                !live
                    .as_ref()
                    .is_some_and(|session| record.matches(session, self.manager.instance()))
            })
            .and_then(|record| record.managed.as_ref());
        if let Some(ManagedBinding {
            registered_pid: Some(pid),
            registered_start_time: Some(start_time),
            ..
        }) = missing_binding
        {
            ensure!(
                !process_incarnation_is_live(*pid, start_time)?,
                "registered interactive workload is still live but its verified session is missing"
            );
        }
        let Some(record) = self.manager.stop_resolved(live.as_ref(), record)? else {
            return Ok(());
        };
        if let (
            Some(ManagedBinding {
                registered_pid: Some(pid),
                registered_start_time: Some(start_time),
                ..
            }),
            Some(socket_path),
            Some(generation),
        ) = (record.managed, record.socket_path, record.generation)
        {
            let link = InteractiveProcess {
                socket_path,
                instance: self.manager.instance().to_owned(),
                agent_id: agent_id.to_owned(),
                generation,
                target: record.target,
            };
            self.registry
                .unregister_interactive(pid, &start_time, &link)
                .context("session stopped but its agent registry entry could not be removed")?;
        }
        Ok(())
    }

    /// Rediscover sessions and restore their registry entries.
    pub fn reattach(&self) -> Result<ReattachReport> {
        let mut report = ReattachReport::default();
        for candidate in self.manager.list(false)? {
            report
                .sessions
                .extend(self.reattach_one(&candidate.agent_id, None)?);
        }
        Ok(report)
    }

    /// Recover only active managed records that name this run and an exact
    /// endpoint. This also works when the process registry has been lost.
    pub fn recover_run(repo: &Path, run_id: &str) -> Result<ReattachReport> {
        let registry = AgentRegistry::open(repo)?;
        let project = project_id_for_repo(registry.repo())?;
        let store = SessionStore::new(registry.sibling_state_dir("sessions")?, &project)?;
        let mut report = ReattachReport::default();
        for instance in store.instances()? {
            let mut endpoints = BTreeMap::<PathBuf, Vec<String>>::new();
            for record in store.clone().for_instance(&instance)?.list()? {
                if !is_managed_run_record(&record, run_id) {
                    continue;
                }
                let endpoint = record.socket_path.with_context(|| {
                    format!(
                        "managed session {} has no recorded endpoint",
                        record.agent_id
                    )
                })?;
                endpoints.entry(endpoint).or_default().push(record.agent_id);
            }
            for (endpoint, agents) in endpoints {
                let config = TmuxConfig::discover_at(&endpoint)?;
                let sessions = Self::open_tmux(registry.clone(), config)?;
                ensure!(
                    sessions.manager.instance() == instance,
                    "recovery endpoint does not match the recorded instance"
                );
                for agent in agents {
                    report
                        .sessions
                        .extend(sessions.reattach_one(&agent, Some(run_id))?);
                }
            }
        }
        Ok(report)
    }

    fn reattach_one(
        &self,
        agent_id: &str,
        run_id: Option<&str>,
    ) -> Result<Option<ReattachedSession>> {
        let _guard = self.manager.lock(agent_id)?;
        let mut live = self.manager.backend().inspect(agent_id)?;
        let record = self.manager.store().load(agent_id)?;
        if let Some(run_id) = run_id {
            let Some(record) = record
                .as_ref()
                .filter(|record| is_managed_run_record(record, run_id))
            else {
                return Ok(None);
            };
            // A newer, unrecorded pane with the same name is irrelevant to this run.
            live = live.filter(|session| record.matches(session, self.manager.instance()));
        }
        let Some(row) = self.manager.reconcile(live.clone(), record.as_ref(), false) else {
            return Ok(None);
        };
        let outcome = match row.state {
            SessionState::Lost => ReattachOutcome::Lost,
            SessionState::Exited { .. } => ReattachOutcome::Exited,
            SessionState::Stopped => return Ok(None),
            SessionState::Running | SessionState::Paused if !row.recorded => {
                ReattachOutcome::Unrecorded
            }
            SessionState::Running | SessionState::Paused => {
                match (live.as_ref(), record.as_ref()) {
                    (Some(session), Some(record)) => self.reattach_live(session, record),
                    _ => ReattachOutcome::Unrecorded,
                }
            }
        };
        Ok(Some(ReattachedSession {
            agent_id: row.agent_id,
            run_id: row.run_id,
            pid: row.pid,
            outcome,
        }))
    }

    fn reattach_live(&self, session: &Session, record: &SessionRecord) -> ReattachOutcome {
        let (Some(binding), Some(run_id)) = (&record.managed, &record.run_id) else {
            return ReattachOutcome::Unmanaged;
        };
        let outcome = (|| -> Result<ReattachOutcome> {
            ensure_managed_host()?;
            let cwd = self.canonical_cwd(&record.cwd)?;
            ensure!(cwd == record.cwd, "recorded working directory changed");
            let identity = self.observe_workload(session)?;
            ensure!(
                (record.status == RecordStatus::Launching || record.pid == Some(identity.0))
                    && binding.registered_pid.is_none_or(|pid| pid == identity.0)
                    && binding
                        .registered_start_time
                        .as_ref()
                        .is_none_or(|start| *start == identity.1),
                "live session no longer owns the recorded workload incarnation"
            );
            let mut metadata = AgentLaunchMetadata::new(
                self.registry.repo(),
                binding.role.clone(),
                run_id,
                &binding.task_id,
            )?;
            if let Some(parent) = &binding.parent {
                metadata = metadata.with_parent(parent)?;
            }
            let link = self.registration_link(session)?;
            if let Some(process) = self
                .registry
                .list(&AgentListFilter::default())?
                .into_iter()
                .find(|process| {
                    process.pid == identity.0 && process.process_start_time == identity.1
                })
            {
                ensure!(
                    process.interactive.as_ref() == Some(&link)
                        && process.repo == self.registry.repo()
                        && process.run_id == *run_id
                        && process.task_id == binding.task_id
                        && process.role == binding.role
                        && process.parent == binding.parent
                        && process.argv == record.argv,
                    "agent registry entry belongs to a different launch"
                );
                self.require_same_workload(session)?;
                return Ok(ReattachOutcome::AlreadyRegistered);
            }
            if record.status == RecordStatus::Launching || binding.registered_start_time.is_none() {
                // Interrupted launch before the registry write.
                self.manager.store().update_fenced(record, |current| {
                    current.observe_session(session);
                    if let Some(binding) = current.managed.as_mut() {
                        binding.registered_pid = Some(identity.0);
                        binding.registered_start_time = Some(identity.1.clone());
                    }
                })?;
            }
            self.register(&metadata, session, &identity, &cwd, &record.argv)?;
            Ok(ReattachOutcome::Reregistered)
        })();
        outcome.unwrap_or_else(|error| ReattachOutcome::Failed {
            error: format!("{error:#}"),
        })
    }
}

fn is_managed_run_record(record: &SessionRecord, run_id: &str) -> bool {
    record.status != RecordStatus::Stopped
        && record.managed.is_some()
        && record.run_id.as_deref() == Some(run_id)
}

fn ensure_managed_host() -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "managed launch requires Linux process incarnation identity for the agent registry"
    );
    Ok(())
}

pub(crate) fn stop_registered_session(
    registry: AgentRegistry,
    process: &AgentProcessRecord,
    binding: &InteractiveProcess,
    wait: Duration,
) -> Result<bool> {
    let mut config = TmuxConfig::discover_at(&binding.socket_path)?;
    config.terminate_grace = wait;
    let sessions = ManagedSessions::open_tmux(registry, config)?;
    let manager = sessions.manager();
    ensure!(
        manager.instance() == binding.instance,
        "registered tmux endpoint changed"
    );
    let _guard = manager.lock(&binding.agent_id)?;
    let live = manager
        .backend()
        .inspect(&binding.agent_id)?
        .filter(|session| {
            session.generation.as_deref() == Some(&binding.generation)
                && session.run_id.as_deref() == Some(&process.run_id)
                && session.target == binding.target
        });
    let record = manager.store().load(&binding.agent_id)?.filter(|record| {
        record.generation.as_deref() == Some(&binding.generation)
            && record.run_id.as_deref() == Some(&process.run_id)
            && record.target == binding.target
    });
    if let Some(session) = live.as_ref() {
        // After the workload leader exits, the backend still owns teardown of
        // its group. A present workload PID must agree with the registration.
        if let Some(pid) = session.pid {
            ensure!(
                pid == process.pid && process_start_time(pid)? == process.process_start_time,
                "registered tmux workload changed"
            );
        }
    } else if process_incarnation_is_live(process.pid, &process.process_start_time)? {
        return Err(anyhow!(
            "registered interactive workload is still live but its verified session is missing"
        ));
    }
    manager.stop_resolved(live.as_ref(), record)?;
    Ok(live.is_some())
}
