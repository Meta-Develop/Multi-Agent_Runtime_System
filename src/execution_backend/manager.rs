//! Supervisor-facing session operations: a backend plus durable records.

use super::{
    store::AgentLock, unix_millis, AttachPlan, BackendKind, ExecutionBackend, ManagedBinding,
    RecordStatus, Session, SessionGeneration, SessionInput, SessionRecord, SessionSpec,
    SessionState, SessionStore,
};
use crate::agent_lifecycle::process_incarnation_is_live;
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf};

/// One row of `mars session list`, merging backend discovery with records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionListing {
    pub project: String,
    pub agent_id: String,
    pub run_id: Option<String>,
    pub backend: BackendKind,
    #[serde(flatten)]
    pub state: SessionState,
    pub pid: Option<u32>,
    pub target: Option<String>,
    pub cwd: Option<PathBuf>,
    pub argv: Option<Vec<String>>,
    pub created_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// False for a live session the backend holds but this repository has no
    /// record of (for example after the state directory was removed).
    pub recorded: bool,
}

pub struct SessionManager {
    backend: Box<dyn ExecutionBackend>,
    store: SessionStore,
    instance: String,
}

impl SessionManager {
    pub fn new(backend: Box<dyn ExecutionBackend>, store: SessionStore) -> Result<Self> {
        let instance = backend.instance_id()?;
        let store = store.for_instance(&instance)?;
        Ok(Self {
            backend,
            store,
            instance,
        })
    }

    pub fn backend(&self) -> &dyn ExecutionBackend {
        self.backend.as_ref()
    }

    pub fn project(&self) -> &str {
        self.store.project()
    }

    pub fn store(&self) -> &SessionStore {
        &self.store
    }

    pub(crate) fn instance(&self) -> &str {
        &self.instance
    }

    /// Serialise operations on one agent across threads and processes.
    pub(crate) fn lock(&self, agent_id: &str) -> Result<AgentLock> {
        self.store.lock(agent_id)
    }

    /// Start a session and persist its record. If the record cannot be saved
    /// the session is terminated so no unrecorded session is left behind; a
    /// failure of that cleanup is reported, never discarded.
    pub fn start(&self, spec: &SessionSpec) -> Result<SessionListing> {
        spec.validate()?;
        let _guard = self.lock(&spec.agent_id)?;
        let (session, record) = self.start_locked(spec, None)?;
        Ok(listing(&session, Some(&record)))
    }

    /// [`Self::start`] with the agent lock already held by the caller.
    pub(crate) fn start_locked(
        &self,
        spec: &SessionSpec,
        managed: Option<ManagedBinding>,
    ) -> Result<(Session, SessionRecord)> {
        spec.validate()?;
        let created_ms = unix_millis()?;
        if let Some(previous) = self.store.load(&spec.agent_id)? {
            ensure!(
                previous.status != RecordStatus::Launching,
                "agent {} has a pending launch; stop it before starting a new generation",
                spec.agent_id
            );
            if let Some(binding) = previous
                .managed
                .filter(|_| previous.status == RecordStatus::Active)
            {
                let (Some(pid), Some(start_time)) =
                    (binding.registered_pid, binding.registered_start_time)
                else {
                    bail!(
                        "agent {} has an incomplete managed registration; recover or stop it first",
                        spec.agent_id
                    );
                };
                ensure!(
                    !process_incarnation_is_live(pid, &start_time)?,
                    "agent {} already has a registered live workload; stop it before starting a new generation",
                    spec.agent_id
                );
            }
        }
        let generation = SessionGeneration::new()?;
        let pending = if let Some(binding) = managed {
            ensure!(
                self.backend.inspect(&spec.agent_id)?.is_none(),
                "agent {} already has a backend session; stop it first",
                spec.agent_id
            );
            let mut record = SessionRecord::launching(
                spec,
                self.backend.kind(),
                self.instance.clone(),
                &generation,
                created_ms,
            );
            record.managed = Some(binding);
            record.socket_path = Some(
                self.backend
                    .tmux_socket_path()?
                    .context("managed execution requires a recoverable tmux endpoint")?,
            );
            self.store
                .save(&record)
                .context("could not persist the managed launch before spawn")?;
            Some(record)
        } else {
            None
        };
        let session = match self.backend.spawn_with_generation(spec, &generation) {
            Ok(session) => session,
            Err(error) => {
                if let Some(record) = pending {
                    // Keep uncertain launches discoverable. An absent exact
                    // generation may be retired safely under the same lock.
                    let retirement = self.backend.inspect(&spec.agent_id).and_then(|live| {
                        if !live
                            .as_ref()
                            .is_some_and(|session| record.matches(session, &self.instance))
                        {
                            self.stop_resolved(None, Some(record))?;
                        }
                        Ok(())
                    });
                    if let Err(retirement_error) = retirement {
                        return Err(error.context(format!(
                            "the managed launch record was retained ({retirement_error:#})"
                        )));
                    }
                }
                return Err(error);
            }
        };
        let mut record = pending.clone().unwrap_or_else(|| {
            SessionRecord::launched(spec, &session, self.instance.clone(), created_ms)
        });
        let saved = if let Some(pending) = pending {
            if pending.matches(&session, &self.instance) {
                record.observe_session(&session);
                self.store
                    .update_fenced(&pending, |current| *current = record.clone())
            } else {
                Err(anyhow!(
                    "backend did not start the reserved session generation"
                ))
            }
        } else {
            self.store.save(&record)
        };
        if let Err(save_error) = saved {
            return Err(match self.terminate_resolved(&session) {
                Ok(()) => save_error
                    .context("session was terminated because its record could not be saved"),
                Err(cleanup_error) => anyhow!(
                    "session record could not be saved ({save_error:#}) and the session could not be terminated ({cleanup_error:#}); agent {} may still be running unrecorded",
                    spec.agent_id
                ),
            });
        }
        Ok((session, record))
    }

    /// Reconcile durable records with what the backend still holds.
    pub fn list(&self, include_stopped: bool) -> Result<Vec<SessionListing>> {
        let mut live: BTreeMap<String, Session> = self
            .backend
            .list()?
            .into_iter()
            .map(|session| (session.agent_id.clone(), session))
            .collect();
        let mut rows = Vec::new();
        for record in self.store.list()? {
            if let Some(row) = self.reconcile(
                live.remove(&record.agent_id),
                Some(&record),
                include_stopped,
            ) {
                rows.push(row);
            }
        }
        rows.extend(live.values().map(|session| listing(session, None)));
        rows.sort_by(|left, right| {
            (left.created_ms, &left.agent_id).cmp(&(right.created_ms, &right.agent_id))
        });
        Ok(rows)
    }

    pub fn send(&self, agent_id: &str, input: &SessionInput) -> Result<()> {
        let _guard = self.lock(agent_id)?;
        self.backend.send(agent_id, input)
    }

    pub fn logs(&self, agent_id: &str, lines: usize) -> Result<String> {
        let _guard = self.lock(agent_id)?;
        self.backend.capture(agent_id, lines)
    }

    pub fn attach_plan(&self, agent_id: &str, read_only: bool) -> Result<AttachPlan> {
        let _guard = self.lock(agent_id)?;
        self.backend.attach_plan(agent_id, read_only)
    }

    pub fn pause(&self, agent_id: &str) -> Result<()> {
        let _guard = self.lock(agent_id)?;
        self.backend.pause(agent_id)
    }

    pub fn resume(&self, agent_id: &str) -> Result<()> {
        let _guard = self.lock(agent_id)?;
        self.backend.resume(agent_id)
    }

    /// Terminate the session (if the backend still has it) and mark its
    /// record stopped. Errors only when MARS never knew the agent.
    pub fn stop(&self, agent_id: &str) -> Result<()> {
        let _guard = self.lock(agent_id)?;
        self.stop_locked(agent_id).map(|_| ())
    }

    /// [`Self::stop`] with the agent lock already held by the caller.
    ///
    /// The record is updated only if it still describes the incarnation that
    /// was read first, so a stale stop can never overwrite a newer session's
    /// record, and a failed record write after a successful termination is an
    /// error that says so.
    pub(crate) fn stop_locked(&self, agent_id: &str) -> Result<Option<SessionRecord>> {
        let record = self.store.load(agent_id)?;
        let live = self.backend.inspect(agent_id)?;
        if record.is_none() && live.is_none() {
            bail!("unknown session for agent {agent_id}");
        }
        self.stop_resolved(live.as_ref(), record)
    }

    pub(crate) fn stop_resolved(
        &self,
        live: Option<&Session>,
        record: Option<SessionRecord>,
    ) -> Result<Option<SessionRecord>> {
        if let Some(session) = live {
            self.terminate_resolved(session)?;
        }
        let record = record
            .filter(|record| live.is_none_or(|session| record.matches(session, &self.instance)));
        if let Some(record) = record
            .as_ref()
            .filter(|record| record.status != RecordStatus::Stopped)
        {
            let stopped_ms = unix_millis()?;
            self.store
                .update_fenced(record, |current| {
                    current.status = RecordStatus::Stopped;
                    current.stopped_ms = Some(stopped_ms);
                })
                .context("session was terminated but its record could not be marked stopped")?;
        }
        Ok(record)
    }

    pub(crate) fn terminate_resolved(&self, session: &Session) -> Result<()> {
        self.backend.terminate_session(session)?;
        let current = self.backend.inspect(&session.agent_id)?;
        ensure!(
            current.is_none_or(|current| {
                current.instance != session.instance || current.generation != session.generation
            }),
            "agent {} is still present after termination of its session generation",
            session.agent_id
        );
        Ok(())
    }

    pub(crate) fn reconcile(
        &self,
        live: Option<Session>,
        record: Option<&SessionRecord>,
        include_stopped: bool,
    ) -> Option<SessionListing> {
        if let Some(session) = live {
            let matching = record.filter(|record| {
                record.status != RecordStatus::Stopped && record.matches(&session, &self.instance)
            });
            return Some(listing(&session, matching));
        }
        let record = record?;
        match record.status {
            RecordStatus::Launching | RecordStatus::Active => {
                Some(from_record(record, SessionState::Lost))
            }
            RecordStatus::Stopped if include_stopped => {
                Some(from_record(record, SessionState::Stopped))
            }
            RecordStatus::Stopped => None,
        }
    }
}

pub(crate) fn listing(session: &Session, record: Option<&SessionRecord>) -> SessionListing {
    SessionListing {
        project: session.project.clone(),
        agent_id: session.agent_id.clone(),
        run_id: session.run_id.clone(),
        backend: session.backend,
        state: session.state,
        pid: session.pid,
        target: Some(session.target.clone()),
        cwd: record.map(|record| record.cwd.clone()),
        argv: record.map(|record| record.argv.clone()),
        created_ms: record.map(|record| record.created_ms),
        generation: session.generation.clone(),
        recorded: record.is_some(),
    }
}

fn from_record(record: &SessionRecord, state: SessionState) -> SessionListing {
    SessionListing {
        project: record.project.clone(),
        agent_id: record.agent_id.clone(),
        run_id: record.run_id.clone(),
        backend: record.backend,
        state,
        pid: None,
        target: None,
        cwd: Some(record.cwd.clone()),
        argv: Some(record.argv.clone()),
        created_ms: Some(record.created_ms),
        generation: record.generation.clone(),
        recorded: true,
    }
}
