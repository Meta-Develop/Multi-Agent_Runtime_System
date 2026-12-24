//! Supervisor-facing session operations: a backend plus durable records.

use super::{
    store::AgentLock, unix_millis, AttachPlan, BackendKind, ExecutionBackend, ManagedBinding,
    RecordStatus, Session, SessionInput, SessionRecord, SessionSpec, SessionState, SessionStore,
};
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
}

impl SessionManager {
    pub fn new(backend: Box<dyn ExecutionBackend>, store: SessionStore) -> Self {
        Self { backend, store }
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
        let session = self.backend.spawn(spec)?;
        let mut record = SessionRecord::launched(spec, &session, unix_millis()?);
        record.managed = managed;
        if let Err(save_error) = self.store.save(&record) {
            return Err(match self.backend.terminate(&spec.agent_id) {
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
            match (live.remove(&record.agent_id), record.status) {
                (Some(session), _) => rows.push(listing(&session, Some(&record))),
                (None, RecordStatus::Active) => {
                    rows.push(from_record(&record, SessionState::Lost));
                }
                (None, RecordStatus::Stopped) if include_stopped => {
                    rows.push(from_record(&record, SessionState::Stopped));
                }
                (None, RecordStatus::Stopped) => {}
            }
        }
        rows.extend(live.values().map(|session| listing(session, None)));
        rows.sort_by(|left, right| {
            (left.created_ms, &left.agent_id).cmp(&(right.created_ms, &right.agent_id))
        });
        Ok(rows)
    }

    pub fn send(&self, agent_id: &str, input: &SessionInput) -> Result<()> {
        self.backend.send(agent_id, input)
    }

    pub fn logs(&self, agent_id: &str, lines: usize) -> Result<String> {
        self.backend.capture(agent_id, lines)
    }

    pub fn attach_plan(&self, agent_id: &str, read_only: bool) -> Result<AttachPlan> {
        self.backend.attach_plan(agent_id, read_only)
    }

    pub fn pause(&self, agent_id: &str) -> Result<()> {
        let _guard = self.lock(agent_id)?;
        self.ensure_state(agent_id, SessionState::Running, "pause")?;
        self.backend.pause(agent_id)
    }

    pub fn resume(&self, agent_id: &str) -> Result<()> {
        let _guard = self.lock(agent_id)?;
        self.ensure_state(agent_id, SessionState::Paused, "resume")?;
        self.backend.resume(agent_id)
    }

    fn ensure_state(&self, agent_id: &str, expected: SessionState, verb: &str) -> Result<()> {
        let session = self
            .backend
            .inspect(agent_id)?
            .with_context(|| format!("agent {agent_id} has no live session"))?;
        ensure!(
            session.state == expected,
            "cannot {verb} agent {agent_id}: it is {}",
            session.state.label()
        );
        Ok(())
    }

    /// Terminate the session (if the backend still has it) and mark its
    /// record stopped. Errors only when MARS never knew the agent.
    pub fn stop(&self, agent_id: &str) -> Result<()> {
        let _guard = self.lock(agent_id)?;
        self.stop_locked(agent_id)
    }

    /// [`Self::stop`] with the agent lock already held by the caller.
    ///
    /// The record is updated only if it still describes the incarnation that
    /// was read first, so a stale stop can never overwrite a newer session's
    /// record, and a failed record write after a successful termination is an
    /// error that says so.
    pub(crate) fn stop_locked(&self, agent_id: &str) -> Result<()> {
        let record = self.store.load(agent_id)?;
        let live = self.backend.inspect(agent_id)?;
        if record.is_none() && live.is_none() {
            bail!("unknown session for agent {agent_id}");
        }
        self.backend.terminate(agent_id)?;
        ensure!(
            self.backend.inspect(agent_id)?.is_none(),
            "agent {agent_id} is still present in the {} backend after termination",
            self.backend.kind()
        );
        if let Some(record) = record {
            let stopped_ms = unix_millis()?;
            self.store
                .update_fenced(agent_id, record.generation.as_deref(), |current| {
                    current.status = RecordStatus::Stopped;
                    current.stopped_ms = Some(stopped_ms);
                })
                .context("session was terminated but its record could not be marked stopped")?;
        }
        Ok(())
    }
}

fn listing(session: &Session, record: Option<&SessionRecord>) -> SessionListing {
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
