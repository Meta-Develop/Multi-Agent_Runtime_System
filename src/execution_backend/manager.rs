//! Supervisor-facing session operations: a backend plus durable records.

use super::{
    unix_millis, AttachPlan, BackendKind, ExecutionBackend, RecordStatus, Session, SessionInput,
    SessionRecord, SessionSpec, SessionState, SessionStore,
};
use anyhow::{bail, ensure, Context, Result};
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

    /// Start a session and persist its record. If the record cannot be saved
    /// the session is terminated so no unrecorded session is left behind.
    pub fn start(&self, spec: &SessionSpec) -> Result<SessionListing> {
        spec.validate()?;
        let session = self.backend.spawn(spec)?;
        let record = SessionRecord::launched(
            spec,
            self.backend.kind(),
            &session.target,
            session.pid,
            unix_millis()?,
        );
        if let Err(error) = self.store.save(&record) {
            let _ = self.backend.terminate(&spec.agent_id);
            return Err(
                error.context("session was terminated because its record could not be saved")
            );
        }
        Ok(listing(&session, Some(&record)))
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
        self.ensure_state(agent_id, SessionState::Running, "pause")?;
        self.backend.pause(agent_id)
    }

    pub fn resume(&self, agent_id: &str) -> Result<()> {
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
        let record = self.store.load(agent_id)?;
        let live = self.backend.inspect(agent_id)?;
        if record.is_none() && live.is_none() {
            bail!("unknown session for agent {agent_id}");
        }
        self.backend.terminate(agent_id)?;
        if let Some(mut record) = record {
            record.status = RecordStatus::Stopped;
            record.stopped_ms = Some(unix_millis()?);
            self.store.save(&record)?;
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
        recorded: true,
    }
}
