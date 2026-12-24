//! Durable supervisor-side records of interactive sessions.
//!
//! The backend may forget a session (multiplexer restart, host reboot). These
//! records let MARS keep reporting what was launched and mark it `lost`
//! instead of dropping it. They are descriptive operator evidence and carry no
//! claim, review, or acceptance authority.

use super::{validate_identifier, BackendKind, Containment, SessionSpec};
use crate::safe_state::{AtomicStateWriter, BoundedRegularReader};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const SCHEMA_VERSION: u32 = 1;
const MAX_RECORD_BYTES: u64 = 256 * 1024;
const MAX_RECORDS_PER_PROJECT: usize = 4096;
const RECORD_SUFFIX: &str = ".json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecordStatus {
    /// Launched and not yet stopped through MARS.
    Active,
    /// Stopped through `mars session stop`.
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRecord {
    pub schema_version: u32,
    pub project: String,
    pub agent_id: String,
    pub run_id: Option<String>,
    pub backend: BackendKind,
    /// Backend reference at launch; may be stale after a backend restart.
    pub target: String,
    pub pid: Option<u32>,
    pub cwd: PathBuf,
    pub argv: Vec<String>,
    pub containment: Containment,
    pub created_ms: u64,
    pub status: RecordStatus,
    pub stopped_ms: Option<u64>,
}

impl SessionRecord {
    pub(crate) fn launched(
        spec: &SessionSpec,
        backend: BackendKind,
        target: &str,
        pid: Option<u32>,
        created_ms: u64,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            project: spec.project.clone(),
            agent_id: spec.agent_id.clone(),
            run_id: spec.run_id.clone(),
            backend,
            target: target.to_owned(),
            pid,
            cwd: spec.cwd.clone(),
            argv: spec.argv.clone(),
            containment: spec.containment,
            created_ms,
            status: RecordStatus::Active,
            stopped_ms: None,
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == SCHEMA_VERSION,
            "unsupported session record schema version {}",
            self.schema_version
        );
        validate_identifier("project", &self.project)?;
        validate_identifier("agent id", &self.agent_id)?;
        if let Some(run_id) = &self.run_id {
            validate_identifier("run id", run_id)?;
        }
        Ok(())
    }
}

/// Directory of one JSON record per agent, scoped to a project.
#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
    project: String,
}

impl SessionStore {
    /// `root` is the repository-local sessions directory; records for
    /// `project` are kept in a subdirectory. Nothing is created until a
    /// record is written.
    pub fn new(root: impl Into<PathBuf>, project: &str) -> Result<Self> {
        validate_identifier("project", project)?;
        Ok(Self {
            dir: root.into().join(project),
            project: project.to_owned(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for(&self, agent_id: &str) -> Result<PathBuf> {
        validate_identifier("agent id", agent_id)?;
        Ok(self.dir.join(format!("{agent_id}{RECORD_SUFFIX}")))
    }

    pub fn load(&self, agent_id: &str) -> Result<Option<SessionRecord>> {
        let path = self.path_for(agent_id)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to inspect {}", path.display()))
            }
        }
        let text = BoundedRegularReader::read_utf8(&path, MAX_RECORD_BYTES)
            .with_context(|| format!("failed to read session record {}", path.display()))?;
        let record: SessionRecord = serde_json::from_str(&text)
            .with_context(|| format!("invalid session record {}", path.display()))?;
        record.validate()?;
        ensure!(
            record.agent_id == agent_id && record.project == self.project,
            "session record {} does not match its location",
            path.display()
        );
        Ok(Some(record))
    }

    pub fn save(&self, record: &SessionRecord) -> Result<()> {
        record.validate()?;
        ensure!(
            record.project == self.project,
            "session record belongs to project {}, not {}",
            record.project,
            self.project
        );
        let path = self.path_for(&record.agent_id)?;
        AtomicStateWriter::write_json(&path, record)
            .with_context(|| format!("failed to write session record {}", path.display()))
    }

    /// Create the record only if no *active* record exists for the agent.
    pub fn insert_new(&self, record: &SessionRecord) -> Result<()> {
        if let Some(existing) = self.load(&record.agent_id)? {
            ensure!(
                existing.status == RecordStatus::Stopped,
                "agent {} already has an active session record; stop it first",
                record.agent_id
            );
        }
        self.save(record)
    }

    pub fn list(&self) -> Result<Vec<SessionRecord>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to list {}", self.dir.display()))
            }
        };
        let mut seen = BTreeSet::new();
        for entry in entries {
            let entry = entry.with_context(|| format!("failed to list {}", self.dir.display()))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(agent_id) = name.strip_suffix(RECORD_SUFFIX) else {
                continue;
            };
            if validate_identifier("agent id", agent_id).is_err() {
                continue;
            }
            seen.insert(agent_id.to_owned());
            if seen.len() > MAX_RECORDS_PER_PROJECT {
                bail!("session store has more than {MAX_RECORDS_PER_PROJECT} records");
            }
        }
        let mut records = Vec::new();
        for agent_id in seen {
            if let Some(record) = self.load(&agent_id)? {
                records.push(record);
            }
        }
        records.sort_by(|left, right| {
            (left.created_ms, &left.agent_id).cmp(&(right.created_ms, &right.agent_id))
        });
        Ok(records)
    }
}
