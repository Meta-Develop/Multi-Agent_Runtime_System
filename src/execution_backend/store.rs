//! Durable supervisor-side records of interactive sessions.
//!
//! The backend may forget a session (multiplexer restart, host reboot). These
//! records let MARS keep reporting what was launched and mark it `lost`
//! instead of dropping it. They are descriptive operator evidence and carry no
//! claim, review, or acceptance authority.

use super::{
    validate_identifier, BackendKind, Containment, Session, SessionGeneration, SessionSpec,
};
use crate::safe_state::{AtomicStateWriter, BoundedRegularReader};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

const SCHEMA_VERSION: u32 = 1;
const MAX_RECORD_BYTES: u64 = 256 * 1024;
const MAX_RECORDS_PER_PROJECT: usize = 4096;
const RECORD_SUFFIX: &str = ".json";
const LOCK_SUFFIX: &str = ".lock";
const LOCK_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecordStatus {
    /// Durable intent written before the backend can activate user code.
    Launching,
    /// Launched and not yet stopped through MARS.
    Active,
    /// Stopped through `mars session stop`.
    Stopped,
}

/// Supervisor identity bound to a session launched through managed execution
/// (admission, lifecycle registration). Lets a restarted supervisor re-register
/// the surviving workload without re-deriving who launched it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedBinding {
    pub role: String,
    pub task_id: String,
    pub parent: Option<String>,
    /// Workload PID and incarnation token observed for registry registration.
    pub registered_pid: Option<u32>,
    pub registered_start_time: Option<String>,
}

/// Registry link to the exact terminal session that owns a managed process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractiveProcess {
    pub(crate) socket_path: PathBuf,
    pub(crate) instance: String,
    pub(crate) agent_id: String,
    pub(crate) generation: String,
    pub(crate) target: String,
}

impl InteractiveProcess {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.socket_path.is_absolute(),
            "interactive socket path must be absolute"
        );
        validate_identifier("backend instance", &self.instance)?;
        validate_identifier("agent id", &self.agent_id)?;
        ensure!(
            self.target.strip_prefix('%').is_some_and(|id| {
                !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit())
            }),
            "interactive terminal target must be a tmux pane id"
        );
        validate_identifier("generation", &self.generation)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRecord {
    pub schema_version: u32,
    pub project: String,
    pub agent_id: String,
    pub run_id: Option<String>,
    pub backend: BackendKind,
    /// Configured endpoint, independent of the server's current incarnation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Exact endpoint used to recover a managed session without ambient configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<PathBuf>,
    /// Backend reference at launch; may be stale after a backend restart.
    pub target: String,
    pub pid: Option<u32>,
    pub cwd: PathBuf,
    pub argv: Vec<String>,
    pub containment: Containment,
    pub created_ms: u64,
    pub status: RecordStatus,
    pub stopped_ms: Option<u64>,
    /// Incarnation of the backend session this record describes. Updates that
    /// target a different incarnation (the agent was restarted) are refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<ManagedBinding>,
}

impl SessionRecord {
    pub(crate) fn launched(
        spec: &SessionSpec,
        session: &Session,
        instance: String,
        created_ms: u64,
    ) -> Self {
        let mut record = Self::for_generation(
            spec,
            session.backend,
            instance,
            session.generation.clone(),
            created_ms,
        );
        record.observe_session(session);
        record
    }

    pub(crate) fn launching(
        spec: &SessionSpec,
        backend: BackendKind,
        instance: String,
        generation: &SessionGeneration,
        created_ms: u64,
    ) -> Self {
        Self::for_generation(
            spec,
            backend,
            instance,
            Some(generation.as_str().to_owned()),
            created_ms,
        )
    }

    fn for_generation(
        spec: &SessionSpec,
        backend: BackendKind,
        instance: String,
        generation: Option<String>,
        created_ms: u64,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            project: spec.project.clone(),
            agent_id: spec.agent_id.clone(),
            run_id: spec.run_id.clone(),
            backend,
            instance: Some(instance),
            socket_path: None,
            target: String::new(),
            pid: None,
            cwd: spec.cwd.clone(),
            argv: spec.argv.clone(),
            containment: spec.containment,
            created_ms,
            status: RecordStatus::Launching,
            stopped_ms: None,
            generation,
            managed: None,
        }
    }

    pub(crate) fn observe_session(&mut self, session: &Session) {
        self.target.clone_from(&session.target);
        self.pid = session.pid;
        self.status = RecordStatus::Active;
    }

    pub(crate) fn matches(&self, session: &Session, instance: &str) -> bool {
        self.instance.as_deref() == Some(instance)
            && session.instance == instance
            && self.generation.is_some()
            && self.generation == session.generation
            && self.backend == session.backend
            && self.project == session.project
            && self.agent_id == session.agent_id
            && self.run_id == session.run_id
            && (self.status == RecordStatus::Launching || self.target == session.target)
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
        if let Some(generation) = &self.generation {
            validate_identifier("generation", generation)?;
        }
        if let Some(instance) = &self.instance {
            validate_identifier("backend instance", instance)?;
        }
        if let Some(socket_path) = &self.socket_path {
            ensure!(
                socket_path.is_absolute(),
                "recorded tmux socket path must be absolute"
            );
        }
        if self.status == RecordStatus::Launching {
            ensure!(
                self.managed.is_some()
                    && self.run_id.is_some()
                    && self.socket_path.is_some()
                    && self.instance.is_some()
                    && self.generation.is_some()
                    && self.target.is_empty()
                    && self.pid.is_none(),
                "invalid pending managed launch record"
            );
        }
        Ok(())
    }
}

/// Exclusive per-agent lock serialising start, stop, pause, resume and
/// record updates across threads and processes. Released on drop.
#[derive(Debug)]
pub struct AgentLock {
    #[cfg_attr(not(unix), allow(dead_code))]
    file: fs::File,
}

#[cfg(unix)]
impl Drop for AgentLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: unlocking a descriptor this value owns; closing also releases.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Directory of one JSON record per agent, scoped to a project.
#[derive(Debug, Clone)]
pub struct SessionStore {
    dir: PathBuf,
    project: String,
    instance: Option<String>,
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
            instance: None,
        })
    }

    pub(crate) fn for_instance(mut self, instance: &str) -> Result<Self> {
        validate_identifier("backend instance", instance)?;
        self.dir.push(instance);
        self.instance = Some(instance.to_owned());
        Ok(self)
    }

    pub(crate) fn instances(&self) -> Result<Vec<String>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to list {}", self.dir.display()))
            }
        };
        let mut instances = Vec::new();
        for entry in entries {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            if let Ok(name) = entry.file_name().into_string() {
                if validate_identifier("backend instance", &name).is_ok() {
                    instances.push(name);
                    ensure!(
                        instances.len() <= MAX_RECORDS_PER_PROJECT,
                        "session store has too many backend instances"
                    );
                }
            }
        }
        instances.sort_unstable();
        Ok(instances)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    /// Take the exclusive lock for `agent_id`, waiting up to a minute. Hold the
    /// returned guard for the whole of any operation that reads the live
    /// session and then writes its record.
    #[cfg(unix)]
    pub fn lock(&self, agent_id: &str) -> Result<AgentLock> {
        use std::os::{
            fd::AsRawFd,
            unix::fs::{DirBuilderExt, OpenOptionsExt},
        };
        validate_identifier("agent id", agent_id)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("failed to create {}", self.dir.display()))?;
        let path = self.dir.join(format!("{agent_id}{LOCK_SUFFIX}"));
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("failed to open lock {}", path.display()))?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            // SAFETY: flock on a descriptor owned by `file`.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(AgentLock { file });
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
                return Err(error).with_context(|| format!("failed to lock {}", path.display()));
            }
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for another operation on agent {agent_id}"
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    #[cfg(not(unix))]
    pub fn lock(&self, _agent_id: &str) -> Result<AgentLock> {
        bail!("interactive session records require a Unix host")
    }

    /// Rewrite the record for `agent_id` only if it still describes the
    /// same endpoint and session incarnation as `expected`.
    /// Call with the agent lock held.
    pub fn update_fenced(
        &self,
        expected: &SessionRecord,
        update: impl FnOnce(&mut SessionRecord),
    ) -> Result<()> {
        let agent_id = &expected.agent_id;
        let mut record = self
            .load(agent_id)?
            .with_context(|| format!("no session record for agent {agent_id}"))?;
        ensure!(
            record == *expected && expected.instance.is_some() && expected.generation.is_some(),
            "session record for agent {agent_id} no longer matches the expected session"
        );
        update(&mut record);
        self.save(&record)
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
            record.agent_id == agent_id
                && record.project == self.project
                && self
                    .instance
                    .as_ref()
                    .is_none_or(|instance| record.instance.as_ref() == Some(instance)),
            "session record {} does not match its location",
            path.display()
        );
        Ok(Some(record))
    }

    pub fn save(&self, record: &SessionRecord) -> Result<()> {
        record.validate()?;
        ensure!(
            record.project == self.project
                && self
                    .instance
                    .as_ref()
                    .is_none_or(|instance| record.instance.as_ref() == Some(instance)),
            "session record belongs to a different project or backend instance"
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
