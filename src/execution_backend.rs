//! Pluggable execution backends for interactive child sessions.
//!
//! MARS keeps orchestration, claims, scheduling, durable state, and acceptance.
//! An [`ExecutionBackend`] only owns the *terminal mechanics* of an interactive
//! CLI session: spawn it, deliver input, capture output, expose it to a human
//! terminal, and terminate it. [`TmuxBackend`] is the first implementation;
//! `NativePtyBackend` and `ContainerBackend` are planned replacements behind
//! the same trait.
//!
//! Boundaries that this module deliberately does **not** change:
//!
//! * The non-interactive `process_runner` (systemd/cgroup containment) remains
//!   the only path used by `mars run`. A session spawned here is *not* inside
//!   that containment, which is why [`SessionSpec::containment`] must be stated
//!   explicitly and is recorded in the durable [`SessionRecord`].
//! * Terminal output is evidence for an operator, never an authoritative state
//!   transition. Nothing here infers task completion from screen contents.
//! * Durable state lives in the [`SessionStore`], not in the backend. A backend
//!   that loses its sessions (for example a rebooted host) is reported as
//!   [`SessionState::Lost`] instead of being silently forgotten.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

mod managed;
mod manager;
mod process;
mod shim;
mod store;
mod tmux;

pub(crate) use managed::stop_registered_session;
pub use managed::{
    ManagedLaunch, ManagedSessions, ReattachOutcome, ReattachReport, ReattachedSession,
};
pub use manager::{SessionListing, SessionManager};
pub use shim::{maybe_run_shim_from_args, SHIM_ARG};
pub use store::{InteractiveProcess, ManagedBinding, RecordStatus, SessionRecord, SessionStore};
pub use tmux::{tmux_readiness, TmuxBackend, TmuxConfig, TmuxVersion, MIN_TMUX_VERSION};

/// Longest accepted project, agent, or run identifier.
pub const MAX_ID_BYTES: usize = 64;
/// Largest text payload accepted by a single `send`.
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
/// Largest capture returned to a caller; older output is dropped first.
pub const MAX_CAPTURE_BYTES: usize = 1024 * 1024;
/// Largest scrollback window a caller may request.
pub const MAX_CAPTURE_LINES: usize = 50_000;
/// Default scrollback window for `capture`.
pub const DEFAULT_CAPTURE_LINES: usize = 200;
const MAX_ARG_COUNT: usize = 64;
const MAX_ARG_BYTES: usize = 8 * 1024;
const MAX_ENV_COUNT: usize = 32;
const MAX_ENV_VALUE_BYTES: usize = 4 * 1024;
// Above the Linux and Darwin PID limits, while still representable as pid_t.
#[cfg(all(test, unix))]
const TEST_ABSENT_PID: u32 = 4_194_305;

/// Backend selector. Only variants that are implemented are constructible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BackendKind {
    Tmux,
}

impl BackendKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tmux => "tmux",
        }
    }
}

impl fmt::Display for BackendKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for BackendKind {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "tmux" => Ok(Self::Tmux),
            "native-pty" | "container" => {
                bail!("execution backend `{value}` is planned but not implemented; use `tmux`")
            }
            other => bail!("unknown execution backend `{other}`; supported: tmux"),
        }
    }
}

/// Isolation the caller asserts for a session. Interactive sessions started
/// through a terminal multiplexer currently have none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Containment {
    /// No filesystem, network, or privilege isolation beyond the operator's
    /// own account. The caller explicitly accepted this.
    None,
}

/// Everything a backend needs to start one interactive session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSpec {
    /// Project scope (one backend session per project).
    pub project: String,
    /// Unique agent identifier inside the project.
    pub agent_id: String,
    /// Optional owning run, for operator correlation only.
    pub run_id: Option<String>,
    /// Working directory; must exist and be absolute.
    pub cwd: PathBuf,
    /// Program and arguments, executed directly (never through a shell).
    pub argv: Vec<String>,
    /// Additional environment. The backend starts from a minimal allowlist,
    /// not the caller's environment. Values can be visible to other local
    /// users in process listings; do not pass secrets here.
    pub env: BTreeMap<String, String>,
    /// Isolation asserted by the caller.
    pub containment: Containment,
}

impl SessionSpec {
    pub fn validate(&self) -> Result<()> {
        validate_identifier("project", &self.project)?;
        validate_identifier("agent id", &self.agent_id)?;
        if let Some(run_id) = &self.run_id {
            validate_identifier("run id", run_id)?;
        }
        ensure!(
            self.cwd.is_absolute(),
            "session working directory must be absolute: {}",
            self.cwd.display()
        );
        ensure!(
            self.cwd.is_dir(),
            "session working directory is not a directory: {}",
            self.cwd.display()
        );
        ensure!(
            self.cwd.to_str().is_some_and(|text| !text.contains('\0')),
            "session working directory must be UTF-8 without NUL"
        );
        ensure!(!self.argv.is_empty(), "session command is empty");
        ensure!(
            self.argv.len() <= MAX_ARG_COUNT,
            "session command has more than {MAX_ARG_COUNT} arguments"
        );
        for argument in &self.argv {
            ensure!(
                argument.len() <= MAX_ARG_BYTES && !argument.contains('\0'),
                "session command argument is too long or contains NUL"
            );
        }
        ensure!(
            !self.argv[0].is_empty() && !self.argv[0].starts_with('-'),
            "session program must be non-empty and must not start with `-`"
        );
        ensure!(
            self.env.len() <= MAX_ENV_COUNT,
            "session environment has more than {MAX_ENV_COUNT} entries"
        );
        for (name, value) in &self.env {
            validate_env_name(name)?;
            ensure!(
                value.len() <= MAX_ENV_VALUE_BYTES && !value.contains('\0'),
                "environment value for {name} is too long or contains NUL"
            );
        }
        Ok(())
    }
}

/// Backend-reported handle to a live or recently live session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub project: String,
    pub agent_id: String,
    pub run_id: Option<String>,
    pub backend: BackendKind,
    /// Stable identity of the endpoint that issued this handle.
    pub instance: String,
    /// Backend-specific stable reference (a tmux pane id such as `%3`).
    pub target: String,
    /// Operating-system PID of the session's workload (the agent process),
    /// if known.
    pub pid: Option<u32>,
    pub state: SessionState,
    /// Token that names this incarnation of the session; a restarted agent
    /// with the same id gets a different one. Record updates are fenced on it.
    pub generation: Option<String>,
}

/// A fresh incarnation reserved before a backend can activate a workload.
pub struct SessionGeneration(String);

impl SessionGeneration {
    pub(crate) fn new() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Ok(Self(format!(
            "g{:x}-{:x}-{:x}",
            unix_millis()?,
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Observed process state; always derived from the operating system or the
/// backend, never from terminal contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SessionState {
    Running,
    /// Stopped with `SIGSTOP` by `mars session pause`.
    Paused,
    /// The command exited; the terminal is retained for capture until stopped.
    Exited {
        exit_code: Option<i32>,
    },
    /// MARS holds a record but the backend no longer has the session (for
    /// example the multiplexer server restarted or the host rebooted).
    Lost,
    /// Stopped through `mars session stop`; only the durable record remains.
    Stopped,
}

impl SessionState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Exited { .. } => "exited",
            Self::Lost => "lost",
            Self::Stopped => "stopped",
        }
    }

    pub fn is_live(self) -> bool {
        matches!(self, Self::Running | Self::Paused)
    }
}

/// Keys an operator may inject besides literal text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKey {
    Enter,
    Escape,
    Tab,
    Up,
    Down,
    Left,
    Right,
    CtrlC,
    CtrlD,
}

impl SessionKey {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enter => "enter",
            Self::Escape => "escape",
            Self::Tab => "tab",
            Self::Up => "up",
            Self::Down => "down",
            Self::Left => "left",
            Self::Right => "right",
            Self::CtrlC => "ctrl-c",
            Self::CtrlD => "ctrl-d",
        }
    }
}

impl FromStr for SessionKey {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        Ok(match value.to_ascii_lowercase().as_str() {
            "enter" => Self::Enter,
            "escape" | "esc" => Self::Escape,
            "tab" => Self::Tab,
            "up" => Self::Up,
            "down" => Self::Down,
            "left" => Self::Left,
            "right" => Self::Right,
            "ctrl-c" | "c-c" => Self::CtrlC,
            "ctrl-d" | "c-d" => Self::CtrlD,
            other => bail!(
                "unsupported key `{other}`; supported: enter, escape, tab, up, down, left, right, ctrl-c, ctrl-d"
            ),
        })
    }
}

/// One delivery to a session: literal text, then optional keys in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionInput {
    /// Literal text; never interpreted as key names.
    pub text: String,
    /// Keys sent after the text (for example [`SessionKey::Enter`]).
    pub keys: Vec<SessionKey>,
}

impl SessionInput {
    /// Literal text followed by Enter.
    pub fn line(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            keys: vec![SessionKey::Enter],
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.text.len() <= MAX_INPUT_BYTES,
            "session input exceeds {MAX_INPUT_BYTES} bytes"
        );
        ensure!(
            !self.text.contains('\0'),
            "session input must not contain NUL"
        );
        ensure!(
            !self.text.is_empty() || !self.keys.is_empty(),
            "session input is empty"
        );
        ensure!(self.keys.len() <= 32, "session input names too many keys");
        Ok(())
    }
}

/// Process invocation an operator terminal runs to attach to a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachPlan {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Environment variables that must be removed (for example `TMUX`) so a
    /// nested client is accepted.
    pub remove_env: Vec<String>,
    /// Start the client from `env` only instead of the caller's environment,
    /// so credentials such as `SSH_AUTH_SOCK` never reach the session view.
    pub clear_env: bool,
    /// Environment the client runs with when `clear_env` is set.
    pub env: Vec<(std::ffi::OsString, std::ffi::OsString)>,
}

impl AttachPlan {
    /// Shell-quoted rendering for `ssh -t host '<command>'` style use. The
    /// remote shell supplies the environment, so `remove_env` becomes
    /// `env -u NAME`; the plan's own flags keep tmux from importing it.
    pub fn display_command(&self) -> String {
        let removals = self
            .remove_env
            .iter()
            .flat_map(|name| ["-u".to_owned(), name.clone()]);
        let prefix = if self.remove_env.is_empty() {
            Vec::new()
        } else {
            std::iter::once("env".to_owned()).chain(removals).collect()
        };
        prefix
            .into_iter()
            .chain(std::iter::once(self.program.to_string_lossy().into_owned()))
            .chain(self.args.iter().cloned())
            .map(|part| shell_quote(&part))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Terminal-mechanics contract implemented by every interactive backend.
///
/// Implementations are scoped to one project. They must not grant authority:
/// no claims, merges, publication, or acceptance decisions happen here.
pub trait ExecutionBackend: Send + Sync {
    fn kind(&self) -> BackendKind;

    /// Stable identity of the configured backend endpoint, including across restarts.
    fn instance_id(&self) -> Result<String>;

    /// Exact endpoint to reopen when stopping a registered interactive process.
    fn tmux_socket_path(&self) -> Result<Option<PathBuf>> {
        Ok(None)
    }

    /// Start `spec` in a new detached session and return its handle.
    fn spawn(&self, spec: &SessionSpec) -> Result<Session> {
        self.spawn_with_generation(spec, &SessionGeneration::new()?)
    }

    /// Launch the incarnation already reserved by the session manager.
    fn spawn_with_generation(
        &self,
        spec: &SessionSpec,
        generation: &SessionGeneration,
    ) -> Result<Session>;

    /// Deliver `input` to a running session.
    fn send(&self, id: &str, input: &SessionInput) -> Result<()>;

    /// Return up to `lines` of recent terminal output as sanitized text.
    fn capture(&self, id: &str, lines: usize) -> Result<String>;

    /// Stop the session and release its terminal. Idempotent for sessions the
    /// backend no longer has.
    fn terminate(&self, id: &str) -> Result<()>;

    /// Tear down this exact generation. A replacement session must survive.
    fn terminate_session(&self, expected: &Session) -> Result<()>;

    /// Observe one session; `Ok(None)` when the backend has no such session.
    fn inspect(&self, id: &str) -> Result<Option<Session>>;

    /// Reattach discovery: every session this backend still holds for the
    /// project, independent of any supervisor-side record.
    fn list(&self) -> Result<Vec<Session>>;

    /// Describe how a human terminal attaches to `id`.
    fn attach_plan(&self, id: &str, read_only: bool) -> Result<AttachPlan>;

    /// Suspend a running session's processes.
    fn pause(&self, _id: &str) -> Result<()> {
        bail!("the {} backend does not support pause", self.kind())
    }

    /// Continue a paused session's processes.
    fn resume(&self, _id: &str) -> Result<()> {
        bail!("the {} backend does not support resume", self.kind())
    }
}

/// Validate a project, agent, or run identifier: `[A-Za-z0-9][A-Za-z0-9_-]*`.
///
/// The set is deliberately narrower than what a multiplexer accepts so the
/// same text is safe as a window name, file name, tmux target, and delimited
/// format field.
pub fn validate_identifier(label: &str, value: &str) -> Result<()> {
    ensure!(!value.is_empty(), "{label} is empty");
    ensure!(
        value.len() <= MAX_ID_BYTES,
        "{label} exceeds {MAX_ID_BYTES} bytes"
    );
    let mut characters = value.chars();
    let first = characters.next().context("identifier is empty")?;
    ensure!(
        first.is_ascii_alphanumeric(),
        "{label} must start with an ASCII letter or digit: {value:?}"
    );
    ensure!(
        characters
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-')),
        "{label} may contain only ASCII letters, digits, `_` and `-`: {value:?}"
    );
    Ok(())
}

fn validate_env_name(name: &str) -> Result<()> {
    let mut characters = name.chars();
    let valid = characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
        && name.len() <= MAX_ID_BYTES;
    ensure!(valid, "invalid environment variable name {name:?}");
    Ok(())
}

/// Derive the project identifier for a repository root: a readable slug of the
/// directory name plus a short digest of the canonical path, so two checkouts
/// with the same directory name never share a backend session.
pub fn project_id_for_repo(repo_root: &Path) -> Result<String> {
    let canonical = repo_root
        .canonicalize()
        .with_context(|| format!("failed to canonicalize {}", repo_root.display()))?;
    let name = canonical
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("repo");
    let mut slug: String = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(24)
        .collect();
    slug = slug.trim_matches('-').to_owned();
    if slug.is_empty() {
        slug.push_str("repo");
    }
    let checksum = crate::safe_state::stable_checksum(canonical.to_string_lossy().as_bytes());
    let digest = checksum
        .split('-')
        .nth(2)
        .map(|hex| hex.chars().take(8).collect::<String>())
        .filter(|hex| !hex.is_empty())
        .context("failed to derive repository digest")?;
    Ok(format!("{slug}-{digest}"))
}

/// Remove terminal control sequences before text reaches an operator terminal
/// or a log. Keeps printable text, newlines, and tabs.
pub fn sanitize_terminal_text(text: &str) -> String {
    text.chars()
        .filter(|character| match character {
            '\n' | '\t' => true,
            character => !character.is_control(),
        })
        .collect()
}

pub(crate) fn unix_millis() -> Result<u64> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    u64::try_from(elapsed.as_millis()).context("timestamp does not fit u64")
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(
                    character,
                    '_' | '-' | '.' | '/' | ':' | '=' | '@' | '%' | '+' | ','
                )
        })
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests;
