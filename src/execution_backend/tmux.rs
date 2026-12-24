//! `tmux` implementation of [`ExecutionBackend`].
//!
//! Topology: one dedicated tmux server (its own socket, never the operator's
//! default server), one tmux session per project, one window per agent. Each
//! agent window is tagged with `@mars_agent` / `@mars_run` user options so a
//! restarted supervisor can rediscover surviving sessions from tmux alone.
//!
//! Safety properties:
//!
//! * The tmux server and every pane start from a minimal environment
//!   allowlist, never the caller's full environment, so credentials in the
//!   supervisor's environment do not leak into agent terminals. The attaching
//!   client is started from the same allowlist and with `-E`, so tmux never
//!   imports `SSH_AUTH_SOCK`, `KRB5CCNAME` and friends into a session.
//! * The session command runs under the MARS session shim (see
//!   [`super::shim`]) with `execvp` semantics, never through a shell that could
//!   re-interpret arguments. tmux's `;` command separator is escaped and its
//!   format expansion (`#{...}`) is neutralised in every caller-controlled
//!   argument, including the working directory.
//! * Every operation is bound to the exact window and pane (`@N` / `%N`) that
//!   was resolved from the agent tag, never to a name or index that tmux could
//!   resolve to a different window, and signals are sent only after the pane
//!   and the OS process incarnation were re-verified.
//! * The socket must be a MARS-owned label, never the operator's default
//!   server.
//! * tmux provides **no** filesystem, network, or privilege isolation. The
//!   backend neither claims nor adds any.

use super::{
    process::{signal_group, signal_process, Incarnation, ProcessTable, Signal},
    sanitize_terminal_text,
    shim::SHIM_ARG,
    validate_identifier, AttachPlan, BackendKind, ExecutionBackend, Session, SessionInput,
    SessionKey, SessionSpec, SessionState, MAX_CAPTURE_BYTES, MAX_CAPTURE_LINES,
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

/// Oldest tmux that supports argv execution, `new-window -e`, and the
/// format variables this backend reads.
pub const MIN_TMUX_VERSION: TmuxVersion = TmuxVersion { major: 3, minor: 2 };

const DEFAULT_SOCKET: &str = "mars";
const SOCKET_PREFIX: &str = "mars";
const WINDOW_PREFIX: &str = "mars-";
const WORKLOAD_WAIT: Duration = Duration::from_secs(3);
const PAUSE_WAIT: Duration = Duration::from_secs(2);
const PAUSE_SETTLE: Duration = Duration::from_millis(250);
const ENV_BINARY: &str = "MARS_TMUX_BIN";
const ENV_SOCKET: &str = "MARS_TMUX_SOCKET";
const DEFAULT_TERMINATE_GRACE: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TMUX_TMPDIR",
    "SSL_CERT_FILE",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
];
const PANE_FORMAT: &str = "#{session_name}|#{window_id}|#{pane_id}|#{pane_pid}|#{pane_dead}|#{pane_dead_status}|#{pane_dead_signal}|#{@mars_agent}|#{@mars_run}|#{@mars_gen}";
const PANE_FIELDS: usize = 10;
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Parsed `tmux -V` version (letter suffixes such as `3.2a` are ignored).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TmuxVersion {
    pub major: u32,
    pub minor: u32,
}

impl TmuxVersion {
    /// Parse the output of `tmux -V` (`tmux 3.6`, `tmux 3.2a`, `tmux next-3.5`,
    /// `tmux master`). Development builds are treated as newer than any release.
    pub fn parse(output: &str) -> Result<Self> {
        let token = output
            .trim()
            .strip_prefix("tmux")
            .map(str::trim)
            .with_context(|| format!("unrecognized tmux version output {output:?}"))?;
        if token == "master" {
            return Ok(Self {
                major: u32::MAX,
                minor: 0,
            });
        }
        let token = token.strip_prefix("next-").unwrap_or(token);
        let mut parts = token.splitn(2, '.');
        let major = parts
            .next()
            .and_then(|digits| digits.parse().ok())
            .with_context(|| format!("unrecognized tmux version output {output:?}"))?;
        let minor_digits: String = parts
            .next()
            .unwrap_or("0")
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        let minor = minor_digits.parse().unwrap_or(0);
        Ok(Self { major, minor })
    }
}

impl std::fmt::Display for TmuxVersion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// One-line readiness summary for `mars doctor`; an error explains what is
/// missing or too old.
pub fn tmux_readiness() -> Result<String> {
    let config = TmuxConfig::discover()?;
    let version = config.version()?;
    ensure!(
        version >= MIN_TMUX_VERSION,
        "tmux {version} at {} is too old; MARS requires tmux {MIN_TMUX_VERSION} or newer",
        config.binary.display()
    );
    Ok(format!(
        "tmux {version} at {} (socket {})",
        config.binary.display(),
        config.socket
    ))
}

/// Where tmux lives and which dedicated server socket MARS uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxConfig {
    pub binary: PathBuf,
    /// Socket label passed as `tmux -L`; always MARS-owned (`mars` or
    /// `mars-<id>`) so MARS never touches the operator's default tmux server.
    pub socket: String,
    /// Executable that implements the session shim (the `mars` binary).
    pub shim: PathBuf,
    /// Time between SIGTERM and SIGKILL when terminating a session.
    pub terminate_grace: Duration,
}

/// A socket label is MARS-owned when it is `mars` or starts with `mars-`.
fn validate_socket(socket: &str) -> Result<()> {
    validate_identifier("tmux socket", socket)?;
    ensure!(
        socket == SOCKET_PREFIX
            || socket
                .strip_prefix(SOCKET_PREFIX)
                .is_some_and(|rest| rest.starts_with('-')),
        "tmux socket `{socket}` is not MARS-owned: use `{SOCKET_PREFIX}` or a label starting with `{SOCKET_PREFIX}-` \
         (the operator's default tmux server and its sessions are never used)"
    );
    Ok(())
}

impl TmuxConfig {
    pub fn new(binary: PathBuf, socket: &str) -> Result<Self> {
        validate_socket(socket)?;
        validate_binary(&binary)?;
        let shim = std::env::current_exe()
            .context("failed to locate the running executable for the session shim")?;
        Ok(Self {
            binary,
            socket: socket.to_owned(),
            shim,
            terminate_grace: DEFAULT_TERMINATE_GRACE,
        })
    }

    /// Resolve tmux from `MARS_TMUX_BIN` or the absolute `PATH` entries, and
    /// the socket from `MARS_TMUX_SOCKET` (default `mars`).
    pub fn discover() -> Result<Self> {
        let binary = resolve_binary(
            std::env::var_os(ENV_BINARY).as_deref(),
            std::env::var_os("PATH").as_deref(),
        )?;
        let socket = match std::env::var(ENV_SOCKET) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => DEFAULT_SOCKET.to_owned(),
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("{ENV_SOCKET} must be valid UTF-8")
            }
        };
        Self::new(binary, &socket)
    }

    /// Run `tmux -V` and return the parsed version.
    pub fn version(&self) -> Result<TmuxVersion> {
        let output = Command::new(&self.binary)
            .arg("-V")
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .with_context(|| format!("failed to run {} -V", self.binary.display()))?;
        ensure!(output.status.success(), "tmux -V failed");
        TmuxVersion::parse(&String::from_utf8_lossy(&output.stdout))
    }
}

pub(crate) fn resolve_binary(
    override_path: Option<&OsStr>,
    path: Option<&OsStr>,
) -> Result<PathBuf> {
    if let Some(explicit) = override_path.filter(|value| !value.is_empty()) {
        let explicit = PathBuf::from(explicit);
        ensure!(
            explicit.is_absolute(),
            "{ENV_BINARY} must be an absolute path: {}",
            explicit.display()
        );
        return Ok(explicit);
    }
    let path = path.unwrap_or_default();
    for directory in std::env::split_paths(path) {
        if !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join("tmux");
        if validate_binary(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    bail!(
        "tmux was not found on PATH; install tmux {MIN_TMUX_VERSION} or newer (for example `apt install tmux` or `brew install tmux`) or set {ENV_BINARY} to its absolute path"
    )
}

#[cfg(unix)]
fn validate_binary(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    ensure!(
        path.is_absolute(),
        "tmux path must be absolute: {}",
        path.display()
    );
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("tmux binary {} is not accessible", path.display()))?;
    ensure!(
        metadata.is_file(),
        "tmux binary {} is not a regular file",
        path.display()
    );
    let mode = metadata.permissions().mode();
    ensure!(
        mode & 0o111 != 0,
        "tmux binary {} is not executable",
        path.display()
    );
    ensure!(
        mode & 0o022 == 0,
        "tmux binary {} must not be group- or world-writable",
        path.display()
    );
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        metadata.uid() == 0 || metadata.uid() == euid,
        "tmux binary {} must be owned by root or the current user",
        path.display()
    );
    Ok(())
}

#[cfg(not(unix))]
fn validate_binary(path: &Path) -> Result<()> {
    bail!(
        "the tmux execution backend requires a Unix host ({})",
        path.display()
    )
}

/// One tmux pane belonging to a MARS agent window.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PaneRow {
    window_id: String,
    pane_id: String,
    /// PID of the pane's top-level process: the session shim.
    pid: Option<u32>,
    dead: bool,
    exit_code: Option<i32>,
    agent: String,
    run: Option<String>,
    generation: Option<String>,
}

/// Parse one `list-panes -a` line; only rows of `session` that carry a valid
/// MARS agent tag are accepted.
fn parse_pane_row(line: &str, session: &str) -> Option<PaneRow> {
    let fields: Vec<&str> = line.split('|').collect();
    if fields.len() != PANE_FIELDS || fields[0] != session {
        return None;
    }
    let window_id = fields[1];
    let pane_id = fields[2];
    if !is_window_id(window_id) || !is_pane_id(pane_id) {
        return None;
    }
    let agent = fields[7];
    if validate_identifier("agent id", agent).is_err() {
        return None;
    }
    let tag = |value: &str, label: &str| {
        Some(value)
            .filter(|value| !value.is_empty())
            .filter(|value| validate_identifier(label, value).is_ok())
            .map(str::to_owned)
    };
    Some(PaneRow {
        window_id: window_id.to_owned(),
        pane_id: pane_id.to_owned(),
        pid: fields[3].parse().ok().filter(|pid| *pid > 1),
        dead: fields[4] == "1",
        exit_code: fields[5].parse().ok(),
        agent: agent.to_owned(),
        run: tag(fields[8], "run id"),
        generation: tag(fields[9], "generation"),
    })
}

fn is_tmux_id(value: &str, prefix: char) -> bool {
    value.strip_prefix(prefix).is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn is_pane_id(value: &str) -> bool {
    is_tmux_id(value, '%')
}

fn is_window_id(value: &str) -> bool {
    is_tmux_id(value, '@')
}

/// tmux treats an argument ending in `;` as a command separator when
/// commands arrive via argv. `x\;` is the escaped literal form.
fn escape_arg(argument: &str) -> String {
    match argument.strip_suffix(';') {
        Some(prefix) => format!(r"{prefix}\;"),
        None => argument.to_owned(),
    }
}

/// tmux expands `#{...}` formats in `-c` and `-n` values; `##` is a literal
/// `#`. Applied to caller-controlled text that must reach tmux verbatim.
fn escape_format(value: &str) -> String {
    value.replace('#', "##")
}

fn key_name(key: SessionKey) -> &'static str {
    match key {
        SessionKey::Enter => "Enter",
        SessionKey::Escape => "Escape",
        SessionKey::Tab => "Tab",
        SessionKey::Up => "Up",
        SessionKey::Down => "Down",
        SessionKey::Left => "Left",
        SessionKey::Right => "Right",
        SessionKey::CtrlC => "C-c",
        SessionKey::CtrlD => "C-d",
    }
}

/// No tmux server exists for the socket (never started, or exited). Transport
/// and permission failures are deliberately **not** matched here.
fn server_absent(stderr: &str) -> bool {
    stderr.contains("no server running")
        || stderr.contains("no sessions")
        || (stderr.contains("error connecting to") && stderr.contains("No such file or directory"))
}

fn session_absent(stderr: &str) -> bool {
    server_absent(stderr) || stderr.contains("can't find session")
}

/// What `kill-pane` may answer when the pane already vanished.
fn pane_absent(stderr: &str) -> bool {
    server_absent(stderr) || stderr.contains("can't find pane")
}

fn window_name(agent: &str) -> String {
    format!("{WINDOW_PREFIX}{agent}")
}

fn new_generation() -> Result<String> {
    Ok(format!(
        "g{:x}-{:x}-{:x}",
        super::unix_millis()?,
        std::process::id(),
        NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
    ))
}

/// A pane that was resolved and whose shim process identity was captured.
#[derive(Debug, Clone)]
struct Target {
    row: PaneRow,
    shim: u32,
    identity: Incarnation,
    workload: Option<u32>,
}

/// tmux backend scoped to one project.
#[derive(Debug, Clone)]
pub struct TmuxBackend {
    config: TmuxConfig,
    project: String,
    session: String,
}

impl TmuxBackend {
    pub fn new(config: TmuxConfig, project: &str) -> Result<Self> {
        validate_socket(&config.socket)?;
        validate_identifier("project", project)?;
        let session = format!("mars-{project}");
        ensure!(
            session.len() <= 128,
            "project identifier makes the tmux session name too long"
        );
        Ok(Self {
            config,
            project: project.to_owned(),
            session,
        })
    }

    pub fn config(&self) -> &TmuxConfig {
        &self.config
    }

    pub fn session_name(&self) -> &str {
        &self.session
    }

    fn base_command(&self) -> Command {
        let mut command = Command::new(&self.config.binary);
        command
            .env_clear()
            .stdin(Stdio::null())
            .arg("-f")
            .arg("/dev/null")
            .arg("-L")
            .arg(&self.config.socket);
        command
    }

    fn command(&self) -> Command {
        let mut command = self.base_command();
        for (name, value) in allowlisted_environment() {
            command.env(name, value);
        }
        command
    }

    fn run(&self, arguments: &[String]) -> Result<Output> {
        self.command()
            .args(arguments)
            .output()
            .with_context(|| format!("failed to run {}", self.config.binary.display()))
    }

    fn run_checked(&self, arguments: &[String]) -> Result<String> {
        let output = self.run(arguments)?;
        if !output.status.success() {
            bail!(
                "tmux {} failed: {}",
                arguments.first().map(String::as_str).unwrap_or(""),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn require_supported_version(&self) -> Result<()> {
        let version = self.config.version()?;
        ensure!(
            version >= MIN_TMUX_VERSION,
            "tmux {version} is too old; MARS requires tmux {MIN_TMUX_VERSION} or newer"
        );
        Ok(())
    }

    fn exact_session(&self) -> String {
        format!("={}", self.session)
    }

    /// Every agent pane of this project. Discovery lists the whole server and
    /// filters by exact session name, so an absent project is an empty result
    /// while transport and permission failures stay errors.
    fn rows(&self) -> Result<Vec<PaneRow>> {
        let output = self.run(&[
            "list-panes".to_owned(),
            "-a".to_owned(),
            "-F".to_owned(),
            PANE_FORMAT.to_owned(),
        ])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if server_absent(&stderr) {
                return Ok(Vec::new());
            }
            bail!("tmux list-panes failed: {}", stderr.trim());
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| parse_pane_row(line, &self.session))
            .collect())
    }

    fn row_for_pane(&self, pane_id: &str) -> Result<Option<PaneRow>> {
        Ok(self.rows()?.into_iter().find(|row| row.pane_id == pane_id))
    }

    fn find_row(&self, id: &str) -> Result<Option<PaneRow>> {
        validate_identifier("agent id", id)?;
        let mut matches: Vec<PaneRow> = self
            .rows()?
            .into_iter()
            .filter(|row| row.agent == id)
            .collect();
        ensure!(
            matches.len() <= 1,
            "tmux holds {} windows tagged for agent {id}; refusing to act on an ambiguous session",
            matches.len()
        );
        Ok(matches.pop())
    }

    fn require_row(&self, id: &str) -> Result<PaneRow> {
        self.find_row(id)?
            .with_context(|| format!("no tmux session for agent {id} in project {}", self.project))
    }

    fn require_live(&self, id: &str) -> Result<PaneRow> {
        let row = self.require_row(id)?;
        ensure!(
            !row.dead,
            "agent {id} has exited; its terminal is kept for `logs` until it is stopped"
        );
        Ok(row)
    }

    /// Capture the OS identity of a live pane's shim. `Ok(None)` when the
    /// pane is dead or its process is already gone.
    fn target(&self, row: &PaneRow) -> Result<Option<Target>> {
        let (false, Some(shim)) = (row.dead, row.pid) else {
            return Ok(None);
        };
        let Some(identity) = Incarnation::capture(shim)? else {
            return Ok(None);
        };
        let workload = ProcessTable::snapshot()?.workload_of(shim);
        Ok(Some(Target {
            row: row.clone(),
            shim,
            identity,
            workload,
        }))
    }

    /// True while the very pane and process incarnation in `target` are alive.
    fn target_alive(&self, target: &Target) -> Result<bool> {
        let Some(row) = self.row_for_pane(&target.row.pane_id)? else {
            return Ok(false);
        };
        if row.dead || row.pid != Some(target.shim) || row.agent != target.row.agent {
            return Ok(false);
        }
        Ok(Incarnation::capture(target.shim)?.as_ref() == Some(&target.identity))
    }

    /// Signal the exact pane's processes after re-verifying the incarnation.
    /// Returns false when the pane is already gone.
    fn signal_target(&self, target: &Target, signal: Signal) -> Result<bool> {
        if !self.target_alive(target)? {
            return Ok(false);
        }
        let workload = ProcessTable::snapshot()?
            .workload_of(target.shim)
            .or(target.workload);
        match signal {
            Signal::Terminate => {
                if let Some(workload) = workload {
                    signal_group(workload, Signal::Terminate)?;
                    // A paused workload cannot act on SIGTERM until continued.
                    signal_group(workload, Signal::Continue)?;
                }
                signal_process(target.shim, Signal::Terminate)?;
            }
            Signal::Kill => {
                if let Some(workload) = workload {
                    signal_group(workload, Signal::Kill)?;
                }
                signal_process(target.shim, Signal::Kill)?;
            }
            Signal::Stop | Signal::Continue => {
                if let Some(workload) = workload {
                    signal_group(workload, signal)?;
                }
            }
        }
        Ok(true)
    }

    fn session_from_row(&self, row: &PaneRow, table: &ProcessTable) -> Session {
        let workload = row.pid.and_then(|shim| table.workload_of(shim));
        let state = if row.dead {
            SessionState::Exited {
                exit_code: row.exit_code,
            }
        } else if workload.is_some_and(|workload| table.group_is_stopped(workload)) {
            SessionState::Paused
        } else {
            SessionState::Running
        };
        Session {
            project: self.project.clone(),
            agent_id: row.agent.clone(),
            run_id: row.run.clone(),
            backend: BackendKind::Tmux,
            target: row.pane_id.clone(),
            pid: if row.dead { None } else { workload },
            state,
            generation: row.generation.clone(),
        }
    }

    fn creation_arguments(
        &self,
        spec: &SessionSpec,
        generation: &str,
        new_session: bool,
    ) -> Vec<String> {
        let name = window_name(&spec.agent_id);
        let mut arguments = vec![
            if new_session {
                "new-session"
            } else {
                "new-window"
            }
            .to_owned(),
            "-d".to_owned(),
            "-P".to_owned(),
            "-F".to_owned(),
            "#{pane_id}".to_owned(),
        ];
        if new_session {
            arguments.extend(["-s".to_owned(), self.session.clone()]);
            arguments.extend(["-x", "200", "-y", "50"].map(str::to_owned));
        } else {
            arguments.extend(["-t".to_owned(), format!("{}:", self.exact_session())]);
        }
        arguments.extend(["-n".to_owned(), name.clone()]);
        // `-c` is format-expanded by tmux; pass the validated directory literally.
        arguments.extend([
            "-c".to_owned(),
            escape_arg(&escape_format(&spec.cwd.to_string_lossy())),
        ]);
        for (variable, value) in &spec.env {
            arguments.extend(["-e".to_owned(), escape_arg(&format!("{variable}={value}"))]);
        }
        arguments.push("--".to_owned());
        arguments.push(escape_arg(&self.config.shim.to_string_lossy()));
        arguments.push(SHIM_ARG.to_owned());
        arguments.extend(spec.argv.iter().map(|argument| escape_arg(argument)));
        // Tagging happens in the same tmux command queue as creation so the
        // pane cannot exit and vanish before `remain-on-exit` applies, and no
        // other client can observe an untagged agent window. The window name
        // always starts with `mars-`, so it can never be read as a window index.
        let window = format!("{}:={name}", self.exact_session());
        let mut options = vec![
            ("remain-on-exit", "on"),
            ("@mars_agent", spec.agent_id.as_str()),
            ("@mars_gen", generation),
        ];
        if let Some(run_id) = &spec.run_id {
            options.push(("@mars_run", run_id.as_str()));
        }
        for (option, value) in options {
            arguments.push(";".to_owned());
            arguments.extend(
                ["set-option", "-w", "-t", window.as_str(), option, value].map(str::to_owned),
            );
        }
        arguments
    }

    /// Create the pane. If tmux created it but a later queued command (the
    /// tagging) failed, the pane is removed again so no undiscoverable
    /// workload survives a failed start.
    fn create_pane(&self, spec: &SessionSpec, generation: &str) -> Result<String> {
        let mut last_error = String::new();
        for new_session in [false, true, false] {
            let output = self.run(&self.creation_arguments(spec, generation, new_session))?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let created = stdout
                .lines()
                .map(str::trim)
                .find(|line| is_pane_id(line))
                .map(str::to_owned);
            if output.status.success() {
                return created.with_context(|| {
                    format!("tmux returned unexpected pane id {:?}", stdout.trim())
                });
            }
            if let Some(pane_id) = created {
                let cleanup = self.discard_pane(&pane_id);
                bail!(
                    "tmux created pane {pane_id} but did not finish starting the session: {stderr}{}",
                    cleanup_note(&cleanup)
                );
            }
            let retry = if new_session {
                stderr.contains("duplicate session")
            } else {
                session_absent(&stderr)
            };
            if !retry {
                bail!("tmux failed to start the session: {stderr}");
            }
            last_error = stderr;
        }
        bail!("tmux failed to start the session: {last_error}")
    }

    /// Forcefully remove a pane this backend just created.
    fn discard_pane(&self, pane_id: &str) -> Result<()> {
        if let Some(row) = self.row_for_pane(pane_id)? {
            return self.terminate_row(&row);
        }
        // Untagged pane: tmux has no agent row for it, so kill it directly.
        self.kill_pane(pane_id)
    }

    fn kill_pane(&self, pane_id: &str) -> Result<()> {
        let output = self.run(&["kill-pane".to_owned(), "-t".to_owned(), pane_id.to_owned()])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !pane_absent(&stderr) {
                bail!("tmux kill-pane failed: {}", stderr.trim());
            }
        }
        Ok(())
    }

    /// Terminate exactly the pane in `row`; never an agent that merely
    /// reuses the same id later.
    fn terminate_row(&self, row: &PaneRow) -> Result<()> {
        if let Some(target) = self.target(row)? {
            if self.signal_target(&target, Signal::Terminate)? {
                let deadline = Instant::now() + self.config.terminate_grace;
                while Instant::now() < deadline && self.target_alive(&target)? {
                    thread::sleep(POLL_INTERVAL);
                }
                // Only this pane and process incarnation are ever escalated.
                self.signal_target(&target, Signal::Kill)?;
            }
        }
        // Pane ids restart from %0 with every new tmux server, so the pane is
        // removed only while it is still the incarnation that was resolved.
        match self.row_for_pane(&row.pane_id)? {
            Some(current)
                if current.generation == row.generation
                    && current.agent == row.agent
                    && (current.dead || current.pid == row.pid) =>
            {
                self.kill_pane(&row.pane_id)
            }
            _ => Ok(()),
        }
    }

    /// A window that already carries this agent's window name (untagged, or
    /// created by hand) would make the in-queue tagging ambiguous.
    fn ensure_window_name_free(&self, agent: &str) -> Result<()> {
        let output = self.run(&[
            "list-windows".to_owned(),
            "-t".to_owned(),
            self.exact_session(),
            "-F".to_owned(),
            "#{window_name}".to_owned(),
        ])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if session_absent(&stderr) || stderr.contains("can't find window") {
                return Ok(());
            }
            bail!("tmux list-windows failed: {}", stderr.trim());
        }
        let wanted = window_name(agent);
        ensure!(
            !String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|name| name == wanted),
            "tmux already has a window named {wanted} in project {} that MARS does not manage; rename or close it",
            self.project
        );
        Ok(())
    }

    fn wait_for_workload(&self, pane_id: &str) -> Result<Option<PaneRow>> {
        let deadline = Instant::now() + WORKLOAD_WAIT;
        loop {
            let row = self.row_for_pane(pane_id)?;
            let ready = match &row {
                None => true,
                Some(row) if row.dead => true,
                Some(row) => match row.pid {
                    Some(shim) => ProcessTable::snapshot()?.workload_of(shim).is_some(),
                    None => false,
                },
            };
            if ready || Instant::now() >= deadline {
                return Ok(row);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn wait_for_stopped(&self, workload: u32, stopped: bool, wait: Duration) -> Result<bool> {
        let deadline = Instant::now() + wait;
        loop {
            if ProcessTable::snapshot()?.group_is_stopped(workload) == stopped {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn live_workload(&self, id: &str) -> Result<(Target, u32)> {
        let row = self.require_live(id)?;
        let target = self
            .target(&row)?
            .with_context(|| format!("agent {id} has no live process"))?;
        let workload = target
            .workload
            .with_context(|| format!("agent {id} has no running workload process"))?;
        Ok((target, workload))
    }
}

fn cleanup_note(cleanup: &Result<()>) -> String {
    match cleanup {
        Ok(()) => " (the pane was removed)".to_owned(),
        Err(error) => {
            format!(" (removing the pane also failed and it may still be running: {error:#})")
        }
    }
}

fn allowlisted_environment() -> Vec<(OsString, OsString)> {
    let mut environment: Vec<(OsString, OsString)> = ENV_ALLOWLIST
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(*name), value)))
        .collect();
    environment.push((OsString::from("TERM"), terminal_type()));
    environment
}

fn terminal_type() -> OsString {
    match std::env::var_os("TERM") {
        Some(term) if !term.is_empty() && term != "dumb" => term,
        _ => OsString::from("xterm-256color"),
    }
}

impl ExecutionBackend for TmuxBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Tmux
    }

    fn spawn(&self, spec: &SessionSpec) -> Result<Session> {
        spec.validate()?;
        ensure!(
            spec.project == self.project,
            "session spec project {} does not match backend project {}",
            spec.project,
            self.project
        );
        ensure!(
            self.config.shim.is_absolute() && self.config.shim.is_file(),
            "session shim executable {} is not available",
            self.config.shim.display()
        );
        self.require_supported_version()?;
        ensure!(
            self.find_row(&spec.agent_id)?.is_none(),
            "agent {} already has a tmux session in project {}; stop it first",
            spec.agent_id,
            self.project
        );
        self.ensure_window_name_free(&spec.agent_id)?;
        let generation = new_generation()?;
        let pane_id = self.create_pane(spec, &generation)?;
        // The tags must have landed on the pane just created; anything else
        // means an unrelated window absorbed them, so withdraw our pane.
        let tagged = self.row_for_pane(&pane_id)?.is_some_and(|row| {
            row.agent == spec.agent_id && row.generation.as_deref() == Some(generation.as_str())
        });
        if !tagged {
            let cleanup = self.discard_pane(&pane_id);
            bail!(
                "tmux did not tag the new window for agent {}; refusing an undiscoverable session{}",
                spec.agent_id,
                cleanup_note(&cleanup)
            );
        }
        let duplicates = self
            .rows()?
            .into_iter()
            .filter(|row| row.agent == spec.agent_id)
            .count();
        if duplicates != 1 {
            // A concurrent spawn won the race for this agent id; withdraw ours.
            let cleanup = self.discard_pane(&pane_id);
            bail!(
                "agent {} was started concurrently; refusing the duplicate session{}",
                spec.agent_id,
                cleanup_note(&cleanup)
            );
        }
        let row = self
            .wait_for_workload(&pane_id)?
            .context("tmux session disappeared immediately after start")?;
        Ok(self.session_from_row(&row, &ProcessTable::snapshot()?))
    }

    fn send(&self, id: &str, input: &SessionInput) -> Result<()> {
        input.validate()?;
        let row = self.require_live(id)?;
        if !input.text.is_empty() {
            self.run_checked(&[
                "send-keys".to_owned(),
                "-t".to_owned(),
                row.pane_id.clone(),
                "-l".to_owned(),
                "--".to_owned(),
                escape_arg(&input.text),
            ])?;
        }
        for key in &input.keys {
            self.run_checked(&[
                "send-keys".to_owned(),
                "-t".to_owned(),
                row.pane_id.clone(),
                key_name(*key).to_owned(),
            ])?;
        }
        Ok(())
    }

    fn capture(&self, id: &str, lines: usize) -> Result<String> {
        ensure!(
            (1..=MAX_CAPTURE_LINES).contains(&lines),
            "capture lines must be between 1 and {MAX_CAPTURE_LINES}"
        );
        let row = self.require_row(id)?;
        let raw = self.run_checked(&[
            "capture-pane".to_owned(),
            "-p".to_owned(),
            "-J".to_owned(),
            "-t".to_owned(),
            row.pane_id,
            "-S".to_owned(),
            format!("-{lines}"),
        ])?;
        let mut text = sanitize_terminal_text(raw.trim_end());
        if text.len() > MAX_CAPTURE_BYTES {
            let mut start = text.len() - MAX_CAPTURE_BYTES;
            while !text.is_char_boundary(start) {
                start += 1;
            }
            text = text[start..].to_owned();
        }
        text.push('\n');
        Ok(text)
    }

    fn terminate(&self, id: &str) -> Result<()> {
        match self.find_row(id)? {
            Some(row) => self.terminate_row(&row),
            None => Ok(()),
        }
    }

    fn inspect(&self, id: &str) -> Result<Option<Session>> {
        let Some(row) = self.find_row(id)? else {
            return Ok(None);
        };
        Ok(Some(
            self.session_from_row(&row, &ProcessTable::snapshot()?),
        ))
    }

    fn list(&self) -> Result<Vec<Session>> {
        let rows = self.rows()?;
        let table = ProcessTable::snapshot()?;
        Ok(rows
            .iter()
            .map(|row| self.session_from_row(row, &table))
            .collect())
    }

    fn attach_plan(&self, id: &str, read_only: bool) -> Result<AttachPlan> {
        let row = self.require_row(id)?;
        // A grouped, self-destroying view session gives each operator an
        // independent "current window", so attaching to one agent never moves
        // another operator's terminal. `~` cannot occur in a project or agent
        // identifier, so a view can never be mistaken for a project session.
        let view = format!(
            "{}~view~{}~{}",
            self.session,
            std::process::id(),
            super::unix_millis()?
        );
        let view_target = format!("={view}:");
        let mut args: Vec<String> = vec![
            "-f".to_owned(),
            "/dev/null".to_owned(),
            "-L".to_owned(),
            self.config.socket.clone(),
            "new-session".to_owned(),
            "-d".to_owned(),
            // -E: never import update-environment variables (SSH_AUTH_SOCK,
            // KRB5CCNAME, ...) from the attaching terminal.
            "-E".to_owned(),
            "-t".to_owned(),
            self.exact_session(),
            "-s".to_owned(),
            view.clone(),
            ";".to_owned(),
            "set-option".to_owned(),
            "-t".to_owned(),
            view_target.clone(),
            "destroy-unattached".to_owned(),
            "on".to_owned(),
            ";".to_owned(),
            "select-window".to_owned(),
            "-t".to_owned(),
            // The verified window id, immune to name/index resolution.
            format!("={view}:{}", row.window_id),
            ";".to_owned(),
            "attach-session".to_owned(),
            "-E".to_owned(),
        ];
        if read_only {
            args.push("-r".to_owned());
        }
        args.extend(["-t".to_owned(), view_target]);
        Ok(AttachPlan {
            program: self.config.binary.clone(),
            args,
            remove_env: vec!["TMUX".to_owned()],
            clear_env: true,
            env: allowlisted_environment(),
        })
    }

    /// Stop the workload's process group. The workload runs under the session
    /// shim, not as tmux's pane child, so tmux does not undo the stop; the
    /// stop is verified to hold before success is reported.
    fn pause(&self, id: &str) -> Result<()> {
        let (target, workload) = self.live_workload(id)?;
        if !self.signal_target(&target, Signal::Stop)? {
            bail!("agent {id} exited before it could be paused");
        }
        let held = self.wait_for_stopped(workload, true, PAUSE_WAIT)? && {
            thread::sleep(PAUSE_SETTLE);
            ProcessTable::snapshot()?.group_is_stopped(workload)
        };
        if !held {
            self.signal_target(&target, Signal::Continue)?;
            bail!("agent {id} did not stay stopped after SIGSTOP; it was continued");
        }
        Ok(())
    }

    fn resume(&self, id: &str) -> Result<()> {
        let (target, workload) = self.live_workload(id)?;
        if !self.signal_target(&target, Signal::Continue)? {
            bail!("agent {id} exited before it could be resumed");
        }
        ensure!(
            self.wait_for_stopped(workload, false, PAUSE_WAIT)?,
            "agent {id} is still stopped after SIGCONT"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
