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
//!   supervisor's environment do not leak into agent terminals.
//! * The session command is executed directly (`exec "$@"`), never through a
//!   shell that could re-interpret arguments, and tmux's own `;` command
//!   separator is escaped in every caller-controlled argument.
//! * tmux provides **no** filesystem, network, or privilege isolation. The
//!   backend neither claims nor adds any.

use super::{
    sanitize_terminal_text, validate_identifier, AttachPlan, BackendKind, ExecutionBackend,
    Session, SessionInput, SessionKey, SessionSpec, SessionState, MAX_CAPTURE_BYTES,
    MAX_CAPTURE_LINES,
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Oldest tmux that supports argv execution, `new-window -e`, and the
/// format variables this backend reads.
pub const MIN_TMUX_VERSION: TmuxVersion = TmuxVersion { major: 3, minor: 2 };

const DEFAULT_SOCKET: &str = "mars";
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
const PANE_FORMAT: &str = "#{pane_id}|#{window_name}|#{pane_pid}|#{pane_dead}|#{pane_dead_status}|#{pane_dead_signal}|#{@mars_agent}|#{@mars_run}";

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
    /// Socket label passed as `tmux -L`; isolates MARS from the operator's
    /// default tmux server.
    pub socket: String,
    /// Time between SIGTERM and SIGKILL when terminating a session.
    pub terminate_grace: Duration,
}

impl TmuxConfig {
    pub fn new(binary: PathBuf, socket: &str) -> Result<Self> {
        validate_identifier("tmux socket", socket)?;
        validate_binary(&binary)?;
        Ok(Self {
            binary,
            socket: socket.to_owned(),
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
    pane_id: String,
    pid: Option<u32>,
    dead: bool,
    exit_code: Option<i32>,
    agent: String,
    run: Option<String>,
}

fn parse_pane_row(line: &str) -> Option<PaneRow> {
    let fields: Vec<&str> = line.split('|').collect();
    if fields.len() != 8 {
        return None;
    }
    let pane_id = fields[0];
    if !is_pane_id(pane_id) {
        return None;
    }
    let agent = fields[6];
    if validate_identifier("agent id", agent).is_err() {
        return None;
    }
    let run = Some(fields[7])
        .filter(|run| !run.is_empty())
        .filter(|run| validate_identifier("run id", run).is_ok())
        .map(str::to_owned);
    Some(PaneRow {
        pane_id: pane_id.to_owned(),
        pid: fields[2].parse().ok().filter(|pid| *pid > 1),
        dead: fields[3] == "1",
        exit_code: fields[4].parse().ok(),
        agent: agent.to_owned(),
        run,
    })
}

fn is_pane_id(value: &str) -> bool {
    value.strip_prefix('%').is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// tmux treats an argument ending in `;` as a command separator when
/// commands arrive via argv. `x\;` is the escaped literal form.
fn escape_arg(argument: &str) -> String {
    match argument.strip_suffix(';') {
        Some(prefix) => format!("{prefix}\\;"),
        None => argument.to_owned(),
    }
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

fn missing_server_or_session(stderr: &str) -> bool {
    stderr.contains("no server running")
        || stderr.contains("error connecting")
        || stderr.contains("can't find session")
        || stderr.contains("no sessions")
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

    fn command(&self) -> Command {
        let mut command = Command::new(&self.config.binary);
        command
            .env_clear()
            .stdin(Stdio::null())
            .arg("-f")
            .arg("/dev/null")
            .arg("-L")
            .arg(&self.config.socket);
        for name in ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command.env("TERM", terminal_type());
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

    fn exact_window(&self, agent: &str) -> String {
        format!("={}:={agent}", self.session)
    }

    fn rows(&self) -> Result<Vec<PaneRow>> {
        let arguments = [
            "list-panes".to_owned(),
            "-s".to_owned(),
            "-t".to_owned(),
            self.exact_session(),
            "-F".to_owned(),
            PANE_FORMAT.to_owned(),
        ];
        let output = self.run(&arguments)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if missing_server_or_session(&stderr) {
                return Ok(Vec::new());
            }
            bail!("tmux list-panes failed: {}", stderr.trim());
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(parse_pane_row)
            .collect())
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

    fn session_from_row(&self, row: &PaneRow) -> Session {
        let state = if row.dead {
            SessionState::Exited {
                exit_code: row.exit_code,
            }
        } else if row.pid.is_some_and(process_is_stopped) {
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
            pid: row.pid,
            state,
        }
    }

    fn creation_arguments(&self, spec: &SessionSpec, new_session: bool) -> Vec<String> {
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
        arguments.extend(["-n".to_owned(), spec.agent_id.clone()]);
        arguments.extend(["-c".to_owned(), escape_arg(&spec.cwd.to_string_lossy())]);
        for (name, value) in &spec.env {
            arguments.extend(["-e".to_owned(), escape_arg(&format!("{name}={value}"))]);
        }
        arguments.push("--".to_owned());
        arguments.extend(["/bin/sh", "-c", "exec \"$@\"", "mars-session"].map(str::to_owned));
        arguments.extend(spec.argv.iter().map(|argument| escape_arg(argument)));
        // Tagging happens in the same tmux command queue as creation so the
        // pane cannot exit and vanish before `remain-on-exit` applies.
        let window = self.exact_window(&spec.agent_id);
        let mut options = vec![
            ("remain-on-exit", "on"),
            ("@mars_agent", spec.agent_id.as_str()),
        ];
        if let Some(run_id) = &spec.run_id {
            options.push(("@mars_run", run_id.as_str()));
        }
        for (name, value) in options {
            arguments.push(";".to_owned());
            arguments.extend(
                ["set-option", "-w", "-t", window.as_str(), name, value].map(str::to_owned),
            );
        }
        arguments
    }

    fn create_pane(&self, spec: &SessionSpec) -> Result<String> {
        let mut last_error = String::new();
        for new_session in [false, true, false] {
            let output = self.run(&self.creation_arguments(spec, new_session))?;
            if output.status.success() {
                let pane_id = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                ensure!(
                    is_pane_id(&pane_id),
                    "tmux returned unexpected pane id {pane_id:?}"
                );
                return Ok(pane_id);
            }
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let retry = if new_session {
                stderr.contains("duplicate session")
            } else {
                missing_server_or_session(&stderr)
            };
            if !retry {
                bail!("tmux failed to start the session: {stderr}");
            }
            last_error = stderr;
        }
        bail!("tmux failed to start the session: {last_error}")
    }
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
        self.require_supported_version()?;
        ensure!(
            self.find_row(&spec.agent_id)?.is_none(),
            "agent {} already has a tmux session in project {}; stop it first",
            spec.agent_id,
            self.project
        );
        let pane_id = self.create_pane(spec)?;
        let duplicates = self
            .rows()?
            .into_iter()
            .filter(|row| row.agent == spec.agent_id)
            .count();
        if duplicates != 1 {
            // A concurrent spawn won the race for this agent id; withdraw ours.
            let _ = self.run(&["kill-pane".to_owned(), "-t".to_owned(), pane_id]);
            bail!(
                "agent {} was started concurrently; refusing the duplicate session",
                spec.agent_id
            );
        }
        self.inspect(&spec.agent_id)?
            .context("tmux session disappeared immediately after start")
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
        let Some(row) = self.find_row(id)? else {
            return Ok(());
        };
        if !row.dead {
            if let Some(pid) = row.pid {
                signal_pane_process(pid, Signal::Terminate)?;
                // A paused session cannot act on SIGTERM until it continues.
                signal_pane_process(pid, Signal::Continue)?;
                let deadline = Instant::now() + self.config.terminate_grace;
                while Instant::now() < deadline {
                    if self.find_row(id)?.is_none_or(|current| current.dead) {
                        break;
                    }
                    thread::sleep(POLL_INTERVAL);
                }
                // The pane still exists here, so its PID cannot have been reused.
                if self.find_row(id)?.is_some_and(|current| !current.dead) {
                    signal_pane_process(pid, Signal::Kill)?;
                }
            }
        }
        let output = self.run(&["kill-pane".to_owned(), "-t".to_owned(), row.pane_id])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !(stderr.contains("can't find pane") || missing_server_or_session(&stderr)) {
                bail!("tmux kill-pane failed: {}", stderr.trim());
            }
        }
        Ok(())
    }

    fn inspect(&self, id: &str) -> Result<Option<Session>> {
        Ok(self.find_row(id)?.map(|row| self.session_from_row(&row)))
    }

    fn list(&self) -> Result<Vec<Session>> {
        Ok(self
            .rows()?
            .iter()
            .map(|row| self.session_from_row(row))
            .collect())
    }

    fn attach_plan(&self, id: &str, read_only: bool) -> Result<AttachPlan> {
        self.require_row(id)?;
        // A grouped, self-destroying view session gives each operator an
        // independent "current window", so attaching to one agent never moves
        // another operator's terminal.
        let view = format!(
            "{}-view-{}-{}",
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
            format!("={view}:={id}"),
            ";".to_owned(),
            "attach-session".to_owned(),
        ];
        if read_only {
            args.push("-r".to_owned());
        }
        args.extend(["-t".to_owned(), view_target]);
        Ok(AttachPlan {
            program: self.config.binary.clone(),
            args,
            remove_env: vec!["TMUX".to_owned()],
        })
    }

    fn pause(&self, id: &str) -> Result<()> {
        let row = self.require_live(id)?;
        let pid = row.pid.context("tmux did not report a PID for the pane")?;
        signal_pane_process(pid, Signal::Stop)
    }

    fn resume(&self, id: &str) -> Result<()> {
        let row = self.require_live(id)?;
        let pid = row.pid.context("tmux did not report a PID for the pane")?;
        signal_pane_process(pid, Signal::Continue)
    }
}

#[derive(Debug, Clone, Copy)]
enum Signal {
    Terminate,
    Kill,
    Stop,
    Continue,
}

/// Signal the pane's process group. tmux makes the pane command a session
/// leader, so its group is `-pid`; if that is not the case only the process
/// itself is signalled. The caller must hold a live (not dead) pane so the PID
/// cannot belong to an unrelated process.
#[cfg(unix)]
fn signal_pane_process(pid: u32, signal: Signal) -> Result<()> {
    let signal = match signal {
        Signal::Terminate => libc::SIGTERM,
        Signal::Kill => libc::SIGKILL,
        Signal::Stop => libc::SIGSTOP,
        Signal::Continue => libc::SIGCONT,
    };
    let pid = libc::pid_t::try_from(pid).context("pane PID does not fit pid_t")?;
    ensure!(pid > 1, "refusing to signal PID {pid}");
    // SAFETY: getpgid only reads process-table state for a validated PID.
    let group = unsafe { libc::getpgid(pid) };
    let target = if group == pid { -pid } else { pid };
    // SAFETY: kill with a validated, non-init PID or its own process group.
    if unsafe { libc::kill(target, signal) } == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(error).with_context(|| format!("failed to signal process {pid}"))
}

#[cfg(not(unix))]
fn signal_pane_process(_pid: u32, _signal: Signal) -> Result<()> {
    bail!("the tmux execution backend requires a Unix host")
}

/// True when `ps` reports the process as stopped (state `T`).
fn process_is_stopped(pid: u32) -> bool {
    ["/bin/ps", "/usr/bin/ps"]
        .iter()
        .find(|path| Path::new(path).is_file())
        .and_then(|ps| {
            Command::new(ps)
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .env_clear()
                .stdin(Stdio::null())
                .output()
                .ok()
        })
        .is_some_and(|output| {
            output.status.success()
                && String::from_utf8_lossy(&output.stdout)
                    .trim_start()
                    .starts_with('T')
        })
}

#[cfg(test)]
mod tests;
