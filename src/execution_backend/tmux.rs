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
//! * The socket lives in a verified private directory and is checked against
//!   an ownership receipt before connecting. Reads never start a server.
//! * tmux provides **no** filesystem, network, or privilege isolation. The
//!   backend neither claims nor adds any.

use super::{
    process::{signal_group, signal_process, Incarnation, ProcessTable, Signal},
    sanitize_terminal_text,
    shim::{ATTACH_ARG, SHIM_ARG},
    validate_identifier, AttachPlan, BackendKind, ExecutionBackend, Session, SessionGeneration,
    SessionInput, SessionKey, SessionSpec, SessionState, MAX_CAPTURE_BYTES, MAX_CAPTURE_LINES,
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

mod endpoint;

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
/// Bounded retry budget for confirming pane removal while the server may still
/// be tearing down after its last pane was killed (~500 ms total).
const TEARDOWN_CONFIRM_ATTEMPTS: usize = 20;
const TEARDOWN_CONFIRM_DELAY: Duration = Duration::from_millis(25);
const STARTUP_SLEEP: [&str; 3] = [
    "/bin/sleep",
    "/usr/bin/sleep",
    "/run/current-system/sw/bin/sleep",
];
const STARTUP_SLEEP_SECONDS: &str = "30";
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
    /// Logical MARS namespace. Commands use the verified private `socket_path`,
    /// never tmux's shared `-L` label namespace.
    pub socket: String,
    /// Executable that implements the session shim (the `mars` binary).
    pub shim: PathBuf,
    /// Time between SIGTERM and SIGKILL when terminating a session.
    pub terminate_grace: Duration,
    // Pinned independently of ambient defaults, including during recovery.
    endpoint: Option<PathBuf>,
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
            endpoint: None,
        })
    }

    /// Resolve tmux from `MARS_TMUX_BIN` or the absolute `PATH` entries, and
    /// the socket from `MARS_TMUX_SOCKET` (default `mars`).
    pub fn discover() -> Result<Self> {
        let socket = match std::env::var(ENV_SOCKET) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => DEFAULT_SOCKET.to_owned(),
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("{ENV_SOCKET} must be valid UTF-8")
            }
        };
        validate_socket(&socket)?;
        let binary = resolve_binary(
            std::env::var_os(ENV_BINARY).as_deref(),
            std::env::var_os("PATH").as_deref(),
        )?;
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

fn creation_name(agent: &str, generation: &str) -> String {
    format!("{WINDOW_PREFIX}{agent}-{generation}")
}

fn format_and(tests: Vec<String>) -> String {
    tests
        .into_iter()
        .reduce(|left, right| format!("#{{&&:{left},{right}}}"))
        .unwrap_or_else(|| "0".to_owned())
}

/// The if-shell branch is parsed by tmux, not a system shell. Quote every
/// argument so caller text cannot introduce a command separator or variable.
fn tmux_command(arguments: &[String]) -> String {
    arguments
        .iter()
        .map(|argument| format!("'{}'", argument.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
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

/// Transient stderr observed while a tmux server is tearing down after its
/// last pane was killed: a client can connect during the shutdown window and
/// see `server exited unexpectedly`, or reach the socket after the listener
/// closed but before the file is unlinked (`Connection refused`). Neither
/// means the killed pane survived. Deliberately **not** part of
/// [`server_absent`]: an unexpected exit during ordinary listing must stay a
/// hard error until the server is confirmed absent.
fn server_teardown_transient(stderr: &str) -> bool {
    stderr.contains("server exited unexpectedly")
        || (stderr.contains("error connecting to") && stderr.contains("Connection refused"))
}

fn session_absent(stderr: &str) -> bool {
    server_absent(stderr) || stderr.contains("can't find session")
}

/// What `kill-pane` may answer when the pane already vanished.
fn pane_absent(stderr: &str) -> bool {
    session_absent(stderr)
        || stderr.contains("can't find pane")
        || stderr.contains("can't find window")
}

fn window_name(agent: &str) -> String {
    format!("{WINDOW_PREFIX}{agent}")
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
    instance: String,
    startup_sleep: &'static str,
}

impl TmuxBackend {
    pub fn new(mut config: TmuxConfig, project: &str) -> Result<Self> {
        validate_socket(&config.socket)?;
        validate_identifier("project", project)?;
        let session = format!("mars-{project}");
        ensure!(
            session.len() <= 128,
            "project identifier makes the tmux session name too long"
        );
        let endpoint = config.socket_path()?;
        let instance = format!(
            "tmux-{}",
            endpoint::endpoint_digest(endpoint.as_os_str().as_encoded_bytes())
        );
        config.endpoint = Some(endpoint);
        let startup_sleep = STARTUP_SLEEP
            .into_iter()
            .find(|path| validate_binary(Path::new(path)).is_ok())
            .unwrap_or(STARTUP_SLEEP[0]);
        Ok(Self {
            config,
            project: project.to_owned(),
            session,
            instance,
            startup_sleep,
        })
    }

    pub fn config(&self) -> &TmuxConfig {
        &self.config
    }

    pub fn session_name(&self) -> &str {
        &self.session
    }

    #[cfg(unix)]
    fn base_command(&self) -> Result<Command> {
        let mut command = Command::new(&self.config.binary);
        command
            .env_clear()
            .stdin(Stdio::null())
            .arg("-f")
            .arg("/dev/null")
            .arg("-S")
            .arg(self.config.socket_path()?);
        Ok(command)
    }

    #[cfg(unix)]
    fn command(&self) -> Result<Command> {
        let mut command = self.base_command()?;
        for (name, value) in allowlisted_environment() {
            command.env(name, value);
        }
        Ok(command)
    }

    fn run(&self, _arguments: &[String]) -> Result<Output> {
        #[cfg(unix)]
        {
            let arguments = _arguments;
            let mut endpoint = endpoint::Endpoint::lock(&self.config)?;
            let present = endpoint.verify()?;
            let new_session = arguments.first().is_some_and(|arg| arg == "new-session");
            if !present && new_session {
                return self.run_startup(&mut endpoint, arguments);
            }
            let output = self
                .command()?
                .arg("-N")
                .args(arguments)
                .output()
                .with_context(|| format!("failed to run {}", self.config.binary.display()))?;
            if present
                && new_session
                && !output.status.success()
                && server_absent(&String::from_utf8_lossy(&output.stderr))
            {
                // A server can exit before it unlinks its last socket. Restart
                // only an endpoint previously verified and now proven absent.
                endpoint.verify()?;
                return self.run_startup(&mut endpoint, arguments);
            }
            Ok(output)
        }
        #[cfg(not(unix))]
        bail!("the tmux execution backend requires a Unix host")
    }

    #[cfg(unix)]
    fn run_startup(
        &self,
        endpoint: &mut endpoint::Endpoint,
        arguments: &[String],
    ) -> Result<Output> {
        let output = self
            .command()?
            .args(arguments)
            .output()
            .context("failed to collect the owned tmux startup result");
        let receipt = endpoint
            .record_startup()
            .context("failed to record tmux startup");
        match output.and_then(|output| receipt.map(|()| output)) {
            Ok(output) => Ok(output),
            Err(error) => {
                let cleanup = endpoint.startup_socket_present().and_then(|present| {
                    if present {
                        self.rollback_unrecorded_startup(arguments)
                    } else {
                        Ok(())
                    }
                });
                Err(error.context(format!(
                    "tmux startup was incomplete{}",
                    cleanup_note(&cleanup)
                )))
            }
        }
    }

    #[cfg(unix)]
    fn rollback_unrecorded_startup(&self, arguments: &[String]) -> Result<()> {
        let name = arguments
            .windows(2)
            .find(|pair| pair[0] == "-n")
            .map(|pair| pair[1].as_str())
            .context("startup has no unique window name")?;
        ensure!(
            name.starts_with(WINDOW_PREFIX)
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
            "invalid tmux creation window name"
        );
        let target = format!("{}:={name}", self.exact_session());
        let predicate = format_and(vec![
            format!("#{{==:#{{session_name}},{}}}", self.session),
            format!("#{{==:#{{window_name}},{name}}}"),
            format!(
                "#{{==:#{{pane_start_command}},{} {STARTUP_SLEEP_SECONDS}}}",
                self.startup_sleep
            ),
        ]);
        // No user workload has been activated before the receipt is durable.
        // Bound rollback to the unique creation name and placeholder command.
        let output = self
            .command()?
            .arg("-N")
            .args([
                "if-shell".to_owned(),
                "-F".to_owned(),
                "-t".to_owned(),
                target.clone(),
                predicate,
                tmux_command(&["kill-window".to_owned(), "-t".to_owned(), target]),
                "display-message -p MARS_STALE_TARGET".to_owned(),
            ])
            .output()
            .context("failed to roll back an unrecorded tmux startup")?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        ensure!(
            (output.status.success()
                && !String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .any(|line| line == "MARS_STALE_TARGET"))
                || pane_absent(&stderr),
            "tmux startup rollback failed: {}",
            stderr.trim()
        );
        Ok(())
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

    fn qualified_target(&self, row: &PaneRow) -> String {
        format!("{}:{}.{}", self.exact_session(), row.window_id, row.pane_id)
    }

    fn fence(&self, row: &PaneRow) -> Result<String> {
        let generation = row
            .generation
            .as_deref()
            .context("refusing a tmux mutation without a generation")?;
        validate_identifier("generation", generation)?;
        let mut tests = vec![
            format!("#{{==:#{{session_name}},{}}}", self.session),
            format!("#{{==:#{{window_id}},{}}}", row.window_id),
            format!("#{{==:#{{pane_id}},{}}}", row.pane_id),
            format!("#{{==:#{{@mars_agent}},{}}}", row.agent),
            format!(
                "#{{==:#{{@mars_run}},{}}}",
                row.run.as_deref().unwrap_or("")
            ),
            format!("#{{==:#{{@mars_gen}},{generation}}}"),
        ];
        if let Some(pid) = row.pid {
            tests.push(format!("#{{==:#{{pane_pid}},{pid}}}"));
        }
        Ok(format_and(tests))
    }

    fn fenced_arguments(&self, row: &PaneRow, arguments: &[String]) -> Result<Vec<String>> {
        Ok(vec![
            "if-shell".to_owned(),
            "-F".to_owned(),
            "-t".to_owned(),
            self.qualified_target(row),
            self.fence(row)?,
            tmux_command(arguments),
            "display-message -p MARS_STALE_TARGET".to_owned(),
        ])
    }

    fn run_fenced(&self, row: &PaneRow, arguments: &[String]) -> Result<String> {
        let output = self.run_checked(&self.fenced_arguments(row, arguments)?)?;
        ensure!(
            !output.lines().any(|line| line == "MARS_STALE_TARGET"),
            "tmux session generation changed before the operation"
        );
        Ok(output)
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

    /// `list-panes -a` for post-kill confirmation only. Killing the last pane
    /// starts the server's shutdown, so the next listing can observe
    /// [`server_teardown_transient`] while the socket is being closed and
    /// unlinked. Retry briefly until the listing succeeds or reports
    /// [`server_absent`] (the server finished exiting and the pane is gone).
    /// Returns `Ok(None)` when the server is confirmed absent, `Ok(Some(rows))`
    /// on a successful listing, and the real error for anything non-transient
    /// or when the retry budget expires (fail closed).
    fn list_panes_confirming_removal(&self) -> Result<Option<Vec<PaneRow>>> {
        let mut last_transient = String::new();
        for attempt in 0..TEARDOWN_CONFIRM_ATTEMPTS {
            let output = self.run(&[
                "list-panes".to_owned(),
                "-a".to_owned(),
                "-F".to_owned(),
                PANE_FORMAT.to_owned(),
            ])?;
            if output.status.success() {
                return Ok(Some(
                    String::from_utf8_lossy(&output.stdout)
                        .lines()
                        .filter_map(|line| parse_pane_row(line, &self.session))
                        .collect(),
                ));
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if server_absent(&stderr) {
                return Ok(None);
            }
            if server_teardown_transient(&stderr) {
                last_transient = stderr.trim().to_owned();
                if attempt + 1 < TEARDOWN_CONFIRM_ATTEMPTS {
                    thread::sleep(TEARDOWN_CONFIRM_DELAY);
                }
                continue;
            }
            bail!("tmux list-panes failed: {}", stderr.trim());
        }
        bail!(
            "tmux server was still tearing down after {TEARDOWN_CONFIRM_ATTEMPTS} attempts: {last_transient}"
        )
    }

    /// Confirm that `row`'s exact pane is gone, tolerating the server-teardown
    /// window that follows killing the server's last pane.
    fn confirm_pane_removed(&self, row: &PaneRow) -> Result<()> {
        let present = self
            .list_panes_confirming_removal()?
            .unwrap_or_default()
            .iter()
            .any(|current| {
                current.pane_id == row.pane_id
                    && current.window_id == row.window_id
                    && current.generation == row.generation
                    && current.agent == row.agent
            });
        ensure!(
            !present,
            "tmux refused to remove the expected session generation; retaining its pane"
        );
        Ok(())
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
        if row.dead
            || row.pid != Some(target.shim)
            || row.agent != target.row.agent
            || row.generation != target.row.generation
            || row.window_id != target.row.window_id
            || row.run != target.row.run
        {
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
        let workload = ProcessTable::snapshot()?.workload_of(target.shim);
        if workload.is_some() && target.workload.is_some() && workload != target.workload {
            return Ok(false);
        }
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
                if workload.is_none() {
                    signal_process(target.shim, Signal::Kill)?;
                }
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
            instance: self.instance.clone(),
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
        let name = creation_name(&spec.agent_id, generation);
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
            "#{window_id}|#{pane_id}|#{pane_pid}".to_owned(),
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
        // Do not launch user code until every tag has been applied. If any
        // queued option fails, rollback only has a harmless placeholder to stop.
        arguments.extend(["--", self.startup_sleep, STARTUP_SLEEP_SECONDS].map(str::to_owned));
        // Tagging happens in the same tmux command queue as creation so the
        // pane cannot exit and vanish before `remain-on-exit` applies, and no
        // other client can observe an untagged agent window. The window name
        // always starts with `mars-`, so it can never be read as a window index.
        let window = format!("{}:={name}", self.exact_session());
        let mut options = vec![
            ("@mars_gen", generation),
            ("remain-on-exit", "on"),
            ("@mars_agent", spec.agent_id.as_str()),
        ];
        if let Some(run_id) = &spec.run_id {
            options.push(("@mars_run", run_id.as_str()));
        }
        for (option, value) in options {
            arguments.push(";".to_owned());
            arguments.extend([
                "if-shell".to_owned(),
                "-F".to_owned(),
                "-t".to_owned(),
                window.clone(),
                format_and(vec![
                    format!("#{{==:#{{session_name}},{}}}", self.session),
                    format!("#{{==:#{{window_name}},{name}}}"),
                ]),
                tmux_command(
                    &["set-option", "-w", "-t", window.as_str(), option, value].map(str::to_owned),
                ),
                "display-message -p MARS_STALE_TARGET".to_owned(),
            ]);
        }
        arguments
    }

    /// Creation prints an immutable receipt before tagging. Even an untagged
    /// placeholder is withdrawn only with its unique creation name and exact
    /// window/pane identity, never with a pane id alone.
    fn create_pane(&self, spec: &SessionSpec, generation: &str) -> Result<PaneRow> {
        let mut last_error = String::new();
        for new_session in [false, true, false] {
            let output = match self.run(&self.creation_arguments(spec, generation, new_session)) {
                Ok(output) => output,
                Err(error) => {
                    // A client transport error can arrive after the server
                    // created its placeholder. Look up only this generation.
                    let cleanup =
                        self.recover_creation_receipt(spec, generation)
                            .and_then(|receipt| {
                                receipt
                                    .as_ref()
                                    .map_or(Ok(()), |receipt| self.discard_created(receipt))
                            });
                    return Err(error.context(format!(
                        "tmux creation command failed{}",
                        cleanup_note(&cleanup)
                    )));
                }
            };
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let created = stdout.lines().find_map(|line| {
                let fields: Vec<_> = line.trim().split('|').collect();
                if fields.len() != 3 || !is_window_id(fields[0]) || !is_pane_id(fields[1]) {
                    return None;
                }
                Some(PaneRow {
                    window_id: fields[0].to_owned(),
                    pane_id: fields[1].to_owned(),
                    pid: fields[2].parse().ok().filter(|pid| *pid > 1),
                    dead: false,
                    exit_code: None,
                    agent: spec.agent_id.clone(),
                    run: spec.run_id.clone(),
                    generation: Some(generation.to_owned()),
                })
            });
            if let Some(row) = created {
                if output.status.success()
                    && row.pid.is_some()
                    && !stdout.lines().any(|line| line == "MARS_STALE_TARGET")
                {
                    return Ok(row);
                }
                let cleanup = self.discard_created(&row);
                bail!("tmux did not finish creating the session (missing PID or failed tagging): {stderr}{}", cleanup_note(&cleanup));
            }
            // stdout may be lost after the server created its placeholder.
            // Recover exclusively by this unique project/creation name.
            if let Some(receipt) = self.recover_creation_receipt(spec, generation)? {
                let cleanup = self.discard_created(&receipt);
                bail!(
                    "tmux returned no valid creation receipt: {stderr}{}",
                    cleanup_note(&cleanup)
                );
            }
            if output.status.success() {
                bail!(
                    "tmux returned an invalid creation receipt: {:?}",
                    stdout.trim()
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

    fn recover_creation_receipt(
        &self,
        spec: &SessionSpec,
        generation: &str,
    ) -> Result<Option<PaneRow>> {
        let output = self.run(&[
            "list-panes".to_owned(),
            "-a".to_owned(),
            "-F".to_owned(),
            "#{session_name}|#{window_name}|#{window_id}|#{pane_id}|#{pane_pid}".to_owned(),
        ])?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            ensure!(
                server_absent(&stderr),
                "failed to recover tmux creation receipt: {}",
                stderr.trim()
            );
            return Ok(None);
        }
        let name = creation_name(&spec.agent_id, generation);
        let mut rows = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split('|').collect();
                if fields.len() != 5
                    || fields[0] != self.session
                    || fields[1] != name
                    || !is_window_id(fields[2])
                    || !is_pane_id(fields[3])
                {
                    return None;
                }
                Some(PaneRow {
                    window_id: fields[2].to_owned(),
                    pane_id: fields[3].to_owned(),
                    pid: fields[4].parse().ok().filter(|pid| *pid > 1),
                    dead: false,
                    exit_code: None,
                    agent: spec.agent_id.clone(),
                    run: spec.run_id.clone(),
                    generation: Some(generation.to_owned()),
                })
            })
            .collect::<Vec<_>>();
        ensure!(
            rows.len() <= 1,
            "ambiguous tmux creation receipt; refusing rollback"
        );
        Ok(rows.pop())
    }

    fn activate_pane(&self, row: &PaneRow, spec: &SessionSpec) -> Result<()> {
        let mut arguments = vec![
            "respawn-pane".to_owned(),
            "-k".to_owned(),
            "-t".to_owned(),
            row.pane_id.clone(),
            "-c".to_owned(),
            escape_format(&spec.cwd.to_string_lossy()),
        ];
        for (variable, value) in &spec.env {
            arguments.extend(["-e".to_owned(), format!("{variable}={value}")]);
        }
        arguments.extend([
            "--".to_owned(),
            self.config.shim.to_string_lossy().into_owned(),
            SHIM_ARG.to_owned(),
        ]);
        arguments.extend(spec.argv.iter().cloned());
        self.run_fenced(row, &arguments)?;
        Ok(())
    }

    fn discard_created(&self, receipt: &PaneRow) -> Result<()> {
        if let Some(row) = self.row_for_pane(&receipt.pane_id)? {
            if row.agent == receipt.agent
                && row.generation == receipt.generation
                && row.window_id == receipt.window_id
            {
                return self.terminate_row(&row);
            }
        }
        let generation = receipt
            .generation
            .as_deref()
            .context("creation receipt has no generation")?;
        let mut tests = vec![
            format!("#{{==:#{{session_name}},{}}}", self.session),
            format!("#{{==:#{{window_id}},{}}}", receipt.window_id),
            format!("#{{==:#{{pane_id}},{}}}", receipt.pane_id),
            format!(
                "#{{==:#{{window_name}},{}}}",
                creation_name(&receipt.agent, generation)
            ),
            // A missing tag is allowed only for rollback of the placeholder.
            format!("#{{||:#{{==:#{{@mars_gen}},}},#{{==:#{{@mars_gen}},{generation}}}}}"),
        ];
        if let Some(pid) = receipt.pid {
            tests.push(format!("#{{==:#{{pane_pid}},{pid}}}"));
        }
        let output = self.run(&[
            "if-shell".to_owned(),
            "-F".to_owned(),
            "-t".to_owned(),
            self.qualified_target(receipt),
            format_and(tests),
            tmux_command(&[
                "kill-pane".to_owned(),
                "-t".to_owned(),
                receipt.pane_id.clone(),
            ]),
            String::new(),
        ])?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() && server_teardown_transient(&stderr) {
            // The server can exit as its last pane is killed during rollback;
            // confirm the pane is gone despite the teardown window.
            return self.confirm_pane_removed(receipt);
        }
        ensure!(
            output.status.success() || pane_absent(&stderr),
            "tmux creation rollback failed: {}",
            stderr.trim()
        );
        Ok(())
    }

    fn kill_pane(&self, row: &PaneRow) -> Result<()> {
        let output = self.run(&self.fenced_arguments(
            row,
            &["kill-pane".to_owned(), "-t".to_owned(), row.pane_id.clone()],
        )?)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !(output.status.success() || pane_absent(&stderr)) {
            // Killing the last pane can make the server exit before it answers
            // the client; confirm removal below instead of failing here.
            ensure!(
                server_teardown_transient(&stderr),
                "tmux kill-pane failed: {}",
                stderr.trim()
            );
        }
        self.confirm_pane_removed(row)
    }

    /// Keep the shim and its unreaped group leader as anchors until every live
    /// group member is gone; killing the shim first would lose those facts.
    fn terminate_row(&self, row: &PaneRow) -> Result<()> {
        if let Some(target) = self.target(row)? {
            if self.signal_target(&target, Signal::Terminate)? {
                let deadline = Instant::now() + self.config.terminate_grace;
                while Instant::now() < deadline && self.target_alive(&target)? {
                    thread::sleep(POLL_INTERVAL);
                }
                self.signal_target(&target, Signal::Kill)?;
                let deadline = Instant::now() + WORKLOAD_WAIT;
                while self.target_alive(&target)? && Instant::now() < deadline {
                    thread::sleep(POLL_INTERVAL);
                }
                ensure!(
                    !self.target_alive(&target)?,
                    "session processes survived termination; retaining its pane"
                );
                if let Some(group) = target.workload {
                    ensure!(
                        ProcessTable::snapshot()?.group_members(group).is_empty(),
                        "session group survived termination; retaining its pane"
                    );
                }
            }
        }
        // tmux clears pane_pid when the shim exits. Re-resolve only this
        // exact generation, then fence the final mutation on its current row.
        match self.row_for_pane(&row.pane_id)? {
            Some(current)
                if current.window_id == row.window_id
                    && current.agent == row.agent
                    && current.generation == row.generation
                    && current.run == row.run =>
            {
                self.kill_pane(&current)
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

    fn wait_for_stopped(
        &self,
        target: &Target,
        workload: u32,
        stopped: bool,
        wait: Duration,
    ) -> Result<bool> {
        let deadline = Instant::now() + wait;
        loop {
            if !self.target_alive(target)? {
                return Ok(false);
            }
            let table = ProcessTable::snapshot()?;
            if table.workload_of(target.shim) != Some(workload) {
                return Ok(false);
            }
            if table.group_is_stopped(workload) == stopped {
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

/// Attach plans pass through the shim dispatcher so endpoint replacement is
/// checked when the operator invokes the plan, as well as when it is built.
pub(super) fn run_attach(_arguments: Vec<OsString>) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let arguments = _arguments;
        ensure!(
            arguments.len() >= 8
                && arguments[1] == "-f"
                && arguments[2] == "/dev/null"
                && arguments[3] == "-S"
                && arguments[5] == "-N"
                && arguments[6] == "if-shell",
            "invalid tmux attach plan"
        );
        let mut config = TmuxConfig::new(PathBuf::from(&arguments[0]), "mars-attach")?;
        config.endpoint = Some(PathBuf::from(&arguments[4]));
        let mut endpoint = endpoint::Endpoint::lock(&config)?;
        ensure!(
            endpoint.verify()?,
            "tmux endpoint disappeared before attach"
        );
        let path = config.socket_path()?;
        ensure!(
            path.as_os_str() == arguments[4],
            "tmux attach endpoint must be canonical"
        );
        // The receipt descriptor is CLOEXEC. Keep the startup lock until exec
        // replaces this process, then release it for ordinary backend traffic.
        let mut command = Command::new(&config.binary);
        command
            .env_clear()
            .envs(allowlisted_environment())
            .args(["-f", "/dev/null", "-S"])
            .arg(&path)
            .arg("-N")
            .args(&arguments[6..]);
        Err(command.exec()).context("failed to execute the verified tmux attach client")
    }
    #[cfg(not(unix))]
    bail!("the tmux execution backend requires a Unix host")
}

impl ExecutionBackend for TmuxBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Tmux
    }

    fn instance_id(&self) -> Result<String> {
        Ok(self.instance.clone())
    }

    fn tmux_socket_path(&self) -> Result<Option<PathBuf>> {
        Ok(Some(self.config.socket_path()?))
    }

    fn terminate_session(&self, expected: &Session) -> Result<()> {
        ensure!(
            expected.project == self.project
                && expected.backend == BackendKind::Tmux
                && expected.instance == self.instance,
            "session does not belong to this tmux backend"
        );
        let Some(generation) = expected.generation.as_deref() else {
            bail!("refusing to terminate a tmux session without a generation");
        };
        validate_identifier("generation", generation)?;
        if let Some(row) = self.find_row(&expected.agent_id)? {
            if row.pane_id == expected.target
                && row.generation == expected.generation
                && row.run == expected.run_id
            {
                self.terminate_row(&row)?;
            }
        }
        Ok(())
    }

    fn spawn_with_generation(
        &self,
        spec: &SessionSpec,
        generation: &SessionGeneration,
    ) -> Result<Session> {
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
        validate_binary(Path::new(self.startup_sleep))
            .context("a trusted sleep executable is required to stage a tmux pane")?;
        ensure!(
            self.find_row(&spec.agent_id)?.is_none(),
            "agent {} already has a tmux session in project {}; stop it first",
            spec.agent_id,
            self.project
        );
        self.ensure_window_name_free(&spec.agent_id)?;
        let generation = generation.as_str();
        let receipt = self.create_pane(spec, generation)?;
        let result = (|| {
            let row = self
                .row_for_pane(&receipt.pane_id)?
                .context("tmux did not tag the new window")?;
            ensure!(
                row.agent == spec.agent_id
                    && row.generation.as_deref() == Some(generation)
                    && row.window_id == receipt.window_id
                    && row.pid == receipt.pid,
                "tmux tagged a different window"
            );
            ensure!(
                self.rows()?
                    .iter()
                    .filter(|row| row.agent == spec.agent_id)
                    .count()
                    == 1,
                "agent {} was started concurrently",
                spec.agent_id
            );
            self.activate_pane(&row, spec)?;
            let row = self
                .wait_for_workload(&receipt.pane_id)?
                .context("tmux session disappeared immediately after start")?;
            ensure!(
                row.generation.as_deref() == Some(generation),
                "tmux generation changed during startup"
            );
            ensure!(
                row.dead || row.pid.is_some(),
                "tmux session has no shim PID"
            );
            Ok(self.session_from_row(&row, &ProcessTable::snapshot()?))
        })();
        match result {
            Ok(session) => Ok(session),
            Err(error) => {
                let cleanup = self.discard_created(&receipt);
                Err(error.context(format!("tmux startup failed{}", cleanup_note(&cleanup))))
            }
        }
    }

    fn send(&self, id: &str, input: &SessionInput) -> Result<()> {
        input.validate()?;
        let row = self.require_live(id)?;
        if !input.text.is_empty() {
            self.run_fenced(
                &row,
                &[
                    "send-keys".to_owned(),
                    "-t".to_owned(),
                    row.pane_id.clone(),
                    "-l".to_owned(),
                    "--".to_owned(),
                    input.text.clone(),
                ],
            )?;
        }
        for key in &input.keys {
            self.run_fenced(
                &row,
                &[
                    "send-keys".to_owned(),
                    "-t".to_owned(),
                    row.pane_id.clone(),
                    key_name(*key).to_owned(),
                ],
            )?;
        }
        Ok(())
    }

    fn capture(&self, id: &str, lines: usize) -> Result<String> {
        ensure!(
            (1..=MAX_CAPTURE_LINES).contains(&lines),
            "capture lines must be between 1 and {MAX_CAPTURE_LINES}"
        );
        let row = self.require_row(id)?;
        let raw = self.run_fenced(
            &row,
            &[
                "capture-pane".to_owned(),
                "-p".to_owned(),
                "-J".to_owned(),
                "-t".to_owned(),
                row.pane_id.clone(),
                "-S".to_owned(),
                format!("-{lines}"),
            ],
        )?;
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
        let mut commands: Vec<String> = vec![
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
            commands.push("-r".to_owned());
        }
        commands.extend(["-t".to_owned(), view_target]);
        let body = commands
            .split(|argument| argument == ";")
            .map(tmux_command)
            .collect::<Vec<_>>()
            .join(" ; ");
        // Verify the filesystem endpoint now and retain no-start behavior when
        // the operator later runs the plan.
        #[cfg(unix)]
        {
            let mut endpoint = endpoint::Endpoint::lock(&self.config)?;
            ensure!(
                endpoint.verify()?,
                "tmux endpoint disappeared before attach"
            );
        }
        let mut args = vec![
            "-f".to_owned(),
            "/dev/null".to_owned(),
            "-S".to_owned(),
            self.config
                .socket_path()?
                .to_str()
                .context("tmux socket path must be UTF-8")?
                .to_owned(),
            "-N".to_owned(),
        ];
        args.extend([
            "if-shell".to_owned(),
            "-F".to_owned(),
            "-t".to_owned(),
            self.qualified_target(&row),
            self.fence(&row)?,
            body,
            "display-message -p MARS_STALE_TARGET".to_owned(),
        ]);
        args.splice(
            0..0,
            [
                ATTACH_ARG.to_owned(),
                self.config
                    .binary
                    .to_str()
                    .context("tmux binary path must be UTF-8")?
                    .to_owned(),
            ],
        );
        Ok(AttachPlan {
            program: self.config.shim.clone(),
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
        ensure!(
            !ProcessTable::snapshot()?.group_is_stopped(workload),
            "agent {id}: it is paused"
        );
        if !self.signal_target(&target, Signal::Stop)? {
            bail!("agent {id} exited before it could be paused");
        }
        let held = self.wait_for_stopped(&target, workload, true, PAUSE_WAIT)? && {
            thread::sleep(PAUSE_SETTLE);
            let table = ProcessTable::snapshot()?;
            self.target_alive(&target)?
                && table.workload_of(target.shim) == Some(workload)
                && table.group_is_stopped(workload)
        };
        if !held {
            self.signal_target(&target, Signal::Continue)?;
            bail!("agent {id} did not stay stopped after SIGSTOP; it was continued");
        }
        Ok(())
    }

    fn resume(&self, id: &str) -> Result<()> {
        let (target, workload) = self.live_workload(id)?;
        ensure!(
            ProcessTable::snapshot()?.group_is_stopped(workload),
            "agent {id}: it is running"
        );
        if !self.signal_target(&target, Signal::Continue)? {
            bail!("agent {id} exited before it could be resumed");
        }
        ensure!(
            self.wait_for_stopped(&target, workload, false, PAUSE_WAIT)?,
            "agent {id} is still stopped after SIGCONT"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
