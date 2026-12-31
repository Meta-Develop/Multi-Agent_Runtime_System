//! Native Windows route for Linux-only MARS commands in an explicit WSL2 distribution.
//!
//! This is the in-binary counterpart of `scripts/wsl/mars-wsl-run.py`. Planning
//! is pure and performs no host probes. Execution goes through [`WslHost`], so
//! the full validation, translation, parity and launch sequence is testable
//! without Windows, WSL or a guest MARS. The Linux guest keeps containment,
//! repository-state admission and every fail-closed check; this module only
//! refuses unsafe inputs earlier and builds a fixed, shell-free launch command.

use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use thiserror::Error;

pub(crate) mod distributions;
pub mod managed_distro;

/// Commands that the native binary also exposes directly at the top level.
pub(crate) const FLAT_COMMANDS: &[&str] = &[
    "run",
    "plan",
    "status",
    "collect",
    "resume",
    "feedback",
    "re-audit",
    "artifacts",
];

/// Unknown first words go to MARS's literal goal router. The route requires an
/// explicit command so that router cannot bypass scope admission in the guest.
pub(crate) const EXPLICIT_COMMANDS: &[&str] = &[
    "agent",
    "agents",
    "autopilot",
    "consult",
    "coord",
    "doctor",
    "eval-harness",
    "evaluation",
    "help",
    "inbox",
    "init",
    "issue",
    "live",
    "llm",
    "machine-global",
    "merge",
    "optimizer",
    "orchestrate",
    "peer",
    "pr",
    "refresh-codex-models",
    "repo",
    "review",
    "scope",
    "setup",
    "state",
    "steer",
    "supervise",
    "sync",
    "worktree",
    "--help",
    "--version",
];

/// Shared guest functions that stop the owned scope and confirm it stopped.
///
/// `stop_scope [PID]` signals the optional direct child (systemd-run before it
/// registers the scope, or the workload it became), asks the user manager to
/// stop the scope, escalates to `SIGKILL`, and succeeds only once the scope's
/// cgroup is confirmed empty. `ActiveState` alone is never enough, because
/// systemd marks a scope `failed` when `SIGKILL` times out even though
/// processes remain. A scope whose control group systemd still reports is
/// checked through the kernel's recursive `populated` flag (cgroup v2 or the
/// hybrid `unified` hierarchy) or, on a legacy-only hierarchy, through every
/// `cgroup.procs` below it. Only a scope that systemd no longer associates
/// with a control group may be judged by an `inactive` or `failed` state,
/// because systemd releases a unit's control group only once it is empty.
/// Unreachable managers, unknown states, unreadable cgroups and a scope that
/// still holds processes after the bounded wait all fail.
macro_rules! guest_stop_functions {
    () => {
        concat!(
            "scope_cgroup=
nap() {
    sleep 0.2 2>/dev/null || sleep 1
}
scope_stopped() {
    cgroup=$(\"$systemctl\" --user show -p ControlGroup --value -- \"$unit.scope\" 2>/dev/null) || return 1
    case $cgroup in
        '') ;;
        / | *..* | *'\\'*) return 1 ;;
        /*) scope_cgroup=$cgroup ;;
        *) return 1 ;;
    esac
    if [ -n \"$scope_cgroup\" ]; then
        /usr/bin/python3 -I - \"$cgroup_root\" \"$scope_cgroup\" <<'MARS_SCOPE_EMPTY_PY'
",
        include_str!("wsl_route/guest_scope_empty.py"),
        "MARS_SCOPE_EMPTY_PY
        return
    fi
    state=$(\"$systemctl\" --user show -p ActiveState --value -- \"$unit.scope\" 2>/dev/null) || return 1
    case $state in
        inactive | failed) return 0 ;;
        *) return 1 ;;
    esac
}
stop_scope() {
    owned=${1-}
    if [ -n \"$owned\" ]; then
        kill -TERM \"$owned\" 2>/dev/null || :
    fi
    \"$systemctl\" --user stop --no-block -- \"$unit.scope\" >/dev/null 2>&1 || :
    tries=0
    while [ \"$tries\" -lt 20 ] && ! scope_stopped; do
        tries=$((tries + 1))
        nap
    done
    if [ -n \"$owned\" ]; then
        kill -KILL \"$owned\" 2>/dev/null || :
        wait \"$owned\" 2>/dev/null || :
    fi
    tries=0
    while ! scope_stopped; do
        if [ \"$tries\" -ge 15 ]; then
            return 1
        fi
        \"$systemctl\" --user kill --signal=SIGKILL -- \"$unit.scope\" >/dev/null 2>&1 || :
        \"$systemctl\" --user stop --no-block -- \"$unit.scope\" >/dev/null 2>&1 || :
        tries=$((tries + 1))
        nap
    done
}
"
        )
    };
}

/// Fixed guest wrapper for every launch. Every value stays positional.
///
/// Every routed command runs in a uniquely named, delegated transient systemd
/// user scope, so supervised runs and doctor observe the delegated context
/// and cancellation reaches every descendant. Standard input is a pipe held
/// only by the Windows launcher's Job Object. Nothing starts until the
/// launcher positively authorizes the launch by writing the unit name as the
/// first line ([`LaunchSpec::authorization`]). The wrapper checks that the
/// pipe is still open after reading the line, before any launch is attempted.
/// An invalid line or an already closed pipe exits [`EXIT_NOT_AUTHORIZED`].
/// After this gate, end of input means the launcher released the route.
/// A watcher signals the wrapper so it can interrupt registration or stop
/// a scope that already exists. When the scope leader
/// exits by itself, the wrapper still confirms that the scope's cgroup is
/// empty and otherwise stops the descendants it left behind. The workload
/// reads `/dev/null`, and `--expand-environment=no` keeps systemd 254 and
/// later from expanding `$` in the validated executable and arguments. Exit
/// codes 120 to 123 are reserved, see [`route_exit_reason`].
pub const ROUTE_SCRIPT: &str = concat!(
    "set -eu
umask 077
systemctl=/usr/bin/systemctl
systemd_run=/usr/bin/systemd-run
cgroup_root=/sys/fs/cgroup
repo=$1
unit=$2
shift 2
uid=$(/usr/bin/id -u)
if [ \"$uid\" -eq 0 ]; then
    printf '%s\\n' 'mars-wsl-route: requires an ordinary non-root WSL user' >&2
    exit 121
fi
export XDG_RUNTIME_DIR=\"/run/user/$uid\"
export DBUS_SESSION_BUS_ADDRESS=\"unix:path=$XDG_RUNTIME_DIR/bus\"
if ! \"$systemctl\" --user show-environment >/dev/null 2>&1; then
    printf '%s\\n' 'mars-wsl-route: the guest systemd user manager is unreachable' >&2
    exit 122
fi
",
    guest_stop_functions!(),
    "expand=--expand-environment=no
version=$(\"$systemd_run\" --version 2>/dev/null) || version=
version=${version#systemd }
version=${version%%[!0-9]*}
if [ -n \"$version\" ] && [ \"$version\" -lt 254 ]; then
    expand=
fi
authorization=
IFS= read -r authorization || authorization=
# The kernel reports hangup even when authorization was buffered before
# the writer closed. Check synchronously before a watcher or workload starts.
if [ \"$authorization\" != \"$unit\" ] || ! /usr/bin/python3 -I -c '
import select
import sys
poll = select.poll()
poll.register(0, select.POLLIN)
sys.exit(bool(poll.poll(0)))
' <&0; then
    printf '%s\\n' 'mars-wsl-route: the launcher released the route before authorizing it; nothing was started' >&2
    exit 120
fi
cancelled=0
trap 'cancelled=1' USR1 HUP INT TERM
parent=$$
exec 3<&0
(
    while IFS= read -r _line; do :; done
    while kill -USR1 \"$parent\" 2>/dev/null; do nap; done
) <&3 >/dev/null 2>&1 &
watcher=$!
exec 3<&-
child=
if [ \"$cancelled\" -eq 0 ]; then
    \"$systemd_run\" --user --scope --quiet --collect -p Delegate=yes ${expand:+\"$expand\"} --unit=\"$unit\" --working-directory=\"$repo\" -- \"$@\" </dev/null &
    child=$!
fi
status=0
if [ \"$cancelled\" -eq 0 ]; then
    if wait \"$child\"; then status=0; else status=$?; fi
    # A reaped child exited by itself; only an interrupted wait leaves it ours.
    if ! kill -0 \"$child\" 2>/dev/null; then
        kill \"$watcher\" 2>/dev/null || :
        # The leader's exit does not empty the scope; its descendants may remain.
        if scope_stopped; then
            exit \"$status\"
        fi
        if stop_scope; then
            printf '%s\\n' \"mars-wsl-route: stopped processes left in $unit.scope after its leader exited\" >&2
            exit \"$status\"
        fi
        printf '%s\\n' \"mars-wsl-route: cannot confirm that $unit.scope stopped\" >&2
        exit 123
    fi
fi
kill \"$watcher\" 2>/dev/null || :
if stop_scope \"$child\"; then
    exit 143
fi
printf '%s\\n' \"mars-wsl-route: cannot confirm that $unit.scope stopped\" >&2
exit 123
"
);

/// Explicit guest-side fallback that stops one owned scope by unit name and
/// exits 0 only once systemd confirms that it stopped.
pub const STOP_SCRIPT: &str = concat!(
    "set -eu
systemctl=/usr/bin/systemctl
cgroup_root=/sys/fs/cgroup
unit=$1
uid=$(/usr/bin/id -u)
export XDG_RUNTIME_DIR=\"/run/user/$uid\"
export DBUS_SESSION_BUS_ADDRESS=\"unix:path=$XDG_RUNTIME_DIR/bus\"
",
    guest_stop_functions!(),
    "if stop_scope; then
    exit 0
fi
printf '%s\\n' \"mars-wsl-stop: cannot confirm that $unit.scope stopped\" >&2
exit 1
"
);

/// Reserved [`ROUTE_SCRIPT`] exit: input ended, or carried another line,
/// before the launcher authorized the launch; nothing was started.
pub const EXIT_NOT_AUTHORIZED: i32 = 120;
/// Reserved [`ROUTE_SCRIPT`] exit: the guest user is root.
pub const EXIT_ROOT_USER: i32 = 121;
/// Reserved [`ROUTE_SCRIPT`] exit: no reachable guest systemd user manager.
pub const EXIT_NO_USER_MANAGER: i32 = 122;
/// Reserved [`ROUTE_SCRIPT`] exit: a released launch whose scope could not be
/// confirmed stopped.
pub const EXIT_CLEANUP_UNCONFIRMED: i32 = 123;

/// Actionable text for a reserved route precondition exit code.
pub fn route_exit_reason(code: i32) -> Option<&'static str> {
    match code {
        EXIT_NOT_AUTHORIZED => Some(
            "the launcher released the route before authorizing the guest launch; nothing was started in the guest",
        ),
        EXIT_ROOT_USER => Some(
            "the WSL route requires an ordinary non-root default user; set [user] default in the guest /etc/wsl.conf and restart the distribution",
        ),
        EXIT_NO_USER_MANAGER => Some(
            "the guest systemd user manager is unreachable; enable systemd in /etc/wsl.conf, run loginctl enable-linger for the user, restart the distribution and rerun",
        ),
        EXIT_CLEANUP_UNCONFIRMED => Some(
            "the guest could not confirm that the route's systemd scope stopped and its cgroup is empty; inspect systemctl --user list-units in the guest and stop only the exact unit named in the wrapper error",
        ),
        _ => None,
    }
}

/// Unit name used by [`plan`], which never generates a live identifier.
pub const PLANNED_UNIT: &str = "mars-wsl-route-planned";

/// Read-only guest lookup for a trusted default MARS outside the repository.
/// Kept byte-identical with the Python launcher's embedded copy.
pub const GUEST_MARS_LOOKUP: &str = include_str!("wsl_route/guest_mars_lookup.py");

/// Read-only guest observation of a guarded Windows-drive `--worktree-root`:
/// symlink-free components, owner and mode, and the mount that holds it.
pub(crate) const GUEST_WORKTREE_ROOT: &str = include_str!("wsl_route/guest_worktree_root.py");

const WSL: &str = "wsl.exe";
const MAX_TEXT_CHARS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct Refusal(pub String);

type Result<T> = std::result::Result<T, Refusal>;

fn require(condition: bool, message: impl Into<String>) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Refusal(message.into()))
    }
}

/// Operator inputs for one routed command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteRequest {
    pub distro: String,
    pub repo: String,
    /// Explicit guest MARS; otherwise a trusted default is resolved in the guest.
    pub wsl_mars: Option<String>,
    /// Exact registered persistent Linux repository-state root in the guest.
    pub state_dir: Option<String>,
    /// Diagnostic only; never permitted for run or other mutating commands.
    pub allow_version_mismatch: bool,
    /// Explicit MARS command and its arguments, forwarded after the separator.
    pub arguments: Vec<String>,
    /// Destination of the launched command's standard output.
    pub output: LaunchOutput,
    /// Wall-clock limit for the whole route, measured from the start of
    /// [`execute`]: distribution checks, translation and guest probes count
    /// against it, and when it elapses the owned workload is stopped.
    pub timeout: Option<Duration>,
}

/// One structured warning, emitted as a JSON line before any launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RouteWarning {
    pub schema: u8,
    pub level: &'static str,
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wsl: Option<String>,
}

impl RouteWarning {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            schema: 1,
            level: "warning",
            code,
            message: message.into(),
            repo: None,
            windows: None,
            wsl: None,
        }
    }
}

/// The offline launch plan; identical in shape to the Python launcher's plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoutePlan {
    pub schema: u8,
    pub mode: &'static str,
    pub distro: String,
    pub repo: String,
    pub state_dir: Option<String>,
    pub argv: Vec<String>,
    pub translation: &'static str,
    pub version_parity: &'static str,
    #[serde(skip)]
    pub warnings: Vec<RouteWarning>,
}

/// Where the launched guest command's standard output goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LaunchOutput {
    /// Inherit this process's standard output.
    #[default]
    Inherit,
    /// Send it to this process's standard error, keeping stdout for the caller.
    Stderr,
}

/// One final launch and how to stop it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub argv: Vec<String>,
    pub output: LaunchOutput,
    /// The route deadline carried from the start of preflight.
    pub deadline: Option<Instant>,
    /// The line the launcher writes to the lifetime pipe to positively
    /// authorize the guest start; without it the guest starts nothing.
    pub authorization: String,
    /// Explicit guest stop for the owned scope. After any release it runs
    /// and must confirm that the scope stopped.
    pub stop_argv: Vec<String>,
}

/// How a supervised launch ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchOutcome {
    Exited(i32),
    /// The timeout elapsed; the owned workload was stopped.
    TimedOut,
    /// The operator cancelled (Ctrl+C, console close); the workload was stopped.
    Cancelled,
}

/// Bound for one preflight probe when the route has no deadline. It covers
/// a cold start of the WSL utility VM, the distribution and its systemd.
pub const STARTUP_PROBE_LIMIT: Duration = Duration::from_secs(120);
/// Bound for the explicit confirming guest stop, which escalates to
/// `SIGKILL` within about ten seconds.
pub const STOP_LIMIT: Duration = Duration::from_secs(30);

/// Why a probe produced no output.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProbeFailure {
    #[error("{0}")]
    Failed(String),
    /// The probe reached its time limit; its contained processes were ended.
    #[error("WSL probe timed out")]
    TimedOut,
    /// The operator cancelled; the probe's contained processes were ended.
    #[error("WSL probe was cancelled")]
    Cancelled,
}

impl From<String> for ProbeFailure {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// Host operations needed to execute a route. `argv[0]` is always `wsl.exe`;
/// implementations must resolve the system WSL executable, never `PATH`.
pub trait WslHost {
    /// Runs a hidden, noninteractive probe that ends by `until`, or earlier
    /// on operator cancellation; returns stdout on exit 0. Output is decoded
    /// with [`distributions::decode_output`] rules.
    fn probe(&self, argv: &[String], until: Instant) -> std::result::Result<String, ProbeFailure>;
    /// Launches the final command without a new visible window, contained
    /// so that launcher exit, the deadline and cancellation stop it.
    fn launch(&self, spec: &LaunchSpec) -> std::result::Result<LaunchOutcome, String>;
    /// Runs [`LaunchSpec::stop_argv`]; succeeds only when the guest confirms
    /// that the owned scope stopped. Never ended by cancellation.
    fn stop(&self, argv: &[String]) -> std::result::Result<(), String> {
        self.probe(argv, Instant::now() + STOP_LIMIT)
            .map(drop)
            .map_err(|error| error.to_string())
    }
}

/// Gives interruption priority over results observed at a process boundary.
#[cfg_attr(not(windows), allow(dead_code))]
fn check_interruption(
    deadline: Option<Instant>,
    cancelled: &dyn Fn() -> bool,
) -> std::result::Result<(), ProbeFailure> {
    if cancelled() {
        Err(ProbeFailure::Cancelled)
    } else if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(ProbeFailure::TimedOut)
    } else {
        Ok(())
    }
}

#[cfg(any(windows, test))]
fn checked_probe_step<T>(
    until: Instant,
    cancelled: &dyn Fn() -> bool,
    step: impl FnOnce() -> std::result::Result<T, ProbeFailure>,
) -> std::result::Result<T, ProbeFailure> {
    check_interruption(Some(until), cancelled)?;
    let result = step();
    check_interruption(Some(until), cancelled)?;
    result
}

/// A started, contained launch as seen by [`supervise`].
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) trait RunningLaunch {
    /// Writes the authorization line to the lifetime pipe.
    fn authorize(&mut self, line: &str) -> std::result::Result<(), String>;
    /// Non-blocking exit check.
    fn try_wait(&mut self) -> std::result::Result<Option<i32>, String>;
    /// Closes the lifetime pipe so the guest watcher stops the workload.
    fn release(&mut self);
    /// Terminates every Windows process in the launch's containment.
    fn terminate(&mut self) -> std::result::Result<(), String>;
}

/// Win32 `CREATE_NO_WINDOW`: a console child gets a console without a window.
pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Creation flags for the final `wsl.exe`. With an attached console window
/// the child shares it and opens none. Without one (a detached or scheduled
/// process, or an MSYS/Cygwin pseudoterminal whose descriptors look like
/// terminals while no Windows console is attached) a console child would
/// otherwise get a new visible window, so it gets a hidden console instead.
/// Redirected standard handles do not change the decision.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn console_creation_flags(console_window_attached: bool) -> u32 {
    if console_window_attached {
        0
    } else {
        CREATE_NO_WINDOW
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
const POLL: Duration = Duration::from_millis(25);

/// Authorizes and waits for `child`. A deadline that already passed or a
/// cancellation that already arrived withholds the authorization, so the
/// guest starts nothing. On timeout, cancellation or a failed authorization
/// it releases the guest, waits up to `grace` for the wrapper's own confirmed
/// cleanup, then always runs the explicit, confirming guest stop and
/// terminates the Windows side if it is still running. The outcome is
/// returned only when the guest workload is confirmed stopped; otherwise the
/// failure is reported.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn supervise(
    child: &mut dyn RunningLaunch,
    authorization: &str,
    deadline: Option<Instant>,
    grace: Duration,
    cancelled: &dyn Fn() -> bool,
    stop_guest: &mut dyn FnMut() -> std::result::Result<(), String>,
) -> std::result::Result<LaunchOutcome, String> {
    let interruption = || match check_interruption(deadline, cancelled) {
        Err(ProbeFailure::Cancelled) => Some(LaunchOutcome::Cancelled),
        Err(ProbeFailure::TimedOut) => Some(LaunchOutcome::TimedOut),
        _ => None,
    };
    let ending = if let Some(outcome) = interruption() {
        Ok(outcome)
    } else if let Err(error) = child.authorize(authorization) {
        Err(format!("a failed launch authorization ({error})"))
    } else {
        loop {
            let observed = child.try_wait();
            if let Some(outcome) = interruption() {
                break Ok(outcome);
            }
            match observed {
                Ok(Some(code)) => return Ok(LaunchOutcome::Exited(code)),
                Ok(None) => std::thread::sleep(POLL),
                Err(error) => break Err(format!("a failed launch exit check ({error})")),
            }
        }
    };
    child.release();
    let released = Instant::now();
    let mut wrapper = Ok(None);
    while released.elapsed() < grace {
        match child.try_wait() {
            Ok(None) => std::thread::sleep(POLL),
            other => {
                wrapper = other;
                break;
            }
        }
    }
    // Confirm independently of the wrapper, which may have died or reported
    // an unconfirmed cleanup.
    let confirmed = stop_guest();
    let terminated = match wrapper {
        Ok(Some(_)) => Ok(()),
        _ => child.terminate(),
    };
    let label = match &ending {
        Ok(LaunchOutcome::TimedOut) => "timeout".to_string(),
        Ok(_) => "cancellation".to_string(),
        Err(error) => error.clone(),
    };
    if let Err(error) = confirmed {
        let reported = match wrapper {
            Ok(Some(EXIT_CLEANUP_UNCONFIRMED)) => {
                "; the guest wrapper also could not confirm that its scope stopped"
            }
            _ => "",
        };
        return Err(format!(
            "after {label}, the guest workload could not be confirmed stopped: {error}{reported}"
        ));
    }
    terminated.map_err(|error| format!("after {label}, {error}"))?;
    ending.map_err(|_| format!("after {label}, the guest workload was confirmed stopped"))
}

fn clean_text(value: &str, allow_empty: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.chars().count() <= MAX_TEXT_CHARS
        && !value
            .chars()
            .any(|c| (c as u32) < 32 || (127..=159).contains(&(c as u32)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    Windows,
    Linux,
}

fn is_windows_drive_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
}

fn is_reserved_windows_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).to_ascii_lowercase();
    match stem.as_str() {
        "con" | "prn" | "aux" | "nul" => true,
        _ => {
            let bytes = stem.as_bytes();
            bytes.len() == 4
                && (stem.starts_with("com") || stem.starts_with("lpt"))
                && bytes[3].is_ascii_digit()
        }
    }
}

/// Is this a Linux path under a WSL Windows drive mount (`/mnt/<letter>`)?
pub fn is_drvfs_mount_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/mnt/") else {
        return false;
    };
    let bytes = rest.as_bytes();
    !bytes.is_empty() && bytes[0].is_ascii_alphabetic() && (bytes.len() == 1 || bytes[1] == b'/')
}

/// Validates before normalization, which would otherwise hide traversal.
fn repo_path(value: &str) -> Result<(PathKind, String)> {
    require(
        clean_text(value, false),
        "Repository path is empty or contains controls",
    )?;
    require(
        !value.starts_with("\\\\") && !value.starts_with("//"),
        "UNC/network paths are refused",
    )?;
    if is_windows_drive_prefix(value) {
        let parts: Vec<&str> = value[3..].split(['\\', '/']).collect();
        require(
            parts.iter().filter(|part| !part.is_empty()).all(|part| {
                *part != "." && *part != ".." && !part.ends_with(' ') && !part.ends_with('.')
            }),
            "Repository traversal or ambiguous path refused",
        )?;
        require(
            !value[2..].chars().any(|c| ":*?\"<>|".contains(c)),
            "Unsupported Windows repository path",
        )?;
        require(
            !parts.iter().any(|part| is_reserved_windows_name(part)),
            "Reserved Windows repository path",
        )?;
        let joined = parts
            .iter()
            .filter(|part| !part.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join("\\");
        return Ok((PathKind::Windows, format!("{}\\{joined}", &value[..2])));
    }
    require(
        value.starts_with('/') && !value.contains('\\'),
        "Repository must be an absolute Windows drive path or Linux path",
    )?;
    require(
        value.split('/').all(|part| part != "." && part != ".."),
        "Repository traversal refused",
    )?;
    let trimmed = value.trim_end_matches('/');
    Ok((
        PathKind::Linux,
        if trimmed.is_empty() { "/" } else { trimmed }.to_string(),
    ))
}

fn guest_executable(value: &str) -> Result<String> {
    let (kind, normalized) = repo_path(value)?;
    require(
        kind == PathKind::Linux,
        "Executable override must use an absolute path on its own platform",
    )?;
    Ok(normalized)
}

/// Checks spelling only; the Linux guest verifies filesystem and authority.
fn linux_private_path(value: &str, label: &str, persistent: bool) -> Result<String> {
    require(
        clean_text(value, false) && value.starts_with('/') && !value.contains('\\'),
        format!("{label} must be an absolute Linux path, never a Windows path"),
    )?;
    let parts: Vec<&str> = value[1..].split('/').collect();
    require(
        parts
            .iter()
            .all(|part| !part.is_empty() && *part != "." && *part != ".." && *part == part.trim()),
        format!("{label} has an ambiguous or noncanonical spelling"),
    )?;
    require(
        !is_drvfs_mount_path(value),
        format!("{label} must be Linux-private, outside Windows drive mounts"),
    )?;
    if persistent {
        require(
            !matches!(parts[0], "run" | "tmp" | "dev" | "proc" | "sys"),
            format!("{label} requires persistent Linux storage, separate from transient runtime"),
        )?;
    }
    Ok(value.to_string())
}

/// A forwarded `--worktree-root` under a WSL Windows drive mount, in guest
/// spelling (`/mnt/<drive>/...`). Checks spelling only: the route's guest
/// probe and the guest MARS verify the DrvFs mount options, owner, mode and
/// symlink-free resolution before any worktree is created there.
fn windows_drive_worktree_root(value: &str) -> Result<String> {
    const LABEL: &str = "Forwarded Windows-drive --worktree-root";
    require(
        clean_text(value, false) && is_drvfs_mount_path(value) && !value.contains('\\'),
        format!("{LABEL} must use the guest /mnt/<drive>/... spelling"),
    )?;
    let parts: Vec<&str> = value[1..].split('/').collect();
    require(
        parts.iter().all(|part| {
            !part.is_empty()
                && *part != "."
                && *part != ".."
                && *part == part.trim()
                && !part.ends_with('.')
                && !part.chars().any(|c| ":*?\"<>|".contains(c))
        }) && !parts.iter().any(|part| is_reserved_windows_name(part)),
        format!("{LABEL} has an ambiguous, noncanonical or Windows-reserved spelling"),
    )?;
    require(
        parts[1].bytes().all(|byte| byte.is_ascii_lowercase()),
        format!("{LABEL} must use the lowercase WSL drive mount, such as /mnt/i"),
    )?;
    require(
        parts.len() >= 3,
        format!("{LABEL} must name a directory below the drive root"),
    )?;
    Ok(value.to_string())
}

fn overlaps(left: &str, right: &str) -> bool {
    let nested =
        |inner: &str, outer: &str| inner.starts_with(&format!("{}/", outer.trim_end_matches('/')));
    left == right || nested(left, right) || nested(right, left)
}

fn check_separation(left: Option<&str>, right: Option<&str>, message: &str) -> Result<()> {
    if let (Some(left), Some(right)) = (left, right) {
        require(!overlaps(left, right), message)?;
    }
    Ok(())
}

fn valid_distro(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn valid_runtime_root_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn is_plan_command(arguments: &[String]) -> bool {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    matches!(
        words.as_slice(),
        ["plan", ..] | ["run", "--dry-run", ..] | ["supervise", "plan", ..]
    ) || matches!(words.as_slice(), ["run", file, "--dry-run", ..] if !file.starts_with('-'))
}

fn is_run_command(arguments: &[String]) -> bool {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    matches!(words.as_slice(), ["supervise", "run", ..])
        || (matches!(words.as_slice(), ["run", ..]) && !is_plan_command(arguments))
}

/// Builds the fixed, shell-free `wsl.exe` command line. Every command runs
/// in the named delegated scope so cancellation reaches all descendants.
fn launch_command(
    distro: &str,
    repo: &str,
    mars: &str,
    arguments: &[String],
    state_dir: Option<&str>,
    unit: &str,
) -> Vec<String> {
    let mut argv = strings(&[
        WSL,
        "--distribution",
        distro,
        "--cd",
        repo,
        "--exec",
        "/bin/sh",
        "-c",
        ROUTE_SCRIPT,
        "mars-wsl-route",
        repo,
        unit,
        mars,
    ]);
    if let Some(state_dir) = state_dir {
        argv.push("--state-dir".into());
        argv.push(state_dir.to_string());
    }
    argv.extend(arguments.iter().cloned());
    argv
}

fn stop_command(distro: &str, unit: &str) -> Vec<String> {
    strings(&[
        WSL,
        "--distribution",
        distro,
        "--cd",
        "/",
        "--exec",
        "/bin/sh",
        "-c",
        STOP_SCRIPT,
        "mars-wsl-stop",
        unit,
    ])
}

fn new_unit() -> Result<String> {
    let id = crate::artifacts::state_auth::random_identifier()
        .map_err(|error| Refusal(format!("cannot name the guest scope: {error:#}")))?;
    Ok(format!("mars-wsl-route-{}", &id[..id.len().min(24)]))
}

/// Validates forwarded authority. Returns the guarded Windows-drive
/// `--worktree-root`, if any, which needs a guest probe before launch.
fn check_arguments(
    arguments: &[String],
    repo: &str,
    state_dir: Option<&str>,
    windows_drive: bool,
) -> Result<Option<String>> {
    require(
        arguments.first().is_some_and(|first| {
            FLAT_COMMANDS.contains(&first.as_str()) || EXPLICIT_COMMANDS.contains(&first.as_str())
        }),
        "Pass an explicit MARS command after --. For a goal, use mars run --from-goal FILE",
    )?;
    require(
        arguments.iter().all(|value| clean_text(value, true)),
        "Forwarded arguments contain controls or are too long",
    )?;
    const WORKTREE: &str = "--worktree-root";
    let plan = is_plan_command(arguments);
    let live_run = is_run_command(arguments);
    let mut options = vec![
        "--repo",
        "--machine-global-config",
        "--machine-global-runtime-root-id",
    ];
    // Every supervised run and plan validates its worktree placement, so a
    // Windows-drive root never bypasses the guarded admission below.
    if live_run || plan {
        options.push(WORKTREE);
    }
    let mut authority: Vec<(&str, String)> = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let value = arguments[index].as_str();
        if value == "--" {
            break; // Remaining values are literal MARS operands.
        }
        let (name, operand) = match value.split_once('=') {
            Some((name, operand)) => (name, Some(operand.to_string())),
            None => (value, None),
        };
        require(
            name != "--state-dir",
            "Pass --state-dir once before the route command, not after --",
        )?;
        if let Some(option) = options.iter().copied().find(|option| *option == name) {
            require(
                !authority.iter().any(|(seen, _)| *seen == option),
                format!("Duplicate forwarded {option} refused"),
            )?;
            let operand = match operand {
                Some(operand) => operand,
                None => {
                    index += 1;
                    let next = arguments.get(index).filter(|next| !next.starts_with("--"));
                    require(
                        next.is_some(),
                        format!("Missing value for forwarded {option}"),
                    )?;
                    next.cloned().unwrap_or_default()
                }
            };
            require(
                !operand.is_empty(),
                format!("Missing value for forwarded {option}"),
            )?;
            match option {
                "--repo" => require(
                    operand == "." || operand == repo,
                    "Forwarded --repo must be . or the declared Linux repository",
                )?,
                WORKTREE if is_drvfs_mount_path(&operand) => {
                    windows_drive_worktree_root(&operand)?;
                    require(
                        state_dir.is_some(),
                        "A Windows-drive --worktree-root requires --state-dir on a Linux filesystem; repository state and the runtime root never live on a Windows drive",
                    )?;
                }
                "--machine-global-config" | WORKTREE => {
                    linux_private_path(&operand, &format!("Forwarded {option}"), false)?;
                }
                _ => require(
                    valid_runtime_root_id(&operand),
                    "Forwarded --machine-global-runtime-root-id is invalid",
                )?,
            }
            authority.push((option, operand));
        }
        index += 1;
    }
    let has = |option: &str| authority.iter().any(|(seen, _)| *seen == option);
    let has_config = has("--machine-global-config");
    let has_runtime_root_id = has("--machine-global-runtime-root-id");
    if plan {
        require(
            !has_runtime_root_id || has_config,
            "Forward --machine-global-config when using --machine-global-runtime-root-id",
        )?;
    } else {
        require(
            has_config == has_runtime_root_id,
            "Forward --machine-global-config and --machine-global-runtime-root-id together",
        )?;
    }
    if windows_drive && live_run {
        require(
            state_dir.is_some() && has_config,
            "Windows-drive supervision requires --state-dir and the guest machine-global config and runtime root ID",
        )?;
    }
    let worktree = authority
        .iter()
        .find(|(option, _)| *option == WORKTREE)
        .map(|(_, value)| value.as_str());
    let drvfs_worktree = worktree.filter(|root| is_drvfs_mount_path(root));
    if drvfs_worktree.is_some() && live_run {
        require(
            has_config,
            "A Windows-drive --worktree-root requires the guest machine-global config and runtime root ID on Linux filesystems",
        )?;
    }
    check_separation(
        state_dir,
        Some(repo),
        "--state-dir must be separate from the repository",
    )?;
    check_separation(
        worktree,
        Some(repo),
        "--worktree-root must be separate from the repository",
    )?;
    check_separation(
        worktree,
        state_dir,
        "--worktree-root must be separate from --state-dir",
    )?;
    Ok(drvfs_worktree.map(str::to_string))
}

/// Only doctor options known to be read-only may use the version override.
fn diagnostic_command(arguments: &[String]) -> bool {
    let words: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["--version"] | ["--help"] => return true,
        ["doctor", ..] => {}
        _ => return false,
    }
    let mut index = 1;
    while index < words.len() {
        let value = words[index];
        if value == "--repo" {
            index += 2; // check_arguments validates the repository value.
        } else if value == "--json" || value == "--help" || value.starts_with("--repo=") {
            index += 1;
        } else {
            return false;
        }
    }
    true
}

fn semver_identifiers(value: &str) -> bool {
    value.split('.').all(|identifier| {
        !identifier.is_empty()
            && identifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn is_semver(value: &str) -> bool {
    let (rest, build) = match value.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (value, None),
    };
    let (core, prerelease) = match rest.split_once('-') {
        Some((core, prerelease)) => (core, Some(prerelease)),
        None => (rest, None),
    };
    let numbers: Vec<&str> = core.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        && prerelease.is_none_or(semver_identifiers)
        && build.is_none_or(semver_identifiers)
}

/// Structured build identity from `mars --version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionIdentity {
    pub package_version: String,
    pub source_revision: String,
}

/// Accepts LF/CRLF records with one optional terminal line ending; requires a
/// known clean revision so parity never compares unknown builds.
pub fn version_identity(value: &str) -> Result<VersionIdentity> {
    require(
        !value.is_empty() && value.chars().count() <= MAX_TEXT_CHARS,
        "MARS version is missing or too long",
    )?;
    let value = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value)
        .replace("\r\n", "\n");
    let lines: Vec<&str> = value.split('\n').collect();
    require(
        lines.len() == 4 || lines.len() == 5,
        "MARS version requires a four- or five-line structured build identity",
    )?;
    require(
        lines.iter().all(|line| clean_text(line, false)),
        "MARS version is missing or contains controls",
    )?;
    let header = lines[0]
        .strip_prefix("mars ")
        .filter(|version| is_semver(version))
        .ok_or_else(|| Refusal("Unrecognized MARS version output".into()))?;
    let package = lines[1]
        .strip_prefix("package_version=")
        .filter(|version| is_semver(version));
    let revision = lines[2]
        .strip_prefix("source_revision=")
        .filter(|revision| {
            revision.len() == 40
                && revision
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    let clean = lines[3] == "source_state=clean";
    let cli_tree_valid = lines.get(4).is_none_or(|line| {
        line.strip_prefix("cli_tree_sha256=").is_some_and(|raw| {
            raw == "unknown"
                || (raw.len() == 64
                    && raw
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        })
    });
    let (Some(package), Some(revision), true, true) = (package, revision, clean, cli_tree_valid)
    else {
        return Err(Refusal(
            "MARS structured version requires valid identity fields, a known source_revision and clean source_state".into(),
        ));
    };
    require(header == package, "MARS header and package_version differ")?;
    Ok(VersionIdentity {
        package_version: package.to_string(),
        source_revision: revision.to_string(),
    })
}

/// Does the guest's root help advertise `name` as a command row?
fn help_advertises(output: &str, name: &str) -> bool {
    let normalized = format!("\n{}", output.replace("\r\n", "\n"));
    let Some((_, commands)) = normalized.split_once("\nCommands:\n") else {
        return false;
    };
    for line in commands.split('\n') {
        let Some(row) = line.strip_prefix("  ") else {
            break;
        };
        // Clap indents command rows by two spaces and continuations further.
        if row
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("  "))
        {
            return true;
        }
    }
    false
}

/// Removes exactly one terminal line ending; other lines and controls remain
/// and are rejected by later validation.
fn strip_line_ending(value: &str) -> &str {
    value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value)
}

struct Validated {
    kind: PathKind,
    path: String,
    provisional: String,
    wsl_mars: Option<String>,
    state_dir: Option<String>,
    /// A guarded Windows-drive `--worktree-root` awaiting the guest probe.
    drvfs_worktree_root: Option<String>,
}

fn validate(request: &RouteRequest) -> Result<Validated> {
    require(
        valid_distro(&request.distro),
        "An explicit, simple WSL distro name is required",
    )?;
    let (kind, path) = repo_path(&request.repo)?;
    let wsl_mars = request
        .wsl_mars
        .as_deref()
        .map(guest_executable)
        .transpose()?;
    let state_dir = request
        .state_dir
        .as_deref()
        .map(|value| linux_private_path(value, "--state-dir", true))
        .transpose()?;
    // Validate all arguments before permitting even a translation probe.
    let provisional = match kind {
        PathKind::Windows => {
            let drive = path[..1].to_ascii_lowercase();
            let rest = path[3..].replace('\\', "/");
            let joined = format!("/mnt/{drive}/{rest}");
            let trimmed = joined.trim_end_matches('/');
            if trimmed.is_empty() { "/" } else { trimmed }.to_string()
        }
        PathKind::Linux => path.clone(),
    };
    require(
        !request.allow_version_mismatch || diagnostic_command(&request.arguments),
        "--allow-version-mismatch is restricted to read-only diagnostics (doctor, --version, --help)",
    )?;
    let drvfs_worktree_root = check_arguments(
        &request.arguments,
        &provisional,
        state_dir.as_deref(),
        kind == PathKind::Windows || is_drvfs_mount_path(&provisional),
    )?;
    Ok(Validated {
        kind,
        path,
        provisional,
        wsl_mars,
        state_dir,
        drvfs_worktree_root,
    })
}

fn drvfs_worktree_warning(root: &str) -> RouteWarning {
    RouteWarning::new(
        "drvfs_worktree_root",
        format!("Guarded Windows-drive --worktree-root {root}: managed worktrees live on DrvFs/9p while --state-dir and the runtime root stay on Linux. Launch requires metadata with umask=077 (or fmask=077,dmask=077) and an owner-only 0700 root, verified in the guest; renameat2 and O_TMPFILE stay unsupported there and fail closed. See docs/OPERATOR_QUICKSTART.md."),
    )
}

fn drvfs_warning(path: &str) -> Option<RouteWarning> {
    is_drvfs_mount_path(path).then(|| RouteWarning {
        repo: Some(path.to_string()),
        ..RouteWarning::new(
            "drvfs_9p_repository",
            "DrvFs/9p Git operations can be slow. Follow Option A's Windows NVMe repository layout; Option A' adds disposable ext4 Cargo targets only, never source or Git metadata. See docs/OPERATOR_QUICKSTART.md.",
        )
    })
}

/// Builds an offline plan. No host probe runs, so translation and version
/// parity remain unverified until execution.
pub fn plan(request: &RouteRequest) -> Result<RoutePlan> {
    route_deadline(request.timeout)?;
    let validated = validate(request)?;
    let repo = validated.provisional;
    let mars = validated.wsl_mars.as_deref().unwrap_or("mars");
    Ok(RoutePlan {
        schema: 1,
        mode: "plan",
        distro: request.distro.clone(),
        argv: launch_command(
            &request.distro,
            &repo,
            mars,
            &request.arguments,
            validated.state_dir.as_deref(),
            PLANNED_UNIT,
        ),
        repo: repo.clone(),
        state_dir: validated.state_dir,
        translation: match validated.kind {
            PathKind::Windows => "unverified_standard_drive_mapping",
            PathKind::Linux => "declared_linux_path",
        },
        version_parity: "unchecked; execute probes before launch",
        warnings: drvfs_warning(&repo)
            .into_iter()
            .chain(
                validated
                    .drvfs_worktree_root
                    .as_deref()
                    .map(drvfs_worktree_warning),
            )
            .collect(),
    })
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// Why preflight ended before a launch.
#[derive(Debug)]
enum Halt {
    Refused(Refusal),
    /// The route deadline elapsed or the operator cancelled during preflight;
    /// the probe's contained processes were ended and nothing was launched.
    Ended(LaunchOutcome),
}

impl From<Refusal> for Halt {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

/// The route's preflight host access, bounded by the route deadline from
/// its start, or per probe by [`STARTUP_PROBE_LIMIT`] without one.
struct Preflight<'a> {
    host: &'a dyn WslHost,
    deadline: Option<Instant>,
}

impl Preflight<'_> {
    fn until(&self) -> Instant {
        self.deadline
            .unwrap_or_else(|| Instant::now() + STARTUP_PROBE_LIMIT)
    }

    /// Runs one probe; `describe` turns a failure into the refusal text.
    fn probe(
        &self,
        argv: Vec<String>,
        describe: impl FnOnce(String) -> String,
    ) -> std::result::Result<String, Halt> {
        match self.host.probe(&argv, self.until()) {
            Ok(output) => Ok(output),
            Err(ProbeFailure::Cancelled) => Err(Halt::Ended(LaunchOutcome::Cancelled)),
            Err(ProbeFailure::TimedOut) if self.deadline.is_some() => {
                Err(Halt::Ended(LaunchOutcome::TimedOut))
            }
            Err(ProbeFailure::TimedOut) => Err(Halt::Refused(Refusal(describe(format!(
                "WSL probe exceeded {} seconds",
                STARTUP_PROBE_LIMIT.as_secs()
            ))))),
            Err(ProbeFailure::Failed(error)) => Err(Halt::Refused(Refusal(describe(error)))),
        }
    }

    /// A probe whose failure names its command line.
    fn command(&self, argv: Vec<String>) -> std::result::Result<String, Halt> {
        let shown = serde_json::to_string(&argv).unwrap_or_default();
        self.probe(argv, |error| format!("Probe failed: {shown}: {error}"))
    }
}

/// Refuses missing, ambiguous and WSL1 selections before any guest code runs.
fn require_wsl2(preflight: &Preflight<'_>, distro: &str) -> std::result::Result<(), Halt> {
    let table = preflight.probe(strings(&[WSL, "--list", "--verbose"]), |error| {
        format!("cannot list WSL distributions: {error}")
    })?;
    let installed = distributions::distributions(&table).map_err(Refusal)?;
    distributions::select_wsl2(installed, Some(distro))
        .map(drop)
        .map_err(|error| Refusal(format!("{error}; no guest command was run")).into())
}

/// Translates a validated repository into the guest namespace.
fn guest_repository(
    preflight: &Preflight<'_>,
    distro: &str,
    validated: &Validated,
) -> std::result::Result<String, Halt> {
    if validated.kind != PathKind::Windows {
        return Ok(validated.provisional.clone());
    }
    let output = preflight.command(strings(&[
        WSL,
        "--distribution",
        distro,
        "--exec",
        "/usr/bin/wslpath",
        "-a",
        "-u",
        &validated.path,
    ]))?;
    let (kind, translated) = repo_path(strip_line_ending(&output))?;
    require(
        kind == PathKind::Linux,
        "Translator must return an absolute Linux path",
    )?;
    Ok(translated)
}

/// A Git checkout verified inside the WSL2 guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckout {
    /// The guest path of the checkout's top level.
    pub path: String,
    /// Its filesystem and resolved Git metadata identity in the guest.
    pub identity: String,
}

pub(crate) const GUEST_CHECKOUT: &str = include_str!("wsl_route/guest_checkout.py");

/// Distinguishes cancellation from observations that setup can record.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CheckoutVerificationError {
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error("checkout verification was cancelled; nothing was recorded")]
    Cancelled,
}

/// Verifies that `repo` names the top level of a Git checkout inside the WSL2
/// guest and reads its identity. Runs only read-only guest probes, each
/// bounded by [`STARTUP_PROBE_LIMIT`].
pub fn verify_checkout(
    host: &dyn WslHost,
    distro: &str,
    repo: &str,
) -> std::result::Result<VerifiedCheckout, CheckoutVerificationError> {
    require(
        valid_distro(distro),
        "An explicit, simple WSL distro name is required",
    )?;
    let validated = validate(&RouteRequest {
        distro: distro.to_string(),
        repo: repo.to_string(),
        arguments: vec!["doctor".into()],
        ..RouteRequest::default()
    })?;
    let preflight = Preflight {
        host,
        deadline: None,
    };
    let verified = (|| {
        require_wsl2(&preflight, distro)?;
        let path = guest_repository(&preflight, distro, &validated)?;
        let output = preflight.probe(
            strings(&[
                WSL,
                "--distribution",
                distro,
                "--cd",
                &path,
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-c",
                GUEST_CHECKOUT,
                &path,
            ]),
            |error| {
                format!("{path} is not an accessible Git checkout top level in {distro}: {error}")
            },
        )?;
        let identity = strip_line_ending(&output).to_string();
        require(
            crate::first_run::current_checkout_identity(&identity),
            "the guest returned an invalid checkout identity",
        )?;
        Ok(VerifiedCheckout { path, identity })
    })();
    verified.map_err(|halt| match halt {
        Halt::Refused(refusal) => refusal.into(),
        Halt::Ended(LaunchOutcome::Cancelled) => CheckoutVerificationError::Cancelled,
        Halt::Ended(_) => Refusal("checkout verification did not complete".into()).into(),
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestWorktreeMount {
    mount_point: String,
    root: String,
    filesystem: String,
    mount_options: String,
    superblock_options: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestWorktreeRoot {
    path: String,
    symlink_free: bool,
    directory: bool,
    owner_matches: bool,
    mode: Option<u32>,
    mount: Option<GuestWorktreeMount>,
    error: Option<String>,
}

/// Evaluates the guest observation of a Windows-drive `--worktree-root`
/// fail-closed: an existing, symlink-free directory owned by the WSL user
/// with mode `0700`, on a whole-drive DrvFs mount whose options keep
/// owner-only POSIX metadata. The guest MARS verifies the same again.
fn guarded_worktree_root(output: &str, root: &str) -> Result<()> {
    let refuse = |reason: String| {
        Refusal(format!(
            "Windows-drive --worktree-root {root} refused: {reason}; see docs/OPERATOR_QUICKSTART.md"
        ))
    };
    let observed: GuestWorktreeRoot = serde_json::from_str(output)
        .map_err(|error| refuse(format!("invalid guest observation ({error})")))?;
    if observed.path != root {
        return Err(refuse("the guest observed a different path".into()));
    }
    if let Some(error) = observed.error {
        return Err(refuse(format!(
            "the guest could not inspect it ({})",
            error.chars().take(MAX_TEXT_CHARS).collect::<String>()
        )));
    }
    if !(observed.symlink_free && observed.directory) {
        return Err(refuse(
            "it must be an existing directory reached without symlinks".into(),
        ));
    }
    let mount = observed
        .mount
        .ok_or_else(|| refuse("no mount holds it".into()))?;
    let drvfs = mount.filesystem == "drvfs"
        || (mount.filesystem == "9p"
            && mount
                .mount_options
                .split([',', ';'])
                .chain(mount.superblock_options.split([',', ';']))
                .any(|option| option == "aname=drvfs"));
    if !drvfs || !is_drvfs_mount_path(&mount.mount_point) {
        return Err(refuse(format!(
            "it is not on a Windows-drive DrvFs mount (filesystem {}); use a Linux path outside /mnt/<drive> instead",
            mount.filesystem
        )));
    }
    if mount.root != "/" {
        return Err(refuse(
            "its DrvFs mount is a bind-mount alias of a subdirectory".into(),
        ));
    }
    crate::host_storage::guarded_drvfs_worktree_options([
        mount.mount_options.as_str(),
        mount.superblock_options.as_str(),
    ])
    .map_err(|reason| {
        refuse(format!(
            "{reason}; set [automount] options = \"metadata,umask=077\" in /etc/wsl.conf and restart the distribution"
        ))
    })?;
    if !observed.owner_matches || observed.mode != Some(0o700) {
        return Err(refuse(format!(
            "it must be owned by the WSL user with mode 0700, without group or other permissions (mode {})",
            observed
                .mode
                .map_or_else(|| "unknown".to_string(), |mode| format!("{mode:o}"))
        )));
    }
    Ok(())
}

fn route_deadline(timeout: Option<Duration>) -> Result<Option<Instant>> {
    timeout
        .map(|timeout| {
            Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| Refusal("the WSL route timeout is too large".into()))
        })
        .transpose()
}

/// Validates, translates, checks build parity and launches one command.
///
/// `native_version` is this executable's `mars --version` text. Warnings are
/// passed to `warn` before launch so callers can stream them. The request's
/// timeout starts here: when it elapses or the operator cancels during
/// preflight, the probe in progress is ended and the outcome is reported
/// without launching.
pub fn execute(
    request: &RouteRequest,
    host: &dyn WslHost,
    native_version: &str,
    warn: &mut dyn FnMut(&RouteWarning),
) -> Result<LaunchOutcome> {
    let deadline = route_deadline(request.timeout)?;
    let validated = validate(request)?;
    let preflight = Preflight { host, deadline };
    match prepare(request, &validated, &preflight, native_version, warn) {
        Ok(spec) => host.launch(&spec).map_err(Refusal),
        Err(Halt::Refused(refusal)) => Err(refusal),
        Err(Halt::Ended(outcome)) => Ok(outcome),
    }
}

/// Every probe before the launch, bounded by the route deadline.
fn prepare(
    request: &RouteRequest,
    validated: &Validated,
    preflight: &Preflight<'_>,
    native_version: &str,
    warn: &mut dyn FnMut(&RouteWarning),
) -> std::result::Result<LaunchSpec, Halt> {
    let distro = request.distro.as_str();
    require_wsl2(preflight, distro)?;
    let path = guest_repository(preflight, distro, validated)?;
    let state_dir = validated.state_dir.as_deref();
    let drvfs_worktree_root = check_arguments(
        &request.arguments,
        &path,
        state_dir,
        validated.kind == PathKind::Windows || is_drvfs_mount_path(&path),
    )?;
    if let Some(warning) = drvfs_warning(&path) {
        warn(&warning);
    }
    if let Some(root) = &drvfs_worktree_root {
        let output = preflight.probe(
            strings(&[
                WSL,
                "--distribution",
                distro,
                "--cd",
                "/",
                "--exec",
                "/usr/bin/python3",
                "-I",
                "-c",
                GUEST_WORKTREE_ROOT,
                root,
            ]),
            |error| {
                format!(
                    "cannot inspect the Windows-drive --worktree-root {root} in {distro}: {error}"
                )
            },
        )?;
        guarded_worktree_root(strip_line_ending(&output), root)?;
        warn(&drvfs_worktree_warning(root));
    }
    let wsl_mars = match &validated.wsl_mars {
        Some(mars) => mars.clone(),
        None => {
            // Isolated Python ignores guest PYTHONPATH and resolves without running MARS.
            let output = preflight.probe(
                strings(&[
                    WSL,
                    "--distribution",
                    distro,
                    "--cd",
                    "/",
                    "--exec",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    GUEST_MARS_LOOKUP,
                    &path,
                ]),
                |_| "No trusted default WSL MARS found; install MARS or pass --wsl-mars".into(),
            )?;
            guest_executable(strip_line_ending(&output))?
        }
    };
    let guest_version = preflight.command(strings(&[
        WSL,
        "--distribution",
        distro,
        "--exec",
        &wsl_mars,
        "--version",
    ]))?;
    let native_identity = version_identity(native_version)?;
    let guest_identity = version_identity(&guest_version)?;
    if native_identity != guest_identity {
        require(
            request.allow_version_mismatch,
            "Native Windows and WSL MARS versions differ; install matching builds before launch",
        )?;
        warn(&RouteWarning {
            windows: Some(native_version.to_string()),
            wsl: Some(guest_version),
            ..RouteWarning::new(
                "version_mismatch_allowed",
                "Diagnostic version mismatch override is active",
            )
        });
    }
    let command = request.arguments.first().map_or("", String::as_str);
    if FLAT_COMMANDS.contains(&command) {
        let help = preflight.command(strings(&[
            WSL,
            "--distribution",
            distro,
            "--exec",
            &wsl_mars,
            "--help",
        ]))?;
        require(
            help_advertises(&help, command),
            format!(
                "WSL MARS root help does not advertise {command}; install a build with this command"
            ),
        )?;
    }
    let unit = new_unit()?;
    Ok(LaunchSpec {
        argv: launch_command(
            distro,
            &path,
            &wsl_mars,
            &request.arguments,
            state_dir,
            &unit,
        ),
        output: request.output,
        deadline: preflight.deadline,
        authorization: format!("{unit}\n"),
        stop_argv: stop_command(distro, &unit),
    })
}

#[cfg(all(target_os = "windows", not(test)))]
mod native;

/// A hidden probe contained in its own private Job Object, ending by
/// `until`. Only available on Windows.
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) use native::probe_contained;

/// A cancellable contained probe that also returns the stderr of a
/// successful exit. Only available on Windows.
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) use native::probe_with_stderr;

/// The OS system directory's `wsl.exe`, never resolved through `PATH`.
/// Only available on Windows.
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) use native::system_wsl;

/// The system WSL host. It registers console cancellation, which then
/// reaches every probe and the launch, until it is dropped. Only available
/// on Windows.
#[cfg(all(target_os = "windows", not(test)))]
pub fn native_host() -> std::result::Result<impl WslHost, String> {
    native::NativeHost::new()
}

#[cfg(test)]
mod tests;
