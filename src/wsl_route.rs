//! Native Windows route for Linux-only MARS commands in an explicit WSL2 distribution.
//!
//! This is the in-binary counterpart of `scripts/wsl/mars-wsl-run.py`. Planning
//! is pure and performs no host probes. Execution goes through [`WslHost`], so
//! the full validation, translation, parity and launch sequence is testable
//! without Windows, WSL or a guest MARS. The Linux guest keeps containment,
//! repository-state admission and every fail-closed check; this module only
//! refuses unsafe inputs earlier and builds a fixed, shell-free launch command.

use serde::Serialize;
use std::time::{Duration, Instant};
use thiserror::Error;

pub(crate) mod distributions;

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
/// stop the scope, escalates to `SIGKILL`, and succeeds only once systemd
/// reports the scope `inactive` or `failed`. Unreachable managers, unknown
/// states and a scope still active after the bounded wait all fail.
macro_rules! guest_stop_functions {
    () => {
        "nap() {
    sleep 0.2 2>/dev/null || sleep 1
}
scope_stopped() {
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
    };
}

/// Fixed guest wrapper for every launch. Every value stays positional.
///
/// Every routed command runs in a uniquely named, delegated transient systemd
/// user scope, so supervised runs and doctor observe the delegated context
/// and cancellation reaches every descendant. Standard input is a pipe held
/// only by the Windows launcher's Job Object: end of input means the launcher,
/// its timeout or its cancellation released the route. A watcher started
/// before the workload signals the wrapper until it acknowledges, so a
/// release that arrives before the scope exists prevents a late start, and
/// one that races the start stops the scope that start created. The wrapper
/// then confirms through systemd that the scope stopped. The workload reads
/// `/dev/null`, and `--expand-environment=no` keeps systemd 254 and later
/// from expanding `$` in the validated executable and arguments. Exit codes
/// 121 to 123 are reserved, see [`route_exit_reason`].
pub const ROUTE_SCRIPT: &str = concat!(
    "set -eu
umask 077
systemctl=/usr/bin/systemctl
systemd_run=/usr/bin/systemd-run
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
        exit \"$status\"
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
        EXIT_ROOT_USER => Some(
            "the WSL route requires an ordinary non-root default user; set [user] default in the guest /etc/wsl.conf and restart the distribution",
        ),
        EXIT_NO_USER_MANAGER => Some(
            "the guest systemd user manager is unreachable; enable systemd in /etc/wsl.conf, run loginctl enable-linger for the user, restart the distribution and rerun",
        ),
        EXIT_CLEANUP_UNCONFIRMED => Some(
            "the guest could not confirm that the route's systemd scope stopped; inspect systemctl --user list-units 'mars-wsl-route-*' in the guest and stop any remaining unit",
        ),
        _ => None,
    }
}

/// Unit name used by [`plan`], which never generates a live identifier.
pub const PLANNED_UNIT: &str = "mars-wsl-route-planned";

/// Read-only guest lookup for a trusted default MARS outside the repository.
/// Kept byte-identical with the Python launcher's embedded copy.
pub const GUEST_MARS_LOOKUP: &str = include_str!("wsl_route/guest_mars_lookup.py");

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
    /// Wall-clock limit after which the owned workload is stopped.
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
    pub timeout: Option<Duration>,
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

/// Host operations needed to execute a route. `argv[0]` is always `wsl.exe`;
/// implementations must resolve the system WSL executable, never `PATH`.
pub trait WslHost {
    /// Runs a bounded, hidden, noninteractive probe; returns stdout on exit 0.
    /// Output is decoded with [`distributions::decode_output`] rules.
    fn probe(&self, argv: &[String]) -> std::result::Result<String, String>;
    /// Launches the final command without a new visible window, contained
    /// so that launcher exit, timeout and cancellation stop it.
    fn launch(&self, spec: &LaunchSpec) -> std::result::Result<LaunchOutcome, String>;
    /// Runs [`LaunchSpec::stop_argv`]; succeeds only when the guest confirms
    /// that the owned scope stopped.
    fn stop(&self, argv: &[String]) -> std::result::Result<(), String> {
        self.probe(argv).map(drop)
    }
}

/// A started, contained launch as seen by [`supervise`].
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) trait RunningLaunch {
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

/// Waits for `child`. On timeout or cancellation it releases the guest,
/// waits up to `grace` for the wrapper's own confirmed cleanup, then always
/// runs the explicit, confirming guest stop and terminates the Windows side if
/// it is still running. The outcome is returned only when the guest workload
/// is confirmed stopped; otherwise the failure is reported.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn supervise(
    child: &mut dyn RunningLaunch,
    timeout: Option<Duration>,
    grace: Duration,
    cancelled: &dyn Fn() -> bool,
    stop_guest: &mut dyn FnMut() -> std::result::Result<(), String>,
) -> std::result::Result<LaunchOutcome, String> {
    let started = Instant::now();
    let outcome = loop {
        if let Some(code) = child.try_wait()? {
            return Ok(LaunchOutcome::Exited(code));
        }
        if cancelled() {
            break LaunchOutcome::Cancelled;
        }
        if timeout.is_some_and(|limit| started.elapsed() >= limit) {
            break LaunchOutcome::TimedOut;
        }
        std::thread::sleep(POLL);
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
    let label = match outcome {
        LaunchOutcome::TimedOut => "timeout",
        _ => "cancellation",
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
    Ok(outcome)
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

fn check_arguments(
    arguments: &[String],
    repo: &str,
    state_dir: Option<&str>,
    windows_drive: bool,
) -> Result<()> {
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
    if (live_run || plan) && (state_dir.is_some() || windows_drive) {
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
    )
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
        lines.len() == 4,
        "MARS version requires a four-line structured build identity",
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
    let (Some(package), Some(revision), true) = (package, revision, clean) else {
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
    check_arguments(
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
    })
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
        warnings: drvfs_warning(&repo).into_iter().collect(),
    })
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn probe(host: &dyn WslHost, argv: Vec<String>) -> Result<String> {
    host.probe(&argv).map_err(|error| {
        Refusal(format!(
            "Probe failed: {}: {error}",
            serde_json::to_string(&argv).unwrap_or_default()
        ))
    })
}

/// Refuses missing, ambiguous and WSL1 selections before any guest code runs.
fn require_wsl2(host: &dyn WslHost, distro: &str) -> Result<()> {
    let table = host
        .probe(&strings(&[WSL, "--list", "--verbose"]))
        .map_err(|error| Refusal(format!("cannot list WSL distributions: {error}")))?;
    let installed = distributions::distributions(&table).map_err(Refusal)?;
    distributions::select_wsl2(installed, Some(distro))
        .map(drop)
        .map_err(|error| Refusal(format!("{error}; no guest command was run")))
}

/// Translates a validated repository into the guest namespace.
fn guest_repository(host: &dyn WslHost, distro: &str, validated: &Validated) -> Result<String> {
    if validated.kind != PathKind::Windows {
        return Ok(validated.provisional.clone());
    }
    let output = probe(
        host,
        strings(&[
            WSL,
            "--distribution",
            distro,
            "--exec",
            "/usr/bin/wslpath",
            "-a",
            "-u",
            &validated.path,
        ]),
    )?;
    let (kind, translated) = repo_path(strip_line_ending(&output))?;
    require(
        kind == PathKind::Linux,
        "Translator must return an absolute Linux path",
    )?;
    Ok(translated)
}

/// Verifies that `repo` names the top level of a Git checkout inside the WSL2
/// guest. Returns the guest path. Runs only read-only guest probes.
pub fn verify_checkout(host: &dyn WslHost, distro: &str, repo: &str) -> Result<String> {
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
    require_wsl2(host, distro)?;
    let path = guest_repository(host, distro, &validated)?;
    let top = host
        .probe(&strings(&[
            WSL,
            "--distribution",
            distro,
            "--cd",
            &path,
            "--exec",
            "/usr/bin/git",
            "rev-parse",
            "--show-toplevel",
        ]))
        .map_err(|error| {
            Refusal(format!(
                "{path} is not an accessible Git checkout in {distro}: {error}"
            ))
        })?;
    require(
        strip_line_ending(&top) == path,
        format!("{path} is inside a Git checkout but is not its top level"),
    )?;
    Ok(path)
}

/// Validates, translates, checks build parity and launches one command.
///
/// `native_version` is this executable's `mars --version` text. Warnings are
/// passed to `warn` before launch so callers can stream them.
pub fn execute(
    request: &RouteRequest,
    host: &dyn WslHost,
    native_version: &str,
    warn: &mut dyn FnMut(&RouteWarning),
) -> Result<LaunchOutcome> {
    let validated = validate(request)?;
    let distro = request.distro.as_str();
    require_wsl2(host, distro)?;
    let path = guest_repository(host, distro, &validated)?;
    let state_dir = validated.state_dir.as_deref();
    check_arguments(
        &request.arguments,
        &path,
        state_dir,
        validated.kind == PathKind::Windows || is_drvfs_mount_path(&path),
    )?;
    if let Some(warning) = drvfs_warning(&path) {
        warn(&warning);
    }
    let wsl_mars = match validated.wsl_mars {
        Some(mars) => mars,
        None => {
            // Isolated Python ignores guest PYTHONPATH and resolves without running MARS.
            let output = host
                .probe(&strings(&[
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
                ]))
                .map_err(|_| {
                    Refusal(
                        "No trusted default WSL MARS found; install MARS or pass --wsl-mars".into(),
                    )
                })?;
            guest_executable(strip_line_ending(&output))?
        }
    };
    let guest_version = probe(
        host,
        strings(&[
            WSL,
            "--distribution",
            distro,
            "--exec",
            &wsl_mars,
            "--version",
        ]),
    )?;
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
        let help = probe(
            host,
            strings(&[WSL, "--distribution", distro, "--exec", &wsl_mars, "--help"]),
        )?;
        require(
            help_advertises(&help, command),
            format!(
                "WSL MARS root help does not advertise {command}; install a build with this command"
            ),
        )?;
    }
    let unit = new_unit()?;
    host.launch(&LaunchSpec {
        argv: launch_command(
            distro,
            &path,
            &wsl_mars,
            &request.arguments,
            state_dir,
            &unit,
        ),
        output: request.output,
        timeout: request.timeout,
        stop_argv: stop_command(distro, &unit),
    })
    .map_err(Refusal)
}

#[cfg(all(target_os = "windows", not(test)))]
mod native;

/// The system `wsl.exe`, resolved from the OS system directory.
#[cfg(all(target_os = "windows", not(test)))]
pub(crate) use native::system_wsl;

/// The system WSL host. Only available on Windows.
#[cfg(all(target_os = "windows", not(test)))]
pub fn native_host() -> impl WslHost {
    native::NativeHost
}

#[cfg(test)]
mod tests;
