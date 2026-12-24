//! Operating-system process facts used by the tmux backend: a process-table
//! snapshot, process incarnation tokens, and group signalling.
//!
//! Signals are only ever sent to a process whose identity was verified against
//! a live backend pane immediately before, and group signals target the
//! workload's own process group (which the OS reserves while any member lives).

use anyhow::{ensure, Context, Result};
use std::{
    path::Path,
    process::{Command, Stdio},
};

/// One process-table row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProcEntry {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub stopped: bool,
    pub zombie: bool,
}

/// Snapshot of the host process table (`ps -A`).
#[derive(Debug, Clone, Default)]
pub(crate) struct ProcessTable {
    entries: Vec<ProcEntry>,
}

pub(crate) fn parse_ps_line(line: &str) -> Option<ProcEntry> {
    let mut fields = line.split_whitespace();
    let pid = fields.next()?.parse().ok()?;
    let ppid = fields.next()?.parse().ok()?;
    let pgid = fields.next()?.parse().ok()?;
    let state = fields.next()?.chars().next()?;
    Some(ProcEntry {
        pid,
        ppid,
        pgid,
        stopped: state == 'T',
        zombie: state == 'Z',
    })
}

fn ps_binary() -> Result<&'static str> {
    ["/bin/ps", "/usr/bin/ps"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .context("ps was not found at /bin/ps or /usr/bin/ps")
}

impl ProcessTable {
    pub(crate) fn snapshot() -> Result<Self> {
        let output = Command::new(ps_binary()?)
            .args(["-A", "-o", "pid=,ppid=,pgid=,stat="])
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .context("failed to run ps")?;
        ensure!(output.status.success(), "ps failed");
        let entries = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(parse_ps_line)
            .collect();
        Ok(Self { entries })
    }

    #[cfg(test)]
    pub(crate) fn from_entries(entries: Vec<ProcEntry>) -> Self {
        Self { entries }
    }

    /// The workload started by a session shim: its only child, which is the
    /// leader of its own process group.
    pub(crate) fn workload_of(&self, shim_pid: u32) -> Option<u32> {
        let mut children = self
            .entries
            .iter()
            .filter(|entry| entry.ppid == shim_pid && entry.pgid == entry.pid);
        let first = children.next()?;
        (children.next().is_none() && (!first.zombie || !self.group_members(first.pgid).is_empty()))
            .then_some(first.pid)
    }

    /// Live (non-zombie) members of a process group.
    pub(crate) fn group_members(&self, pgid: u32) -> Vec<&ProcEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.pgid == pgid && !entry.zombie)
            .collect()
    }

    /// True when the group has live members and every one of them is stopped.
    pub(crate) fn group_is_stopped(&self, pgid: u32) -> bool {
        let members = self.group_members(pgid);
        !members.is_empty() && members.iter().all(|member| member.stopped)
    }
}

/// Opaque token that distinguishes one incarnation of a PID from another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Incarnation(String);

impl Incarnation {
    /// `Ok(None)` when the process does not exist.
    pub(crate) fn capture(pid: u32) -> Result<Option<Self>> {
        if pid <= 1 || i32::try_from(pid).is_err() {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        {
            match crate::agent_lifecycle::process_start_time(pid) {
                Ok(token) => Ok(Some(Self(token))),
                Err(error) => {
                    if process_exists(pid)? {
                        Err(error).context("failed to read process incarnation")
                    } else {
                        Ok(None)
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let output = Command::new(ps_binary()?)
                .args(["-o", "lstart=", "-p", &pid.to_string()])
                .env_clear()
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .output()
                .context("failed to run ps")?;
            let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            Ok((!text.is_empty()).then_some(Self(text)))
        }
    }
}

#[cfg(target_os = "linux")]
fn process_exists(pid: u32) -> Result<bool> {
    let pid = libc::pid_t::try_from(pid).context("PID does not fit pid_t")?;
    // SAFETY: signal 0 only probes existence.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return Ok(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(true),
        _ => anyhow::bail!("failed to probe process {pid}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Signal {
    Terminate,
    Kill,
    Stop,
    Continue,
}

#[cfg(unix)]
impl Signal {
    fn raw(self) -> libc::c_int {
        match self {
            Self::Terminate => libc::SIGTERM,
            Self::Kill => libc::SIGKILL,
            Self::Stop => libc::SIGSTOP,
            Self::Continue => libc::SIGCONT,
        }
    }
}

/// Signal one process. A vanished process is not an error.
#[cfg(unix)]
pub(crate) fn signal_process(pid: u32, signal: Signal) -> Result<()> {
    let pid = libc::pid_t::try_from(pid).context("PID does not fit pid_t")?;
    ensure!(pid > 1, "refusing to signal PID {pid}");
    // SAFETY: kill with a validated, non-init PID.
    send(unsafe { libc::kill(pid, signal.raw()) }, pid)
}

/// Signal a whole process group. A vanished group is not an error.
#[cfg(unix)]
pub(crate) fn signal_group(pgid: u32, signal: Signal) -> Result<()> {
    let pgid = libc::pid_t::try_from(pgid).context("PGID does not fit pid_t")?;
    ensure!(pgid > 1, "refusing to signal process group {pgid}");
    // SAFETY: killpg with a validated, non-init process group.
    send(unsafe { libc::killpg(pgid, signal.raw()) }, pgid)
}

#[cfg(unix)]
fn send(result: libc::c_int, target: libc::pid_t) -> Result<()> {
    if result == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(error).with_context(|| format!("failed to signal {target}"))
}

#[cfg(not(unix))]
pub(crate) fn signal_process(_pid: u32, _signal: Signal) -> Result<()> {
    anyhow::bail!("the tmux execution backend requires a Unix host")
}

#[cfg(not(unix))]
pub(crate) fn signal_group(_pgid: u32, _signal: Signal) -> Result<()> {
    anyhow::bail!("the tmux execution backend requires a Unix host")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_lines_parse_state_flags() {
        let entry = parse_ps_line("  42    1   42 Ss+").unwrap();
        assert_eq!((entry.pid, entry.ppid, entry.pgid), (42, 1, 42));
        assert!(!entry.stopped && !entry.zombie);
        assert!(parse_ps_line("5 1 5 T").unwrap().stopped);
        assert!(parse_ps_line("5 1 5 Z+").unwrap().zombie);
        assert!(parse_ps_line("garbage").is_none());
        assert!(parse_ps_line("1 2 3").is_none());
    }

    #[test]
    fn workload_is_the_single_group_leading_child_of_the_shim() {
        let entry = |pid, ppid, pgid, stopped| ProcEntry {
            pid,
            ppid,
            pgid,
            stopped,
            zombie: false,
        };
        let table = ProcessTable::from_entries(vec![
            entry(10, 1, 10, false),
            entry(11, 10, 11, true),
            entry(12, 11, 11, true),
            entry(20, 1, 20, false),
            entry(21, 20, 20, false),
        ]);
        assert_eq!(table.workload_of(10), Some(11));
        assert!(table.group_is_stopped(11));
        // A child that did not lead its own group is not a workload.
        assert_eq!(table.workload_of(20), None);
        assert_eq!(table.workload_of(99), None);
        assert!(!table.group_is_stopped(99));
        assert!(!table.group_is_stopped(20));
    }

    #[test]
    fn unreaped_leader_keeps_the_group_discoverable_after_command_exit() {
        let table = ProcessTable::from_entries(vec![
            ProcEntry {
                pid: 10,
                ppid: 1,
                pgid: 10,
                stopped: false,
                zombie: false,
            },
            ProcEntry {
                pid: 11,
                ppid: 10,
                pgid: 11,
                stopped: false,
                zombie: true,
            },
            ProcEntry {
                pid: 12,
                ppid: 1,
                pgid: 11,
                stopped: false,
                zombie: false,
            },
        ]);
        assert_eq!(table.workload_of(10), Some(11));
        assert_eq!(table.group_members(11).len(), 1);
        let drained = ProcessTable::from_entries(table.entries[..2].to_vec());
        assert_eq!(drained.workload_of(10), None);
    }

    #[cfg(unix)]
    #[test]
    fn incarnation_distinguishes_missing_and_live_processes() {
        let live = Incarnation::capture(std::process::id()).unwrap();
        assert!(live.is_some());
        assert_eq!(live, Incarnation::capture(std::process::id()).unwrap());
        assert!(Incarnation::capture(super::super::TEST_ABSENT_PID)
            .unwrap()
            .is_none());
    }
}
