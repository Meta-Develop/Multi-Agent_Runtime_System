//! Subprocess-backed [`DarwinVmHypervisorControl`] for the `Helper.swift`
//! wire contract.
//!
//! The helper is launched as `<helper> --boot-config <PATH>` with an empty
//! environment, reports NDJSON [`DarwinVmLifecycleEvent`]s on stdout, and is
//! driven by `SIGUSR1` (freeze), `SIGUSR2` (thaw) and `SIGTERM` (stop). Every
//! wait is bounded and any unexpected event fails a transition closed. The
//! helper is spawned leading its own process group, and every teardown,
//! including dropping the adapter, kills the helper and the rest of that group
//! before reaping it. The pipe readers are cancellable, so a process that left
//! the group and holds a pipe open cannot outlive them, and such a pipe fails
//! `wait_stopped` closed, as does a malformed record on the lifecycle stream.

use super::{
    lifecycle::DarwinVmLifecycleEvent,
    runner::{DarwinVmHypervisorControl, HelperStopOutcome},
    session::{DarwinVmTeardownClass, DARWIN_VM_MAX_FREEZE_TRANSITION_SECS},
    DARWIN_VM_SCHEMA_VERSION,
};
use anyhow::{bail, ensure, Context, Result};
#[cfg(any(target_os = "linux", test))]
use std::collections::{HashMap, HashSet};
use std::{
    io::{self, BufRead, BufReader, Read},
    mem,
    os::{
        fd::AsRawFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::PathBuf,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TryRecvError},
        Arc, Condvar, Mutex, MutexGuard,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_EVENT_LINE_BYTES: usize = 64 * 1024;
/// Bounds queued events; a full queue back-pressures the helper's stdout.
const EVENT_QUEUE_DEPTH: usize = 64;
const MAX_STARTUP_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_STOP_GRACE_TIMEOUT: Duration = Duration::from_secs(60);
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Window for collecting events still buffered in the pipe after reaping.
const POST_EXIT_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
/// Bound on each wait for an exit or a reap after `SIGKILL` in `wait_stopped`.
const KILL_REAP_TIMEOUT: Duration = Duration::from_secs(5);
/// Shorter bound on reaping after `SIGKILL` in `Drop`.
const DROP_REAP_TIMEOUT: Duration = Duration::from_secs(1);
/// How often an idle pipe reader checks for cancellation.
const READER_POLL_MILLIS: libc::c_int = 25;
/// Most bytes a cancelled reader still consumes. Exceeds what a pipe buffers, and
/// stops a descendant that keeps writing from holding the reader open.
const CANCELLED_DRAIN_LIMIT_BYTES: usize = 1024 * 1024;
/// Pause between sweeps of the background reaper.
const REAPER_SWEEP_INTERVAL: Duration = Duration::from_millis(50);
const REAPER_THREAD_NAME: &str = "mars-helper-reaper";
/// `proc_listpids` selector for the members of one process group.
#[cfg(target_os = "macos")]
const PROC_PGRP_ONLY: u32 = 2;
/// Most group members inspected at once. A fuller group cannot be inspected.
#[cfg(target_os = "macos")]
const MAX_LISTED_GROUP_MEMBERS: usize = 1024;
/// Most helpers that may be owned or awaiting cleanup at once.
const MAX_PENDING_REAPERS: usize = 32;

/// Each helper takes a slot before it is spawned and, if handed off, turns it
/// into its queue entry, so `pending.len() + reserved` never exceeds
/// [`MAX_PENDING_REAPERS`] and a handoff always has room.
struct ReaperQueue {
    /// Children that outlived their adapter's bounded reap. Ownership stays
    /// here until a sweep reaps them or finds that they were reaped elsewhere.
    /// They hold no slot, so they can be dropped under the queue lock.
    pending: Vec<OwnedHelperProcess>,
    /// Slots held by helpers that are not queued.
    reserved: usize,
}

impl ReaperQueue {
    const fn new() -> Self {
        Self {
            pending: Vec::new(),
            reserved: 0,
        }
    }

    /// Sweep on the calling thread, without blocking on any child.
    fn sweep(&mut self) {
        #[cfg(test)]
        if held_by_another_test() {
            return;
        }
        sweep_children(&mut self.pending);
    }

    fn try_reserve(&mut self, limit: usize) -> Result<()> {
        let (pending, reserved) = (self.pending.len(), self.reserved);
        ensure!(
            pending.saturating_add(reserved) < limit,
            "refusing to spawn Darwin VM helper with {pending} unreaped helpers pending cleanup \
             and {reserved} slots reserved"
        );
        self.reserved += 1;
        Ok(())
    }
}

/// One reserved place in the reaper queue, released on drop.
struct ReaperSlot {
    /// Cleared once the reservation has become a queue entry.
    active: bool,
}

impl Drop for ReaperSlot {
    fn drop(&mut self) {
        if self.active {
            let mut queue = reaper_queue();
            queue.reserved = queue.reserved.saturating_sub(1);
        }
    }
}

static REAPER_QUEUE: Mutex<ReaperQueue> = Mutex::new(ReaperQueue::new());
/// Wakes the reaper thread when a child is queued.
static REAPER_WAKE: Condvar = Condvar::new();
/// Set once the single, process-lifetime reaper thread has started.
static REAPER_STARTED: Mutex<bool> = Mutex::new(false);
/// While set, only the named thread and the reaper sweep, so that concurrently
/// running tests cannot reap the child a test expects the reaper to reap.
#[cfg(test)]
static SWEEP_OWNER: Mutex<Option<thread::ThreadId>> = Mutex::new(None);

fn reaper_queue() -> MutexGuard<'static, ReaperQueue> {
    REAPER_QUEUE.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
fn held_by_another_test() -> bool {
    let owner = *SWEEP_OWNER.lock().unwrap_or_else(|e| e.into_inner());
    owner.is_some_and(|owner| owner != thread::current().id())
}

/// `ECHILD` means the child was already reaped elsewhere. Its PID may have been
/// recycled, so it must never be signalled or waited on again.
fn is_ownership_lost(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ECHILD)
}

/// Sweep the queue on the calling thread, without blocking on any child.
fn sweep_pending_reapers() {
    reaper_queue().sweep();
}

/// A queued child is never abandoned, so the queue is bounded by refusing to
/// spawn once every slot is taken.
fn reserve_reaper_slot() -> Result<ReaperSlot> {
    let mut queue = reaper_queue();
    queue.sweep();
    queue.try_reserve(MAX_PENDING_REAPERS)?;
    Ok(ReaperSlot { active: true })
}

/// Reap whatever is ready and `SIGKILL` the rest. Children whose ownership is
/// lost are dropped unsignalled; other errors are retried by the next sweep.
fn sweep_children(children: &mut Vec<OwnedHelperProcess>) {
    children.retain_mut(|process| !process.teardown_step());
}

/// Start the reaper thread unless it is already running. Must succeed before a
/// helper is spawned, so that handing a child off never needs a new thread.
fn ensure_reaper_thread_ready() -> Result<()> {
    start_once(&REAPER_STARTED, spawn_reaper_thread).context("start helper reaper thread")
}

/// Run `start` unless an earlier call succeeded. A failure is retried later.
fn start_once(started: &Mutex<bool>, start: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let mut started = started.lock().unwrap_or_else(|e| e.into_inner());
    if !*started {
        start()?;
        *started = true;
    }
    Ok(())
}

fn spawn_reaper_thread() -> io::Result<()> {
    thread::Builder::new()
        .name(REAPER_THREAD_NAME.into())
        .spawn(run_reaper)
        .map(drop)
}

/// Park while the queue is empty, and sweep periodically while it is not.
fn run_reaper() {
    let mut queue = reaper_queue();
    loop {
        sweep_children(&mut queue.pending);
        // Waiting releases the lock atomically, so no notification is missed.
        queue = if queue.pending.is_empty() {
            REAPER_WAKE.wait(queue).unwrap_or_else(|e| e.into_inner())
        } else {
            REAPER_WAKE
                .wait_timeout(queue, REAPER_SWEEP_INTERVAL)
                .unwrap_or_else(|e| e.into_inner())
                .0
        };
    }
}

/// Give an unreaped child to the reaper thread, which was started before the
/// child was spawned.
fn handoff_unreaped_process(mut process: OwnedHelperProcess) {
    // Taken out first, as dropping an active slot locks the queue.
    let slot = process.reaper_slot.take();
    let mut queue = reaper_queue();
    if let Some(mut slot) = slot {
        // The reservation becomes the queue entry under one lock.
        slot.active = false;
        queue.reserved = queue.reserved.saturating_sub(1);
    }
    queue.pending.push(process);
    REAPER_WAKE.notify_one();
}

fn deadline_after(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .context("helper deadline overflow")
}

/// Whether the kernel would reap children itself under `action`, which lets a
/// child's PID be recycled while this process still holds it.
fn is_exclusive_reaping_disabled(action: &libc::sigaction) -> bool {
    action.sa_sigaction == libc::SIG_IGN || (action.sa_flags & libc::SA_NOCLDWAIT) != 0
}

fn ensure_exclusive_reaping_supported() -> Result<()> {
    // SAFETY: all-zero bytes are a valid `sigaction`.
    let mut action: libc::sigaction = unsafe { mem::zeroed() };
    // SAFETY: a null new action only reads the current one into `action`, which
    // is valid and exclusively borrowed.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) } != 0 {
        return Err(io::Error::last_os_error()).context("read SIGCHLD disposition");
    }
    ensure!(
        !is_exclusive_reaping_disabled(&action),
        "SIGCHLD disposition auto-reaps children; the helper cannot be owned exclusively"
    );
    Ok(())
}

/// Only `ECHILD` shows that waiting works, as this process is not its own child.
fn classify_self_wait_probe(result: io::Result<bool>) -> io::Result<()> {
    match result {
        Err(error) if is_ownership_lost(&error) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("waiting on this process succeeded")),
    }
}

/// `Child::try_wait` reaps through `waitpid`, which can be restricted apart from
/// `waitid`. `Ok(true)` means a child was reported.
fn probe_waitpid_self(pid: libc::pid_t) -> io::Result<bool> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is valid and exclusively borrowed for the call.
        let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if waited >= 0 {
            return Ok(waited != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Signal 0 sends nothing, but shows whether `killpg`, which can be restricted
/// apart from `kill`, is permitted on a group this process belongs to.
fn probe_killpg_self() -> io::Result<()> {
    // SAFETY: `getpgrp` takes no arguments.
    let pgid = unsafe { libc::getpgrp() };
    if pgid <= 0 {
        return Err(io::Error::other("own process group ID is not positive"));
    }
    // SAFETY: `killpg` takes no pointers, and signal 0 is never delivered.
    if unsafe { libc::killpg(pgid, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Every failure to probe `killpg` leaves a helper's group impossible to kill.
fn classify_group_signal_probe(result: io::Result<()>) -> io::Result<()> {
    result.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("process group signalling is unavailable: {error}"),
        )
    })
}

/// Fail before spawning if a helper could not be waited on, inspected, or
/// killed along with its group.
fn ensure_process_capabilities_supported() -> Result<()> {
    let pid = libc::pid_t::try_from(std::process::id()).context("own PID out of range")?;
    let id = libc::id_t::try_from(pid).context("own PID out of range")?;
    classify_self_wait_probe(wait_without_reap(libc::P_PID, id)).context("probe waitid")?;
    classify_self_wait_probe(probe_waitpid_self(pid)).context("probe waitpid")?;
    classify_group_signal_probe(probe_killpg_self()).context("probe killpg")?;
    ensure_platform_capabilities_supported(pid)
}

#[cfg(target_os = "linux")]
fn ensure_platform_capabilities_supported(pid: libc::pid_t) -> Result<()> {
    let pidfd = open_pidfd(pid).context("probe pidfd_open")?;
    let id = libc::id_t::try_from(pidfd.as_raw_fd()).context("pidfd out of range")?;
    classify_self_wait_probe(wait_without_reap(libc::P_PIDFD, id))
        .context("probe waitid on a pidfd")?;
    classify_pidfd_signal_probe(send_pidfd_signal(pidfd.as_raw_fd(), 0))
        .context("probe pidfd_send_signal")?;
    let proc_root = std::path::Path::new("/proc");
    verify_procfs_mount(proc_root).context("probe the /proc mount")?;
    verify_proc_namespace(proc_root, pid).context("probe the /proc PID namespace")?;
    verify_proc_visibility_mount().context("probe /proc visibility")?;
    verify_proc_enumeration(proc_root, pid).context("probe /proc enumeration")?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn ensure_platform_capabilities_supported(pid: libc::pid_t) -> Result<()> {
    read_bsd_info(pid).context("probe process information")?;
    probe_group_listing().context("probe process group listing")?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn ensure_platform_capabilities_supported(_pid: libc::pid_t) -> Result<()> {
    Ok(())
}

/// Whether a waited-for child has exited, leaving it unreaped. `ECHILD` means it
/// is not, or is no longer, a child of this process.
fn wait_without_reap(id_type: libc::idtype_t, id: libc::id_t) -> io::Result<bool> {
    loop {
        // SAFETY: all-zero bytes are a valid `siginfo_t`.
        let mut info: libc::siginfo_t = unsafe { mem::zeroed() };
        let options = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: `info` is valid and exclusively borrowed for the call.
        if unsafe { libc::waitid(id_type, id, &mut info, options) } == 0 {
            // XNU reports a stopped child too, although only exits were asked for.
            let exited = matches!(
                info.si_code,
                libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED
            );
            // SAFETY: `waitid` either described a child or left `info` zeroed.
            return Ok(unsafe { info.si_pid() } != 0 && exited);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// For lookups where a vanished process can only mean that it was reaped.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn esrch_as_ownership_lost(error: io::Error) -> io::Error {
    if error.raw_os_error() == Some(libc::ESRCH) {
        io::Error::from_raw_os_error(libc::ECHILD)
    } else {
        error
    }
}

/// `kill` one process by number; the caller must have verified ownership.
fn kill_pid(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: `kill` takes no pointers, and `pid` is a positive owned child.
    if unsafe { libc::kill(pid, signal) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A `pidfd`, which stays bound to one process even if its PID is recycled.
#[cfg(target_os = "linux")]
struct ProcessHandle(std::os::fd::OwnedFd);

#[cfg(target_os = "linux")]
fn open_pidfd(pid: libc::pid_t) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: `pidfd_open` takes no pointers.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = libc::c_int::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: the call returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Send `signal` to the process bound to the `pidfd` `fd`. Signal 0 only checks
/// that signalling is permitted.
#[cfg(target_os = "linux")]
fn send_pidfd_signal(fd: libc::c_int, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: the call takes a descriptor by number, and a null `siginfo_t` is
    // permitted.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd,
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0_u32,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Every failure to probe `pidfd_send_signal`, including a sandbox denying or
/// not implementing it, leaves a helper impossible to signal.
#[cfg(any(target_os = "linux", test))]
fn classify_pidfd_signal_probe(result: io::Result<()>) -> io::Result<()> {
    result.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("pidfd signalling is unavailable: {error}"),
        )
    })
}

#[cfg(target_os = "linux")]
impl ProcessHandle {
    fn bind(pid: libc::pid_t) -> io::Result<Self> {
        // `ESRCH` means the child is gone, so `pid` is no longer owned.
        let handle = Self(open_pidfd(pid).map_err(esrch_as_ownership_lost)?);
        // Fails with `ECHILD` unless the descriptor names an unreaped child.
        handle.exited_without_reap(pid)?;
        Ok(handle)
    }

    fn exited_without_reap(&self, _pid: libc::pid_t) -> io::Result<bool> {
        let id = libc::id_t::try_from(self.0.as_raw_fd()).map_err(io::Error::other)?;
        wait_without_reap(libc::P_PIDFD, id)
    }

    /// Succeeds while the bound child is running or an unreaped zombie.
    fn verify_owned_without_waitid(&self, pid: libc::pid_t) -> io::Result<()> {
        self.signal(pid, 0).map_err(esrch_as_ownership_lost)
    }

    fn signal(&self, _pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
        send_pidfd_signal(self.0.as_raw_fd(), signal)
    }
}

/// What distinguishes one process from a later holder of its PID.
#[cfg(target_os = "macos")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct DarwinProcessIdentity {
    pid: u32,
    ppid: u32,
    start_tvsec: u64,
    start_tvusec: u64,
}

/// BSD process information, including for exiting and zombie processes.
#[cfg(target_os = "macos")]
fn read_bsd_info(pid: libc::pid_t) -> io::Result<libc::proc_bsdinfo> {
    // SAFETY: all-zero bytes are a valid `proc_bsdinfo`.
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let size = libc::c_int::try_from(mem::size_of_val(&info)).map_err(io::Error::other)?;
    // SAFETY: `info` is writable for `size` bytes. A non-zero `arg` includes
    // zombies for this flavor.
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            1,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    if read == size {
        Ok(info)
    } else if read <= 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::other("short process information"))
    }
}

#[cfg(target_os = "macos")]
impl DarwinProcessIdentity {
    fn read(pid: libc::pid_t) -> io::Result<Self> {
        let info = read_bsd_info(pid)?;
        Ok(Self {
            pid: info.pbi_pid,
            ppid: info.pbi_ppid,
            start_tvsec: info.pbi_start_tvsec,
            start_tvusec: info.pbi_start_tvusec,
        })
    }

    /// Read `pid`, failing with `ECHILD` unless it names a child of this
    /// process. Zombies are included. The child may change its process group,
    /// so group membership is not part of its identity.
    fn read_child(pid: libc::pid_t) -> io::Result<Self> {
        let identity = Self::read(pid).map_err(esrch_as_ownership_lost)?;
        let expected = u32::try_from(pid).map_err(io::Error::other)?;
        // SAFETY: `getpid` has no preconditions.
        let parent = u32::try_from(unsafe { libc::getpid() }).map_err(io::Error::other)?;
        if identity.pid != expected || identity.ppid != parent {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        }
        Ok(identity)
    }

    /// Identify `pid`, which must be an unreaped child.
    fn capture(pid: libc::pid_t) -> io::Result<Self> {
        let id = libc::id_t::try_from(pid).map_err(io::Error::other)?;
        // First, so that an already reaped child is reported as lost.
        wait_without_reap(libc::P_PID, id)?;
        let identity = Self::read_child(pid)?;
        if identity.start_tvsec == 0 {
            return Err(io::Error::other(format!(
                "unexpected helper identity {identity:?}"
            )));
        }
        Ok(identity)
    }

    /// Fails with `ECHILD` once the PID no longer names the captured process.
    fn verify(&self, pid: libc::pid_t) -> io::Result<()> {
        if Self::read(pid).map_err(esrch_as_ownership_lost)? != *self {
            return Err(io::Error::from_raw_os_error(libc::ECHILD));
        }
        Ok(())
    }
}

/// The identity captured at spawn, rechecked before every signal.
#[cfg(target_os = "macos")]
struct ProcessHandle(DarwinProcessIdentity);

#[cfg(target_os = "macos")]
impl ProcessHandle {
    fn bind(pid: libc::pid_t) -> io::Result<Self> {
        DarwinProcessIdentity::capture(pid).map(Self)
    }

    fn exited_without_reap(&self, pid: libc::pid_t) -> io::Result<bool> {
        let id = libc::id_t::try_from(pid).map_err(io::Error::other)?;
        let exited = wait_without_reap(libc::P_PID, id)?;
        self.0.verify(pid)?;
        Ok(exited)
    }

    /// Succeeds while the captured child is running or an unreaped zombie.
    fn verify_owned_without_waitid(&self, pid: libc::pid_t) -> io::Result<()> {
        self.0.verify(pid)
    }

    fn signal(&self, pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
        kill_pid(pid, signal)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
struct ProcessHandle;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl ProcessHandle {
    fn bind(pid: libc::pid_t) -> io::Result<Self> {
        Self.exited_without_reap(pid).map(|_| Self)
    }

    fn exited_without_reap(&self, pid: libc::pid_t) -> io::Result<bool> {
        let id = libc::id_t::try_from(pid).map_err(io::Error::other)?;
        wait_without_reap(libc::P_PID, id)
    }

    /// Ownership cannot be verified here without `waitid`.
    fn verify_owned_without_waitid(&self, _pid: libc::pid_t) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::ENOSYS))
    }

    fn signal(&self, pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
        kill_pid(pid, signal)
    }
}

/// List the members of process group `group` into `members`, returning the bytes
/// written. A failed listing is an error, and a full buffer may be truncated.
#[cfg(target_os = "macos")]
fn list_group_members(group: u32, members: &mut [libc::pid_t]) -> io::Result<usize> {
    let buffer_size = libc::c_int::try_from(mem::size_of_val(members)).map_err(io::Error::other)?;
    // SAFETY: `__error` returns the calling thread's `errno`.
    unsafe { *libc::__error() = 0 };
    // SAFETY: `members` is writable for `buffer_size` bytes.
    let bytes = unsafe {
        libc::proc_listpids(
            PROC_PGRP_ONLY,
            group,
            members.as_mut_ptr().cast(),
            buffer_size,
        )
    };
    // A failed listing returns zero with `errno` set.
    let error = io::Error::last_os_error();
    if bytes <= 0 && error.raw_os_error() != Some(0) {
        return Err(error);
    }
    usize::try_from(bytes).map_err(io::Error::other)
}

/// Show that group inspection is permitted, using this process's own group. It
/// always has a member, so an empty listing is a failure; a truncated one is not.
#[cfg(target_os = "macos")]
fn probe_group_listing() -> io::Result<()> {
    // SAFETY: `getpgrp` has no preconditions.
    let group = u32::try_from(unsafe { libc::getpgrp() }).map_err(io::Error::other)?;
    let mut members: [libc::pid_t; MAX_LISTED_GROUP_MEMBERS] = [0; MAX_LISTED_GROUP_MEMBERS];
    if list_group_members(group, &mut members)? == 0 {
        return Err(io::Error::other("own process group listing was empty"));
    }
    Ok(())
}

/// Whether any member of the group has yet to finish exiting. `Ok(false)` means
/// confirmed empty; a failed inspection is an error.
///
/// `killpg` skips a member that is still exiting, before its files are closed,
/// so an empty answer is confirmed against the group's member list. `pgid` is
/// also the PID of the unreaped leader.
#[cfg(target_os = "macos")]
fn has_live_group_members(pgid: libc::pid_t) -> io::Result<bool> {
    // SAFETY: signal 0 only checks for signalable members.
    if unsafe { libc::kill(-pgid, 0) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if !matches!(error.raw_os_error(), Some(libc::ESRCH | libc::EPERM)) {
        return Err(error);
    }
    let mut members: [libc::pid_t; MAX_LISTED_GROUP_MEMBERS] = [0; MAX_LISTED_GROUP_MEMBERS];
    let capacity = mem::size_of_val(&members);
    let group = u32::try_from(pgid).map_err(io::Error::other)?;
    let bytes = list_group_members(group, &mut members)?;
    // The unreaped leader is listed unless it has left the group, so any other
    // empty answer is a failure, and a full one may be truncated.
    if bytes == 0 && read_bsd_info(pgid)?.pbi_pgid != group {
        return Ok(false);
    }
    if bytes == 0 || bytes >= capacity {
        return Err(io::Error::other(format!(
            "process group listing returned {bytes} of {capacity} bytes"
        )));
    }
    for &pid in members
        .iter()
        .take(bytes / mem::size_of::<libc::pid_t>())
        .filter(|&&pid| pid > 0)
    {
        match read_bsd_info(pid) {
            Ok(info) if info.pbi_status != libc::SZOMB => return Ok(true),
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Whether any member of the group has yet to finish exiting. Signal delivery is
/// asynchronous, so `/proc` is consulted; a failed inspection is an error.
#[cfg(target_os = "linux")]
fn has_live_group_members(pgid: libc::pid_t) -> io::Result<bool> {
    // SAFETY: neither call has preconditions.
    let (self_pid, own_uid) = unsafe { (libc::getpid(), libc::geteuid()) };
    let proc_root = std::path::Path::new("/proc");
    verify_procfs_mount(proc_root)?;
    verify_proc_visibility_mount()?;
    scan_proc_for_live_group_members(proc_root, pgid, self_pid, pgid, own_uid)
}

/// Fail unless `path` is on a real procfs mount.
#[cfg(target_os = "linux")]
fn verify_procfs_mount(path: &std::path::Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: all-zero bytes are a valid `statfs`.
    let mut info: libc::statfs = unsafe { mem::zeroed() };
    // SAFETY: `path` is NUL-terminated, and `info` is valid and exclusively
    // borrowed for the call.
    if unsafe { libc::statfs(path.as_ptr(), &mut info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if info.f_type != libc::PROC_SUPER_MAGIC as _ {
        return Err(io::Error::other("/proc is not a procfs mount"));
    }
    Ok(())
}

/// Fail if this mount namespace's `/proc` hides processes.
#[cfg(target_os = "linux")]
fn verify_proc_visibility_mount() -> io::Result<()> {
    let mountinfo = std::fs::read("/proc/self/mountinfo")?;
    verify_proc_mount_options(&String::from_utf8_lossy(&mountinfo))
}

/// Require the visible `/proc` mount of a `mountinfo` listing to be an
/// unfiltered procfs. Any `hidepid` mode other than off, or a `subset`, can hide
/// a live group member, such as a non-dumpable one, while the leader stays
/// visible. Stacked mounts are ordered by parent ID, not by listing order, and
/// anything but a single chain of them is rejected.
#[cfg(any(target_os = "linux", test))]
fn verify_proc_mount_options(mountinfo: &str) -> io::Result<()> {
    struct ProcMount<'a> {
        parent_id: u64,
        mount_options: &'a str,
        filesystem: &'a str,
    }

    let not_procfs = || io::Error::other("/proc is not mounted as procfs");
    let malformed = || io::Error::other("malformed /proc mountinfo entry");
    let ambiguous = || io::Error::other("ambiguous stacked /proc mounts");

    let mut mounts = HashMap::new();
    for line in mountinfo
        .lines()
        .filter(|line| line.split(' ').nth(4) == Some("/proc"))
    {
        let (mount, filesystem) = line.split_once(" - ").ok_or_else(malformed)?;
        let mut fields = mount.split(' ');
        let mut id = || {
            fields
                .next()
                .and_then(|field| field.parse::<u64>().ok())
                .ok_or_else(malformed)
        };
        let (mount_id, parent_id) = (id()?, id()?);
        let entry = ProcMount {
            parent_id,
            mount_options: mount.split(' ').nth(5).ok_or_else(malformed)?,
            filesystem,
        };
        if mounts.insert(mount_id, entry).is_some() {
            return Err(io::Error::other("duplicate /proc mount ID"));
        }
    }
    if mounts.is_empty() {
        return Err(not_procfs());
    }

    // The visible mount is the only one with no other `/proc` mount on top.
    let parents: HashSet<u64> = mounts.values().map(|mount| mount.parent_id).collect();
    let mut leaves = mounts.iter().filter(|(id, _)| !parents.contains(id));
    let (Some((_, top)), None) = (leaves.next(), leaves.next()) else {
        return Err(ambiguous());
    };
    // Every other entry must lie beneath it. The bound stops a parent cycle.
    let mut depth = 1;
    let mut below = mounts.get(&top.parent_id);
    while let Some(mount) = below {
        depth += 1;
        if depth > mounts.len() {
            break;
        }
        below = mounts.get(&mount.parent_id);
    }
    if depth != mounts.len() {
        return Err(ambiguous());
    }

    // Split on single spaces, as the mount source may be empty.
    let mut filesystem = top.filesystem.split(' ');
    if filesystem.next() != Some("proc") {
        return Err(not_procfs());
    }
    let super_options = filesystem.nth(1).ok_or_else(not_procfs)?;
    for option in top.mount_options.split(',').chain(super_options.split(',')) {
        let hides = match option.split_once('=') {
            Some(("hidepid", mode)) => !matches!(mode, "0" | "off"),
            Some(("subset", _)) => true,
            _ => false,
        };
        if hides {
            return Err(io::Error::other(format!(
                "/proc visibility is restricted by the '{}' mount option",
                option.escape_debug()
            )));
        }
    }
    Ok(())
}

/// Show that `proc_root` numbers processes in this process's PID namespace. Its
/// `self` link must name `self_pid`; a `/proc` inherited from another namespace
/// names a different PID, or none.
#[cfg(any(target_os = "linux", test))]
fn verify_proc_namespace(proc_root: &std::path::Path, self_pid: libc::pid_t) -> io::Result<()> {
    let self_link = proc_root.join("self");
    let mismatch = || io::Error::other("/proc does not match this PID namespace");
    if std::fs::read_link(&self_link)?.as_os_str() != self_pid.to_string().as_str() {
        return Err(mismatch());
    }
    let stat = std::fs::read(self_link.join("stat"))?;
    let stat = String::from_utf8_lossy(&stat);
    let pid = stat
        .split_once('(')
        .and_then(|(pid, _)| pid.trim().parse::<libc::pid_t>().ok());
    if pid != Some(self_pid) || parse_proc_ppid(&stat).is_none() {
        return Err(mismatch());
    }
    Ok(())
}

/// Show that `proc_root` can be enumerated, as group inspection requires, and
/// that the enumeration includes `self_pid`.
#[cfg(any(target_os = "linux", test))]
fn verify_proc_enumeration(proc_root: &std::path::Path, self_pid: libc::pid_t) -> io::Result<()> {
    let self_name = self_pid.to_string();
    let mut saw_self = false;
    for entry in std::fs::read_dir(proc_root)? {
        saw_self |= entry?.file_name().as_encoded_bytes() == self_name.as_bytes();
    }
    if !saw_self {
        return Err(io::Error::other("this process is not listed in /proc"));
    }
    Ok(())
}

/// The parent PID in a `/proc/<pid>/stat` line. It follows the state, after the
/// parenthesized command name.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_ppid(stat: &str) -> Option<libc::pid_t> {
    let (_, fields) = stat.rsplit_once(')')?;
    fields.split_ascii_whitespace().nth(1)?.parse().ok()
}

/// `Ok(false)` only after every process under `proc_root` that could belong to
/// the group was read and none was a live member. The unreaped leader, a child of
/// `self_pid`, must be among those read, or the view is incomplete and the scan
/// fails.
#[cfg(any(target_os = "linux", test))]
fn scan_proc_for_live_group_members(
    proc_root: &std::path::Path,
    leader_pid: libc::pid_t,
    self_pid: libc::pid_t,
    pgid: libc::pid_t,
    own_uid: u32,
) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    verify_proc_namespace(proc_root, self_pid)?;
    let leader_name = leader_pid.to_string();
    let mut saw_leader = false;
    for entry in std::fs::read_dir(proc_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        if name.is_empty() || !name.iter().all(u8::is_ascii_digit) {
            continue;
        }
        match std::fs::read(entry.path().join("stat")) {
            Ok(stat) => {
                let stat = String::from_utf8_lossy(&stat);
                if is_live_group_member(&stat, pgid)? {
                    return Ok(true);
                }
                saw_leader |=
                    name == leader_name.as_bytes() && parse_proc_ppid(&stat) == Some(self_pid);
            }
            // The process vanished during the scan.
            Err(error)
                if error.kind() == io::ErrorKind::NotFound
                    || error.raw_os_error() == Some(libc::ESRCH) => {}
            // Under `no_new_privs`, an unprivileged helper's descendants keep
            // this user. A root helper's descendants may run as anyone.
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied && own_uid != 0 => {
                match entry.metadata() {
                    Ok(metadata) if metadata.uid() != own_uid => {}
                    _ => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
    }
    if !saw_leader {
        return Err(io::Error::other("helper leader not visible in /proc"));
    }
    Ok(false)
}

/// Parse `/proc/<pid>/stat`, whose command name may hold spaces and parentheses.
#[cfg(any(target_os = "linux", test))]
fn is_live_group_member(stat: &str, pgid: libc::pid_t) -> io::Result<bool> {
    let parsed = stat.rsplit_once(')').and_then(|(_, fields)| {
        let mut fields = fields.split_ascii_whitespace();
        let state = fields.next()?;
        let group: libc::pid_t = fields.nth(1)?.parse().ok()?;
        let threads: u32 = fields.nth(14)?.parse().ok()?;
        Some((state, group, threads))
    });
    let Some((state, group, threads)) = parsed else {
        return Err(io::Error::other("malformed /proc stat"));
    };
    // A zombie leader may still have other threads holding files open.
    Ok(group == pgid && (!matches!(state, "Z" | "X" | "x") || threads > 1))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn has_live_group_members(_pgid: libc::pid_t) -> io::Result<bool> {
    Ok(false)
}

/// Show that `pid` is a child of `parent_pid`, running or an unreaped zombie.
/// `ECHILD` means it is not; any other error leaves that unknown.
#[cfg(any(target_os = "linux", test))]
fn verify_linux_child_via_proc(
    proc_root: &std::path::Path,
    pid: libc::pid_t,
    parent_pid: libc::pid_t,
) -> io::Result<()> {
    // First, so that a foreign view cannot report the child as lost.
    verify_proc_namespace(proc_root, parent_pid)?;
    let lost = || io::Error::from_raw_os_error(libc::ECHILD);
    let stat = match std::fs::read(proc_root.join(pid.to_string()).join("stat")) {
        Ok(stat) => stat,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(libc::ESRCH) =>
        {
            return Err(lost());
        }
        Err(error) => return Err(error),
    };
    let ppid = parse_proc_ppid(&String::from_utf8_lossy(&stat))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed process stat"))?;
    if parent_pid != ppid {
        return Err(lost());
    }
    Ok(())
}

/// Ownership proof for a child without a handle, not relying on `waitid`.
/// Succeeds for a running child and for an unreaped zombie.
#[cfg(target_os = "macos")]
fn verify_unbound_child(pid: libc::pid_t) -> io::Result<()> {
    DarwinProcessIdentity::read_child(pid).map(drop)
}

#[cfg(target_os = "linux")]
fn verify_unbound_child(pid: libc::pid_t) -> io::Result<()> {
    // SAFETY: `getpid` has no preconditions.
    let parent = unsafe { libc::getpid() };
    let proc_root = std::path::Path::new("/proc");
    verify_procfs_mount(proc_root)?;
    verify_proc_visibility_mount()?;
    verify_linux_child_via_proc(proc_root, pid, parent)
}

/// An exited child cannot be told from a running one here without `waitid`.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn verify_unbound_child(_pid: libc::pid_t) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::ENOSYS))
}

/// Decide whether the group may be signalled by number after the direct signal.
/// `Err` forbids it: ownership is lost or cannot be verified. `Ok` carries a
/// direct failure to report once the group has been signalled.
fn gate_group_signal(
    direct: io::Result<()>,
    verify: impl FnOnce() -> io::Result<bool>,
) -> io::Result<Option<io::Error>> {
    match direct {
        Ok(()) => Ok(None),
        Err(error) if is_ownership_lost(&error) => Err(error),
        Err(error) => {
            verify()?;
            Ok(Some(error))
        }
    }
}

/// Kill the group of a leader that the caller has just shown to be unreaped,
/// given the result of signalling the leader directly. `verify` repeats that
/// proof without `waitid`.
fn kill_group_without_waitid(
    pid: libc::pid_t,
    direct: io::Result<()>,
    verify: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let direct_failure = gate_group_signal(direct, || verify().map(|()| true))?;
    // SAFETY: `killpg` takes no pointers, and `pid` is greater than 1.
    if unsafe { libc::killpg(pid, libc::SIGKILL) } != 0 {
        let error = io::Error::last_os_error();
        let already_gone = match error.raw_os_error() {
            Some(libc::ESRCH) => true,
            // XNU skips zombies, so a zombie-only group reports `EPERM`.
            Some(libc::EPERM) if cfg!(target_os = "macos") => {
                verify()?;
                !has_live_group_members(pid)?
            }
            _ => false,
        };
        if !already_gone {
            return Err(error);
        }
    }
    match direct_failure {
        Some(error) if error.raw_os_error() != Some(libc::ESRCH) => Err(error),
        _ => Ok(()),
    }
}

/// Set `no_new_privs` in the child before it executes. It is inherited by every
/// descendant and cannot be cleared, so setuid, setgid and file capabilities
/// cannot move an unprivileged helper tree to other credentials.
#[cfg(target_os = "linux")]
fn forbid_new_privileges(command: &mut Command) {
    let hook = || {
        let (enable, unused): (libc::c_ulong, libc::c_ulong) = (1, 0);
        // SAFETY: this operation takes only integer arguments.
        let result =
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, enable, unused, unused, unused) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: between fork and exec the hook only makes a system call and reads
    // `errno`, without allocating or locking.
    unsafe { command.pre_exec(hook) };
}

/// An unreaped helper, spawned leading its own process group. Ownership is verified
/// before anything is signalled or reaped; `ECHILD` from any method means it is
/// permanently lost.
struct OwnedHelperProcess {
    child: Child,
    /// Greater than 1, and also the ID of the group spawned for the helper.
    pid: libc::pid_t,
    /// `None` only while discarding a child that could not be bound.
    handle: Option<ProcessHandle>,
    /// `None` once handed to the reaper queue.
    reaper_slot: Option<ReaperSlot>,
}

impl OwnedHelperProcess {
    fn spawn(command: &mut Command) -> Result<Self> {
        ensure_exclusive_reaping_supported()?;
        ensure_process_capabilities_supported()?;
        let reaper_slot = reserve_reaper_slot()?;
        #[cfg(target_os = "linux")]
        forbid_new_privileges(command);
        let child = command
            .process_group(0)
            .spawn()
            .context("spawn Darwin VM helper")?;
        // `killpg(1, ..)` would reach far beyond one group.
        let pid = libc::pid_t::try_from(child.id())
            .ok()
            .filter(|pid| *pid > 1)
            .context("helper PID out of range")?;
        let process = Self {
            child,
            pid,
            handle: None,
            reaper_slot: Some(reaper_slot),
        };
        process.bind_handle(ProcessHandle::bind)
    }

    /// Bind a freshly spawned child. One whose ownership is already lost is
    /// never signalled or waited on; any other failure discards it.
    fn bind_handle(
        mut self,
        bind: impl FnOnce(libc::pid_t) -> io::Result<ProcessHandle>,
    ) -> Result<Self> {
        match bind(self.pid) {
            Ok(handle) => {
                self.handle = Some(handle);
                Ok(self)
            }
            Err(error) => {
                if !is_ownership_lost(&error) {
                    self.discard();
                }
                Err(error).context("bind helper process handle")
            }
        }
    }

    /// Kill and reap a child that could not be bound, keeping ownership if slow.
    fn discard(mut self) {
        let now = Instant::now();
        let deadline = now.checked_add(DROP_REAP_TIMEOUT).unwrap_or(now);
        while !self.teardown_step() {
            if Instant::now() >= deadline {
                return handoff_unreaped_process(self);
            }
            thread::sleep(EXIT_POLL_INTERVAL);
        }
    }

    /// One non-blocking teardown step for an abandoned child. `true` only once it
    /// is confirmed reaped or its ownership is lost.
    fn teardown_step(&mut self) -> bool {
        let step = match self.exited_without_reap() {
            Ok(true) => self.try_reap(),
            Ok(false) => self.kill_process_group().and_then(|()| self.try_reap()),
            Err(error) if is_ownership_lost(&error) => Err(error),
            Err(_) => self.reap_without_waitid(),
        };
        match step {
            Ok(status) => status.is_some(),
            Err(error) => is_ownership_lost(&error),
        }
    }

    /// Recovery for when exit cannot be observed through `waitid`. Ownership is
    /// proved first, and the group is killed before the leader may be reaped.
    fn reap_without_waitid(&mut self) -> io::Result<Option<ExitStatus>> {
        let pid = self.pid;
        let Some(handle) = &self.handle else {
            return self.reap_unbound_without_waitid();
        };
        // An unreaped leader, running or not, keeps its group ID from being
        // recycled.
        let verify = || handle.verify_owned_without_waitid(pid);
        verify()?;
        kill_group_without_waitid(pid, handle.signal(pid, libc::SIGKILL), verify)?;
        self.reap_if_group_empty()
    }

    /// Recovery for a child that could not be bound, while discarding it. The
    /// leader may have exited with descendants still running, so it is not
    /// reaped until its group has been killed.
    fn reap_unbound_without_waitid(&mut self) -> io::Result<Option<ExitStatus>> {
        let pid = self.pid;
        let verify = || verify_unbound_child(pid);
        verify()?;
        kill_group_without_waitid(pid, kill_pid(pid, libc::SIGKILL), verify)?;
        self.reap_if_group_empty()
    }

    /// Reap without blocking, but only once the group is confirmed to have no
    /// live member.
    fn reap_if_group_empty(&mut self) -> io::Result<Option<ExitStatus>> {
        if has_live_group_members(self.pid)? {
            return Ok(None);
        }
        self.child.try_wait()
    }

    /// Verify ownership and report whether the helper has exited.
    fn exited_without_reap(&self) -> io::Result<bool> {
        match &self.handle {
            Some(handle) => handle.exited_without_reap(self.pid),
            None => {
                let id = libc::id_t::try_from(self.pid).map_err(io::Error::other)?;
                wait_without_reap(libc::P_PID, id)
            }
        }
    }

    /// Signal the running helper alone, after verifying ownership. `ESRCH`
    /// means it has exited; a zombie would otherwise accept the signal.
    fn signal(&self, signal: libc::c_int) -> io::Result<()> {
        if self.exited_without_reap()? {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        match &self.handle {
            Some(handle) => handle.signal(self.pid, signal),
            None => kill_pid(self.pid, signal),
        }
    }

    /// `SIGKILL` the helper and its whole group, after verifying ownership. The
    /// unreaped helper keeps the group ID from being recycled.
    fn kill_process_group(&self) -> io::Result<()> {
        // The direct signal also covers a helper that has left its group.
        let direct = if self.exited_without_reap()? {
            Ok(())
        } else {
            self.signal(libc::SIGKILL)
        };
        let direct_failure = gate_group_signal(direct, || self.exited_without_reap())?;
        // SAFETY: `killpg` takes no pointers, and `pid` is greater than 1.
        if unsafe { libc::killpg(self.pid, libc::SIGKILL) } != 0 {
            let error = io::Error::last_os_error();
            let already_gone = match error.raw_os_error() {
                Some(libc::ESRCH) => true,
                // XNU skips zombies, so a zombie-only group reports `EPERM`.
                Some(libc::EPERM) => cfg!(target_os = "macos") && self.exited_without_reap()?,
                _ => false,
            };
            if !already_gone {
                return Err(error);
            }
        }
        match direct_failure {
            Some(error) if error.raw_os_error() != Some(libc::ESRCH) => Err(error),
            _ => Ok(()),
        }
    }

    /// One non-blocking teardown step. Once the helper has exited, kill what is
    /// left of its group, and reap the helper only once no member is confirmed
    /// to be live.
    fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        if !self.exited_without_reap()? {
            return Ok(None);
        }
        self.kill_process_group()?;
        self.reap_if_group_empty()
    }
}

/// Bounds on every blocking interaction with the helper process.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HelperProcessTimeouts {
    /// Spawn until the `started` event.
    pub startup_timeout: Duration,
    /// Freeze or thaw signal until its confirmation event.
    pub transition_timeout: Duration,
    /// Time allowed for the helper to exit before it is killed.
    pub stop_grace_timeout: Duration,
}

impl Default for HelperProcessTimeouts {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(30),
            transition_timeout: Duration::from_secs(30),
            // Outlasts `Helper.swift`: at most 30s of graceful shutdown, a 5s
            // watchdog margin, and 5s to shred disks and flush `stopped`.
            stop_grace_timeout: Duration::from_secs(40),
        }
    }
}

impl HelperProcessTimeouts {
    pub fn validate(&self) -> Result<()> {
        for (name, value, max) in [
            ("startup_timeout", self.startup_timeout, MAX_STARTUP_TIMEOUT),
            (
                "transition_timeout",
                self.transition_timeout,
                Duration::from_secs(DARWIN_VM_MAX_FREEZE_TRANSITION_SECS),
            ),
            (
                "stop_grace_timeout",
                self.stop_grace_timeout,
                MAX_STOP_GRACE_TIMEOUT,
            ),
        ] {
            ensure!(
                !value.is_zero() && value <= max,
                "{name} {value:?} must be positive and at most {max:?}"
            );
        }
        Ok(())
    }
}

/// Launch description for one helper process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperProcessConfig {
    pub helper_executable: PathBuf,
    pub boot_config_path: PathBuf,
    pub timeouts: HelperProcessTimeouts,
}

impl HelperProcessConfig {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.helper_executable.is_absolute(),
            "helper_executable must be a non-empty absolute path"
        );
        ensure!(
            self.boot_config_path.is_absolute(),
            "boot_config_path must be a non-empty absolute path"
        );
        self.timeouts.validate()
    }
}

enum EventMessage {
    Event(DarwinVmLifecycleEvent),
    Malformed(String),
    Eof,
}

impl EventMessage {
    fn describe(&self) -> String {
        match self {
            Self::Event(event) => format!(
                "'{}' event (reason: {})",
                event.event.escape_debug(),
                event.reason.as_deref().unwrap_or("none").escape_debug()
            ),
            Self::Malformed(error) => format!("malformed event: {error}"),
            Self::Eof => "end of event stream".into(),
        }
    }
}

/// Supervises the trusted host hypervisor helper (`Helper.swift`), not an
/// untrusted guest workload, which runs in a delegated cgroup v2 inside the
/// Linux micro-VM. The caller remains responsible for launch authorization; this
/// type only owns the process, its process group and its event stream.
///
/// # PID reuse
///
/// Spawning fails if the `SIGCHLD` disposition auto-reaps children, and exit is
/// observed with `WNOWAIT`, so the helper stays a zombie until teardown reaps it.
/// On Linux, signals to the helper go through a `pidfd`, so the kernel binds
/// them to that process. macOS has no unprivileged equivalent: the helper's
/// parent and start time are checked before each signal, which narrows
/// but cannot close the window against a competing reaper. On both, the process
/// group is signalled by number. The host must therefore not reap this child
/// elsewhere, for example with `waitpid(-1)`.
///
/// # Containment boundary
///
/// Teardown kills the helper and the process group it was spawned leading,
/// with `process_group(0)`, before reaping the leader, so the group ID cannot
/// have been recycled. `wait_stopped` also fails closed unless both stdio pipes
/// reach end of stream. A detached descendant, which left the group through
/// `setsid` or `setpgid`, is deliberately not signalled by PID: the host does
/// not own reaping it, so on unprivileged macOS its PID could be recycled
/// before the signal arrived. One that also closed both pipes is not detected.
/// On Linux the helper and its descendants run with `no_new_privs`.
pub struct HelperProcessHypervisor {
    /// `None` once the child is reaped, once ownership of it is lost, or once
    /// `Drop` has moved it to the reaper queue.
    process: Option<OwnedHelperProcess>,
    pid: u32,
    events: Receiver<EventMessage>,
    timeouts: HelperProcessTimeouts,
    /// Set once the child has been waited on, here or elsewhere; no signal may
    /// follow.
    reaped: bool,
    cached_exit_code: Option<i32>,
    stopped_event: Option<DarwinVmLifecycleEvent>,
    /// The first malformed record or event following the terminal one seen,
    /// which fails `wait_stopped`.
    malformed_event: Option<String>,
    stop_requested: bool,
    transition_failed: bool,
    readers_stop: Arc<AtomicBool>,
    /// Set once every write end of the pipe has closed.
    stdout_eof: Arc<AtomicBool>,
    stderr_eof: Arc<AtomicBool>,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
}

impl HelperProcessHypervisor {
    /// Spawn the helper and return once it reports `started`. On any failure
    /// its process group is killed and the child reaped before this returns.
    pub fn spawn_and_wait_started(config: &HelperProcessConfig) -> Result<Self> {
        config.validate()?;
        ensure_reaper_thread_ready()?;
        let mut process = OwnedHelperProcess::spawn(
            Command::new(&config.helper_executable)
                .arg("--boot-config")
                .arg(&config.boot_config_path)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )?;
        let stdout = process.child.stdout.take();
        let stderr = process.child.stderr.take();
        let (sender, events) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        // From here on, `Drop` kills and reaps the child and joins any started
        // reader on every early return.
        let mut helper = Self {
            pid: process.child.id(),
            process: Some(process),
            events,
            timeouts: config.timeouts,
            reaped: false,
            cached_exit_code: None,
            stopped_event: None,
            malformed_event: None,
            stop_requested: false,
            transition_failed: false,
            readers_stop: Arc::new(AtomicBool::new(false)),
            stdout_eof: Arc::new(AtomicBool::new(false)),
            stderr_eof: Arc::new(AtomicBool::new(false)),
            stdout_reader: None,
            stderr_reader: None,
        };
        helper.stdout_reader = Some(spawn_event_reader(
            stdout.context("helper stdout was not piped")?,
            sender,
            Arc::clone(&helper.readers_stop),
            Arc::clone(&helper.stdout_eof),
        )?);
        helper.stderr_reader = Some(spawn_stderr_drain(
            stderr.context("helper stderr was not piped")?,
            Arc::clone(&helper.readers_stop),
            Arc::clone(&helper.stderr_eof),
        )?);
        helper
            .await_event("started", config.timeouts.startup_timeout)
            .context("Darwin VM helper did not start")?;
        Ok(helper)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Run `operation` on the owned child. On `ECHILD`, give up ownership and
    /// join the pipe readers before returning.
    fn with_process<T>(
        &mut self,
        operation: impl FnOnce(&mut OwnedHelperProcess) -> io::Result<T>,
    ) -> Result<T> {
        let process = self.process.as_mut().context("helper child was released")?;
        let result = operation(process);
        if result.as_ref().is_err_and(is_ownership_lost) {
            self.reaped = true;
            self.process = None;
            self.stop_and_join_readers();
            self.absorb_queued();
        }
        result.context("supervise helper process")
    }

    /// Take one non-blocking step towards reaping the child, killing what is left
    /// of its group once it has exited. Fails from then on if the child was
    /// reaped elsewhere, so that callers never signal its PID.
    fn poll_exit(&mut self) -> Result<Option<i32>> {
        if !self.reaped {
            if let Some(status) = self.with_process(OwnedHelperProcess::try_reap)? {
                self.record_exit(status);
            }
        }
        ensure!(
            !self.reaped || self.cached_exit_code.is_some(),
            "helper exit status was collected elsewhere"
        );
        Ok(self.cached_exit_code)
    }

    /// Whether the child has exited, leaving it unreaped.
    fn has_exited(&mut self) -> Result<bool> {
        if self.reaped {
            return self.poll_exit().map(|code| code.is_some());
        }
        self.with_process(|process| process.exited_without_reap())
    }

    /// Poll once and report whether nothing is left to reap or signal.
    fn settle_exit(&mut self) -> bool {
        // On error, `reaped` is set only if there is nothing left to own.
        let _ = self.poll_exit();
        self.reaped
    }

    fn record_exit(&mut self, status: ExitStatus) {
        self.reaped = true;
        self.process = None;
        self.cached_exit_code = Some(
            status
                .code()
                .unwrap_or_else(|| status.signal().map_or(-1, |signal| 128 + signal)),
        );
    }

    /// Signal the running child, after verifying ownership.
    fn send_signal(&mut self, signal: libc::c_int) -> Result<()> {
        ensure!(!self.has_exited()?, "helper already exited before signal");
        self.with_process(|process| process.signal(signal))
            .context("signal helper")
    }

    /// `SIGKILL` the child and its group, unless there is nothing left to own.
    fn kill_group(&mut self) -> Result<()> {
        if self.reaped {
            return Ok(());
        }
        self.with_process(|process| process.kill_process_group())
            .context("kill helper process group")
    }

    /// Retain the first terminal event and the first stream error, which any
    /// event after the terminal one is; earlier events are irrelevant to teardown.
    fn absorb(&mut self, message: EventMessage) {
        match message {
            EventMessage::Event(event) => {
                if self.stopped_event.is_some() {
                    self.malformed_event.get_or_insert_with(|| {
                        if event.event == "stopped" {
                            let class = event.teardown_class.as_deref().unwrap_or("none");
                            format!(
                                "duplicate terminal 'stopped' event (teardown_class: {})",
                                class.escape_debug()
                            )
                        } else {
                            format!(
                                "'{}' event after the terminal 'stopped' event",
                                event.event.escape_debug()
                            )
                        }
                    });
                } else if event.event == "stopped" {
                    self.stopped_event = Some(event);
                }
            }
            EventMessage::Malformed(error) => {
                self.malformed_event.get_or_insert(error);
            }
            EventMessage::Eof => {}
        }
    }

    /// Require the next message to be `expected`, keeping any terminal event.
    fn await_event(&mut self, expected: &str, timeout: Duration) -> Result<()> {
        match self.events.recv_timeout(timeout) {
            Ok(EventMessage::Event(event)) if event.event == expected => Ok(()),
            Ok(message) => {
                let received = message.describe();
                self.absorb(message);
                bail!("expected helper '{expected}' event, received {received}")
            }
            Err(error) => bail!("waiting for helper '{expected}' event: {error}"),
        }
    }

    fn request_transition(&mut self, signal: libc::c_int, expected: &str) -> Result<()> {
        ensure!(
            !self.transition_failed && !self.stop_requested && self.stopped_event.is_none(),
            "helper can no longer change freeze state"
        );
        // Anything already queued is unsolicited and must not confirm this request.
        match self.events.try_recv() {
            Err(TryRecvError::Empty) => {}
            Ok(message) => {
                self.transition_failed = true;
                let received = message.describe();
                self.absorb(message);
                bail!("unsolicited helper {received}");
            }
            Err(TryRecvError::Disconnected) => bail!("helper event stream closed"),
        }
        let result = self
            .send_signal(signal)
            .and_then(|()| self.await_event(expected, self.timeouts.transition_timeout));
        self.transition_failed = result.is_err();
        result
    }

    fn stdio_at_eof(&self) -> bool {
        self.stdout_eof.load(Ordering::Acquire) && self.stderr_eof.load(Ordering::Acquire)
    }

    /// Absorb a reaped helper's events until the stdout reader has delivered the
    /// last one and stderr reaches end of stream. Bounded because a process
    /// outside the group could keep a pipe open.
    fn drain_after_exit(&mut self) -> Result<()> {
        let deadline = deadline_after(POST_EXIT_DRAIN_TIMEOUT)?;
        // `stdout_eof` is set before the last events are queued, so only a
        // disconnected channel shows that all of them have arrived.
        let mut delivered = false;
        while !(delivered && self.stderr_eof.load(Ordering::Acquire)) && Instant::now() < deadline {
            match self.events.recv_timeout(EXIT_POLL_INTERVAL) {
                Ok(message) => self.absorb(message),
                Err(RecvTimeoutError::Timeout) => {}
                // The stdout reader is done; stderr may still be closing.
                Err(RecvTimeoutError::Disconnected) => {
                    delivered = true;
                    thread::sleep(EXIT_POLL_INTERVAL);
                }
            }
        }
        Ok(())
    }

    /// Absorb at most one queue's worth of events without blocking.
    fn absorb_queued(&mut self) {
        for _ in 0..EVENT_QUEUE_DEPTH {
            match self.events.try_recv() {
                Ok(message) => self.absorb(message),
                Err(_) => break,
            }
        }
    }

    /// Wait for the child to exit, without reaping it. `false` on timeout.
    fn wait_exit(&mut self, timeout: Duration) -> Result<bool> {
        let deadline = deadline_after(timeout)?;
        while !self.has_exited()? {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            // Keep the bounded queue moving so the helper cannot block on stdout.
            self.absorb_queued();
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        Ok(true)
    }

    /// Reap the exiting child, once no other member of its group is live. Errors
    /// that leave the child owned, such as a failed group inspection, are
    /// retried until the deadline.
    fn reap(&mut self, timeout: Duration) -> Result<()> {
        let deadline = deadline_after(timeout)?;
        let mut last_error = None;
        loop {
            match self.poll_exit() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) => {}
                // Nothing is left to own, so retrying cannot help.
                Err(error) if self.reaped => return Err(error),
                Err(error) => last_error = Some(error),
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        let message = format!("helper process group not reaped within {timeout:?}");
        match last_error {
            Some(error) => Err(error.context(message)),
            None => bail!(message),
        }
    }

    /// Cancel and join both pipe readers, which closes the read ends. Events the
    /// stdout reader flushes meanwhile are absorbed, so it never blocks on a
    /// full queue.
    fn stop_and_join_readers(&mut self) {
        self.readers_stop.store(true, Ordering::Release);
        while [&self.stdout_reader, &self.stderr_reader]
            .into_iter()
            .flatten()
            .any(|reader| !reader.is_finished())
        {
            match self.events.recv_timeout(EXIT_POLL_INTERVAL) {
                Ok(message) => self.absorb(message),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => thread::sleep(EXIT_POLL_INTERVAL),
            }
        }
        for reader in [self.stdout_reader.take(), self.stderr_reader.take()]
            .into_iter()
            .flatten()
        {
            // A panicked reader has already released its pipe.
            let _ = reader.join();
        }
    }
}

impl DarwinVmHypervisorControl for HelperProcessHypervisor {
    fn pause_vm(&mut self) -> Result<()> {
        self.request_transition(libc::SIGUSR1, "frozen")
    }

    fn resume_vm(&mut self) -> Result<()> {
        self.request_transition(libc::SIGUSR2, "thawed")
    }

    fn request_stop(&mut self, class: DarwinVmTeardownClass) -> Result<()> {
        self.stop_requested = true;
        if class == DarwinVmTeardownClass::NormalExit {
            // The guest is shutting itself down; a signal would turn a clean
            // exit into an operator cancellation.
            return Ok(());
        }
        self.send_signal(libc::SIGTERM)
    }

    fn wait_stopped(&mut self) -> Result<HelperStopOutcome> {
        // Done first so that no early error return skips it.
        sweep_pending_reapers();
        if !self.wait_exit(self.timeouts.stop_grace_timeout)? {
            // The wait below decides whether a failed kill matters.
            let killed = self.kill_group();
            if !self.wait_exit(KILL_REAP_TIMEOUT)? {
                killed?;
                bail!("helper did not exit within {KILL_REAP_TIMEOUT:?} of SIGKILL");
            }
        }
        // The group is killed before the helper is reaped, so that its ID stays
        // reserved. Its exit releases the pipes drained next.
        self.kill_group()?;
        self.reap(KILL_REAP_TIMEOUT)?;
        self.drain_after_exit()?;
        self.stop_and_join_readers();
        // The sender is gone, so this empties everything still queued.
        self.absorb_queued();
        ensure!(
            self.stdio_at_eof(),
            "helper stdio pipe remained open after teardown; an escaped descendant may still be alive"
        );
        // Checked last, so that a bad stream never cuts teardown short.
        if let Some(error) = &self.malformed_event {
            bail!("helper lifecycle stream was malformed: {error}");
        }
        Ok(HelperStopOutcome {
            stopped_event: self.stopped_event.clone(),
            exit_code: self
                .cached_exit_code
                .context("missing helper exit status")?,
            helper_reaped: self.reaped,
        })
    }
}

impl Drop for HelperProcessHypervisor {
    fn drop(&mut self) {
        // Errors cannot be reported from here; every step stays bounded.
        if !self.settle_exit() {
            let _ = self.kill_group();
            let _ = self.reap(DROP_REAP_TIMEOUT);
        }
        // Slow kernel teardown or a failed kill: keep `Drop` bounded without
        // giving up ownership of the child. A reaped or lost child is gone.
        if let Some(process) = self.process.take() {
            handoff_unreaped_process(process);
        }
        self.stop_and_join_readers();
        sweep_pending_reapers();
    }
}

/// A pipe reader that, once `stop` is set, returns only immediately readable
/// bytes (up to `drain_budget`) and then reports end of stream, even while some
/// process still holds the write end open.
struct CancellableReader<R> {
    inner: R,
    stop: Arc<AtomicBool>,
    drain_budget: usize,
    /// Set on a real end of stream, never on cancellation.
    eof: Arc<AtomicBool>,
}

impl<R: Read + AsRawFd> Read for CancellableReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let stopping = self.stop.load(Ordering::Acquire);
            let (limit, timeout) = if stopping {
                (buffer.len().min(self.drain_budget), 0)
            } else {
                (buffer.len(), READER_POLL_MILLIS)
            };
            if stopping && limit == 0 {
                return Ok(0);
            }
            let mut descriptor = libc::pollfd {
                fd: self.inner.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };
            // SAFETY: `descriptor` is one initialized `pollfd`, exclusively
            // borrowed for the call, and `inner` keeps its descriptor open.
            let ready = unsafe { libc::poll(&mut descriptor, 1, timeout) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            } else if descriptor.revents & libc::POLLNVAL != 0 {
                return Err(io::Error::other("helper pipe descriptor is invalid"));
            } else if ready > 0 {
                // Data, hangup or error is pending, so this cannot block.
                let read = self.inner.read(&mut buffer[..limit])?;
                if read == 0 && limit > 0 {
                    self.eof.store(true, Ordering::Release);
                }
                if stopping {
                    self.drain_budget = self.drain_budget.saturating_sub(read);
                }
                return Ok(read);
            } else if stopping {
                return Ok(0);
            }
        }
    }
}

fn spawn_event_reader(
    stdout: impl Read + AsRawFd + Send + 'static,
    sender: SyncSender<EventMessage>,
    stop: Arc<AtomicBool>,
    eof: Arc<AtomicBool>,
) -> Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("darwin-vm-helper-events".into())
        .spawn(move || {
            let reader = BufReader::new(CancellableReader {
                inner: stdout,
                stop: Arc::clone(&stop),
                drain_budget: CANCELLED_DRAIN_LIMIT_BYTES,
                eof: Arc::clone(&eof),
            });
            if let Err(error) = read_events(reader, &sender, &stop, &eof) {
                send_event(&sender, EventMessage::Malformed(error.to_string()));
            }
            send_event(&sender, EventMessage::Eof);
        })
        .context("spawn helper event reader")
}

/// Queue `message`, blocking while the queue is full. The receiver is drained
/// while readers are joined, so this cannot stall cancellation. Returns `false`
/// if the receiver is gone.
fn send_event(sender: &SyncSender<EventMessage>, message: EventMessage) -> bool {
    sender.send(message).is_ok()
}

/// Forward one message per line until end of stream, cancellation or a dropped
/// receiver. A line, newline included, is at most [`MAX_EVENT_LINE_BYTES`].
fn read_events(
    mut reader: impl BufRead,
    sender: &SyncSender<EventMessage>,
    stop: &AtomicBool,
    eof: &AtomicBool,
) -> io::Result<()> {
    let mut line = Vec::with_capacity(MAX_EVENT_LINE_BYTES);
    // Set while discarding the remainder of an oversized line.
    let mut oversized = false;
    loop {
        line.clear();
        let limit = MAX_EVENT_LINE_BYTES as u64;
        if reader.by_ref().take(limit).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        let complete = line.last() == Some(&b'\n');
        // A line cut short by cancellation, rather than by a real end of stream,
        // is not an event. An oversized one must not end the drain, since a
        // terminal event may follow it.
        let cancelled = stop.load(Ordering::Acquire) && !eof.load(Ordering::Acquire);
        if !complete && line.len() < MAX_EVENT_LINE_BYTES && cancelled {
            return Ok(());
        }
        if oversized {
            oversized = !complete;
            continue;
        }
        let message = if complete {
            parse_event(&line)
        } else if line.len() >= MAX_EVENT_LINE_BYTES {
            oversized = true;
            EventMessage::Malformed("event line exceeds size limit".into())
        } else {
            EventMessage::Malformed("unterminated lifecycle event at EOF".into())
        };
        if !send_event(sender, message) {
            return Ok(());
        }
    }
}

fn parse_event(line: &[u8]) -> EventMessage {
    let parsed = std::str::from_utf8(line)
        .map_err(|error| error.to_string())
        .and_then(|text| {
            // Serde would also accept a positional array for a struct.
            if !text.trim_start().starts_with('{') {
                return Err("event is not a JSON object".into());
            }
            serde_json::from_str::<DarwinVmLifecycleEvent>(text).map_err(|error| error.to_string())
        });
    match parsed {
        Ok(event) if event.schema_version == DARWIN_VM_SCHEMA_VERSION => EventMessage::Event(event),
        Ok(event) => EventMessage::Malformed(format!(
            "unsupported event schema_version {}",
            event.schema_version
        )),
        Err(error) => EventMessage::Malformed(error),
    }
}

/// Discard diagnostics in constant memory so a chatty helper never blocks.
fn spawn_stderr_drain(
    stderr: impl Read + AsRawFd + Send + 'static,
    stop: Arc<AtomicBool>,
    eof: Arc<AtomicBool>,
) -> Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("darwin-vm-helper-stderr".into())
        .spawn(move || {
            let mut reader = CancellableReader {
                inner: stderr,
                stop,
                drain_budget: CANCELLED_DRAIN_LIMIT_BYTES,
                eof,
            };
            let _ = io::copy(&mut reader, &mut io::sink());
        })
        .context("spawn helper stderr drain")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::darwin_vm::{
        guest_agent::{
            read_framed_seed_disk, GuestAgentServer, GuestCommandExecutor, GuestCommandOutput,
            GuestFirewallApplier,
        },
        lifecycle::DarwinVmNetworkProfile,
        runner::DarwinVmEphemeralSession,
        seed::{DarwinVmSeedPayloadV1, GuestFirewallPolicyV1},
        session::DarwinVmTeardownReceipt,
        vsock_client::{VsockClient, VsockExecRequest},
        vsock_protocol::{GuestCgroupLimits, DARWIN_VM_VSOCK_DEFAULT_PORT},
        DARWIN_VM_PROTOCOL_VERSION,
    };
    use std::{
        fs,
        os::unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
        path::Path,
    };
    use tempfile::TempDir;

    // Stands in for `Helper.swift`. The boot config file selects a failure mode;
    // a `<boot config>.shutdown` marker plays the role of `guestDidStop`.
    const MOCK_HELPER: &str = r#"
import fcntl, json, os, signal, sys, time

assert sys.argv[1] == "--boot-config" and len(sys.argv) == 3
assert "HOME" not in os.environ
config = sys.argv[2]
with open(config) as handle:
    mode = handle.read()
with open(config + ".pid", "w") as handle:
    handle.write(str(os.getpid()))

def emit(event, **extra):
    body = dict(schema_version=1, event=event, architecture="arm64", network_profile="none")
    body.update(extra)
    os.write(1, (json.dumps(body) + "\n").encode())

def stop(teardown_class, code):
    emit("stopped", teardown_class=teardown_class, reason="mock", shredded_files=1)
    if mode == "duplicate_stopped":
        emit("stopped", teardown_class=teardown_class, reason="mock", shredded_files=1)
    if mode == "conflicting_stopped":
        emit("stopped", teardown_class="runtime_timeout", reason="mock", shredded_files=2)
    if mode == "thawed_after_stopped":
        emit("thawed")
    if mode == "trailing_unterminated":
        os.write(1, b'{"schema_version":1')
    if mode == "trailing_foreign":
        emit("stopped", schema_version=2)
    os._exit(code)

def freeze(*_):
    if mode == "abandon":
        stop("freeze_abandoned", 125)
    emit("freeze_failed" if mode == "freeze_failed" else "frozen")

def terminate(*_):
    if mode != "stubborn":
        emit("stopping")
        stop("operator_cancellation", 143)

signal.signal(signal.SIGUSR1, freeze)
signal.signal(signal.SIGUSR2, lambda *_: emit("thawed"))
signal.signal(signal.SIGTERM, terminate)

if mode == "early_exit":
    os._exit(3)
if mode == "exit_after_start":
    emit("started")
    os._exit(0)
if mode == "leave_group":
    os.setpgid(0, os.getpgid(os.getppid()))
if mode == "unterminated":
    os.write(1, b'{"schema_version":1,"event":"started","architecture":"arm64","network_profile":"none"}')
    os._exit(0)
if mode in ("descendant", "orphan"):
    # Stays in the helper's group, holding a lock, stdout and stderr until it is
    # killed. The sleep only bounds it if teardown fails to.
    ready, locked = os.pipe()
    if os.fork() == 0:
        try:
            lock = os.open(config + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            os.write(locked, b"x")
            time.sleep(30)
        finally:
            os._exit(0)
    os.close(locked)
    assert os.read(ready, 1) == b"x"
if mode == "orphan":
    os._exit(0)

def detach(kept):
    # Double-forked into its own session, out of reach of the group kill, holding
    # the `kept` pipe until the test removes `<boot config>.hold`.
    middle = os.fork()
    if middle == 0:
        if os.fork() == 0:
            try:
                os.setsid()
                null = os.open(os.devnull, os.O_RDWR)
                for fd in {0, 1, 2} - {kept}:
                    os.dup2(null, fd)
                lock = os.open(config + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
                fcntl.flock(lock, fcntl.LOCK_EX)
                open(config + ".ready", "w").close()
                deadline = time.monotonic() + 60
                while os.path.exists(config + ".hold") and time.monotonic() < deadline:
                    time.sleep(0.01)
                open(config + ".released", "w").close()
            finally:
                os._exit(0)
        os._exit(0)
    os.waitpid(middle, 0)
    while not os.path.exists(config + ".ready"):
        time.sleep(0.01)

if mode == "detached_stdout":
    detach(1)
if mode == "detached_stderr":
    detach(2)
if mode != "silent":
    if mode == "noisy":
        os.write(2, b"x" * (1 << 20))
    emit("started")
while True:
    if os.path.exists(config + ".shutdown"):
        stop("normal_exit", 0)
    time.sleep(0.01)
"#;

    struct Mock {
        dir: TempDir,
        config: HelperProcessConfig,
    }

    impl Mock {
        fn new(mode: &str) -> Result<Self> {
            let dir = tempfile::tempdir()?;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
            // The helper runs without PATH, so the interpreter must be absolute.
            let python = std::env::split_paths(&std::env::var_os("PATH").context("PATH")?)
                .map(|entry| entry.join("python3"))
                .find(|path| path.is_absolute() && path.is_file())
                .context("python3 not found on PATH")?;
            let script = dir.path().join("helper");
            fs::write(&script, format!("#!{}{MOCK_HELPER}", python.display()))?;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
            let boot_config = dir.path().join("boot.json");
            fs::write(&boot_config, mode)?;
            Ok(Self {
                config: HelperProcessConfig {
                    helper_executable: script,
                    boot_config_path: boot_config,
                    timeouts: HelperProcessTimeouts::default(),
                },
                dir,
            })
        }

        fn spawn(&self) -> Result<HelperProcessHypervisor> {
            // A concurrent test's fork can briefly hold the script open for
            // writing, which Linux reports as ETXTBSY.
            for _ in 0..50 {
                match HelperProcessHypervisor::spawn_and_wait_started(&self.config) {
                    Err(error)
                        if error
                            .downcast_ref::<io::Error>()
                            .and_then(io::Error::raw_os_error)
                            == Some(libc::ETXTBSY) =>
                    {
                        thread::sleep(EXIT_POLL_INTERVAL);
                    }
                    result => return result,
                }
            }
            HelperProcessHypervisor::spawn_and_wait_started(&self.config)
        }

        fn recorded_pid(&self) -> Result<u32> {
            Ok(fs::read_to_string(self.dir.path().join("boot.json.pid"))?.parse()?)
        }
    }

    /// A zombie still accepts signal 0, so `ESRCH` proves the child was reaped.
    fn assert_reaped(pid: u32) {
        let pid = libc::pid_t::try_from(pid).unwrap();
        assert!(pid > 0);
        // SAFETY: signal 0 only checks for existence.
        let result = unsafe { libc::kill(pid, 0) };
        let error = io::Error::last_os_error();
        assert_eq!(result, -1);
        assert_eq!(error.raw_os_error(), Some(libc::ESRCH));
    }

    struct Guest;
    impl GuestFirewallApplier for Guest {
        fn apply(&mut self, _: &str) -> Result<()> {
            Ok(())
        }
    }
    impl GuestCommandExecutor for Guest {
        fn cgroup_v2_delegated(&self) -> bool {
            true
        }
        fn execute(&mut self, request: &VsockExecRequest) -> Result<GuestCommandOutput> {
            Ok(GuestCommandOutput {
                stdout: request.request_id.as_bytes().to_vec(),
                ..Default::default()
            })
        }
    }

    fn limits() -> GuestCgroupLimits {
        GuestCgroupLimits {
            cpu_quota_percent: 100,
            memory_max_bytes: 134_217_728,
            pids_max: 128,
            runtime_timeout_secs: 30,
        }
    }

    fn run_session(class: DarwinVmTeardownClass) -> Result<DarwinVmTeardownReceipt> {
        let mock = Mock::new("noisy")?;
        let dir = mock.dir.path();
        let socket = dir.join("bridge");
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        let seed = DarwinVmSeedPayloadV1 {
            schema_version: DARWIN_VM_SCHEMA_VERSION,
            protocol_version: DARWIN_VM_PROTOCOL_VERSION,
            incarnation_id: "vm-test".into(),
            session_nonce_hex: "a".repeat(64),
            vsock_port: DARWIN_VM_VSOCK_DEFAULT_PORT,
            network_profile: DarwinVmNetworkProfile::None,
            firewall_policy: GuestFirewallPolicyV1::for_offline_none(),
            default_cgroup_limits: limits(),
            credential_disk_expected: false,
        };
        let request = |id: &str| VsockExecRequest {
            request_id: id.into(),
            argv: vec!["/bin/true".into()],
            working_dir: "/workspace".into(),
            env: Default::default(),
            limits: limits(),
            network_profile: DarwinVmNetworkProfile::None,
            credential_handle_ref: None,
        };
        let timeout = Duration::from_secs(10);
        let shutdown_marker = dir.join("boot.json.shutdown");
        let mut helper_pid = 0;
        let receipt = thread::scope(|scope| -> Result<DarwinVmTeardownReceipt> {
            let mut session = DarwinVmEphemeralSession::start(
                dir,
                "seed.img",
                &seed,
                "b".repeat(64),
                Default::default(),
                |_| {
                    let helper = mock.spawn()?;
                    helper_pid = helper.pid();
                    Ok((helper, helper_pid))
                },
                |_, tracker| {
                    let client = VsockClient::connect_unix(&socket, tracker, timeout)?;
                    let (mut peer, _): (UnixStream, _) = listener.accept()?;
                    peer.set_read_timeout(Some(timeout))?;
                    peer.set_write_timeout(Some(timeout))?;
                    let payload = read_framed_seed_disk(fs::File::open(dir.join("seed.img"))?)?;
                    let mut server =
                        GuestAgentServer::new(payload, "b".repeat(64), None, &mut Guest, Guest)?;
                    let marker = &shutdown_marker;
                    scope.spawn(move || {
                        // Ends with an error when the host cancels without shutdown.
                        if server.serve(&mut peer).is_ok() {
                            let _ = fs::write(marker, b"");
                        }
                    });
                    Ok(client)
                },
            )?;
            assert!(session.health()?.firewall_active);
            assert_eq!(session.exec(request("first"))?.stdout_utf8, "first");
            let nonce = "d".repeat(64);
            session.freeze(nonce.clone(), 1_000)?;
            session.thaw(&nonce, 2_000)?;
            assert_eq!(session.exec(request("second"))?.stdout_utf8, "second");
            session.teardown(class)
        })?;
        assert_eq!(receipt.helper_pid, helper_pid);
        assert_eq!(receipt.freeze_cycles_completed, 1);
        assert!(receipt.seed_destruction.helper_confirmed_shred());
        assert!(!dir.join("seed.img").try_exists()?);
        assert_reaped(helper_pid);
        Ok(receipt)
    }

    #[test]
    fn full_ephemeral_session_with_real_helper_process_and_guest_agent() -> Result<()> {
        let receipt = run_session(DarwinVmTeardownClass::NormalExit)?;
        assert_eq!(receipt.teardown_class, DarwinVmTeardownClass::NormalExit);
        assert_eq!(receipt.exit_code, 0);
        Ok(())
    }

    #[test]
    fn operator_cancellation_sends_sigterm_and_seals_receipt() -> Result<()> {
        let receipt = run_session(DarwinVmTeardownClass::OperatorCancellation)?;
        assert_eq!(
            receipt.teardown_class,
            DarwinVmTeardownClass::OperatorCancellation
        );
        assert_eq!(receipt.exit_code, 143);
        Ok(())
    }

    #[test]
    fn unresponsive_helper_escalates_to_sigkill_and_reaps() -> Result<()> {
        let mut mock = Mock::new("stubborn")?;
        mock.config.timeouts.stop_grace_timeout = Duration::from_millis(200);
        let mut helper = mock.spawn()?;
        helper.request_stop(DarwinVmTeardownClass::OperatorCancellation)?;
        let outcome = helper.wait_stopped()?;
        assert!(outcome.helper_reaped);
        assert!(outcome.stopped_event.is_none());
        assert_eq!(outcome.exit_code, 128 + libc::SIGKILL);
        assert_reaped(helper.pid());
        let observed = DarwinVmTeardownClass::classify_helper_outcome(None, outcome.exit_code)?;
        assert_eq!(
            DarwinVmTeardownClass::reconcile(
                DarwinVmTeardownClass::OperatorCancellation,
                observed
            )?,
            DarwinVmTeardownClass::HelperLost
        );
        Ok(())
    }

    #[test]
    fn early_exit_before_started_fails_closed_and_reaps() -> Result<()> {
        for mode in ["early_exit", "silent"] {
            let mut mock = Mock::new(mode)?;
            if mode == "silent" {
                mock.config.timeouts.startup_timeout = Duration::from_secs(5);
            }
            assert!(mock.spawn().is_err());
            assert_reaped(mock.recorded_pid()?);
        }
        Ok(())
    }

    #[test]
    fn unterminated_event_at_eof_fails_closed() -> Result<()> {
        let mock = Mock::new("unterminated")?;
        let Err(error) = mock.spawn() else {
            bail!("an unterminated 'started' event was accepted");
        };
        assert!(format!("{error:#}").contains("unterminated lifecycle event at EOF"));
        assert_reaped(mock.recorded_pid()?);
        Ok(())
    }

    #[test]
    fn reaper_thread_reaps_handed_off_children_unaided() -> Result<()> {
        struct SweepGuard;
        impl Drop for SweepGuard {
            fn drop(&mut self) {
                *SWEEP_OWNER.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
        }
        ensure_reaper_thread_ready()?;
        // Nothing sweeps after a handoff here and other tests cannot, leaving only
        // the reaper.
        *SWEEP_OWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(thread::current().id());
        let _guard = SweepGuard;
        // The second round needs the reaper to wake again after draining.
        for _ in 0..2 {
            let process = OwnedHelperProcess::spawn(Command::new("sleep").arg("5"))?;
            let pid = process.child.id();
            handoff_unreaped_process(process);
            // Shorter than the child's lifetime, so it must have been killed.
            let deadline = Instant::now() + Duration::from_secs(4);
            while reaper_queue()
                .pending
                .iter()
                .any(|held| held.child.id() == pid)
            {
                assert!(Instant::now() < deadline, "the child was not reaped");
                thread::sleep(EXIT_POLL_INTERVAL);
            }
            assert_reaped(pid);
        }
        Ok(())
    }

    #[test]
    fn failed_reaper_start_is_retried_and_success_is_kept() {
        let started = Mutex::new(false);
        assert!(start_once(&started, || Err(io::Error::other("injected"))).is_err());
        let mut starts = 0;
        for _ in 0..2 {
            assert!(start_once(&started, || {
                starts += 1;
                Ok(())
            })
            .is_ok());
        }
        assert_eq!(starts, 1);
    }

    /// Reap `pid` behind the back of its `Child`.
    fn steal_exit_status(pid: u32) -> Result<()> {
        let pid = libc::pid_t::try_from(pid)?;
        ensure!(pid > 0, "refusing to wait for PID {pid}");
        let mut status = 0;
        // SAFETY: `status` is a valid, exclusively borrowed `c_int`.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        ensure!(waited == pid, "waitpid: {}", io::Error::last_os_error());
        Ok(())
    }

    #[test]
    fn only_echild_means_ownership_is_lost() {
        let os_error = io::Error::from_raw_os_error;
        assert!(is_ownership_lost(&os_error(libc::ECHILD)));
        assert!(!is_ownership_lost(&os_error(libc::EINTR)));
        assert!(!is_ownership_lost(&io::Error::other("not an OS error")));
    }

    #[test]
    fn sweep_drops_a_child_reaped_elsewhere() -> Result<()> {
        let process = OwnedHelperProcess::spawn(&mut Command::new("true"))?;
        steal_exit_status(process.child.id())?;
        let mut children = vec![process];
        sweep_children(&mut children);
        assert!(children.is_empty());
        Ok(())
    }

    #[test]
    fn helper_reaped_elsewhere_is_never_signalled_again() -> Result<()> {
        let mock = Mock::new("stubborn")?;
        let mut helper = mock.spawn()?;
        fs::write(mock.dir.path().join("boot.json.shutdown"), b"")?;
        steal_exit_status(helper.pid())?;
        assert!(helper.poll_exit().is_err());
        assert!(helper.reaped && helper.process.is_none());
        // Still an error, never "running", which would permit a signal.
        assert!(helper.poll_exit().is_err());
        assert!(helper.send_signal(libc::SIGTERM).is_err());
        assert!(helper.wait_stopped().is_err());
        assert!(helper.settle_exit());
        Ok(())
    }

    #[test]
    fn drop_kills_and_reaps_unreaped_helper() -> Result<()> {
        let mock = Mock::new("stubborn")?;
        let helper = mock.spawn()?;
        let pid = helper.pid();
        drop(helper);
        assert_reaped(pid);
        Ok(())
    }

    /// Whether an exclusive lock on `file` can be taken without blocking.
    fn try_lock_exclusive(file: &fs::File) -> Result<bool> {
        // SAFETY: `file` keeps its descriptor open for the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        ensure!(error.kind() == io::ErrorKind::WouldBlock, "flock: {error}");
        Ok(false)
    }

    #[test]
    fn descendant_in_process_group_is_terminated_on_teardown() -> Result<()> {
        for wait in [true, false] {
            let mock = Mock::new("descendant")?;
            let mut helper = mock.spawn()?;
            let pid = helper.pid();
            let lock = fs::File::open(mock.dir.path().join("boot.json.lock"))?;
            assert!(!try_lock_exclusive(&lock)?, "the lock is not held");
            // Holders of the flag: the adapter, this test, the stderr reader and
            // the event reader thread (twice).
            let stop = Arc::clone(&helper.readers_stop);
            assert_eq!(Arc::strong_count(&stop), 5);
            if wait {
                helper.request_stop(DarwinVmTeardownClass::OperatorCancellation)?;
                let outcome = helper.wait_stopped()?;
                assert_eq!(outcome.exit_code, 143);
                assert!(outcome.stopped_event.is_some());
                assert!(outcome.helper_reaped);
                assert!(try_lock_exclusive(&lock)?, "the descendant survived");
                assert_reaped(pid);
                assert_eq!(Arc::strong_count(&stop), 2);
            }
            drop(helper);
            assert!(try_lock_exclusive(&lock)?, "the descendant survived");
            assert_reaped(pid);
            assert_eq!(Arc::strong_count(&stop), 1);
        }
        Ok(())
    }

    fn wait_until(what: &str, mut done: impl FnMut() -> Result<bool>) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done()? {
            ensure!(Instant::now() < deadline, "timed out waiting until {what}");
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        Ok(())
    }

    #[test]
    fn wait_stopped_fails_closed_when_escaped_process_holds_stdio_open() -> Result<()> {
        for mode in ["detached_stdout", "detached_stderr"] {
            let mock = Mock::new(mode)?;
            // Removing the temporary directory also releases the holder, should
            // an assertion fail.
            let hold = mock.dir.path().join("boot.json.hold");
            fs::write(&hold, b"")?;
            let mut helper = mock.spawn()?;
            let pid = helper.pid();
            let lock = fs::File::open(mock.dir.path().join("boot.json.lock"))?;
            let stop = Arc::clone(&helper.readers_stop);
            helper.request_stop(DarwinVmTeardownClass::OperatorCancellation)?;
            let began = Instant::now();
            // The second call must not forget the failure.
            for _ in 0..2 {
                let Err(error) = helper.wait_stopped() else {
                    bail!("{mode}: an open pipe was accepted");
                };
                assert!(
                    error.to_string().contains("stdio pipe remained open"),
                    "{mode}: {error:#}"
                );
            }
            assert!(began.elapsed() < Duration::from_secs(10));
            assert_reaped(pid);
            // Only the adapter and this test are left, so both readers are joined.
            assert_eq!(Arc::strong_count(&stop), 2);
            assert!(
                !try_lock_exclusive(&lock)?,
                "{mode}: the holder exited early"
            );

            fs::remove_file(&hold)?;
            wait_until("the holder exits", || try_lock_exclusive(&lock))?;
            drop(helper);
            assert_eq!(Arc::strong_count(&stop), 1);
        }
        Ok(())
    }

    #[test]
    fn ownership_loss_joins_readers_even_when_detached_process_holds_pipe() -> Result<()> {
        for mode in ["detached_stdout", "detached_stderr"] {
            let mock = Mock::new(mode)?;
            // Removing the temporary directory also releases the holder, should
            // an assertion fail.
            let hold = mock.dir.path().join("boot.json.hold");
            fs::write(&hold, b"")?;
            let mut helper = mock.spawn()?;
            let lock = fs::File::open(mock.dir.path().join("boot.json.lock"))?;
            let stop = Arc::clone(&helper.readers_stop);
            assert_eq!(Arc::strong_count(&stop), 5);

            fs::write(mock.dir.path().join("boot.json.shutdown"), b"")?;
            steal_exit_status(helper.pid())?;
            assert!(
                helper.wait_stopped().is_err(),
                "{mode}: a stolen exit status was accepted"
            );
            assert!(helper.stdout_reader.is_none() && helper.stderr_reader.is_none());
            // Only the adapter and this test are left, so both readers are joined.
            assert_eq!(Arc::strong_count(&stop), 2);
            assert!(
                !try_lock_exclusive(&lock)?,
                "{mode}: the holder exited early"
            );

            fs::remove_file(&hold)?;
            let released = mock.dir.path().join("boot.json.released");
            wait_until("the holder is released", || Ok(released.try_exists()?))?;
            // The lock is free only once the holder has exited.
            wait_until("the holder exits", || try_lock_exclusive(&lock))?;
        }
        Ok(())
    }

    #[test]
    fn cancellable_reader_exits_boundedly_when_pipe_write_end_stays_open() -> Result<()> {
        let (events_pipe, mut events_writer) = io::pipe()?;
        let (diagnostics_pipe, diagnostics_writer) = io::pipe()?;
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        let stop = Arc::new(AtomicBool::new(false));
        let eof = Arc::new(AtomicBool::new(false));
        let events = spawn_event_reader(events_pipe, sender, Arc::clone(&stop), Arc::clone(&eof))?;
        let diagnostics =
            spawn_stderr_drain(diagnostics_pipe, Arc::clone(&stop), Arc::clone(&eof))?;
        io::Write::write_all(
            &mut events_writer,
            b"{\"schema_version\":1,\"event\":\"started\",\
              \"architecture\":\"arm64\",\"network_profile\":\"none\"}\npartial",
        )?;
        let timeout = Duration::from_secs(5);
        assert!(matches!(
            receiver.recv_timeout(timeout)?,
            EventMessage::Event(_)
        ));
        stop.store(true, Ordering::Release);
        assert!(matches!(receiver.recv_timeout(timeout)?, EventMessage::Eof));
        let deadline = Instant::now() + timeout;
        while !events.is_finished() || !diagnostics.is_finished() {
            assert!(Instant::now() < deadline, "a cancelled reader is blocked");
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        // Both write ends outlived their readers' cancellation.
        assert!(!eof.load(Ordering::Acquire));
        drop((events_writer, diagnostics_writer));
        Ok(())
    }

    #[test]
    fn sigchld_auto_reap_dispositions_are_rejected() {
        extern "C" fn handler(_: libc::c_int) {}
        let rejected = |disposition: libc::sighandler_t, flags| {
            // SAFETY: all-zero bytes are a valid `sigaction`.
            let mut action: libc::sigaction = unsafe { mem::zeroed() };
            action.sa_sigaction = disposition;
            action.sa_flags = flags;
            is_exclusive_reaping_disabled(&action)
        };
        let handler = handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
        assert!(rejected(libc::SIG_IGN, 0));
        assert!(rejected(libc::SIG_DFL, libc::SA_NOCLDWAIT));
        assert!(rejected(handler, libc::SA_NOCLDWAIT | libc::SA_RESTART));
        assert!(!rejected(libc::SIG_DFL, 0));
        assert!(!rejected(handler, libc::SA_RESTART | libc::SA_NOCLDSTOP));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_identity_matches_live_and_zombie_children_only() -> Result<()> {
        let process = OwnedHelperProcess::spawn(Command::new("sleep").arg("5"))?;
        let live = DarwinProcessIdentity::capture(process.pid)?;
        assert!(!process.exited_without_reap()?);
        let later = DarwinProcessIdentity {
            start_tvusec: live.start_tvusec + 1,
            ..live
        };
        assert!(later
            .verify(process.pid)
            .is_err_and(|error| is_ownership_lost(&error)));

        process.signal(libc::SIGKILL)?;
        let deadline = Instant::now() + Duration::from_secs(4);
        while !process.exited_without_reap()? {
            assert!(Instant::now() < deadline, "the child did not exit");
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        assert_eq!(DarwinProcessIdentity::capture(process.pid)?, live);

        steal_exit_status(process.child.id())?;
        assert!(DarwinProcessIdentity::capture(process.pid).is_err());
        for result in [
            process.exited_without_reap().map(drop),
            process.signal(libc::SIGTERM),
            process.kill_process_group(),
        ] {
            assert!(result.is_err_and(|error| is_ownership_lost(&error)));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pidfd_handle_detects_a_child_reaped_elsewhere() -> Result<()> {
        let process = OwnedHelperProcess::spawn(Command::new("sleep").arg("5"))?;
        assert!(process.handle.is_some());
        assert!(!process.exited_without_reap()?);
        process.signal(libc::SIGKILL)?;
        steal_exit_status(process.child.id())?;
        for result in [
            process.exited_without_reap().map(drop),
            process.signal(libc::SIGTERM),
            process.kill_process_group(),
        ] {
            assert!(result.is_err_and(|error| is_ownership_lost(&error)));
        }
        Ok(())
    }

    #[test]
    fn self_wait_probe_requires_echild() {
        let failed = |code| Err(io::Error::from_raw_os_error(code));
        assert!(classify_self_wait_probe(failed(libc::ECHILD)).is_ok());
        for result in [
            Ok(false),
            Ok(true),
            failed(libc::ENOSYS),
            failed(libc::EPERM),
            failed(libc::EINVAL),
        ] {
            assert!(classify_self_wait_probe(result).is_err());
        }
    }

    #[test]
    fn ensure_process_capabilities_supported_passes_on_host() -> Result<()> {
        ensure_process_capabilities_supported()
    }

    #[test]
    fn kill_process_group_does_not_signal_after_ownership_loss() {
        let error = io::Error::from_raw_os_error;
        let lost = |result: io::Result<Option<io::Error>>| {
            result.is_err_and(|error| is_ownership_lost(&error))
        };
        // `Err` from the gate returns before the group is signalled.
        assert!(lost(gate_group_signal(Err(error(libc::ECHILD)), || Ok(
            true
        ))));
        for code in [libc::ESRCH, libc::EPERM] {
            assert!(lost(gate_group_signal(Err(error(code)), || Err(error(
                libc::ECHILD
            )))));
            assert!(gate_group_signal(Err(error(code)), || Err(error(libc::EINVAL))).is_err());
            assert!(matches!(
                gate_group_signal(Err(error(code)), || Ok(true)),
                Ok(Some(direct)) if direct.raw_os_error() == Some(code)
            ));
        }
        assert!(matches!(gate_group_signal(Ok(()), || Ok(false)), Ok(None)));
    }

    /// Drive the recovery path until it reaps, retrying as the reaper would.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn recover_without_waitid(process: &mut OwnedHelperProcess) -> Result<ExitStatus> {
        // Shorter than the lifetime of any test process, so it must be killed.
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            match process.reap_without_waitid() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {}
                // An exiting member can briefly refuse the group signal.
                Err(error) if !is_ownership_lost(&error) => {}
                Err(error) => return Err(error.into()),
            }
            ensure!(Instant::now() < deadline, "the child was not reaped");
            thread::sleep(EXIT_POLL_INTERVAL);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn recovery_without_waitid_kills_and_reaps_only_an_owned_child() -> Result<()> {
        let mut process = OwnedHelperProcess::spawn(Command::new("sleep").arg("5"))?;
        let pid = process.child.id();
        let status = recover_without_waitid(&mut process)?;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert_reaped(pid);

        let mut process = OwnedHelperProcess::spawn(&mut Command::new("true"))?;
        steal_exit_status(process.child.id())?;
        assert!(process
            .reap_without_waitid()
            .is_err_and(|error| is_ownership_lost(&error)));
        Ok(())
    }

    fn wait_until_exited(process: &OwnedHelperProcess) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !process.exited_without_reap()? {
            ensure!(Instant::now() < deadline, "the child did not exit");
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        Ok(())
    }

    /// An exited, unreaped leader whose descendant still holds the returned lock.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn spawn_orphaning_leader(mock: &Mock) -> Result<(OwnedHelperProcess, fs::File)> {
        // Running the interpreter directly cannot fail with `ETXTBSY`.
        let process = OwnedHelperProcess::spawn(
            Command::new("python3")
                .arg(&mock.config.helper_executable)
                .arg("--boot-config")
                .arg(&mock.config.boot_config_path)
                .env_remove("HOME")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
        )?;
        wait_until_exited(&process)?;
        let lock = fs::File::open(mock.dir.path().join("boot.json.lock"))?;
        ensure!(!try_lock_exclusive(&lock)?, "the lock is not held");
        Ok((process, lock))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn recovery_without_waitid_kills_descendant_before_reaping_exited_leader() -> Result<()> {
        let mock = Mock::new("orphan")?;
        let (mut process, lock) = spawn_orphaning_leader(&mock)?;
        let status = recover_without_waitid(&mut process)?;
        assert!(try_lock_exclusive(&lock)?, "the descendant survived");
        assert_eq!(status.code(), Some(0));
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn recovery_without_waitid_kills_descendant_for_unbound_exited_leader() -> Result<()> {
        let mock = Mock::new("orphan")?;
        let (mut process, lock) = spawn_orphaning_leader(&mock)?;
        process.handle = None;
        let status = recover_without_waitid(&mut process)?;
        assert!(try_lock_exclusive(&lock)?, "the descendant survived");
        assert_eq!(status.code(), Some(0));
        Ok(())
    }

    #[test]
    fn linux_proc_child_verification_checks_ppid_and_fails_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fake_proc_self(root, 7)?;
        fs::create_dir(root.join("42"))?;
        let stat = root.join("42/stat");
        for state in ["S", "Z"] {
            fs::write(&stat, format!("42 (a) b) {state} 8 42 42 0 -1"))?;
            assert!(verify_linux_child_via_proc(root, 42, 7)
                .is_err_and(|error| is_ownership_lost(&error)));
            fs::write(&stat, format!("42 (a) b) {state} 7 42 42 0 -1"))?;
            verify_linux_child_via_proc(root, 42, 7)?;
        }
        assert!(
            verify_linux_child_via_proc(root, 43, 7).is_err_and(|error| is_ownership_lost(&error))
        );

        let unknown = || {
            verify_linux_child_via_proc(root, 42, 7).is_err_and(|error| !is_ownership_lost(&error))
        };
        fs::write(&stat, "42 (truncated")?;
        assert!(unknown());
        // Unreadable even to a privileged user.
        fs::remove_file(&stat)?;
        fs::create_dir(&stat)?;
        assert!(unknown());
        Ok(())
    }

    #[test]
    fn helper_changing_process_group_is_still_killed_and_reaped() -> Result<()> {
        for wait in [true, false] {
            let mut mock = Mock::new("leave_group")?;
            mock.config.timeouts.stop_grace_timeout = Duration::from_millis(200);
            let mut helper = mock.spawn()?;
            let pid = helper.pid();
            let raw_pid = libc::pid_t::try_from(pid)?;
            // SAFETY: neither call takes a pointer.
            let (group, own_group) = unsafe { (libc::getpgid(raw_pid), libc::getpgrp()) };
            assert_eq!(group, own_group);
            let process = helper.process.as_ref().context("helper was released")?;
            assert!(!process.exited_without_reap()?);
            if wait {
                let outcome = helper.wait_stopped()?;
                assert!(outcome.helper_reaped);
                assert_eq!(outcome.exit_code, 128 + libc::SIGKILL);
                assert_reaped(pid);
            }
            drop(helper);
            assert_reaped(pid);
        }
        Ok(())
    }

    #[test]
    fn stopped_helper_is_not_reported_as_exited() -> Result<()> {
        let process = OwnedHelperProcess::spawn(Command::new("sleep").arg("5"))?;
        process.signal(libc::SIGSTOP)?;
        // Delivery is asynchronous.
        thread::sleep(Duration::from_millis(100));
        assert!(!process.exited_without_reap()?);
        process.discard();
        Ok(())
    }

    #[test]
    fn signal_rejects_already_exited_unreaped_helper() -> Result<()> {
        let process = OwnedHelperProcess::spawn(&mut Command::new("true"))?;
        wait_until_exited(&process)?;
        assert!(process
            .signal(libc::SIGTERM)
            .is_err_and(|error| error.raw_os_error() == Some(libc::ESRCH)));
        process.discard();

        let mock = Mock::new("exit_after_start")?;
        let mut helper = mock.spawn()?;
        assert!(helper.wait_exit(Duration::from_secs(10))?);
        assert!(helper
            .request_stop(DarwinVmTeardownClass::OperatorCancellation)
            .is_err());
        assert!(!helper.reaped);
        Ok(())
    }

    #[test]
    fn binding_time_ownership_loss_skips_discard_and_never_signals() -> Result<()> {
        let unbound = || -> Result<OwnedHelperProcess> {
            let child = Command::new("sleep").arg("5").process_group(0).spawn()?;
            let pid = libc::pid_t::try_from(child.id())?;
            Ok(OwnedHelperProcess {
                child,
                pid,
                handle: None,
                reaper_slot: Some(reserve_reaper_slot()?),
            })
        };
        let lost = |error: anyhow::Error| {
            error
                .downcast_ref::<io::Error>()
                .is_some_and(is_ownership_lost)
        };

        let process = unbound()?;
        let pid = process.pid;
        let result = process.bind_handle(|_| Err(io::Error::from_raw_os_error(libc::ECHILD)));
        assert!(result.is_err_and(lost));
        // Discarding would have killed and reaped the child.
        assert!(!wait_without_reap(libc::P_PID, libc::id_t::try_from(pid)?)?);
        kill_pid(pid, libc::SIGKILL)?;
        steal_exit_status(u32::try_from(pid)?)?;
        // A real binding reports a reaped child as lost ownership too.
        assert!(ProcessHandle::bind(pid).is_err_and(|error| is_ownership_lost(&error)));

        // Any other failure still discards the child.
        let process = unbound()?;
        let pid = process.child.id();
        assert!(process
            .bind_handle(|_| Err(io::Error::other("injected")))
            .is_err());
        assert_reaped(pid);
        Ok(())
    }

    #[test]
    fn reaper_queue_bounds_concurrent_reservations() {
        let mut queue = ReaperQueue::new();
        assert!(queue.try_reserve(2).is_ok());
        assert!(queue.try_reserve(2).is_ok());
        assert!(queue
            .try_reserve(2)
            .is_err_and(|error| error.to_string().contains("refusing to spawn")));
        assert_eq!(queue.reserved, 2);
    }

    #[test]
    fn spawn_enforces_pending_reaper_reservation_limit() -> Result<()> {
        // Filling the process-wide queue would fail concurrently running tests,
        // so this test reruns itself alone in a child process.
        const ISOLATED: &str = "HELPER_REAPER_LIMIT_ISOLATED";
        if std::env::var_os(ISOLATED).is_none() {
            let (_, module) = module_path!().split_once("::").context("module path")?;
            let name = format!("{module}::spawn_enforces_pending_reaper_reservation_limit");
            let output = Command::new(std::env::current_exe()?)
                .args([name.as_str(), "--exact", "--test-threads=1"])
                .env(ISOLATED, "1")
                .output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }

        let occupancy = || {
            let queue = reaper_queue();
            (queue.pending.len(), queue.reserved)
        };
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("spawned");
        let mut slots = (0..MAX_PENDING_REAPERS)
            .map(|_| reserve_reaper_slot())
            .collect::<Result<Vec<_>>>()?;
        assert!(
            OwnedHelperProcess::spawn(Command::new("touch").arg(&marker))
                .is_err_and(|error| error.to_string().contains("refusing to spawn"))
        );
        assert!(!marker.try_exists()?);

        slots.pop();
        let process = OwnedHelperProcess::spawn(Command::new("sleep").arg("5"))?;
        let pid = process.child.id();
        assert_eq!(occupancy(), (0, MAX_PENDING_REAPERS));
        assert!(reserve_reaper_slot().is_err());

        // A handoff moves the slot into the queue without freeing it.
        handoff_unreaped_process(process);
        assert_eq!(occupancy(), (1, MAX_PENDING_REAPERS - 1));

        // Reserving sweeps, which frees the slot once the child is reaped.
        let deadline = Instant::now() + Duration::from_secs(4);
        let slot = loop {
            match reserve_reaper_slot() {
                Ok(slot) => break slot,
                Err(error) => ensure!(Instant::now() < deadline, "no slot freed: {error}"),
            }
            thread::sleep(EXIT_POLL_INTERVAL);
        };
        assert_reaped(pid);
        assert_eq!(occupancy(), (0, MAX_PENDING_REAPERS));

        drop((slot, slots));
        assert_eq!(occupancy(), (0, 0));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spawned_helper_cannot_gain_privileges() -> Result<()> {
        let process = OwnedHelperProcess::spawn(Command::new("sleep").arg("5"))?;
        let status = fs::read_to_string(format!("/proc/{}/status", process.pid))?;
        assert!(status
            .lines()
            .any(|line| line.split_whitespace().eq(["NoNewPrivs:", "1"])));
        process.discard();
        Ok(())
    }

    /// The supervising process in a fake `/proc`.
    const SUPERVISOR: libc::pid_t = 3;

    /// A `/proc/<pid>/stat` line of a `SUPERVISOR` child in process group 7.
    fn group_stat(pid: u32, state: &str) -> String {
        format!("{pid} (a) {state} {SUPERVISOR} 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5")
    }

    /// Point `root/self` at `self_pid`, whose entry is outside process group 7.
    fn fake_proc_self(root: &Path, self_pid: libc::pid_t) -> io::Result<()> {
        fs::create_dir(root.join(self_pid.to_string()))?;
        fs::write(
            root.join(format!("{self_pid}/stat")),
            format!("{self_pid} (a) S 1 {self_pid} {self_pid} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5"),
        )?;
        std::os::unix::fs::symlink(self_pid.to_string(), root.join("self"))
    }

    #[test]
    fn proc_namespace_check_rejects_mismatched_self_symlink() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        assert!(verify_proc_namespace(root, 42).is_err());

        fake_proc_self(root, 42)?;
        verify_proc_namespace(root, 42)?;

        fs::remove_file(root.join("self"))?;
        std::os::unix::fs::symlink("99999", root.join("self"))?;
        fs::create_dir(root.join("99999"))?;
        fs::write(root.join("99999/stat"), group_stat(42, "S"))?;
        assert!(verify_proc_namespace(root, 42).is_err());
        // An unusable view says nothing about who owns a child.
        assert!(verify_linux_child_via_proc(root, 99999, 42)
            .is_err_and(|error| !is_ownership_lost(&error)));

        fs::remove_file(root.join("self"))?;
        std::os::unix::fs::symlink("42", root.join("self"))?;
        for stat in ["99999 (a) S 1", "42 (truncated", "42 (a) S"] {
            fs::write(root.join("42/stat"), stat)?;
            assert!(verify_proc_namespace(root, 42).is_err(), "{stat:?}");
        }
        Ok(())
    }

    #[test]
    fn pidfd_signal_probe_rejects_denied_signalling() -> Result<()> {
        classify_pidfd_signal_probe(Ok(()))?;
        for errno in [libc::EPERM, libc::ENOSYS, libc::EACCES] {
            let denied = Err(io::Error::from_raw_os_error(errno));
            assert!(classify_pidfd_signal_probe(denied).is_err(), "{errno}");
        }
        Ok(())
    }

    #[test]
    fn group_signal_probe_rejects_denied_signalling() -> Result<()> {
        classify_group_signal_probe(Ok(()))?;
        for errno in [libc::EPERM, libc::ENOSYS, libc::EACCES] {
            let denied = Err(io::Error::from_raw_os_error(errno));
            assert!(classify_group_signal_probe(denied).is_err(), "{errno}");
        }
        Ok(())
    }

    #[test]
    fn proc_group_scan_requires_a_visible_leader() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let scan = |root: &Path| scan_proc_for_live_group_members(root, 7, SUPERVISOR, 7, 501);
        assert!(scan(&root.join("missing")).is_err());

        // A vanished process and a non-process entry are both skipped.
        fake_proc_self(root, SUPERVISOR)?;
        fs::create_dir(root.join("8"))?;
        fs::create_dir(root.join("sys"))?;
        fs::create_dir(root.join("9"))?;
        fs::write(root.join("9/stat"), group_stat(9, "Z"))?;
        assert!(scan(root).is_err_and(|error| error.to_string().contains("leader not visible")));

        fs::create_dir(root.join("7"))?;
        // An unrelated process holding the leader's PID is not the leader.
        fs::write(
            root.join("7/stat"),
            "7 (a) Z 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5",
        )?;
        assert!(scan(root).is_err_and(|error| error.to_string().contains("leader not visible")));

        fs::write(root.join("7/stat"), group_stat(7, "Z"))?;
        assert!(!scan(root)?);

        fs::write(root.join("9/stat"), group_stat(9, "S"))?;
        assert!(scan(root)?);

        fs::write(root.join("9/stat"), "9 (truncated")?;
        assert!(scan(root).is_err());
        Ok(())
    }

    #[test]
    fn proc_group_scan_fails_closed_on_unreadable_stat() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let own_uid = fs::metadata(root)?.uid();
        let scan = |uid: u32| scan_proc_for_live_group_members(root, 7, SUPERVISOR, 7, uid);
        fake_proc_self(root, SUPERVISOR)?;
        fs::create_dir(root.join("7"))?;
        fs::write(root.join("7/stat"), group_stat(7, "Z"))?;
        fs::create_dir(root.join("9"))?;
        let stat = root.join("9/stat");
        fs::write(&stat, group_stat(9, "S"))?;

        fs::set_permissions(&stat, fs::Permissions::from_mode(0o000))?;
        // A privileged user reads the file regardless of its mode.
        if fs::read(&stat).is_err() {
            assert!(scan(own_uid).is_err());
            // Another user's process is skipped, but never by a root supervisor.
            assert!(!scan(own_uid.wrapping_add(1))?);
            assert!(scan(0).is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied));
        }
        // Any other read failure also fails closed.
        fs::remove_file(&stat)?;
        fs::create_dir(&stat)?;
        assert!(scan(own_uid).is_err());
        Ok(())
    }

    #[test]
    fn proc_stat_reports_only_unfinished_group_members() -> Result<()> {
        let stat = |state: &str, pgrp: u32, threads: u32| {
            format!("9 (a) b) {state} 1 {pgrp} 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 {threads} 0 5")
        };
        assert!(is_live_group_member(&stat("S", 7, 1), 7)?);
        assert!(is_live_group_member(&stat("Z", 7, 2), 7)?);
        assert!(!is_live_group_member(&stat("Z", 7, 1), 7)?);
        assert!(!is_live_group_member(&stat("S", 8, 1), 7)?);
        for malformed in ["", "9 (a", "9 (a) S 1", "9 (a) S 1 x", "9 (a) Z 1 7 7"] {
            assert!(is_live_group_member(malformed, 7).is_err(), "{malformed:?}");
        }
        Ok(())
    }

    #[test]
    fn event_line_limit_is_exact() -> Result<()> {
        fn line(length: usize) -> Vec<u8> {
            let prefix = concat!(
                r#"{"schema_version":1,"event":"started","#,
                r#""architecture":"arm64","network_profile":"none","reason":""#,
            );
            let suffix = "\"}\n";
            let padding = "x".repeat(length - prefix.len() - suffix.len());
            format!("{prefix}{padding}{suffix}").into_bytes()
        }
        let mut input = line(MAX_EVENT_LINE_BYTES);
        input.extend(line(MAX_EVENT_LINE_BYTES + 1));
        input.extend(line(MAX_EVENT_LINE_BYTES));
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        let (stop, eof) = (AtomicBool::new(false), AtomicBool::new(false));
        read_events(input.as_slice(), &sender, &stop, &eof)?;
        drop(sender);
        let messages: Vec<_> = receiver.iter().collect();
        assert!(matches!(
            messages.as_slice(),
            [
                EventMessage::Event(_),
                EventMessage::Malformed(_),
                EventMessage::Event(_)
            ]
        ));
        Ok(())
    }

    #[test]
    fn failed_transitions_preserve_the_terminal_event() -> Result<()> {
        let mock = Mock::new("freeze_failed")?;
        let mut helper = mock.spawn()?;
        assert!(helper.pause_vm().is_err());
        assert!(helper.resume_vm().is_err());
        drop(helper);

        let mock = Mock::new("abandon")?;
        let mut helper = mock.spawn()?;
        assert!(helper.pause_vm().is_err());
        let outcome = helper.wait_stopped()?;
        assert_eq!(outcome.exit_code, 125);
        assert_eq!(
            outcome.stopped_event.and_then(|event| event.teardown_class),
            Some("freeze_abandoned".into())
        );
        assert!(helper
            .request_stop(DarwinVmTeardownClass::FreezeAbandoned)
            .is_err());
        helper.request_stop(DarwinVmTeardownClass::NormalExit)?;
        Ok(())
    }

    #[test]
    fn oversized_and_foreign_schema_lines_are_malformed() -> Result<()> {
        let mut input = vec![b'x'; 3 * MAX_EVENT_LINE_BYTES];
        input.extend_from_slice(
            b"\n{\"schema_version\":2,\"event\":\"started\",\
              \"architecture\":\"arm64\",\"network_profile\":\"none\"}\n\
              {\"schema_version\":1,\"event\":\"started\",\
              \"architecture\":\"arm64\",\"network_profile\":\"none\"}\n",
        );
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        let (stop, eof) = (AtomicBool::new(false), AtomicBool::new(false));
        read_events(input.as_slice(), &sender, &stop, &eof)?;
        drop(sender);
        let messages: Vec<_> = receiver.iter().collect();
        assert!(matches!(
            messages.as_slice(),
            [
                EventMessage::Malformed(_),
                EventMessage::Malformed(_),
                EventMessage::Event(_)
            ]
        ));
        Ok(())
    }

    #[test]
    fn positional_array_events_are_malformed() {
        let message = parse_event(b"[1,\"started\",\"arm64\",\"none\",null,null,null]\n");
        assert!(matches!(message, EventMessage::Malformed(_)));
    }

    #[test]
    fn cancelled_reader_flushes_buffered_events() -> Result<()> {
        let (inner, mut writer) = UnixStream::pair()?;
        writer.set_nonblocking(true)?;
        io::Write::write_all(
            &mut writer,
            b"{\"schema_version\":1,\"event\":\"stopped\",\
              \"architecture\":\"arm64\",\"network_profile\":\"none\"}\npartial",
        )?;
        // Cancelled before the first read, with the write end still open.
        let stop = Arc::new(AtomicBool::new(true));
        let eof = Arc::new(AtomicBool::new(false));
        let reader = BufReader::new(CancellableReader {
            inner,
            stop: Arc::clone(&stop),
            drain_budget: CANCELLED_DRAIN_LIMIT_BYTES,
            eof: Arc::clone(&eof),
        });
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        read_events(reader, &sender, &stop, &eof)?;
        drop(sender);
        let messages: Vec<_> = receiver.iter().collect();
        assert!(matches!(
            messages.as_slice(),
            [EventMessage::Event(event)] if event.event == "stopped"
        ));
        Ok(())
    }

    #[test]
    fn cancelled_reader_reports_a_record_truncated_by_end_of_stream() -> Result<()> {
        let (inner, mut writer) = UnixStream::pair()?;
        io::Write::write_all(&mut writer, b"partial")?;
        drop(writer);
        let stop = Arc::new(AtomicBool::new(true));
        let eof = Arc::new(AtomicBool::new(false));
        let reader = BufReader::new(CancellableReader {
            inner,
            stop: Arc::clone(&stop),
            drain_budget: CANCELLED_DRAIN_LIMIT_BYTES,
            eof: Arc::clone(&eof),
        });
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        read_events(reader, &sender, &stop, &eof)?;
        drop(sender);
        let messages: Vec<_> = receiver.iter().collect();
        assert!(matches!(messages.as_slice(), [EventMessage::Malformed(_)]));
        Ok(())
    }

    #[test]
    fn malformed_trailing_record_after_stopped_event_fails_wait_stopped() -> Result<()> {
        for (mode, expected) in [
            (
                "trailing_unterminated",
                "unterminated lifecycle event at EOF",
            ),
            ("trailing_foreign", "unsupported event schema_version 2"),
        ] {
            let mock = Mock::new(mode)?;
            let mut helper = mock.spawn()?;
            let pid = helper.pid();
            helper.request_stop(DarwinVmTeardownClass::OperatorCancellation)?;
            // The second call must not forget the failure.
            for _ in 0..2 {
                let Err(error) = helper.wait_stopped() else {
                    bail!("{mode}: a malformed stream was accepted");
                };
                assert!(error.to_string().contains(expected), "{mode}: {error:#}");
            }
            assert!(helper.stopped_event.is_some(), "{mode}");
            assert_reaped(pid);
            assert!(helper.stdout_reader.is_none() && helper.stderr_reader.is_none());
        }
        Ok(())
    }

    #[test]
    fn events_after_the_terminal_event_fail_wait_stopped() -> Result<()> {
        for (mode, expected) in [
            (
                "duplicate_stopped",
                "duplicate terminal 'stopped' event (teardown_class: normal_exit)",
            ),
            (
                "conflicting_stopped",
                "duplicate terminal 'stopped' event (teardown_class: runtime_timeout)",
            ),
            (
                "thawed_after_stopped",
                "'thawed' event after the terminal 'stopped' event",
            ),
        ] {
            let mock = Mock::new(mode)?;
            let mut helper = mock.spawn()?;
            let pid = helper.pid();
            fs::write(mock.dir.path().join("boot.json.shutdown"), "")?;
            helper.request_stop(DarwinVmTeardownClass::NormalExit)?;
            // The second call must not forget the failure.
            for _ in 0..2 {
                let Err(error) = helper.wait_stopped() else {
                    bail!("{mode}: an event after the terminal one was accepted");
                };
                assert!(error.to_string().contains(expected), "{mode}: {error:#}");
            }
            let first = helper.stopped_event.as_ref().context("first event")?;
            assert_eq!(first.teardown_class.as_deref(), Some("normal_exit"));
            assert_eq!(first.shredded_files, Some(1));
            assert_reaped(pid);
            assert!(helper.stdout_reader.is_none() && helper.stderr_reader.is_none());
        }
        Ok(())
    }

    #[test]
    fn proc_mount_options_reject_filtered_hidepid_mounts() -> Result<()> {
        let proc_mount = |mount_options: &str, super_options: &str| {
            format!("23 28 0:22 / /proc {mount_options} shared:5 - proc proc {super_options}\n")
        };
        let root = "28 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";
        let unfiltered = proc_mount("rw,nosuid,nodev,noexec", "rw");
        verify_proc_mount_options(&format!("{root}{unfiltered}"))?;
        for allowed in ["hidepid=0", "hidepid=off"] {
            verify_proc_mount_options(&proc_mount("rw", &format!("rw,{allowed}")))?;
        }

        for filtered in [
            "hidepid=4",
            "hidepid=ptraceable",
            "hidepid=2",
            "hidepid=invisible",
            "hidepid=1",
            "hidepid=noaccess",
            "hidepid=unknown",
            "subset=pid",
        ] {
            let option = format!("rw,{filtered}");
            for mountinfo in [proc_mount("rw", &option), proc_mount(&option, "rw")] {
                assert!(
                    verify_proc_mount_options(&mountinfo).is_err(),
                    "{mountinfo}"
                );
            }
        }

        let other_type = "23 28 0:22 / /proc rw - tmpfs tmpfs rw\n";
        let other_type_on_top = "99 23 0:40 / /proc rw - tmpfs tmpfs rw\n";
        for mountinfo in [
            String::new(),
            root.into(),
            other_type.into(),
            format!("{unfiltered}{other_type_on_top}"),
        ] {
            assert!(
                verify_proc_mount_options(&mountinfo).is_err(),
                "{mountinfo:?}"
            );
        }

        // The topmost of stacked mounts decides, in either listing order.
        let entry = |id: u64, parent: u64, super_options: &str| {
            format!("{id} {parent} 0:22 / /proc rw shared:5 - proc proc {super_options}\n")
        };
        for (lower, upper, accepted) in
            [("rw", "rw,hidepid=4", false), ("rw,hidepid=4", "rw", true)]
        {
            let lower = entry(24, 1, lower);
            let upper = entry(99, 24, upper);
            for mountinfo in [format!("{lower}{upper}"), format!("{upper}{lower}")] {
                assert_eq!(
                    verify_proc_mount_options(&mountinfo).is_ok(),
                    accepted,
                    "{mountinfo}"
                );
            }
        }

        let base = entry(24, 1, "rw");
        for mountinfo in [
            // Two tops.
            format!("{base}{}", entry(99, 2, "rw")),
            format!("{base}{}{}", entry(98, 24, "rw"), entry(99, 24, "rw")),
            // A parent cycle, alone, beside a top, and under one.
            format!("{}{}", entry(24, 99, "rw"), entry(99, 24, "rw")),
            format!("{base}{}{}", entry(30, 31, "rw"), entry(31, 30, "rw")),
            format!(
                "{}{}{}",
                entry(30, 31, "rw"),
                entry(31, 30, "rw"),
                entry(99, 30, "rw")
            ),
            // A repeated mount ID and unreadable entries.
            format!("{base}{base}"),
            format!("{base}x 24 0:22 / /proc rw - proc proc rw\n"),
            format!("{base}99 x 0:22 / /proc rw - proc proc rw\n"),
            format!("{base}99 24 0:22 / /proc rw proc proc rw\n"),
        ] {
            assert!(
                verify_proc_mount_options(&mountinfo).is_err(),
                "{mountinfo}"
            );
        }
        Ok(())
    }

    #[test]
    fn proc_enumeration_probe_requires_readable_dir_and_self_entry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        assert!(verify_proc_enumeration(&root.join("missing"), 42).is_err());
        fs::create_dir(root.join("7"))?;
        assert!(verify_proc_enumeration(root, 42).is_err());
        fs::create_dir(root.join("42"))?;
        verify_proc_enumeration(root, 42)?;
        Ok(())
    }

    #[test]
    fn config_bounds_are_enforced() {
        let valid = HelperProcessConfig {
            helper_executable: Path::new("/helper").into(),
            boot_config_path: Path::new("/boot.json").into(),
            timeouts: HelperProcessTimeouts::default(),
        };
        assert!(valid.validate().is_ok());
        assert!(HelperProcessTimeouts::default().stop_grace_timeout >= Duration::from_secs(35));
        for mutate in [
            (|c| c.helper_executable = "helper".into()) as fn(&mut HelperProcessConfig),
            |c| c.boot_config_path = PathBuf::new(),
            |c| c.timeouts.startup_timeout = Duration::from_secs(301),
            |c| c.timeouts.transition_timeout = Duration::from_secs(61),
            |c| c.timeouts.stop_grace_timeout = Duration::ZERO,
        ] {
            let mut config = valid.clone();
            mutate(&mut config);
            assert!(config.validate().is_err());
        }
    }
}
