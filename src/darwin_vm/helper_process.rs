//! Subprocess-backed [`DarwinVmHypervisorControl`] for the `Helper.swift`
//! wire contract.
//!
//! The helper is launched as `<helper> --boot-config <PATH>` with an empty
//! environment, reports NDJSON [`DarwinVmLifecycleEvent`]s on stdout, and is
//! driven by `SIGUSR1` (freeze), `SIGUSR2` (thaw) and `SIGTERM` (stop). Every
//! wait is bounded, any unexpected event fails a transition closed, and the
//! child is killed and reaped if the adapter is dropped first. The pipe readers
//! are cancellable, so a descendant holding a pipe open cannot outlive them.

use super::{
    lifecycle::DarwinVmLifecycleEvent,
    runner::{DarwinVmHypervisorControl, HelperStopOutcome},
    session::{DarwinVmTeardownClass, DARWIN_VM_MAX_FREEZE_TRANSITION_SECS},
    DARWIN_VM_SCHEMA_VERSION,
};
use anyhow::{bail, ensure, Context, Result};
use std::{
    io::{self, BufRead, BufReader, Read},
    os::{fd::AsRawFd, unix::process::ExitStatusExt},
    path::PathBuf,
    process::{Child, ChildStderr, ChildStdout, Command, Stdio},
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
/// Bound on reaping after `SIGKILL` in `wait_stopped`.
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

/// Children that outlived their adapter's bounded reap. Ownership stays here
/// until a sweep reaps them or finds that they were reaped elsewhere.
static PENDING_REAPERS: Mutex<Vec<Child>> = Mutex::new(Vec::new());
/// Wakes the reaper thread when a child is queued.
static REAPER_WAKE: Condvar = Condvar::new();
/// Set once the single, process-lifetime reaper thread has started.
static REAPER_STARTED: Mutex<bool> = Mutex::new(false);
/// While set, only the named thread and the reaper sweep, so that concurrently
/// running tests cannot reap the child a test expects the reaper to reap.
#[cfg(test)]
static SWEEP_OWNER: Mutex<Option<thread::ThreadId>> = Mutex::new(None);

fn pending_reapers() -> MutexGuard<'static, Vec<Child>> {
    PENDING_REAPERS.lock().unwrap_or_else(|e| e.into_inner())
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
    let mut pending = pending_reapers();
    #[cfg(test)]
    if held_by_another_test() {
        return;
    }
    sweep_children(&mut pending);
}

/// Reap whatever has exited and `SIGKILL` the rest. Children whose ownership is
/// lost are dropped; other wait errors are retried by the next sweep.
fn sweep_children(children: &mut Vec<Child>) {
    children.retain_mut(|child| {
        match child.try_wait() {
            Ok(Some(_)) => return false,
            Err(error) => return !is_ownership_lost(&error),
            // Still unreaped, so the PID cannot have been recycled.
            Ok(None) => {}
        }
        let _ = child.kill();
        match child.try_wait() {
            Ok(status) => status.is_none(),
            Err(error) => !is_ownership_lost(&error),
        }
    });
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
    let mut pending = pending_reapers();
    loop {
        sweep_children(&mut pending);
        // Waiting releases the lock atomically, so no notification is missed.
        pending = if pending.is_empty() {
            REAPER_WAKE.wait(pending).unwrap_or_else(|e| e.into_inner())
        } else {
            REAPER_WAKE
                .wait_timeout(pending, REAPER_SWEEP_INTERVAL)
                .unwrap_or_else(|e| e.into_inner())
                .0
        };
    }
}

/// Give an unreaped child to the reaper thread, which was started before the
/// child was spawned.
fn handoff_unreaped_child(child: Child) {
    pending_reapers().push(child);
    REAPER_WAKE.notify_one();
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
            stop_grace_timeout: Duration::from_secs(15),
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

/// A supervised helper subprocess. The caller remains responsible for launch
/// authorization; this type only owns the process and its event stream.
pub struct HelperProcessHypervisor {
    /// `None` once ownership of the child is lost, or once `Drop` has moved an
    /// unreaped child to `PENDING_REAPERS`.
    child: Option<Child>,
    pid: u32,
    events: Receiver<EventMessage>,
    timeouts: HelperProcessTimeouts,
    /// Set once the child has been waited on, here or elsewhere; no signal may
    /// follow.
    reaped: bool,
    cached_exit_code: Option<i32>,
    stopped_event: Option<DarwinVmLifecycleEvent>,
    stop_requested: bool,
    transition_failed: bool,
    readers_stop: Arc<AtomicBool>,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
}

impl HelperProcessHypervisor {
    /// Spawn the helper and return once it reports `started`. On any failure
    /// the child is killed and reaped before this returns.
    pub fn spawn_and_wait_started(config: &HelperProcessConfig) -> Result<Self> {
        config.validate()?;
        ensure_reaper_thread_ready()?;
        sweep_pending_reapers();
        let mut child = Command::new(&config.helper_executable)
            .arg("--boot-config")
            .arg(&config.boot_config_path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawn Darwin VM helper")?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (sender, events) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        // From here on, `Drop` kills and reaps the child and joins any started
        // reader on every early return.
        let mut helper = Self {
            pid: child.id(),
            child: Some(child),
            events,
            timeouts: config.timeouts,
            reaped: false,
            cached_exit_code: None,
            stopped_event: None,
            stop_requested: false,
            transition_failed: false,
            readers_stop: Arc::new(AtomicBool::new(false)),
            stdout_reader: None,
            stderr_reader: None,
        };
        helper.stdout_reader = Some(spawn_event_reader(
            stdout.context("helper stdout was not piped")?,
            sender,
            Arc::clone(&helper.readers_stop),
        )?);
        helper.stderr_reader = Some(spawn_stderr_drain(
            stderr.context("helper stderr was not piped")?,
            Arc::clone(&helper.readers_stop),
        )?);
        helper
            .await_event("started", config.timeouts.startup_timeout)
            .context("Darwin VM helper did not start")?;
        Ok(helper)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Reap the child if it has exited, without blocking. Fails from then on if
    /// the child was reaped elsewhere, so that callers never signal its PID.
    fn poll_exit(&mut self) -> Result<Option<i32>> {
        if !self.reaped {
            let child = self.child.as_mut().context("helper child was released")?;
            match child.try_wait() {
                Ok(Some(status)) => self.record_exit(status),
                Ok(None) => {}
                Err(error) => {
                    if is_ownership_lost(&error) {
                        self.reaped = true;
                        self.child = None;
                    }
                    return Err(error).context("poll helper exit");
                }
            }
        }
        ensure!(
            !self.reaped || self.cached_exit_code.is_some(),
            "helper exit status was collected elsewhere"
        );
        Ok(self.cached_exit_code)
    }

    /// Poll once and report whether nothing is left to reap or signal.
    fn settle_exit(&mut self) -> bool {
        // On error, `reaped` is set only if there is nothing left to own.
        let _ = self.poll_exit();
        self.reaped
    }

    fn record_exit(&mut self, status: std::process::ExitStatus) {
        self.reaped = true;
        self.cached_exit_code = Some(
            status
                .code()
                .unwrap_or_else(|| status.signal().map_or(-1, |signal| 128 + signal)),
        );
    }

    /// Signal the child only while it is provably unreaped, so that the PID
    /// cannot have been recycled.
    fn send_signal(&mut self, signal: libc::c_int) -> Result<()> {
        ensure!(
            self.poll_exit()?.is_none(),
            "helper already exited before signal"
        );
        let pid = libc::pid_t::try_from(self.pid).context("helper PID out of range")?;
        ensure!(pid > 0, "refusing to signal PID {pid}");
        // SAFETY: `kill` takes no pointers. `pid` is a positive, unreaped child
        // of this process, so it still names that child.
        if unsafe { libc::kill(pid, signal) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                self.poll_exit()?;
            }
            return Err(error).context("signal helper");
        }
        Ok(())
    }

    /// Retain the terminal event; everything else is irrelevant to teardown.
    fn absorb(&mut self, message: EventMessage) {
        if let EventMessage::Event(event) = message {
            if event.event == "stopped" {
                self.stopped_event.get_or_insert(event);
            }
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

    /// Wait for an exited helper's terminal event or end of stream. Bounded
    /// because a descendant of the helper could keep the pipe open.
    fn drain_after_exit(&mut self) -> Result<()> {
        let deadline = Instant::now()
            .checked_add(POST_EXIT_DRAIN_TIMEOUT)
            .context("helper deadline overflow")?;
        while self.stopped_event.is_none() {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match self.events.recv_timeout(remaining) {
                Ok(EventMessage::Eof) | Err(_) => break,
                Ok(message) => self.absorb(message),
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

    /// `SIGKILL` the helper and reap it within [`KILL_REAP_TIMEOUT`].
    fn kill_and_reap(&mut self) -> Result<()> {
        if let Err(error) = self.send_signal(libc::SIGKILL) {
            // Proceed only if the helper turns out to have exited on its own.
            self.poll_exit()?;
            return if self.reaped { Ok(()) } else { Err(error) };
        }
        let deadline = Instant::now()
            .checked_add(KILL_REAP_TIMEOUT)
            .context("helper deadline overflow")?;
        while self.poll_exit()?.is_none() {
            ensure!(
                Instant::now() < deadline,
                "helper not reaped within {KILL_REAP_TIMEOUT:?} of SIGKILL"
            );
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        Ok(())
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
        let deadline = Instant::now()
            .checked_add(self.timeouts.stop_grace_timeout)
            .context("helper deadline overflow")?;
        while self.poll_exit()?.is_none() {
            if Instant::now() >= deadline {
                self.kill_and_reap()?;
                break;
            }
            // Keep the bounded queue moving so the helper cannot block on stdout.
            self.absorb_queued();
            thread::sleep(EXIT_POLL_INTERVAL);
        }
        self.drain_after_exit()?;
        self.stop_and_join_readers();
        // The sender is gone, so this empties everything still queued.
        self.absorb_queued();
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
            let _ = self.send_signal(libc::SIGKILL);
            let now = Instant::now();
            let deadline = now.checked_add(DROP_REAP_TIMEOUT).unwrap_or(now);
            while matches!(self.poll_exit(), Ok(None)) && Instant::now() < deadline {
                thread::sleep(EXIT_POLL_INTERVAL);
            }
        }
        if !self.settle_exit() {
            // Slow kernel teardown or a failed kill: keep `Drop` bounded
            // without giving up ownership of the child.
            if let Some(child) = self.child.take() {
                handoff_unreaped_child(child);
            }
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
    stdout: ChildStdout,
    sender: SyncSender<EventMessage>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("darwin-vm-helper-events".into())
        .spawn(move || {
            let reader = BufReader::new(CancellableReader {
                inner: stdout,
                stop: Arc::clone(&stop),
                drain_budget: CANCELLED_DRAIN_LIMIT_BYTES,
            });
            if let Err(error) = read_events(reader, &sender, &stop) {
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
        // A line cut short by cancellation is not an event. An oversized one must
        // not end the drain, since a terminal event may follow it.
        if !complete && line.len() < MAX_EVENT_LINE_BYTES && stop.load(Ordering::Acquire) {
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
fn spawn_stderr_drain(stderr: ChildStderr, stop: Arc<AtomicBool>) -> Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("darwin-vm-helper-stderr".into())
        .spawn(move || {
            let mut reader = CancellableReader {
                inner: stderr,
                stop,
                drain_budget: CANCELLED_DRAIN_LIMIT_BYTES,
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
import json, os, signal, sys, time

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
if mode == "unterminated":
    os.write(1, b'{"schema_version":1,"event":"started","architecture":"arm64","network_profile":"none"}')
    os._exit(0)
if mode == "descendant":
    # Inherits stdout and stderr and outlives the helper until the test removes
    # the hold file, or for about 5s at most. No one needs to signal it.
    if os.fork() == 0:
        try:
            for _ in range(250):
                if not os.path.exists(config + ".hold"):
                    with open(config + ".released", "w"):
                        pass
                    break
                time.sleep(0.02)
        finally:
            os._exit(0)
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
        // This test never sweeps and other tests cannot, leaving only the reaper.
        *SWEEP_OWNER.lock().unwrap_or_else(|e| e.into_inner()) = Some(thread::current().id());
        let _guard = SweepGuard;
        // The second round needs the reaper to wake again after draining.
        for _ in 0..2 {
            let child = Command::new("sleep").arg("5").spawn()?;
            let pid = child.id();
            handoff_unreaped_child(child);
            // Shorter than the child's lifetime, so it must have been killed.
            let deadline = Instant::now() + Duration::from_secs(4);
            while pending_reapers().iter().any(|child| child.id() == pid) {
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
        let child = Command::new("true").spawn()?;
        steal_exit_status(child.id())?;
        let mut children = vec![child];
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
        assert!(helper.reaped && helper.child.is_none());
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

    #[test]
    fn descendant_holding_pipes_does_not_leak_readers() -> Result<()> {
        for wait in [true, false] {
            let mock = Mock::new("descendant")?;
            let hold = mock.dir.path().join("boot.json.hold");
            let released = mock.dir.path().join("boot.json.released");
            fs::write(&hold, b"")?;
            let mut helper = mock.spawn()?;
            let pid = helper.pid();
            // Holders of the flag: the adapter, this test, the stderr reader and
            // the event reader thread (twice).
            let stop = Arc::clone(&helper.readers_stop);
            assert_eq!(Arc::strong_count(&stop), 5);
            let started = Instant::now();
            if wait {
                helper.request_stop(DarwinVmTeardownClass::OperatorCancellation)?;
                let outcome = helper.wait_stopped()?;
                assert_eq!(outcome.exit_code, 143);
                assert!(outcome.stopped_event.is_some());
                assert!(helper.stdout_reader.is_none() && helper.stderr_reader.is_none());
                assert_eq!(Arc::strong_count(&stop), 2);
            }
            drop(helper);
            // Below the descendant's own cap, so its exit cannot have unblocked us.
            assert!(started.elapsed() < Duration::from_secs(4));
            assert_eq!(Arc::strong_count(&stop), 1);
            assert_reaped(pid);
            // Only a descendant still holding the pipes can acknowledge this.
            fs::remove_file(&hold)?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !released.try_exists()? {
                assert!(Instant::now() < deadline, "the pipes were not held");
                thread::sleep(EXIT_POLL_INTERVAL);
            }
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
        read_events(input.as_slice(), &sender, &AtomicBool::new(false))?;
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
        read_events(input.as_slice(), &sender, &AtomicBool::new(false))?;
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
        let reader = BufReader::new(CancellableReader {
            inner,
            stop: Arc::clone(&stop),
            drain_budget: CANCELLED_DRAIN_LIMIT_BYTES,
        });
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_DEPTH);
        read_events(reader, &sender, &stop)?;
        drop(sender);
        let messages: Vec<_> = receiver.iter().collect();
        assert!(matches!(
            messages.as_slice(),
            [EventMessage::Event(event)] if event.event == "stopped"
        ));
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
