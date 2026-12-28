//! The only host-dependent part of the WSL route; never used by unit tests.
//!
//! Every `wsl.exe` process is created directly inside a private
//! kill-on-close Job Object (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), so there is no
//! window in which launcher death can leave an uncontained `wsl.exe`. Job
//! creation or assignment failure refuses the launch (fail closed). Only the
//! three standard handles are inherited (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
//! Launcher exit terminates the Windows side, and the closed lifetime pipe
//! makes the guest wrapper stop and confirm its owned scope. Console
//! cancellation is registered for the host's whole lifetime, so it reaches
//! the preflight probes as well as the final launch, and every probe ends at
//! the route deadline it is given. Native `mars doctor` observes WSL through
//! the same contained probe.

use super::{
    check_interruption, checked_probe_step, console_creation_flags,
    distributions::{decode_output, format_probe_failure_detail},
    supervise, LaunchOutcome, LaunchOutput, LaunchSpec, ProbeFailure, RunningLaunch, WslHost, POLL,
    STOP_LIMIT,
};
use std::{
    ffi::{c_void, OsStr, OsString},
    io::{PipeReader, PipeWriter, Read, Write},
    mem::size_of,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, SetHandleInformation, DUPLICATE_SAME_ACCESS, HANDLE, HANDLE_FLAG_INHERIT,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    System::{
        Console::{
            GetConsoleWindow, GetStdHandle, SetConsoleCtrlHandler, CTRL_BREAK_EVENT,
            CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
            STD_ERROR_HANDLE, STD_HANDLE, STD_OUTPUT_HANDLE,
        },
        JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        SystemInformation::GetSystemDirectoryW,
        Threading::{
            CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
            InitializeProcThreadAttributeList, UpdateProcThreadAttribute, WaitForSingleObject,
            CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
            LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
        },
    },
};

/// The system WSL host. It owns console cancellation while it exists.
pub(super) struct NativeHost {
    _cancel: CancelGuard,
}

const MAX_OUTPUT: u64 = 256 * 1024;
/// Time for the guest wrapper to stop and confirm its scope after release.
const RELEASE_GRACE: Duration = Duration::from_secs(12);
/// Windows allows about five seconds after a console close event.
const CLOSE_WAIT: Duration = Duration::from_millis(4500);
/// Bound for reaping the Windows side after its job is terminated.
const REAP_WAIT_MS: u32 = 5000;

fn os_error(context: &str) -> String {
    format!("{context}: {}", std::io::Error::last_os_error())
}

/// The OS system directory's `wsl.exe`. Never resolved through a checkout,
/// `PATH`, or the caller-controlled `SystemRoot` environment variable.
pub(crate) fn system_wsl() -> Result<PathBuf, String> {
    let mut buffer = vec![0u16; 512];
    // SAFETY: the buffer is writable for its stated length in UTF-16 units.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if length == 0 || length as usize >= buffer.len() {
        return Err("Windows system directory is unavailable".into());
    }
    buffer.truncate(length as usize);
    let executable = PathBuf::from(OsString::from_wide(&buffer)).join("wsl.exe");
    if !executable.is_absolute() || !executable.is_file() {
        return Err("system wsl.exe is unavailable; enable WSL2 with OS approval".into());
    }
    Ok(executable)
}

fn wide(value: &OsStr) -> Result<Vec<u16>, String> {
    let mut encoded: Vec<u16> = value.encode_wide().collect();
    if encoded.contains(&0) {
        return Err("WSL command values must not contain NUL".into());
    }
    encoded.push(0);
    Ok(encoded)
}

/// Appends one argument with the quoting `CommandLineToArgvW` reverses, as
/// the standard library does: backslashes are literal unless they precede a
/// quote, and quotes are escaped.
fn append_argument(line: &mut Vec<u16>, argument: &OsStr, always_quote: bool) {
    let units: Vec<u16> = argument.encode_wide().collect();
    let quote = always_quote
        || units.is_empty()
        || units
            .iter()
            .any(|&unit| unit == u16::from(b' ') || unit == u16::from(b'\t'));
    if quote {
        line.push(u16::from(b'"'));
    }
    let mut backslashes = 0usize;
    for unit in units {
        if unit == u16::from(b'\\') {
            backslashes += 1;
        } else {
            if unit == u16::from(b'"') {
                line.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes + 1));
            }
            backslashes = 0;
        }
        line.push(unit);
    }
    if quote {
        line.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
        line.push(u16::from(b'"'));
    }
}

/// The application path, mutable command line and environment block for
/// one fixed route command.
struct CommandLine {
    application: Vec<u16>,
    line: Vec<u16>,
    environment: Vec<u16>,
}

fn command_line(argv: &[String]) -> Result<CommandLine, String> {
    let (first, rest) = argv.split_first().ok_or("empty WSL command")?;
    if first != super::WSL {
        return Err("route commands must start with wsl.exe".into());
    }
    let executable = system_wsl()?;
    if executable
        .as_os_str()
        .encode_wide()
        .any(|unit| unit == u16::from(b'"'))
    {
        return Err("the system wsl.exe path contains a quote".into());
    }
    let application = wide(executable.as_os_str())?;
    let mut line = Vec::new();
    append_argument(&mut line, executable.as_os_str(), true);
    for argument in rest {
        if argument.contains('\0') {
            return Err("WSL command values must not contain NUL".into());
        }
        line.push(u16::from(b' '));
        append_argument(&mut line, OsStr::new(argument), false);
    }
    line.push(0);
    Ok(CommandLine {
        application,
        line,
        environment: environment_block()?,
    })
}

/// The inherited environment plus `WSL_UTF8=1`, sorted case-insensitively
/// as `CreateProcessW` expects.
fn environment_block() -> Result<Vec<u16>, String> {
    let mut variables: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("WSL_UTF8"))
        .collect();
    variables.push(("WSL_UTF8".into(), "1".into()));
    variables.sort_by_cached_key(|(name, _)| name.to_ascii_uppercase());
    let mut block = Vec::new();
    for (name, value) in variables {
        let mut entry = name;
        entry.push("=");
        entry.push(value);
        block.extend(wide(&entry)?);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// A private, non-inheritable job that kills its processes when closed.
fn private_job() -> Result<OwnedHandle, String> {
    // SAFETY: null attributes and name create a private job.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(os_error("cannot create a Job Object"));
    }
    // SAFETY: the handle is fresh and owned here.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: limits is the correctly sized initialized structure.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(os_error("cannot configure the Job Object"));
    }
    Ok(job)
}

/// Marks a freshly created child-side handle inheritable. Only handles in
/// the child's explicit handle list are actually inherited.
fn inheritable(handle: OwnedHandle) -> Result<OwnedHandle, String> {
    // SAFETY: the handle is live and owned here.
    if unsafe {
        SetHandleInformation(
            handle.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    } == 0
    {
        return Err(os_error("cannot prepare a WSL standard handle"));
    }
    Ok(handle)
}

fn null_device() -> Result<OwnedHandle, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")
        .map_err(|error| format!("cannot open the null device: {error}"))?;
    inheritable(OwnedHandle::from(file))
}

/// An inheritable duplicate of one of this process's standard handles, or
/// the null device when the handle is absent.
fn standard(which: STD_HANDLE) -> Result<OwnedHandle, String> {
    // SAFETY: GetStdHandle has no preconditions.
    let raw = unsafe { GetStdHandle(which) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return null_device();
    }
    let mut duplicate: HANDLE = null_mut();
    // SAFETY: both process handles are the current-process pseudo-handle and
    // the source handle is live for this process.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            raw,
            GetCurrentProcess(),
            &mut duplicate,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(os_error("cannot duplicate a standard handle for WSL"));
    }
    // SAFETY: the duplicate is fresh and owned here.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

fn pipe() -> Result<(PipeReader, PipeWriter), String> {
    std::io::pipe().map_err(|error| format!("cannot create a WSL pipe: {error}"))
}

/// An initialized `PROC_THREAD_ATTRIBUTE_LIST` in aligned storage.
struct AttributeList {
    storage: Vec<usize>,
}

impl AttributeList {
    fn new(count: u32) -> Result<Self, String> {
        let mut size = 0usize;
        // SAFETY: a null list queries the required size; failure is expected.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        if size == 0 {
            return Err(os_error("cannot size the process attribute list"));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: storage is writable for at least size bytes.
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut size)
        } == 0
        {
            return Err(os_error("cannot initialize the process attribute list"));
        }
        Ok(Self { storage })
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }

    /// # Safety
    ///
    /// `values` must stay alive and unchanged until process creation returns.
    unsafe fn set(&mut self, attribute: u32, values: &[HANDLE]) -> Result<(), String> {
        // SAFETY: the list is initialized; the caller keeps values alive.
        if unsafe {
            UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                attribute as usize,
                values.as_ptr().cast::<c_void>(),
                std::mem::size_of_val(values),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(os_error("cannot set a process creation attribute"));
        }
        Ok(())
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: the list was initialized by new.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

/// A process created inside its private job.
struct Contained {
    process: OwnedHandle,
    job: OwnedHandle,
}

impl Contained {
    fn try_wait(&self) -> Result<Option<i32>, String> {
        // SAFETY: the process handle is live.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => self.exit_code().map(Some),
            WAIT_TIMEOUT => Ok(None),
            _ => Err(os_error("cannot wait for WSL")),
        }
    }

    fn exit_code(&self) -> Result<i32, String> {
        let mut code = 0u32;
        // SAFETY: the process handle is live; code is writable.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
            return Err(os_error("cannot read the WSL exit status"));
        }
        // Windows exit statuses are 32-bit; keep the bit pattern.
        Ok(code as i32)
    }

    /// Terminates every process in the private job and reaps the child.
    fn terminate(&self) -> Result<(), String> {
        // SAFETY: the private job holds only processes started for this launch.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(os_error("cannot terminate the WSL route"));
        }
        // SAFETY: the process handle is live.
        unsafe { WaitForSingleObject(self.process.as_raw_handle(), REAP_WAIT_MS) };
        Ok(())
    }
}

/// Creates the system `wsl.exe` directly inside a fresh kill-on-close job,
/// inheriting exactly `stdio` (input, output, error).
fn spawn_contained(
    argv: &[String],
    stdio: [OwnedHandle; 3],
    flags: u32,
) -> Result<Contained, String> {
    let mut command = command_line(argv)?;
    let job = private_job()?;
    let jobs = [job.as_raw_handle()];
    let handles = stdio.each_ref().map(AsRawHandle::as_raw_handle);
    let mut attributes = AttributeList::new(2)?;
    // SAFETY: jobs and handles outlive CreateProcessW below.
    unsafe {
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = attributes.as_ptr();
    let mut information = PROCESS_INFORMATION::default();
    // SAFETY: every pointer is valid and NUL-terminated where required; the
    // command line buffer is mutable; the attribute list and the handle and
    // job arrays it references are alive for the call.
    let created = unsafe {
        CreateProcessW(
            command.application.as_ptr(),
            command.line.as_mut_ptr(),
            null(),
            null(),
            1,
            flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            command.environment.as_ptr().cast(),
            null(),
            &startup.StartupInfo,
            &mut information,
        )
    };
    if created == 0 {
        return Err(os_error(
            "cannot start WSL inside a private Job Object; refusing to launch",
        ));
    }
    // SAFETY: both handles are fresh and owned here; the thread is not needed.
    let process = unsafe { OwnedHandle::from_raw_handle(information.hProcess) };
    // SAFETY: as above.
    drop(unsafe { OwnedHandle::from_raw_handle(information.hThread) });
    drop(stdio);
    Ok(Contained { process, job })
}

static CANCELLED: AtomicBool = AtomicBool::new(false);
static CLEANED: AtomicBool = AtomicBool::new(false);
/// One host at a time owns the console handler state.
static HANDLER: Mutex<()> = Mutex::new(());

unsafe extern "system" fn on_console_event(event: u32) -> windows_sys::core::BOOL {
    match event {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => {
            CANCELLED.store(true, Ordering::SeqCst);
            1
        }
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => {
            CANCELLED.store(true, Ordering::SeqCst);
            // Returning ends the process; give supervision time to stop the guest.
            let started = Instant::now();
            while !CLEANED.load(Ordering::SeqCst) && started.elapsed() < CLOSE_WAIT {
                std::thread::sleep(Duration::from_millis(25));
            }
            1
        }
        _ => 0,
    }
}

/// Registers console cancellation for the lifetime of one host.
struct CancelGuard {
    _serial: MutexGuard<'static, ()>,
}

impl CancelGuard {
    fn install() -> Result<Self, String> {
        let serial = HANDLER
            .lock()
            .map_err(|_| "console cancellation state is poisoned")?;
        CANCELLED.store(false, Ordering::SeqCst);
        CLEANED.store(false, Ordering::SeqCst);
        // SAFETY: the handler is a static function valid for the process lifetime.
        if unsafe { SetConsoleCtrlHandler(Some(on_console_event), 1) } == 0 {
            return Err("cannot register console cancellation".into());
        }
        Ok(Self { _serial: serial })
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        CLEANED.store(true, Ordering::SeqCst);
        // SAFETY: removes the handler registered by install.
        unsafe { SetConsoleCtrlHandler(Some(on_console_event), 0) };
    }
}

struct ContainedLaunch {
    child: Contained,
    lifetime: Option<PipeWriter>,
}

impl RunningLaunch for ContainedLaunch {
    fn authorize(&mut self, line: &str) -> Result<(), String> {
        let lifetime = self
            .lifetime
            .as_mut()
            .ok_or("the lifetime pipe was already released")?;
        lifetime
            .write_all(line.as_bytes())
            .and_then(|()| lifetime.flush())
            .map_err(|error| format!("cannot authorize the guest launch: {error}"))
    }

    fn try_wait(&mut self) -> Result<Option<i32>, String> {
        self.child.try_wait()
    }

    fn release(&mut self) {
        self.lifetime.take();
    }

    fn terminate(&mut self) -> Result<(), String> {
        self.child.terminate()
    }
}

/// Drains one bounded pipe on a dedicated thread so a full pipe cannot
/// block the child. The thread ends at pipe EOF and returns what it read.
fn spawn_drain(reader: PipeReader) -> std::thread::JoinHandle<std::io::Result<Vec<u8>>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        reader
            .take(MAX_OUTPUT + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    })
}

/// Waits for a drain thread to finish and returns its bounded read. Only
/// called after the child process and its Job Object are closed, so every
/// pipe writer is gone, EOF has arrived, and the blocking join cannot hang.
fn join_drain(
    thread: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
) -> std::io::Result<Vec<u8>> {
    match thread.join() {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::other("the WSL probe drain thread failed")),
    }
}

/// Runs one hidden probe inside its own private job. It ends by `until`,
/// or with `cancellable` earlier on console cancellation; either way only
/// this probe's job is terminated.
pub(crate) fn probe_contained(
    argv: &[String],
    until: Instant,
    cancellable: bool,
) -> Result<String, ProbeFailure> {
    run_probe(argv, until, cancellable, false).map(|(stdout, _)| stdout)
}

/// A cancellable contained probe that also returns the decoded stderr of a
/// successful exit, which fails closed when stderr is incomplete or
/// undecodable. `wsl.exe` can warn there while still exiting with status 0.
pub(crate) fn probe_with_stderr(
    argv: &[String],
    until: Instant,
) -> Result<(String, String), ProbeFailure> {
    run_probe(argv, until, true, true)
}

/// The shared contained probe. Without `require_stderr`, stderr of a
/// successful exit is ignored and returned empty.
fn run_probe(
    argv: &[String],
    until: Instant,
    cancellable: bool,
    require_stderr: bool,
) -> Result<(String, String), ProbeFailure> {
    let cancelled = || cancellable && CANCELLED.load(Ordering::SeqCst);
    check_interruption(Some(until), &cancelled)?;
    let (stdout_reader, stdout_writer) = pipe()?;
    let (stderr_reader, stderr_writer) = pipe()?;
    // stdout and stderr stay separate pipes: the success path parses stdout
    // alone, and a failure diagnostic on stderr (where wsl.exe writes its
    // error codes) can never interleave with a legacy UTF-16LE stdout.
    // spawn_contained puts all three handles into the child's explicit
    // PROC_THREAD_ATTRIBUTE_HANDLE_LIST.
    let handles = [
        null_device()?,
        inheritable(OwnedHandle::from(stdout_writer))?,
        inheritable(OwnedHandle::from(stderr_writer))?,
    ];
    let child = checked_probe_step(until, &cancelled, || {
        spawn_contained(argv, handles, CREATE_NO_WINDOW).map_err(ProbeFailure::Failed)
    })?;
    // Drain both pipes concurrently so a full pipe cannot block the child.
    let stdout_drain = spawn_drain(stdout_reader);
    let stderr_drain = spawn_drain(stderr_reader);
    let code = loop {
        match checked_probe_step(until, &cancelled, || {
            child.try_wait().map_err(ProbeFailure::Failed)
        }) {
            Ok(Some(code)) => break code,
            Ok(None) => {
                std::thread::sleep(POLL.min(until.saturating_duration_since(Instant::now())));
            }
            Err(error) => {
                // Only this probe's private job is terminated.
                let _ = child.terminate();
                // Closing the Job Object handle kills any survivor, so both
                // pipes reach EOF and the drain threads can be reaped.
                drop(child);
                let _ = join_drain(stdout_drain);
                let _ = join_drain(stderr_drain);
                return Err(error);
            }
        }
    };
    // Close the process and Job Object handles before waiting on the drains:
    // kill-on-close then ends any descendant, no pipe writer can stay open,
    // and the blocking joins below can neither hang nor race a fixed timeout.
    drop(child);
    let stdout = join_drain(stdout_drain);
    let stderr = join_drain(stderr_drain);
    if code != 0 {
        // Keep the probe's own diagnostic text: a failed listing's stderr
        // (for example "no installed distributions" or the optional-component
        // error) is how read-only detection tells failure classes apart.
        // An unread or over-limit stream is incomplete evidence, so its text
        // must not be classified.
        let code = code as u32;
        let (Ok(stdout), Ok(stderr)) = (stdout, stderr) else {
            return Err(ProbeFailure::Failed(format!(
                "WSL probe exited with status {code} (cannot read WSL probe output)"
            )));
        };
        if stdout.len() as u64 > MAX_OUTPUT || stderr.len() as u64 > MAX_OUTPUT {
            return Err(ProbeFailure::Failed(format!(
                "WSL probe exited with status {code} (WSL probe exceeded the output limit)"
            )));
        }
        return Err(format_probe_failure_detail(code, &stdout, &stderr).into());
    }
    check_interruption(Some(until), &cancelled)?;
    let stdout =
        stdout.map_err(|_| ProbeFailure::Failed("cannot read WSL probe output".to_string()))?;
    if stdout.len() as u64 > MAX_OUTPUT {
        return Err(ProbeFailure::Failed(
            "WSL probe exceeded the output limit".to_string(),
        ));
    }
    let stderr = if require_stderr {
        let stderr = stderr
            .map_err(|_| ProbeFailure::Failed("cannot read WSL probe error output".to_string()))?;
        if stderr.len() as u64 > MAX_OUTPUT {
            return Err(ProbeFailure::Failed(
                "WSL probe exceeded the error output limit".to_string(),
            ));
        }
        Some(stderr)
    } else {
        None
    };
    checked_probe_step(until, &cancelled, || {
        let stdout = decode_output(&stdout).map_err(ProbeFailure::Failed)?;
        let stderr = match &stderr {
            Some(bytes) => decode_output(bytes).map_err(ProbeFailure::Failed)?,
            None => String::new(),
        };
        Ok((stdout, stderr))
    })
}

impl NativeHost {
    /// Registers console cancellation until the host is dropped.
    pub(super) fn new() -> Result<Self, String> {
        Ok(Self {
            _cancel: CancelGuard::install()?,
        })
    }
}

impl WslHost for NativeHost {
    fn probe(&self, argv: &[String], until: Instant) -> Result<String, ProbeFailure> {
        probe_contained(argv, until, true)
    }

    /// The confirming stop must run even after cancellation.
    fn stop(&self, argv: &[String]) -> Result<(), String> {
        probe_contained(argv, Instant::now() + STOP_LIMIT, false)
            .map(drop)
            .map_err(|error| error.to_string())
    }

    fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String> {
        let cancelled = || CANCELLED.load(Ordering::SeqCst);
        let (reader, writer) = pipe()?;
        let output = match spec.output {
            LaunchOutput::Inherit => standard(STD_OUTPUT_HANDLE)?,
            LaunchOutput::Stderr => standard(STD_ERROR_HANDLE)?,
        };
        // SAFETY: GetConsoleWindow has no preconditions.
        let console_window = !unsafe { GetConsoleWindow() }.is_null();
        let flags = console_creation_flags(console_window);
        let handles = [
            inheritable(OwnedHandle::from(reader))?,
            output,
            standard(STD_ERROR_HANDLE)?,
        ];
        match check_interruption(spec.deadline, &cancelled) {
            Err(ProbeFailure::Cancelled) => return Ok(LaunchOutcome::Cancelled),
            Err(ProbeFailure::TimedOut) => return Ok(LaunchOutcome::TimedOut),
            Err(error) => return Err(error.to_string()),
            Ok(()) => {}
        }
        let child = spawn_contained(&spec.argv, handles, flags)?;
        let mut running = ContainedLaunch {
            child,
            lifetime: Some(writer),
        };
        let mut stop_guest = || self.stop(&spec.stop_argv);
        supervise(
            &mut running,
            &spec.authorization,
            spec.deadline,
            RELEASE_GRACE,
            &cancelled,
            &mut stop_guest,
        )
    }
}
