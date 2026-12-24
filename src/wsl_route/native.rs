//! The only host-dependent part of the WSL route; never used by unit tests.
//!
//! Every `wsl.exe` process starts suspended, joins a private kill-on-close
//! Job Object, and only then runs. Launcher exit therefore terminates the
//! Windows side, and the closed lifetime pipe makes the guest wrapper stop
//! its owned workload. Assignment failure refuses the launch (fail closed).

use super::{
    distributions::decode_output, supervise, LaunchOutcome, LaunchOutput, LaunchSpec,
    RunningLaunch, WslHost,
};
use std::{
    ffi::OsString,
    io::{IsTerminal, Read},
    mem::size_of,
    os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Child, ChildStdin, Command, Stdio},
    ptr::null,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Mutex,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    System::{
        Console::{
            SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT,
            CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        },
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
        },
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        SystemInformation::GetSystemDirectoryW,
        Threading::{OpenThread, ResumeThread, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME},
    },
};

pub(super) struct NativeHost;

const MAX_OUTPUT: u64 = 256 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for the guest watcher to stop the workload after the pipe closes.
const RELEASE_GRACE: Duration = Duration::from_secs(10);
/// Windows allows about five seconds after a console close event.
const CLOSE_WAIT: Duration = Duration::from_millis(4500);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

fn command(argv: &[String]) -> Result<Command, String> {
    let (first, rest) = argv.split_first().ok_or("empty WSL command")?;
    if first != super::WSL {
        return Err("route commands must start with wsl.exe".into());
    }
    let mut command = Command::new(system_wsl()?);
    command.args(rest).env("WSL_UTF8", "1");
    Ok(command)
}

/// A private, non-inheritable job that kills its processes when closed.
fn private_job() -> Result<OwnedHandle, String> {
    // SAFETY: null attributes and name create a private job.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(format!(
            "cannot create a Job Object: {}",
            std::io::Error::last_os_error()
        ));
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
        return Err(format!(
            "cannot configure the Job Object: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(job)
}

/// Resumes every thread of a suspended child; at least one must exist.
fn resume(pid: u32) -> Result<(), String> {
    // SAFETY: a thread snapshot of all processes; the handle is checked.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err("cannot enumerate WSL launcher threads".into());
    }
    // SAFETY: the snapshot handle is fresh and owned here.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut resumed = 0;
    // SAFETY: entry is a correctly sized THREADENTRY32.
    let mut more = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: opening a thread by id; the result is checked.
            let thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
            if thread.is_null() {
                return Err("cannot open a suspended WSL launcher thread".into());
            }
            // SAFETY: the thread handle is fresh and owned here.
            let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
            // SAFETY: the handle carries THREAD_SUSPEND_RESUME.
            if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
                return Err("cannot resume the WSL launcher".into());
            }
            resumed += 1;
        }
        // SAFETY: as for Thread32First.
        more = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) } != 0;
    }
    if resumed == 0 {
        return Err("the suspended WSL launcher has no threads".into());
    }
    Ok(())
}

/// Starts `command` suspended, contains it in a private job, then resumes it.
fn spawn_contained(command: &mut Command, flags: u32) -> Result<(Child, OwnedHandle), String> {
    let job = private_job()?;
    let mut child = command
        .creation_flags(flags | CREATE_SUSPENDED)
        .spawn()
        .map_err(|error| format!("cannot start WSL: {error}"))?;
    // SAFETY: both handles are live; the child has not run any code yet.
    let assigned = unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) };
    if assigned == 0 {
        let error = std::io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "cannot contain WSL in a Job Object ({error}); refusing to launch"
        ));
    }
    if let Err(error) = resume(child.id()) {
        // Closing the job kills the still-suspended child.
        drop(job);
        let _ = child.wait();
        return Err(error);
    }
    Ok((child, job))
}

static CANCELLED: AtomicBool = AtomicBool::new(false);
static CLEANED: AtomicBool = AtomicBool::new(false);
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

/// Registers console cancellation for the duration of one launch.
struct CancelGuard;

impl CancelGuard {
    fn install() -> Result<Self, String> {
        CANCELLED.store(false, Ordering::SeqCst);
        CLEANED.store(false, Ordering::SeqCst);
        // SAFETY: the handler is a static function valid for the process lifetime.
        if unsafe { SetConsoleCtrlHandler(Some(on_console_event), 1) } == 0 {
            return Err("cannot register console cancellation".into());
        }
        Ok(Self)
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
    child: Child,
    job: OwnedHandle,
    lifetime: Option<ChildStdin>,
}

impl RunningLaunch for ContainedLaunch {
    fn try_wait(&mut self) -> Result<Option<i32>, String> {
        self.child
            .try_wait()
            .map(|status| status.map(|status| status.code().unwrap_or(1)))
            .map_err(|error| format!("cannot wait for the WSL route: {error}"))
    }

    fn release(&mut self) {
        self.lifetime.take();
    }

    fn terminate(&mut self) -> Result<(), String> {
        // SAFETY: the private job holds only processes started for this launch.
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(format!(
                "cannot terminate the WSL route: {}",
                std::io::Error::last_os_error()
            ));
        }
        let _ = self.child.wait();
        Ok(())
    }
}

impl WslHost for NativeHost {
    fn probe(&self, argv: &[String]) -> Result<String, String> {
        let mut command = command(argv)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let (mut child, job) = spawn_contained(&mut command, CREATE_NO_WINDOW)?;
        let stdout = child
            .stdout
            .take()
            .ok_or("WSL probe output pipe unavailable")?;
        let (sender, receiver) = mpsc::sync_channel(1);
        // Drain concurrently so a full pipe cannot deadlock try_wait.
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout.take(MAX_OUTPUT + 1).read_to_end(&mut bytes);
            let _ = sender.send(result.map(|_| bytes));
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < PROBE_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                result => {
                    // Only this probe's private job is terminated.
                    // SAFETY: the job is owned and live.
                    unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
                    let _ = child.wait();
                    return Err(match result {
                        Err(error) => format!("cannot wait for WSL probe: {error}"),
                        _ => "WSL probe timed out".into(),
                    });
                }
            }
        };
        drop(job);
        if !status.success() {
            return Err(format!("WSL probe exited with {status}"));
        }
        let bytes = receiver
            .recv_timeout(Duration::from_millis(250))
            .map_err(|_| "WSL probe output unavailable")?
            .map_err(|_| "cannot read WSL probe output")?;
        if bytes.len() as u64 > MAX_OUTPUT {
            return Err("WSL probe exceeded the output limit".into());
        }
        decode_output(&bytes)
    }

    fn launch(&self, spec: &LaunchSpec) -> Result<LaunchOutcome, String> {
        let mut launcher = command(&spec.argv)?;
        launcher.stdin(Stdio::piped()).stderr(Stdio::inherit());
        match spec.output {
            LaunchOutput::Inherit => launcher.stdout(Stdio::inherit()),
            LaunchOutput::Stderr => launcher.stdout(Stdio::from(std::io::stderr())),
        };
        // With an attached console the child shares it and opens no window.
        // Without one, a console child would allocate a visible window.
        let flags = if std::io::stdout().is_terminal() || std::io::stderr().is_terminal() {
            0
        } else {
            CREATE_NO_WINDOW
        };
        // One supervised launch at a time owns the console handler state.
        let _serial = HANDLER
            .lock()
            .map_err(|_| "console cancellation state is poisoned")?;
        let _cancel = CancelGuard::install()?;
        let (mut child, job) = spawn_contained(&mut launcher, flags)?;
        let lifetime = child.stdin.take();
        let mut running = ContainedLaunch {
            child,
            job,
            lifetime,
        };
        let mut stop_guest = || {
            if let Some(stop) = &spec.stop_argv {
                let _ = self.probe(stop);
            }
        };
        supervise(
            &mut running,
            spec.timeout,
            RELEASE_GRACE,
            &|| CANCELLED.load(Ordering::SeqCst),
            &mut stop_guest,
        )
    }
}
