//! Session shim: the process tmux sees as a pane's command.
//!
//! tmux reacts to its pane child being stopped by sending `SIGCONT`, so a
//! workload that is the pane child cannot stay paused. The shim is the pane
//! child instead; it runs the workload as a child in its **own process group**
//! that owns the terminal foreground, and never stops itself. Pausing the
//! workload's group is then invisible to tmux and persists until resumed.
//!
//! The workload is started with `execvp` semantics (no shell, no builtins),
//! `SIGTERM`/`SIGHUP`/`SIGQUIT` received by the shim are forwarded to the
//! workload's group, and the shim exits with the workload's status (`128 + n`
//! for death by signal `n`, 127/126 when it cannot be executed).

use std::{ffi::OsString, io};

/// First argument that selects shim mode in the `mars` binary.
pub const SHIM_ARG: &str = "__mars_session_shim__";
pub(super) const ATTACH_ARG: &str = "__mars_tmux_attach__";

/// Run the shim when the process was started in shim mode.
///
/// Returns `Ok(false)` for ordinary invocations. In shim mode this never
/// returns: it exits with the workload's status.
pub fn maybe_run_shim_from_args() -> io::Result<bool> {
    let mut args = std::env::args_os();
    let _program = args.next();
    match args.next() {
        Some(marker) if marker == SHIM_ARG => {}
        Some(marker) if marker == ATTACH_ARG => {
            return super::tmux::run_attach(args.collect()).map_err(io::Error::other);
        }
        _ => return Ok(false),
    }
    let argv: Vec<OsString> = args.collect();
    run(argv)
}

#[cfg(not(unix))]
fn run(_argv: Vec<OsString>) -> io::Result<bool> {
    Err(io::Error::other("the session shim requires a Unix host"))
}

#[cfg(unix)]
fn run(argv: Vec<OsString>) -> io::Result<bool> {
    use std::{
        os::unix::process::CommandExt,
        process::Command,
        sync::atomic::{AtomicI32, Ordering},
    };

    static CHILD_GROUP: AtomicI32 = AtomicI32::new(0);
    static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

    extern "C" fn forward(signal: libc::c_int) {
        let group = CHILD_GROUP.load(Ordering::SeqCst);
        if group > 1 {
            // SAFETY: killpg is async-signal-safe and takes plain integers.
            unsafe { libc::killpg(group, signal) };
        } else {
            PENDING_SIGNAL.store(signal, Ordering::SeqCst);
        }
    }

    let Some((program, arguments)) = argv.split_first() else {
        eprintln!("mars session shim: no command given");
        std::process::exit(2);
    };

    // SAFETY: installing handlers and dispositions with valid signal numbers;
    // `forward` only performs async-signal-safe operations.
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            libc::signal(
                signal,
                forward as extern "C" fn(libc::c_int) as libc::sighandler_t,
            );
        }
        // The shim becomes a background process once it hands over the
        // terminal; it must not be stopped by terminal access.
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        libc::signal(libc::SIGTTIN, libc::SIG_IGN);
    }

    let mut command = Command::new(program);
    command.args(arguments);
    // SAFETY: the closure only calls async-signal-safe libc functions.
    unsafe {
        command.pre_exec(|| {
            // Own process group, owning the terminal foreground. SIGTTOU is
            // still ignored here (inherited), so tcsetpgrp cannot stop us.
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::isatty(libc::STDIN_FILENO) == 1
                && libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp()) != 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::signal(libc::SIGTTOU, libc::SIG_DFL);
            libc::signal(libc::SIGTTIN, libc::SIG_DFL);
            Ok(())
        });
    }
    let child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            eprintln!(
                "mars session shim: failed to execute {}: {error}",
                program.to_string_lossy()
            );
            let code = if error.kind() == io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            std::process::exit(code);
        }
    };
    let pid = libc::pid_t::try_from(child.id())
        .map_err(|_| io::Error::other("workload PID does not fit pid_t"))?;
    if pid > 1 {
        // SAFETY: both processes set the group; the loser gets a harmless error.
        unsafe { libc::setpgid(pid, pid) };
        CHILD_GROUP.store(pid, Ordering::SeqCst);
        let pending = PENDING_SIGNAL.swap(0, Ordering::SeqCst);
        if pending != 0 {
            // SAFETY: valid group and signal number.
            unsafe { libc::killpg(pid, pending) };
        }
    }

    // Observe exit without reaping. The zombie retains its PID and PGID and
    // remains a child of this shim while any descendants in its group live.
    // A restarted backend can therefore still discover and verify the group.
    loop {
        // SAFETY: siginfo_t is an integer/pointer record, valid when zeroed.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid observes our child; WNOWAIT deliberately retains it.
        let waited = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if waited == 0 {
            break;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return Err(io::Error::last_os_error());
        }
    }
    loop {
        match super::process::ProcessTable::snapshot() {
            Ok(table) if table.group_members(pid as u32).is_empty() => break,
            // Keep the anchor if process inspection fails; do not abandon an
            // unverified group simply because ps was temporarily unavailable.
            _ => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
    // Stop forwarding before reaping the leader can free its process-group ID.
    CHILD_GROUP.store(0, Ordering::SeqCst);
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: reap our child only after all live group members are gone.
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        if libc::WIFEXITED(status) {
            std::process::exit(libc::WEXITSTATUS(status));
        }
        if libc::WIFSIGNALED(status) {
            std::process::exit(128 + libc::WTERMSIG(status));
        }
    }
}
