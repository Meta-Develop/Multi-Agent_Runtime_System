//! The only host-dependent part of the WSL route; never used by unit tests.

use super::{LaunchOutput, WslHost};
use std::{
    io::{IsTerminal, Read},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

pub(super) struct NativeHost;

const MAX_OUTPUT: u64 = 256 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Never resolve wsl.exe through a checkout or ambient PATH.
fn system_wsl() -> Result<PathBuf, String> {
    let root = std::env::var_os("SystemRoot").ok_or("Windows system root is unavailable")?;
    let executable = PathBuf::from(root).join("System32").join("wsl.exe");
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
    command.args(rest).stdin(Stdio::null());
    Ok(command)
}

impl WslHost for NativeHost {
    fn probe(&self, argv: &[String]) -> Result<String, String> {
        let mut child = command(argv)?
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|error| format!("cannot start WSL probe: {error}"))?;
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
                    // Only the exact child created here is terminated.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(match result {
                        Err(error) => format!("cannot wait for WSL probe: {error}"),
                        _ => "WSL probe timed out".into(),
                    });
                }
            }
        };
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
        String::from_utf8(bytes).map_err(|_| "WSL probe output is not UTF-8".into())
    }

    fn launch(&self, argv: &[String], output: LaunchOutput) -> Result<i32, String> {
        let mut launcher = command(argv)?;
        launcher.stderr(Stdio::inherit());
        match output {
            LaunchOutput::Inherit => launcher.stdout(Stdio::inherit()),
            LaunchOutput::Stderr => launcher.stdout(Stdio::from(std::io::stderr())),
        };
        // With an attached console the child shares it and opens no window.
        // Without one, a console child would allocate a visible window.
        if !(std::io::stdout().is_terminal() || std::io::stderr().is_terminal()) {
            launcher.creation_flags(CREATE_NO_WINDOW);
        }
        let status = launcher
            .status()
            .map_err(|error| format!("cannot launch WSL route: {error}"))?;
        Ok(status.code().unwrap_or(1))
    }
}
