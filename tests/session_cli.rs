//! `mars session` operator commands. Tests that need a real tmux server skip
//! (with a printed reason) on hosts without tmux >= 3.2.

use anyhow::{bail, ensure, Context, Result};
use git2::Repository;
use serde_json::Value;
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::FromRawFd,
        unix::{io::AsRawFd, process::CommandExt},
    },
    process::{Child, Command, ExitStatus, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mars");

struct Fixture {
    repo: TempDir,
    socket: String,
    tmux_available: bool,
}

impl Fixture {
    fn new(label: &str) -> Result<Self> {
        let repo = TempDir::new().context("tempdir")?;
        Repository::init(repo.path()).context("init repository")?;
        let socket = format!("mars-cli-{label}-{}", std::process::id());
        let tmux_available = tmux_version_ok();
        if !tmux_available {
            eprintln!("skipping real-tmux CLI test: tmux >= 3.2 is not available");
        }
        Ok(Self {
            repo,
            socket,
            tmux_available,
        })
    }

    /// `mars session <args>` against this fixture's repository. `--repo` goes
    /// before any `--` delimiter; after it, clap would hand it to the child.
    fn command(&self, args: &[&str]) -> Result<Command> {
        let repo = self.repo.path().to_str().context("utf8 path")?;
        let (options, trailing) = match args.iter().position(|argument| *argument == "--") {
            Some(index) => args.split_at(index),
            None => (args, &[][..]),
        };
        let mut command = Command::new(BIN);
        command
            .arg("session")
            .args(options)
            .args(["--repo", repo])
            .args(trailing)
            .env("MARS_TMUX_SOCKET", &self.socket)
            .env_remove("TMUX");
        Ok(command)
    }

    fn mars(&self, args: &[&str]) -> Result<Output> {
        self.command(args)?.output().context("run mars session")
    }

    /// The fixture's tmux server, for inspecting what MARS left there.
    fn tmux(&self, arguments: &[&str]) -> Option<String> {
        let output = Command::new(tmux_binary()?)
            .args(["-f", "/dev/null", "-L", &self.socket])
            .args(arguments)
            .env_clear()
            .env("HOME", std::env::var_os("HOME").unwrap_or_default())
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Workload PIDs of every session MARS lists, for teardown.
    fn workload_pids(&self) -> Vec<i32> {
        let Ok(output) = self.mars(&["list", "--all", "--json"]) else {
            return Vec::new();
        };
        serde_json::from_slice::<Value>(&output.stdout)
            .ok()
            .and_then(|rows| {
                rows.as_array().map(|rows| {
                    rows.iter()
                        .filter_map(|row| {
                            row["pid"].as_i64().and_then(|pid| i32::try_from(pid).ok())
                        })
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    fn ok(&self, args: &[&str]) -> Result<String> {
        let output = self.mars(args)?;
        ensure!(
            output.status.success(),
            "mars session {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn wait_for_logs(&self, agent: &str, needle: &str) -> Result<String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let logs = self.ok(&["logs", agent])?;
            if logs.contains(needle) {
                return Ok(logs);
            }
            if Instant::now() > deadline {
                bail!("timed out waiting for {needle:?} in logs:\n{logs}");
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Fixture {
    /// Reap every workload the test started, even after a failed assertion:
    /// stop through MARS (which escalates to SIGKILL), kill the server, then
    /// SIGKILL any recorded workload group that is somehow still there.
    fn drop(&mut self) {
        let pids = self.workload_pids();
        if let Ok(rows) = self.mars(&["list", "--json"]) {
            if let Ok(Value::Array(rows)) = serde_json::from_slice::<Value>(&rows.stdout) {
                for row in rows {
                    if let Some(agent) = row["agent_id"].as_str() {
                        let _ = self.mars(&["stop", agent, "--grace-seconds", "1"]);
                    }
                }
            }
        }
        let _ = self.tmux(&["kill-server"]);
        for pid in pids {
            // SAFETY: SIGKILL to PIDs this fixture's sessions reported; ESRCH is expected.
            unsafe {
                libc::killpg(pid, libc::SIGKILL);
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// A child process attached to a real pseudo-terminal.
struct Pty {
    master: File,
    child: Child,
    seen: String,
}

impl Pty {
    fn spawn(command: &mut Command) -> Result<Self> {
        let (mut master, mut slave) = (0, 0);
        let mut size = libc::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid out-pointers; the descriptors are wrapped immediately.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            )
        };
        ensure!(rc == 0, "openpty failed");
        // SAFETY: openpty returned two fresh descriptors that nothing else owns.
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        // SAFETY: master is a valid descriptor; O_NONBLOCK lets reads poll.
        unsafe {
            let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        command
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: setsid and TIOCSCTTY are async-signal-safe; they make the
        // slave the child's controlling terminal.
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }
        let child = command.spawn().context("spawn in pty")?;
        Ok(Self {
            master,
            child,
            seen: String::new(),
        })
    }

    fn pump(&mut self) {
        let mut buffer = [0u8; 4096];
        while let Ok(count) = self.master.read(&mut buffer) {
            if count == 0 {
                break;
            }
            self.seen
                .push_str(&String::from_utf8_lossy(&buffer[..count]));
        }
    }

    fn wait_for(&mut self, needle: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            self.pump();
            if self.seen.contains(needle) {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for {needle:?} on the terminal; saw {:?}",
                self.seen
            );
            thread::sleep(Duration::from_millis(25));
        }
    }

    fn type_text(&mut self, text: &str) -> Result<()> {
        self.master.write_all(text.as_bytes())?;
        Ok(())
    }

    fn wait_exit(&mut self) -> Result<ExitStatus> {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            self.pump();
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            ensure!(
                Instant::now() < deadline,
                "attach did not exit; saw {:?}",
                self.seen
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for Pty {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tmux_binary() -> Option<std::path::PathBuf> {
    if let Some(explicit) = std::env::var_os("MARS_TMUX_BIN") {
        return Some(explicit.into());
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|directory| directory.join("tmux"))
        .find(|candidate| candidate.is_file())
}

fn tmux_version_ok() -> bool {
    let Some(binary) = tmux_binary() else {
        return false;
    };
    let Ok(output) = Command::new(binary).arg("-V").output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let version = text.trim().trim_start_matches("tmux").trim();
    let version = version.strip_prefix("next-").unwrap_or(version);
    version == "master"
        || version
            .split_once('.')
            .and_then(|(major, minor)| {
                let minor: String = minor.chars().take_while(char::is_ascii_digit).collect();
                Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?))
            })
            .is_some_and(|version| version >= (3, 2))
}

#[test]
fn start_requires_the_explicit_uncontained_acknowledgement() -> Result<()> {
    let fixture = Fixture::new("ack")?;
    let output = fixture.mars(&["start", "--agent-id", "a1", "--", "sh"])?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--uncontained"), "{stderr}");
    assert!(stderr.contains("cgroup containment"), "{stderr}");
    Ok(())
}

#[test]
fn planned_backends_and_bad_inputs_are_refused_before_touching_tmux() -> Result<()> {
    let fixture = Fixture::new("bad")?;
    let output = fixture.mars(&["list", "--backend", "container"])?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("planned but not implemented"));

    let output = fixture.mars(&["send", "a1", "--key", "F12"])?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unsupported key"));

    let output = fixture.mars(&["start", "--agent-id", "bad:id", "--uncontained", "--", "sh"])?;
    assert!(!output.status.success());
    Ok(())
}

#[test]
fn start_rejects_a_working_directory_outside_the_repository() -> Result<()> {
    let fixture = Fixture::new("cwd")?;
    if !fixture.tmux_available {
        return Ok(());
    }
    let outside = TempDir::new()?;
    let output = fixture.mars(&[
        "start",
        "--agent-id",
        "a1",
        "--uncontained",
        "--cwd",
        outside.path().to_str().context("utf8 path")?,
        "--",
        "sh",
    ])?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("outside the repository"));
    Ok(())
}

#[test]
fn full_interactive_session_lifecycle_through_the_cli() -> Result<()> {
    let fixture = Fixture::new("life")?;
    if !fixture.tmux_available {
        return Ok(());
    }
    assert!(fixture.ok(&["list"])?.contains("no sessions"));

    let started = fixture.ok(&[
        "start",
        "--agent-id",
        "worker-1",
        "--run-id",
        "run-7",
        "--uncontained",
        "--",
        "sh",
        "-c",
        "echo ready; cat",
    ])?;
    assert!(started.contains("started agent worker-1"), "{started}");
    assert!(
        started.contains("mars session attach worker-1"),
        "{started}"
    );
    fixture.wait_for_logs("worker-1", "ready")?;

    let listing: Value = serde_json::from_str(&fixture.ok(&["list", "--json"])?)?;
    let rows = listing.as_array().context("array")?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["agent_id"], "worker-1");
    assert_eq!(rows[0]["run_id"], "run-7");
    assert_eq!(rows[0]["state"], "running");
    assert_eq!(rows[0]["recorded"], true);
    assert_eq!(rows[0]["backend"], "tmux");
    assert!(fixture.ok(&["list"])?.contains("worker-1"));

    // Duplicate agent ids are refused while the first session lives.
    let duplicate = fixture.mars(&[
        "start",
        "--agent-id",
        "worker-1",
        "--uncontained",
        "--",
        "cat",
    ])?;
    assert!(!duplicate.status.success());

    fixture.ok(&["send", "worker-1", "typed-by-operator"])?;
    fixture.wait_for_logs("worker-1", "typed-by-operator")?;
    fixture.ok(&["send", "worker-1", "--key", "ctrl-d"])?;

    let attach = fixture.ok(&["attach", "worker-1", "--read-only", "--print-command"])?;
    assert!(attach.contains("attach-session -E -r"), "{attach}");
    assert!(attach.contains("env -u TMUX"), "{attach}");
    assert!(attach.contains("destroy-unattached"), "{attach}");
    assert!(!fixture
        .mars(&["attach", "missing", "--print-command"])?
        .status
        .success());

    fixture.ok(&["stop", "worker-1"])?;
    assert!(fixture.ok(&["list"])?.contains("no sessions"));
    let all: Value = serde_json::from_str(&fixture.ok(&["list", "--all", "--json"])?)?;
    assert_eq!(all[0]["state"], "stopped");
    // Stopping again is idempotent; an unknown agent is an error.
    fixture.ok(&["stop", "worker-1"])?;
    assert!(!fixture.mars(&["stop", "never-started"])?.status.success());
    Ok(())
}

#[test]
fn pause_resume_and_lost_session_reporting() -> Result<()> {
    let fixture = Fixture::new("pause")?;
    if !fixture.tmux_available {
        return Ok(());
    }
    fixture.ok(&[
        "start",
        "--agent-id",
        "w1",
        "--uncontained",
        "--",
        "sh",
        "-c",
        "echo up; sleep 60",
    ])?;
    fixture.wait_for_logs("w1", "up")?;
    fixture.ok(&["pause", "w1"])?;
    assert!(fixture.ok(&["list"])?.contains("paused"));
    assert!(!fixture.mars(&["pause", "w1"])?.status.success());
    fixture.ok(&["resume", "w1"])?;
    assert!(fixture.ok(&["list"])?.contains("running"));

    // Simulate a multiplexer restart: the server dies, the record remains.
    let tmux = tmux_binary().context("tmux")?;
    Command::new(tmux)
        .args(["-L", &fixture.socket, "kill-server"])
        .status()?;
    let listing: Value = serde_json::from_str(&fixture.ok(&["list", "--json"])?)?;
    assert_eq!(listing[0]["state"], "lost");
    assert!(fixture.mars(&["logs", "w1"])?.status.code() != Some(0));
    fixture.ok(&["stop", "w1"])?;
    Ok(())
}

#[test]
fn attach_and_detach_through_a_real_terminal_without_importing_credentials() -> Result<()> {
    let fixture = Fixture::new("attach")?;
    if !fixture.tmux_available {
        return Ok(());
    }
    fixture.ok(&[
        "start",
        "--agent-id",
        "worker",
        "--uncontained",
        "--",
        "sh",
        "-c",
        "echo readymarker; cat",
    ])?;
    fixture.wait_for_logs("worker", "readymarker")?;

    let mut attach = fixture.command(&["attach", "worker"])?;
    attach
        .env("TERM", "xterm-256color")
        .env("SSH_AUTH_SOCK", "/nonexistent/sentinel-agent.sock")
        .env("KRB5CCNAME", "FILE:/nonexistent/sentinel-krb");
    let mut pty = Pty::spawn(&mut attach)?;
    pty.wait_for("readymarker")?;

    // The view session exists while attached and holds none of the caller's
    // credentials, neither in its own nor the server's global environment.
    let sessions = fixture
        .tmux(&["list-sessions", "-F", "#{session_name}"])
        .context("tmux")?;
    let view = sessions
        .lines()
        .find(|name| name.contains("~view~"))
        .context("no view session while attached")?
        .to_owned();
    for scope in [
        vec!["show-environment", "-t", &view],
        vec!["show-environment", "-g"],
    ] {
        let environment = fixture.tmux(&scope).context("tmux")?;
        assert!(
            !environment.contains("sentinel"),
            "{scope:?}: {environment}"
        );
    }

    pty.type_text("typed-in-attach\r")?;
    fixture.wait_for_logs("worker", "typed-in-attach")?;

    // Detach with the tmux prefix + d: the client exits cleanly, the view is
    // destroyed, and the agent keeps running.
    pty.type_text("\u{2}d")?;
    let status = pty.wait_exit()?;
    assert!(status.success(), "{status:?}; saw {:?}", pty.seen);
    let deadline = Instant::now() + Duration::from_secs(10);
    while fixture
        .tmux(&["list-sessions", "-F", "#{session_name}"])
        .is_some_and(|names| names.contains("~view~"))
    {
        ensure!(
            Instant::now() < deadline,
            "view session was not destroyed after detach"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let listing: Value = serde_json::from_str(&fixture.ok(&["list", "--json"])?)?;
    assert_eq!(listing[0]["state"], "running");

    // A read-only attachment cannot type into the agent.
    let mut read_only = fixture.command(&["attach", "worker", "--read-only"])?;
    read_only.env("TERM", "xterm-256color");
    let mut pty = Pty::spawn(&mut read_only)?;
    pty.wait_for("readymarker")?;
    pty.type_text("must-not-arrive\r")?;
    thread::sleep(Duration::from_millis(600));
    assert!(!fixture.ok(&["logs", "worker"])?.contains("must-not-arrive"));
    pty.type_text("\u{2}d")?;
    assert!(pty.wait_exit()?.success());
    Ok(())
}

#[test]
fn two_repositories_operate_independently_on_one_tmux_server() -> Result<()> {
    let first = Fixture::new("multi-a")?;
    if !first.tmux_available {
        return Ok(());
    }
    let mut second = Fixture::new("multi-b")?;
    // Same server, different repository (and so a different project).
    second.socket = first.socket.clone();
    first.ok(&[
        "start",
        "--agent-id",
        "w1",
        "--uncontained",
        "--",
        "sh",
        "-c",
        "echo from-a; cat",
    ])?;
    second.ok(&[
        "start",
        "--agent-id",
        "w1",
        "--uncontained",
        "--",
        "sh",
        "-c",
        "echo from-b; cat",
    ])?;
    first.wait_for_logs("w1", "from-a")?;
    second.wait_for_logs("w1", "from-b")?;
    assert!(!first.ok(&["logs", "w1"])?.contains("from-b"));
    second.ok(&["send", "w1", "to-b-only"])?;
    second.wait_for_logs("w1", "to-b-only")?;
    assert!(!first.ok(&["logs", "w1"])?.contains("to-b-only"));
    second.ok(&["stop", "w1"])?;
    assert!(first.ok(&["list"])?.contains("w1"));
    first.ok(&["stop", "w1"])?;
    Ok(())
}

#[test]
fn the_default_tmux_socket_is_refused() -> Result<()> {
    let mut fixture = Fixture::new("sock")?;
    fixture.socket = "default".to_owned();
    let output = fixture.mars(&["list"])?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("not MARS-owned"));
    Ok(())
}

/// Managed launch registers the workload in the agent registry, which needs
/// the Linux process-incarnation identity.
#[cfg(target_os = "linux")]
#[test]
fn managed_launch_registers_reattaches_and_unregisters() -> Result<()> {
    let fixture = Fixture::new("managed")?;
    if !fixture.tmux_available {
        return Ok(());
    }
    fixture.ok(&[
        "start",
        "--agent-id",
        "m1",
        "--uncontained",
        "--role",
        "worker",
        "--run-id",
        "run-m",
        "--task-id",
        "task-m",
        "--",
        "sh",
        "-c",
        "echo managed-up; cat",
    ])?;
    fixture.wait_for_logs("m1", "managed-up")?;
    let agents = Command::new(BIN)
        .args([
            "agents",
            "list",
            "--repo",
            fixture.repo.path().to_str().context("utf8")?,
        ])
        .output()?;
    assert!(
        String::from_utf8_lossy(&agents.stdout).contains("run-m"),
        "{}{}",
        String::from_utf8_lossy(&agents.stdout),
        String::from_utf8_lossy(&agents.stderr)
    );

    // A restarted supervisor finds the registered workload and leaves it alone.
    let report: Value = serde_json::from_str(&fixture.ok(&["reattach", "--json"])?)?;
    assert_eq!(report["sessions"][0]["outcome"], "already_registered");

    fixture.ok(&["stop", "m1"])?;
    let agents = Command::new(BIN)
        .args([
            "agents",
            "list",
            "--repo",
            fixture.repo.path().to_str().context("utf8")?,
        ])
        .output()?;
    assert!(!String::from_utf8_lossy(&agents.stdout).contains("run-m"));
    Ok(())
}

/// Where the registry cannot identify process incarnations, a managed launch
/// fails closed and leaves nothing running.
#[cfg(not(target_os = "linux"))]
#[test]
fn managed_launch_fails_closed_without_process_identity() -> Result<()> {
    let fixture = Fixture::new("managed")?;
    if !fixture.tmux_available {
        return Ok(());
    }
    let output = fixture.mars(&[
        "start",
        "--agent-id",
        "m1",
        "--uncontained",
        "--role",
        "worker",
        "--run-id",
        "run-m",
        "--task-id",
        "task-m",
        "--",
        "sh",
        "-c",
        "sleep 60",
    ])?;
    assert!(!output.status.success());
    assert!(fixture.ok(&["list"])?.contains("no sessions"));
    assert!(fixture
        .tmux(&["list-panes", "-a"])
        .is_none_or(|panes| panes.trim().is_empty()));
    Ok(())
}
