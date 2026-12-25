//! `mars session` operator commands. Tests that need a real tmux server skip
//! (with a printed reason) on hosts without tmux >= 3.2.

#![cfg(unix)]

use anyhow::{bail, ensure, Context, Result};
use git2::Repository;
use multi_agent_runtime_system::execution_backend::TmuxConfig;
use serde_json::Value;
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::FromRawFd,
        unix::{fs::PermissionsExt, io::AsRawFd, process::CommandExt},
    },
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mars");

struct Endpoint {
    runtime: TempDir,
    label: String,
}

impl Endpoint {
    fn new(label: &str) -> Result<Self> {
        Ok(Self {
            runtime: tempfile::Builder::new()
                .prefix("mt-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in("/tmp")?,
            label: format!("mars-cli-{label}"),
        })
    }

    fn config(&self) -> Result<TmuxConfig> {
        let binary = tmux_binary().context("tmux unavailable")?;
        TmuxConfig::new(binary, &self.label)?.with_runtime_dir(self.runtime.path())
    }

    fn tmux(&self, arguments: &[&str]) -> Result<Output> {
        let config = self.config()?;
        let socket = config.socket_path()?;
        Command::new(config.binary)
            .args(["-N", "-f", "/dev/null", "-S"])
            .arg(socket)
            .args(arguments)
            .env_clear()
            .output()
            .context("run tmux against disposable endpoint")
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // The runtime directory was created uniquely for this endpoint and
        // only these fixtures can start a server here.
        let _ = self.tmux(&["kill-server"]);
    }
}

struct Fixture {
    repo: Arc<TempDir>,
    endpoint: Arc<Endpoint>,
    tmux_available: bool,
}

impl Fixture {
    fn new(label: &str) -> Result<Self> {
        let repo = TempDir::new().context("tempdir")?;
        Repository::init(repo.path()).context("init repository")?;
        let tmux_available = tmux_version_ok();
        if !tmux_available {
            eprintln!("skipping real-tmux CLI test: tmux >= 3.2 is not available");
        }
        Ok(Self {
            repo: Arc::new(repo),
            endpoint: Arc::new(Endpoint::new(label)?),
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
            .env("MARS_TMUX_SOCKET", &self.endpoint.label)
            .env("MARS_TMUX_RUNTIME_DIR", self.endpoint.runtime.path())
            .env_remove("TMUX");
        Ok(command)
    }

    fn mars(&self, args: &[&str]) -> Result<Output> {
        self.command(args)?.output().context("run mars session")
    }

    /// The fixture's tmux server, for inspecting what MARS left there.
    fn tmux(&self, arguments: &[&str]) -> Option<String> {
        let output = self.endpoint.tmux(arguments).ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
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
    fn drop(&mut self) {
        if let Ok(rows) = self.mars(&["list", "--json"]) {
            if let Ok(Value::Array(rows)) = serde_json::from_slice::<Value>(&rows.stdout) {
                for row in rows {
                    if let Some(agent) = row["agent_id"].as_str() {
                        let _ = self.mars(&["stop", agent, "--grace-seconds", "1"]);
                    }
                }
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
                // Darwin takes *mut winsize; Linux takes *const winsize.
                &raw mut size,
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
    let output = fixture.mars(&[
        "start",
        "--agent-id",
        "a1",
        "--uncontained",
        "--task-id",
        "task-1",
        "--",
        "cat",
    ])?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--role"));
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
    assert!(
        attach.contains("attach-session") && attach.contains("-r"),
        "{attach}"
    );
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
    let duplicate_resume = fixture.mars(&["resume", "w1"])?;
    assert!(!duplicate_resume.status.success());
    assert!(String::from_utf8_lossy(&duplicate_resume.stderr).contains("it is running"));

    // Simulate a multiplexer restart: the server dies, the record remains.
    assert!(fixture.endpoint.tmux(&["kill-server"])?.status.success());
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
    second.endpoint = Arc::clone(&first.endpoint);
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
    let fixture = Fixture::new("sock")?;
    let output = fixture
        .command(&["list"])?
        .env("MARS_TMUX_SOCKET", "default")
        .env("PATH", "")
        .env_remove("MARS_TMUX_BIN")
        .output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("not MARS-owned"));
    Ok(())
}

#[test]
fn the_same_agent_on_two_endpoints_has_two_independent_records() -> Result<()> {
    let first = Fixture::new("duplicate-a")?;
    if !first.tmux_available {
        return Ok(());
    }
    let mut second = Fixture::new("duplicate-b")?;
    second.repo = Arc::clone(&first.repo);
    for (fixture, command) in [
        (&first, "echo endpoint-a; exec cat"),
        (&second, "echo endpoint-b; exec cat"),
    ] {
        fixture.ok(&[
            "start",
            "--agent-id",
            "same",
            "--uncontained",
            "--",
            "sh",
            "-c",
            command,
        ])?;
    }
    first.wait_for_logs("same", "endpoint-a")?;
    second.wait_for_logs("same", "endpoint-b")?;
    let before: Value = serde_json::from_str(&second.ok(&["list", "--all", "--json"])?)?;
    first.ok(&["stop", "same"])?;
    let stopped: Value = serde_json::from_str(&first.ok(&["list", "--all", "--json"])?)?;
    let live: Value = serde_json::from_str(&second.ok(&["list", "--all", "--json"])?)?;
    assert_eq!(stopped[0]["state"], "stopped");
    assert_eq!(live[0]["state"], "running");
    assert_eq!(live, before);
    assert_ne!(live[0]["generation"], stopped[0]["generation"]);
    Ok(())
}

/// Managed launch registers the workload in the agent registry, which needs
/// the Linux process-incarnation identity.
#[cfg(target_os = "linux")]
#[test]
fn managed_launch_registers_reattaches_and_unregisters() -> Result<()> {
    use multi_agent_runtime_system::{
        agent_lifecycle::{AgentListFilter, AgentRegistry},
        execution_backend::{
            project_id_for_repo, ExecutionBackend, ManagedSessions, ReattachOutcome, TmuxBackend,
        },
    };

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

    // Remove only the fixture's registry entry and recover from the durable
    // session record through the entry point used by supervisor resume.
    let registry = AgentRegistry::open(fixture.repo.path())?;
    let registered = registry.list(&AgentListFilter::default())?;
    assert_eq!(registered.len(), 1);
    let original = &registered[0];
    registry.unregister(original.pid, &original.process_start_time)?;
    assert!(registry.list(&AgentListFilter::default())?.is_empty());
    let recovered = ManagedSessions::recover_run(fixture.repo.path(), "run-m")?;
    assert_eq!(recovered.sessions.len(), 1);
    assert_eq!(recovered.sessions[0].outcome, ReattachOutcome::Reregistered);
    let registered = registry.list(&AgentListFilter::default())?;
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].pid, original.pid);
    assert_eq!(
        registered[0].process_start_time,
        original.process_start_time
    );

    // Simulate the earlier crash window after the exact generation was
    // activated but before the launch response and process identity were saved.
    let project = project_id_for_repo(fixture.repo.path())?;
    let backend = TmuxBackend::new(fixture.endpoint.config()?, &project)?;
    let path = registry
        .repo()
        .join(".mars/sessions")
        .join(project)
        .join(backend.instance_id()?)
        .join("m1.json");
    let mut pending: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    pending["status"] = Value::String("launching".into());
    pending["target"] = Value::String(String::new());
    pending["pid"] = Value::Null;
    pending["managed"]["registered_pid"] = Value::Null;
    pending["managed"]["registered_start_time"] = Value::Null;
    std::fs::write(&path, serde_json::to_vec(&pending)?)?;
    registry.unregister(original.pid, &original.process_start_time)?;
    let recovered = ManagedSessions::recover_run(fixture.repo.path(), "run-m")?;
    assert_eq!(recovered.sessions[0].outcome, ReattachOutcome::Reregistered);
    let finalized: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
    assert_eq!(finalized["status"], "active");
    assert_eq!(finalized["pid"], original.pid);
    assert_eq!(finalized["generation"], pending["generation"]);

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

#[cfg(target_os = "linux")]
#[test]
fn agents_stop_uses_the_recorded_backend_and_reaps_descendants() -> Result<()> {
    let fixture = Fixture::new("registry-stop")?;
    if !fixture.tmux_available {
        return Ok(());
    }
    fixture.ok(&[
        "start", "--agent-id", "m1", "--uncontained", "--role", "worker",
        "--run-id", "run-m", "--task-id", "task-m", "--", "sh", "-c",
        "trap 'exit 0' TERM; (trap '' TERM HUP; exec sleep 300) & echo $! > child.pid; echo armed; while :; do sleep 1; done",
    ])?;
    fixture.wait_for_logs("m1", "armed")?;
    let child = std::fs::read_to_string(fixture.repo.path().join("child.pid"))?;
    let child_stat = format!("/proc/{}/stat", child.trim());
    let output = Command::new(BIN)
        .args([
            "agents",
            "stop",
            "--all",
            "--run-id",
            "run-m",
            "--wait-seconds",
            "1",
            "--repo",
        ])
        .arg(fixture.repo.path())
        .env("MARS_TMUX_SOCKET", "default")
        .env_remove("MARS_TMUX_RUNTIME_DIR")
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: Value = serde_json::from_str(&fixture.ok(&["list", "--all", "--json"])?)?;
    assert_eq!(rows[0]["state"], "stopped");
    // An orphan may remain visible to procfs as a zombie until its reaper runs.
    if let Ok(stat) = std::fs::read_to_string(child_stat) {
        assert!(stat
            .rsplit_once(") ")
            .is_some_and(|(_, state)| state.starts_with('Z')));
    }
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
        "touch managed-workload-started; sleep 60",
    ])?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires Linux"));
    assert!(!fixture
        .repo
        .path()
        .join("managed-workload-started")
        .exists());
    assert!(fixture.ok(&["list"])?.contains("no sessions"));
    assert!(fixture
        .tmux(&["list-panes", "-a"])
        .is_none_or(|panes| panes.trim().is_empty()));
    Ok(())
}
