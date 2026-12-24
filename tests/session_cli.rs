//! `mars session` operator commands. Tests that need a real tmux server skip
//! (with a printed reason) on hosts without tmux >= 3.2.

use anyhow::{bail, ensure, Context, Result};
use git2::Repository;
use serde_json::Value;
use std::{
    process::{Command, Output},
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

    fn mars(&self, args: &[&str]) -> Result<Output> {
        Command::new(BIN)
            .args(["session"])
            .args(args)
            .args(["--repo", self.repo.path().to_str().context("utf8 path")?])
            .env("MARS_TMUX_SOCKET", &self.socket)
            .env_remove("TMUX")
            .output()
            .context("run mars session")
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
        if let Some(tmux) = tmux_binary() {
            let _ = Command::new(tmux)
                .args(["-L", &self.socket, "kill-server"])
                .output();
        }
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
    assert!(attach.contains("attach-session -r"), "{attach}");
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
