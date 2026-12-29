use anyhow::{Context, Result};
use std::{fs, process::Command};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mars");

#[test]
fn scope_help_lists_serve_subcommand() -> Result<()> {
    let output = Command::new(BIN)
        .args(["scope", "--help"])
        .output()
        .context("run scope help")?;
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).context("scope help utf8")?;
    assert!(help.contains("serve"));
    assert!(help.contains("observability"));
    assert!(help.contains("runs"));
    assert!(help.contains("topology"));
    Ok(())
}

#[test]
fn scope_serve_help_lists_repository_workspace_and_bind_options() -> Result<()> {
    let output = Command::new(BIN)
        .args(["scope", "serve", "--help"])
        .output()
        .context("run scope serve help")?;
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).context("scope serve help utf8")?;
    assert!(help.contains("--repo"));
    assert!(help.contains("--workspace"));
    assert!(help.contains("--bind"));
    assert!(help.contains("--include-task-previews"));
    assert!(help.contains("127.0.0.1:7878"));
    Ok(())
}

#[test]
fn scope_serve_refuses_non_loopback_binds_without_writing_watched_state() -> Result<()> {
    for bind in ["0.0.0.0:0", "192.0.2.1:7878"] {
        let temp = TempDir::new().context("tempdir")?;
        let output = Command::new(BIN)
            .current_dir(temp.path())
            .args(["scope", "serve", "--bind", bind])
            .output()
            .with_context(|| format!("run scope serve with {bind}"))?;

        assert!(!output.status.success(), "{bind} unexpectedly succeeded");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("loopback"),
            "unexpected refusal for {bind}: {stderr}"
        );
        assert!(!temp.path().join(".mars").exists());
        assert_eq!(
            fs::read_dir(temp.path()).context("read tempdir")?.count(),
            0
        );
    }
    Ok(())
}

#[test]
fn scope_runs_and_topology_use_the_same_read_only_repository_projection() -> Result<()> {
    use serde_json::{json, Value};

    let temp = TempDir::new()?;
    let repo = temp.path().join("sample repo");
    let run = repo.join(".mars/o2/runs/run-42");
    fs::create_dir_all(run.join("assignments"))?;
    fs::create_dir_all(run.join("events"))?;
    fs::write(
        run.join("assignments/supervisor-plan.json"),
        json!({
            "task":"private root instruction",
            "assignments":[{"id":"worker","role":"worker","task":"private worker instruction","assigned_paths":["src/lib.rs"]}]
        }).to_string(),
    )?;
    fs::write(
        run.join("events/orchestration.jsonl"),
        concat!(
            r#"{"ts":"2026-12-29T00:00:00Z","repo":"sample-repo","run":"run-42","node":"run-42","parent":null,"role":"supervisor","kind":"spawn","payload":{"runtime":"codex"}}"#,
            "\n"
        ),
    )?;
    let query = |args: &[&str]| -> Result<Value> {
        let output = Command::new(BIN)
            .args(["scope"])
            .args(args)
            .arg("--repo")
            .arg(&repo)
            .arg("--json")
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = std::str::from_utf8(&output.stdout)?;
        assert_eq!(stdout.lines().count(), 1, "{args:?}");
        Ok(serde_json::from_slice(&output.stdout)?)
    };

    let runs = query(&["runs"])?;
    assert_eq!(runs["schema_version"], 1);
    assert_eq!(runs["repo"], "sample-repo");
    assert_eq!(runs["repo_path"], json!(fs::canonicalize(&repo)?));
    assert_eq!(runs["runs"][0]["run"], "run-42");
    assert_eq!(runs["runs"][0]["lifecycle"], "running");
    assert_eq!(runs["runs"][0]["final_report_exists"], false);
    assert_eq!(runs["runs"][0]["event_count"], 1);
    assert_eq!(runs["runs"][0]["observed_coordination_depth"], 1);

    let local = query(&["topology", "--run", "run-42"])?;
    assert_eq!(local["projection"], "local");
    assert_eq!(local["root_task_summary"], "private root instruction");
    assert_eq!(local["nodes"][1]["assigned_paths"], json!(["src/lib.rs"]));
    let workbench = query(&[
        "topology",
        "--family",
        "o2",
        "--run",
        "run-42",
        "--projection",
        "workbench",
        "--max-nodes",
        "1",
    ])?;
    assert_eq!(workbench["projection"], "workbench");
    assert_eq!(workbench["coverage"]["omitted_nodes"], 1);
    assert_eq!(workbench["nodes"][0]["selection"]["runtime"], "codex");
    assert!(!workbench.to_string().contains("private"));

    let schema_id = "https://example.invalid/run-topology-v1.schema.json";
    let mut compiler = boon::Compiler::new();
    compiler
        .add_resource(
            schema_id,
            serde_json::from_str(include_str!("../../../schemas/run-topology-v1.schema.json"))?,
        )
        .map_err(|error| anyhow::anyhow!("register topology schema: {error}"))?;
    let mut schemas = boon::Schemas::new();
    let index = compiler
        .compile(schema_id, &mut schemas)
        .map_err(|error| anyhow::anyhow!("compile topology schema: {error}"))?;
    for snapshot in [local, workbench] {
        schemas
            .validate(&snapshot, index)
            .unwrap_or_else(|error| panic!("invalid topology wire format: {error:#}"));
    }

    let missing = Command::new(BIN)
        .args(["scope", "topology", "--run", "missing", "--repo"])
        .arg(&repo)
        .output()?;
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("not found"));
    Ok(())
}
