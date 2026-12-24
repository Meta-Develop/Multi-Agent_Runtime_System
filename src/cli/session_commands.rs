use crate::{
    agent_lifecycle::{AgentLaunchMetadata, AgentRegistry},
    artifacts::discover_repo_root,
    execution_backend::{
        BackendKind, Containment, ManagedSessions, SessionInput, SessionKey, SessionListing,
        SessionManager, SessionSpec, SessionState, TmuxConfig, DEFAULT_CAPTURE_LINES,
    },
    external_agent::launch_external_agent_interactive,
    process_runner::{ContainmentPolicy, EnvironmentMode, ProcessSpec},
};
use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use std::{
    collections::BTreeMap,
    io::{IsTerminal, Write},
    path::PathBuf,
    process::Command as ProcessCommand,
    time::Duration,
};

#[derive(Debug, Args)]
pub(super) struct SessionCommand {
    #[command(subcommand)]
    command: SessionSubcommand,
}

#[derive(Debug, Args)]
struct SessionScope {
    /// Git checkout whose sessions are managed.
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Execution backend. Only `tmux` is implemented.
    #[arg(
        long,
        default_value = "tmux",
        env = "MARS_EXECUTION_BACKEND",
        value_parser = parse_backend
    )]
    backend: BackendKind,
}

fn parse_backend(value: &str) -> std::result::Result<BackendKind, String> {
    value
        .parse()
        .map_err(|error: anyhow::Error| error.to_string())
}

#[derive(Debug, Subcommand)]
enum SessionSubcommand {
    /// Start an interactive agent command in a detached backend session.
    ///
    /// The command runs with the operator's own privileges and is NOT inside
    /// the cgroup containment used by `mars run`; pass --uncontained to
    /// acknowledge that. It receives a minimal environment, not yours.
    Start(SessionStartArgs),
    /// List sessions, merging backend discovery with durable records.
    List(SessionListArgs),
    /// Attach this terminal to a session; detach with the backend's detach key (tmux: Ctrl-b d).
    Attach(SessionAttachArgs),
    /// Print recent terminal output captured from a session.
    Logs(SessionLogsArgs),
    /// Send text and keys to a running session.
    Send(SessionSendArgs),
    /// Suspend a running session's processes (SIGSTOP).
    Pause(SessionAgentArgs),
    /// Continue a paused session's processes (SIGCONT).
    Resume(SessionAgentArgs),
    /// Stop a session and release its terminal.
    Stop(SessionStopArgs),
    /// Supervisor recovery: rediscover surviving sessions from the backend and
    /// re-register managed ones with the agent registry.
    Reattach(SessionReattachArgs),
}

#[derive(Debug, Args)]
struct SessionReattachArgs {
    #[command(flatten)]
    scope: SessionScope,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SessionStartArgs {
    #[command(flatten)]
    scope: SessionScope,
    /// Unique agent identifier within this repository (letters, digits, `_`, `-`).
    #[arg(long)]
    agent_id: String,
    /// Optional run identifier for operator correlation.
    #[arg(long)]
    run_id: Option<String>,
    /// Working directory; must be inside the repository checkout.
    #[arg(long)]
    cwd: Option<PathBuf>,
    /// Acknowledge that the session has no filesystem, network, or privilege isolation.
    #[arg(long)]
    uncontained: bool,
    /// Launch as a managed agent: pass role/model admission, register the
    /// workload in the agent registry (`mars agents list|stop`), and keep the
    /// identity needed for supervisor reattachment. Requires --run-id and --task-id.
    #[arg(long, requires_all = ["run_id", "task_id"])]
    role: Option<String>,
    /// Task identifier for a managed launch.
    #[arg(long, requires = "role")]
    task_id: Option<String>,
    /// Parent agent identifier for a managed launch.
    #[arg(long, requires = "role")]
    parent: Option<String>,
    /// Program and arguments, after `--`. Executed directly, never via a shell.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Debug, Args)]
struct SessionListArgs {
    #[command(flatten)]
    scope: SessionScope,
    /// Include sessions stopped through MARS.
    #[arg(long)]
    all: bool,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SessionAgentArgs {
    #[command(flatten)]
    scope: SessionScope,
    /// Agent identifier.
    agent: String,
}

#[derive(Debug, Args)]
struct SessionAttachArgs {
    #[command(flatten)]
    agent: SessionAgentArgs,
    /// Attach without being able to type into the session.
    #[arg(long)]
    read_only: bool,
    /// Print the shell command instead of running it (for `ssh -t host <command>`).
    #[arg(long)]
    print_command: bool,
}

#[derive(Debug, Args)]
struct SessionLogsArgs {
    #[command(flatten)]
    agent: SessionAgentArgs,
    /// Number of scrollback lines to capture.
    #[arg(long, default_value_t = DEFAULT_CAPTURE_LINES)]
    lines: usize,
}

#[derive(Debug, Args)]
struct SessionSendArgs {
    #[command(flatten)]
    agent: SessionAgentArgs,
    /// Literal text to type. Sent followed by Enter unless --no-enter.
    input: Option<String>,
    /// Do not press Enter after the text.
    #[arg(long)]
    no_enter: bool,
    /// Extra key to press after the text: enter, escape, tab, up, down, left, right, ctrl-c, ctrl-d.
    #[arg(long = "key", value_parser = parse_key)]
    keys: Vec<SessionKey>,
}

fn parse_key(value: &str) -> std::result::Result<SessionKey, String> {
    value
        .parse()
        .map_err(|error: anyhow::Error| error.to_string())
}

#[derive(Debug, Args)]
struct SessionStopArgs {
    #[command(flatten)]
    agent: SessionAgentArgs,
    /// Seconds between SIGTERM and SIGKILL.
    #[arg(long, default_value_t = 5)]
    grace_seconds: u64,
}

impl SessionCommand {
    pub(super) fn run(self) -> Result<()> {
        match self.command {
            SessionSubcommand::Start(args) => run_start(args),
            SessionSubcommand::List(args) => run_list(args),
            SessionSubcommand::Attach(args) => run_attach(args),
            SessionSubcommand::Reattach(args) => run_reattach(args),
            SessionSubcommand::Logs(args) => {
                let manager = open_manager(&args.agent.scope, None)?.1;
                let text = manager.logs(&args.agent.agent, args.lines)?;
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(text.as_bytes())?;
                stdout.flush()?;
                Ok(())
            }
            SessionSubcommand::Send(args) => run_send(args),
            SessionSubcommand::Pause(args) => {
                open_manager(&args.scope, None)?.1.pause(&args.agent)?;
                println!("paused agent {}", args.agent);
                Ok(())
            }
            SessionSubcommand::Resume(args) => {
                open_manager(&args.scope, None)?.1.resume(&args.agent)?;
                println!("resumed agent {}", args.agent);
                Ok(())
            }
            SessionSubcommand::Stop(args) => {
                let grace = Duration::from_secs(args.grace_seconds.min(300));
                open_sessions(&args.agent.scope, Some(grace))?
                    .1
                    .stop(&args.agent.agent)?;
                println!("stopped agent {}", args.agent.agent);
                Ok(())
            }
        }
    }
}

/// Returns the canonical repository root and a manager for it.
fn open_manager(
    scope: &SessionScope,
    terminate_grace: Option<Duration>,
) -> Result<(PathBuf, SessionManager)> {
    let (repo_root, sessions) = open_sessions(scope, terminate_grace)?;
    Ok((repo_root, sessions.into_manager()))
}

/// Returns the canonical repository root and the managed-session facade
/// (backend manager joined to the checkout's agent registry).
fn open_sessions(
    scope: &SessionScope,
    terminate_grace: Option<Duration>,
) -> Result<(PathBuf, ManagedSessions)> {
    let repo_root = discover_repo_root(&scope.repo)?
        .canonicalize()
        .context("failed to canonicalize the repository root")?;
    let registry = AgentRegistry::open(&repo_root)?;
    let sessions = match scope.backend {
        BackendKind::Tmux => {
            let mut config = TmuxConfig::discover()?;
            if let Some(grace) = terminate_grace {
                config.terminate_grace = grace;
            }
            ManagedSessions::open_tmux(registry, config)?
        }
    };
    Ok((repo_root, sessions))
}

fn run_start(args: SessionStartArgs) -> Result<()> {
    ensure!(
        args.uncontained,
        "interactive sessions run without the cgroup containment that `mars run` enforces; \
         pass --uncontained to acknowledge that this session has no filesystem, network, or privilege isolation"
    );
    let (repo_root, sessions) = open_sessions(&args.scope, None)?;
    let cwd = match &args.cwd {
        Some(cwd) => cwd.clone(),
        None => repo_root.clone(),
    };
    let cwd = cwd
        .canonicalize()
        .with_context(|| format!("failed to resolve --cwd {}", cwd.display()))?;
    ensure!(
        cwd.starts_with(&repo_root),
        "--cwd {} is outside the repository checkout {}",
        cwd.display(),
        repo_root.display()
    );
    let started = match (args.role, args.run_id.clone(), args.task_id) {
        (Some(role), Some(run_id), Some(task_id)) => {
            let mut metadata = AgentLaunchMetadata::new(&repo_root, role, run_id, task_id)?;
            if let Some(parent) = args.parent {
                metadata = metadata.with_parent(parent)?;
            }
            let (program, argv) = args
                .command
                .split_first()
                .context("empty session command")?;
            let spec = ProcessSpec::direct("interactive agent", program, argv, cwd, 0)
                .with_agent_lifecycle(metadata)
                .with_environment(EnvironmentMode::ClearAndSet(BTreeMap::new()))
                .with_containment(ContainmentPolicy::TrustedBestEffort);
            launch_external_agent_interactive(&spec, &args.agent_id, &sessions)?
        }
        _ => sessions.manager().start(&SessionSpec {
            project: sessions.manager().project().to_owned(),
            agent_id: args.agent_id,
            run_id: args.run_id,
            cwd,
            argv: args.command,
            env: BTreeMap::new(),
            containment: Containment::None,
        })?,
    };
    println!(
        "started agent {} ({}, pid {}); attach with: mars session attach {}",
        started.agent_id,
        started.backend,
        started
            .pid
            .map_or_else(|| "unknown".to_owned(), |pid| pid.to_string()),
        started.agent_id
    );
    Ok(())
}

fn run_list(args: SessionListArgs) -> Result<()> {
    let rows = open_manager(&args.scope, None)?.1.list(args.all)?;
    if args.json {
        println!("{}", serde_json::to_string(&rows)?);
        return Ok(());
    }
    print_listing(&rows, &mut std::io::stdout().lock())
}

fn print_listing(rows: &[SessionListing], output: &mut impl Write) -> Result<()> {
    if rows.is_empty() {
        writeln!(output, "no sessions")?;
        return Ok(());
    }
    writeln!(
        output,
        "{:<24} {:<16} {:<10} {:<8} COMMAND",
        "AGENT", "RUN", "STATE", "PID"
    )?;
    for row in rows {
        let state = match row.state {
            SessionState::Exited {
                exit_code: Some(code),
            } => format!("exited({code})"),
            other => other.label().to_owned(),
        };
        let command = row
            .argv
            .as_ref()
            .map(|argv| crate::execution_backend::sanitize_terminal_text(&argv.join(" ")))
            .unwrap_or_else(|| "(unrecorded)".to_owned());
        writeln!(
            output,
            "{:<24} {:<16} {:<10} {:<8} {}",
            row.agent_id,
            row.run_id.as_deref().unwrap_or("-"),
            state,
            row.pid
                .map_or_else(|| "-".to_owned(), |pid| pid.to_string()),
            truncate(&command, 80)
        )?;
    }
    Ok(())
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let mut shortened: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    shortened.push('…');
    shortened
}

fn run_attach(args: SessionAttachArgs) -> Result<()> {
    let manager = open_manager(&args.agent.scope, None)?.1;
    let plan = manager.attach_plan(&args.agent.agent, args.read_only)?;
    if args.print_command {
        println!("{}", plan.display_command());
        return Ok(());
    }
    ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "attach needs an interactive terminal; over SSH use `ssh -t <host> {}` or --print-command",
        plan.display_command()
    );
    let mut command = ProcessCommand::new(&plan.program);
    command.args(&plan.args);
    if plan.clear_env {
        // Never hand the caller's credentials (SSH_AUTH_SOCK, KRB5CCNAME, ...)
        // to the tmux client that builds the session view.
        command.env_clear();
        command.envs(plan.env.iter().map(|(name, value)| (name, value)));
    }
    for name in &plan.remove_env {
        command.env_remove(name);
    }
    let status = command
        .status()
        .with_context(|| format!("failed to run {}", plan.program.display()))?;
    if !status.success() {
        bail!("attach exited with {status}");
    }
    Ok(())
}

fn run_send(args: SessionSendArgs) -> Result<()> {
    let mut keys = Vec::new();
    if args.input.is_some() && !args.no_enter {
        keys.push(SessionKey::Enter);
    }
    keys.extend(args.keys);
    let input = SessionInput {
        text: args.input.unwrap_or_default(),
        keys,
    };
    ensure!(
        !input.text.is_empty() || !input.keys.is_empty(),
        "nothing to send: pass INPUT and/or --key"
    );
    open_manager(&args.agent.scope, None)?
        .1
        .send(&args.agent.agent, &input)?;
    println!("sent to agent {}", args.agent.agent);
    Ok(())
}

fn run_reattach(args: SessionReattachArgs) -> Result<()> {
    let report = open_sessions(&args.scope, None)?.1.reattach()?;
    if args.json {
        println!("{}", serde_json::to_string(&report)?);
    } else if report.sessions.is_empty() {
        println!("no sessions");
    } else {
        for session in &report.sessions {
            let outcome = serde_json::to_value(&session.outcome)?;
            println!(
                "{:<24} {}",
                session.agent_id,
                outcome
                    .get("outcome")
                    .and_then(|value| value.as_str())
                    .unwrap_or("unknown")
            );
        }
    }
    let failures = report.failures().count();
    ensure!(
        failures == 0,
        "{failures} session(s) could not be re-registered"
    );
    Ok(())
}
