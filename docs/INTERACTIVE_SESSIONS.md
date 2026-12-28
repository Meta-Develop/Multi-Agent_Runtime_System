# Interactive sessions and execution backends

`mars session` runs and operates **interactive** agent CLIs in detached,
persistent terminals. It is separate from `mars run`, which keeps using the
non-interactive, cgroup-contained subprocess runner (`crates/mars/src/process_runner/`)
unchanged. This is "Option B" from the original proposal: the tmux backend is
opt-in alongside the existing runner, and `ExecutionBackend` keeps tmux
replaceable.

## Who owns what

| Responsibility | Owner |
| --- | --- |
| Spawning, lifecycle records, supervision, claims, scheduling, durable state, acceptance | MARS |
| Process containment and resource limits | OS / cgroups / containers (**not** tmux) |
| Surviving a supervisor restart, live human attach, output capture | the backend (`TmuxBackend`) |

Terminal output is operator evidence only. MARS never infers task completion
or any authoritative state transition from screen contents; the states it
reports (`running`, `paused`, `exited`, `lost`, `stopped`) come from the
operating system, the backend, or MARS's own records.

## Prerequisites

- **tmux 3.2 or newer** on `PATH` (Linux, WSL2, macOS), or an absolute
  `MARS_TMUX_BIN`. The binary must be an absolute, regular, executable file that
  is not group/world-writable and is owned by root or the current user.
  Relative `PATH` entries are ignored.
- A Unix host. Native Windows is refused; use WSL2.
- `MARS_TMUX_SOCKET` selects an endpoint label (`mars` by default, or a label
  beginning with `mars-`). MARS uses an explicit socket path under its private
  runtime directory. `MARS_TMUX_RUNTIME_DIR` can select an owner-only directory
  for a separate set of endpoints. MARS verifies endpoint ownership before
  connecting and starts its servers with `-f /dev/null`. Ordinary tmux sockets
  created with `tmux -L` are outside this namespace.
- The `mars` executable itself acts as the per-session shim (see
  [Process model](#process-model-pause-and-stop)); it must be the binary that
  runs `mars session` (or the supervisor embedding the backend).

`mars doctor` reports tmux readiness as an extra `execution_backend_tmux` row
only when `MARS_EXECUTION_BACKEND=tmux` is set, so the default doctor output and
exit status do not depend on tmux. When enabled, missing or too-old tmux is a
`FAIL` row.

## Commands

All commands accept `--repo <checkout>` (default `.`) and
`--backend tmux` (default; also `MARS_EXECUTION_BACKEND`). `native-pty` and
`container` are reserved names that currently fail with a clear error. They are
scoped under `mars session` so they do not collide with `mars resume <run-id>`.

```bash
mars session start --agent-id worker-1 --run-id run-7 --uncontained -- codex
mars session start --agent-id w2 --uncontained \
    --role worker --run-id run-7 --task-id t-42 -- codex    # managed launch
mars session reattach [--json]                             # supervisor recovery
mars session list [--all] [--json]
mars session attach worker-1 [--read-only] [--print-command]
mars session logs worker-1 [--lines 200]
mars session send worker-1 "continue with the tests"      # types text, then Enter
mars session send worker-1 --key ctrl-c                    # keys only
mars session pause worker-1 ; mars session resume worker-1
mars session stop worker-1 [--grace-seconds 5]
```

- `start` executes the given argv directly (no shell). `--uncontained` is
  mandatory: a tmux session has **no filesystem, network, or privilege
  isolation** and is not inside the cgroup containment `mars run` enforces. The
  working directory (`--cwd`, default the repository root) must be inside the
  checkout. The session starts from a minimal environment allowlist (`PATH`,
  `HOME`, `USER`, locale, `TERM`, `TMPDIR`, CA-bundle variables), **not** your
  shell's environment, so credentials in the supervisor's environment do not
  reach the agent terminal. Provide credentials through the agent CLI's own
  config under `HOME`.
- `attach` opens a grouped, self-destroying tmux view so several operators can
  watch different agents of one project without moving each other's windows. The
  client starts from the same minimal environment allowlist and tmux is told
  not to import `update-environment` variables (`new-session -E`,
  `attach-session -E`), so `SSH_AUTH_SOCK`, `KRB5CCNAME` and similar never enter
  the session view. The view selects the agent's verified window id, never a
  name or index.
  Detach with the tmux prefix then `d` (default `Ctrl-b d`); the agent keeps
  running and MARS supervision is unaffected. Over SSH run
  `ssh -t host mars session attach worker-1 --repo /path/to/checkout`;
  `--print-command` prints a shell command that verifies the endpoint again
  when run on that host.
- `logs` returns sanitized text (control characters removed, bounded to 1 MiB).
- `send` delivers text literally (never as key names); keys are limited to
  `enter, escape, tab, up, down, left, right, ctrl-c, ctrl-d`. Input is capped at
  64 KiB.
- `pause`/`resume` send `SIGSTOP`/`SIGCONT` to the workload's process group and
  verify the stop actually holds (every group member stopped, still stopped
  after a settle delay) before reporting success. `stop` sends `SIGTERM` (plus
  `SIGCONT`), escalates to `SIGKILL` after the grace period, and removes the
  terminal. It is idempotent.
- `start --role R --run-id RUN --task-id T` is a **managed launch** (below).

`mars session list` is the interactive-session view. Unmanaged sessions are not
entries in the `mars agents list` process registry and take no path or semantic
claims; they are operator tools. Managed launches (below) do register there.

## Managed launch and supervisor recovery

`mars session start` without `--role` is an operator tool. With `--role`,
`--run-id` and `--task-id` the launch goes through `ManagedSessions`
(`crates/mars/src/execution_backend/managed.rs`), the path a supervisor uses:

1. **Admission.** The same role/model admission as every `process_runner`
   child (`authorize_process_launch_before_spawn`) runs before anything is
   spawned; the checkout must match the agent registry's and the working
   directory must be inside it.
2. **Identity.** The workload PID and its incarnation are registered in the
   agent registry for `mars agents list|stop`. Managed launches require Linux
   process-incarnation identity and are refused before spawn on other hosts.
3. **Containment.** The CLI opts in with `--uncontained` through the external-agent
   interactive launch entry point. The process runner requires
   `ContainmentPolicy::TrustedBestEffort`, a direct argv, and an explicit
   environment. Automated provider launches still require verified containment.
4. **Audit.** The durable record keeps argv, cwd, containment, run/task/role
   identity, the registry binding, the backend endpoint, and the session
   generation. The launch intent pins the endpoint and generation before
   the backend activates the workload.
5. **Recovery.** `mars session reattach` (or `ManagedSessions::reattach`)
   rediscovers surviving sessions from the backend after a supervisor restart.
   Sessions whose registry entry survived are `already_registered`; surviving
   workloads missing from the registry are re-admitted and `reregistered`.
   Supervisor resume checks the selected run's recorded endpoints. Active
   records, including those for lost or exited sessions, require an explicit
   stop before continuation. Recovery reports unmanaged and unrecorded sessions
   without adopting them.

Managed registration records the supplied run and task identity for audit and
teardown. Path claims, semantic claims, steering authority, and task acceptance
remain with the authenticated supervisor paths. Use `mars agents stop --all
--run-id RUN` to tear down each interactive child through its recorded endpoint.

## Process model, pause and stop

tmux answers a stopped pane child with `SIGCONT`, so a workload that *is* the
pane command can never stay paused. Each pane therefore runs the **session
shim** (`mars __mars_session_shim__ <argv...>`): the shim is the pane child and
never stops. It runs the workload with `execvp` semantics in its own foreground
process group. The shim preserves the workload's exit status and keeps group
ownership verifiable while descendants are still running, so stop can escalate
after the leader exits. Exit status is `128 + n` for death by signal `n` and
127 or 126 if execution fails. Pausing the workload group persists until resume.

Every operation is bound to what was resolved, not to a name:

- Windows are found by their `@mars_agent` tag and addressed by window id (`@N`)
  and pane id (`%N`), so agent ids such as `0` or `1` cannot be read as window
  indexes and renaming a window changes nothing.
- Signals use a verified OS process and group identity. The tmux server checks
  the session generation in the same command that mutates the pane, including
  when stop removes it. Pane numbers can repeat after a server restart.
- Window creation and tagging run in one tmux command queue; a start that
  fails after the pane exists removes the pane again, and a start is refused if
  an unmanaged window already carries the agent's window name.
- All lifecycle operations on one agent are serialised with an exclusive
  per-agent lock, and record updates are fenced on the session generation, so
  a stale `stop` can never mark a newer session stopped. A failed cleanup after
  a failed record write is reported in the error.
- The validated `--cwd` and environment values reach tmux literally (tmux's
  `#{...}` format expansion and `;` separators are neutralised).

## Topology and recovery

One tmux server per verified endpoint, one tmux session per project
(`mars-<repo-name>-<path digest>`), one window per agent. Every agent window is
tagged with tmux user options (`@mars_agent`, `@mars_run`, `@mars_gen`), so a
restarted supervisor rediscovers surviving sessions from tmux alone. Discovery
lists the whole server and filters by exact session name, so a live server that
has no session for a project yet is an empty project, not an error, and several
projects share one socket: `mars session list`
merges that discovery with the durable per-agent JSON records under
`.mars/sessions/<project>/<endpoint-id>/` (or the selected state root's
`sessions/`). The same agent identifier can have independent records on
different endpoints.

- Session survived, record present: normal row.
- Session survived, record missing (state directory removed): shown with
  `recorded: false`.
- Record present, tmux session gone (tmux server killed, host reboot): state
  `lost`. tmux state does not survive a reboot; durable checkpoints and
  recovery remain MARS's job. The `lost` row keeps the launch argv and cwd so
  the operator can decide, and `start` may reuse the agent id.
- `stop` marks the record `stopped`; `list --all` shows it.

Dead panes are kept (`remain-on-exit`) so `logs` still works after the command
exits; the exit status is reported as `exited(<code>)` until `stop`.

## Known limits

- Capture is a snapshot of tmux's scrollback, not a transcript, and polling it
  at high frequency across many agents costs CPU/IPC. Do not build completion
  detection on it.
- `pause` signals the workload's process group. Children that moved to another
  process group (`setsid`) are not stopped.
- The session shim stays resident for the life of the session.
- A managed launch needs the Linux process-incarnation identity; other hosts
  run unmanaged operator sessions only.
- Tests for this feature use a real tmux server and skip, with a printed
  reason, when tmux 3.2+ is unavailable.

## Extending: `NativePtyBackend`, `ContainerBackend`

Implement `execution_backend::ExecutionBackend` (`spawn`, `send`, `capture`,
`terminate`, `inspect`, `list`, `attach_plan`, optional `pause`/`resume`), add a
`BackendKind` variant and its arm in `crates/mars/src/cli/session_commands.rs`, and keep
`Containment` honest: a container backend should add a containment variant
rather than reuse `Containment::None`. `SessionManager` and the durable store
are backend-independent.
