# Interactive sessions and execution backends

`mars session` runs and operates **interactive** agent CLIs in detached,
persistent terminals. It is separate from `mars run`, which keeps using the
non-interactive, cgroup-contained subprocess runner (`src/process_runner/`)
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
- `MARS_TMUX_SOCKET` (default `mars`) names the dedicated tmux server socket.
  MARS never uses your default tmux server or `~/.tmux.conf` (the server starts
  with `-f /dev/null`), so it cannot disturb your own tmux sessions.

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
  watch different agents of one project without moving each other's windows.
  Detach with the tmux prefix then `d` (default `Ctrl-b d`); the agent keeps
  running and MARS supervision is unaffected. Over SSH run
  `ssh -t host mars session attach worker-1 --repo /path/to/checkout`;
  `--print-command` prints the raw tmux invocation for that host.
- `logs` returns sanitized text (control characters removed, bounded to 1 MiB).
- `send` delivers text literally (never as key names); keys are limited to
  `enter, escape, tab, up, down, left, right, ctrl-c, ctrl-d`. Input is capped at
  64 KiB.
- `pause`/`resume` send `SIGSTOP`/`SIGCONT` to the session's process group.
  `stop` sends `SIGTERM` (plus `SIGCONT`), escalates to `SIGKILL` after the
  grace period, and removes the terminal. It is idempotent.

`mars session list` is the interactive-session view. These sessions are not entries in the `mars agents list` process
registry, and they do not take path or semantic claims; they are operator
tools, not claim-holding supervised workers.

## Topology and recovery

One tmux server (`-L mars`), one tmux session per project
(`mars-<repo-name>-<path digest>`), one window per agent. Every agent window is
tagged with tmux user options (`@mars_agent`, `@mars_run`), so a restarted
supervisor rediscovers surviving sessions from tmux alone: `mars session list`
merges that discovery with the durable per-agent JSON records under
`.mars/sessions/<project>/` (or the selected state root's `sessions/`).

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
- `pause` signals the pane process group. Children that moved to another
  process group are not stopped.
- Tests for this feature use a real tmux server and skip, with a printed
  reason, when tmux 3.2+ is unavailable.

## Extending: `NativePtyBackend`, `ContainerBackend`

Implement `execution_backend::ExecutionBackend` (`spawn`, `send`, `capture`,
`terminate`, `inspect`, `list`, `attach_plan`, optional `pause`/`resume`), add a
`BackendKind` variant and its arm in `src/cli/session_commands.rs`, and keep
`Containment` honest: a container backend should add a containment variant
rather than reuse `Containment::None`. `SessionManager` and the durable store
are backend-independent.
