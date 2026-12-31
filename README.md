# Multi-Agent Runtime System (MARS)

MARS CLI provides the runtime foundation for local-first multi-agent work across
coding, research, documents, and operations. The command is `mars`. Before using a named
command in these examples with an installed binary, confirm that `mars --help`
lists its top-level command. Earlier builds can interpret an unrecognized
command name as an instruction.

The owned [MARS Desktop source](apps/desktop/) is included with its
desktop application and a native core build. Its separate lockfiles and
[build instructions](apps/desktop/docs/MARS_SOURCE.md) keep it independent of
the orchestrator's Cargo package. Account-backed MARS execution and a shared
account authority are still being integrated.

## Project Purpose

This project is a local-first control plane for coordinating multiple agents
across coding, research, documents, and operations. For repository-backed tasks,
it is designed to isolate changes in disposable Git worktrees, reserve edit
boundaries with path claims, run validation, collect agent output, and eventually
integrate LLM-backed agents without letting provider-specific behavior bypass the
local safety model.

The goal is not only to call an LLM. The goal is to make parallel agent work
reviewable and recoverable:

- understand the repository before splitting work
- assign each agent a clear set of files or directories
- run each agent in an isolated worktree
- prevent overlapping edits through shared path claims
- collect diffs, summaries, validation results, and patches
- preview merge candidates, review them under integration authority, and apply
  them with conflict reporting

## Current Status

### Quickstart by OS (3 steps)

Run setup scripts from the MARS checkout. Replace example paths and distro names
with your own. Writable tasks run on Linux, including inside Lima and WSL2.

#### Linux (native systemd user manager and cgroup v2)

1. Install MARS with Nix or build it from this checkout. Install and sign in to
   at least one supported CLI (Codex, Claude Code, Antigravity CLI, or Mistral Vibe).

   ```bash
   nix profile install github:Meta-Develop/Multi-Agent_Runtime_System#mars
   # Or, from the MARS checkout:
   # cargo install --locked --path crates/mars --bin mars
   ```

2. Create the directories and save the [reviewed configuration below](#quickstart-one-supervised-codex-task-on-linux)
   at `$config`, replacing `1000` with your UID. From your target repository, run
   the diagnostic after saving the file.

   ```bash
   config="${XDG_CONFIG_HOME:-$HOME/.config}/mars/machine-global.json"
   mkdir -p -m 700 "$(dirname "$config")" "/run/user/$(id -u)/mars-task/"{state,runtime}
   # Save the reviewed JSON at "$config" before continuing.
   mars doctor --repo .
   ```

3. Give MARS a literal instruction or run a goal file in the same shell.

   ```bash
   mars "Fix the bug in foo.py"
   ```

   ```bash
   mars run --repo . --from-goal goal.md --machine-global-config "$config" --machine-global-runtime-root-id runtime --json
   ```

#### macOS ([Lima Linux VM](docs/qualification/macos.md#scripted-lima-helpers))

1. Install Lima and provision the isolated `mars-runtime` VM (existing `mars-linux` VMs remain automatically detected and selectable with `--vm mars-linux` or `MARS_LIMA_VM=mars-linux`).

   ```bash
   brew install lima
   python3 scripts/macos/mars-macos-setup.py --apply
   ```

2. Enter the VM with `limactl shell mars-runtime` (or `limactl shell mars-linux` for an existing legacy VM). Sign in to your provider CLI,
   prepare the repository and goal file inside the guest, then run `exit`.
3. Submit from macOS using absolute guest paths. Replace `/home/example` with
   the guest user's home directory.

   ```bash
   python3 scripts/macos/mars-macos-run.py --repo /path/in/guest/repo --execute -- \
     run --repo /path/in/guest/repo --from-goal /path/in/guest/goal.md \
     --machine-global-config /home/example/mars-config/machine-global.json \
     --machine-global-runtime-root-id runtime --json
   ```

#### Windows ([WSL2](docs/OPERATOR_QUICKSTART.md#windows--wsl2-end-to-end-route))

1. Stop active work in your installed WSL2 distro. From PowerShell, provision
   systemd (setup may restart the distro). Install matching `mars` builds on
   Windows and inside WSL2.

   ```powershell
   powershell -NoProfile -File scripts/wsl/mars-wsl-setup.ps1 -Distro ExampleLinux -Apply
   ```

2. Enter WSL2 with `wsl -d ExampleLinux`, sign in to your provider CLI, and
   configure machine-global state as in Linux step 2. Run `exit` to return to PowerShell.
3. Run the guest diagnostic from Windows. Follow the [end-to-end route](docs/OPERATOR_QUICKSTART.md#windows--wsl2-end-to-end-route)
   to launch a task after the check passes.

   ```powershell
   mars wsl exec --distro ExampleLinux --repo C:\projects\example -- doctor --repo . --json
   ```

### Quickstart: one supervised Codex task on Linux

`mars run` needs a Linux execution environment with a delegated systemd user manager (`user@<uid>.service` on the unified cgroup v2 hierarchy). macOS operators can launch it through [an isolated Lima guest](docs/qualification/macos.md#scripted-lima-helpers). `mars init`, `mars repo`, and `mars llm` stay local, including on Windows. Native macOS and Windows refuse writable-runtime admission before spawn.

Operator command sequence for that host, including Codex and Grok: [operator quickstart](docs/OPERATOR_QUICKSTART.md).

[Bounded qualification plans and role efforts](docs/qualification/README.md) cover
nested token control and supplied-source review. Offline plan validation does not
establish live selection eligibility or account access.

That Linux host also needs:

- an owner-private `/run/user/<uid>` directory (current uid, mode `0700`)
- root-owned, non-writable, executable `systemd-run`, `systemctl`, `sh`, `env`, `sleep`, `stat`, and `findmnt` at `/usr/bin`, `/bin`, or `/run/current-system/sw/bin`
- logical `codex` at `/usr/bin/codex`, `/bin/codex`, or `/run/current-system/sw/bin/codex` (root-owned, executable, not group- or world-writable, not a symlink). Catalog preflight runs `codex debug models` with a 30-second limit
- `MARS_CAM_AUTHORITY_SOCKET` left unset for default CAM discovery

Without a CAM authority service (both the implicit socket and its `mars` parent absent), MARS uses the local CAM registry selection if one exists; otherwise Codex uses `$CODEX_HOME/auth.json` or `~/.codex/auth.json` (a non-symlink regular file). An installed CAM authority service at `/run/user/<uid>/mars/account-authority.sock` is used and must be healthy; see [packaging](docs/PACKAGING.md).

Reviewed `machine-global.json` (version 1). The root named by `--machine-global-runtime-root-id` is an existing canonical directory inside `/run/user/<uid>`. `state_root` is a different owner-private `0700` directory and does not overlap that root. The config file is current-user-owned, has one hard link, and is not group- or world-writable.

```json
{
  "version": 1,
  "state_root": "/run/user/1000/mars-task/state",
  "roots": [
    {
      "id": "runtime",
      "path": "/run/user/1000/mars-task/runtime",
      "protected_paths": [],
      "quarantine_grace_seconds": 86400
    }
  ]
}
```

`1000` is the operator uid. Create both directories before launch. `goal.md` is
the goal file read by `--from-goal`. Continue only if `mars --help` lists both
top-level commands `run` and `collect`.

```bash
mars run --runtime codex --repo . --run-id one-task \
  --from-goal goal.md --codex-bin codex \
  --machine-global-config /exact/path/to/machine-global.json \
  --machine-global-runtime-root-id runtime --json
mars collect one-task --repo . --json
```

The durable report is `.mars/o2/runs/one-task/reports/supervisor-final.json`. `run` exits successfully only when its printed cascade has `follow_up_cascade_success` set to true; otherwise it exits with `supervise run failed`.

For the complete implemented command surface, live steering, state migration, semantic coordination, and machine-global claim rules, see [Runtime, State, and Coordination Reference](docs/reference/RUNTIME_AND_STATE.md).

Verified managed runs require a clean primary checkout by default.
`--allow-dirty-primary` waives only the top-level preflight and still requires
cleanliness for verified managed Worker creation. For a fresh isolated run,
use `--snapshot-dirty-primary` to start Workers from captured primary working
files while preserving the primary HEAD, index, and files. Repeat
`--snapshot-include-untracked <PATH>` for each exact repo-relative untracked
file to include. Git-ignored files are excluded.

Any change during the run to a tracked file (including one that started clean),
an index-only change, a change to a selected untracked file, or a move of
primary HEAD blocks integration. Preserved Worker branches keep captured
uncommitted changes and selected untracked files reachable after MARS removes
the temporary snapshot ref. Before pushing a preserved Worker branch, review
its history and remove any captured content that should stay local. Follow-up
cascade runs require a clean primary and do not inherit snapshot mode.
The final report records structured `primary_base_snapshot` evidence for this
opt-in mode. See the [dirty primary snapshot and explicit-path intake verification](docs/qualification/live-runtime-evidence.md#explicit-path-goal-intake-and-dirty-primary-snapshots-1224).

### macOS Lima live qualification

On 2026-12-26, macOS arm64 qualified supervised execution at commit `ba441f1a`
with Claude Code `2.1.352` in the `mars-linux` guest. Both goal-file dispatch
(`mars run --from-goal goal.md --runtime claude-code --only-runtime claude-code --runtime-bin /path/to/canonical/claude.exe`) and bare-instruction
dispatch (`mars -- --runtime claude-code '...'`) produced accepted, publishable
candidates with complete usage reporting. See the [scripted Lima setup](docs/qualification/macos.md#scripted-lima-helpers)
and [live qualification evidence](docs/qualification/live-runtime-evidence.md).

On the same date, managed writable Antigravity CLI `1.6.0` qualified at
`5cc00010` (#693). A contained Codex Worker also passed `cargo test --lib`
under `ProtectHome=tmpfs` at `e10a31a6` (#1225). See the
[qualification summary](docs/qualification/live-runtime-evidence.md#qualification-boundary-summary).

Depth-3 multi-workstream execution ran live, with top-level acceptance and
publication still open (#830). Goal-planned gate-correction recovery finalized
with incomplete usage accounting for the rejected first attempt (#1093).
Cursor managed writable qualification remains pending (#693).

## Repository Layout

| Path | Responsibility |
| --- | --- |
| `crates/mars/` | Main `mars` CLI and runtime Rust crate: `src/` (including embedded worktree guards under `src/worktree/assets/`), `tests/` (Rust integration tests and shared fixtures in `tests/fixtures/`), and `benches/` (Criterion coordination and envelope benchmarks). |
| `crates/account-manager/` | Headless `coding-agent-manager` Rust crate (account authority, relay and setup binaries; Cargo workspace member). |
| `apps/desktop/` | Owned MARS Desktop shell (Tauri `src-tauri/`, React `src/`, `docs/`) with its own lockfiles. |
| `apps/scope-ui/` | Zero-dependency loopback web client for `mars scope serve`; its build writes `crates/mars/src/scope/placeholder.html`. |
| `schemas/` | Versioned JSON Schema contracts for CLI, supervisor, merge, and operator reports (kept at the root for stable raw URLs). |
| `docs/` | Operator guides, qualification runbooks (`docs/qualification/`), detailed references (`docs/reference/`), design notes (`docs/notes/`), and authored supervisor plans and qualification fixture data (`docs/examples/`). |
| `packaging/` | Packaging and platform image definitions (`packaging/darwin-vm/`). |
| `scripts/` | Organized helper scripts (`ci/`, `darwin-vm/`, `macos/`, `wsl/`, `workbench/`, `operator/`) and Python unit tests (`scripts/tests/`). |
| `.github/` | Workflows, CI helper scripts, and community health files ([CONTRIBUTING](.github/CONTRIBUTING.md), [SECURITY](.github/SECURITY.md)). |

## Roadmap

The product target is an everyday multi-agent environment for coding, research,
documents, and operations, with native desktop, remote and mobile workflows,
plus MARS's role selection, path claims and exact-candidate review.

For Mac and Windows users, MARS is to be distributed with local execution first:
writable tasks run isolated in Linux on the user's own machine. Persistent server
compute offload and distributed remote execution are
[future work](docs/REMOTE_EXECUTOR_PLAN.md), alongside
[asynchronous peer coordination](docs/ASYNC_PEER_COORDINATION_PLAN.md). This
section states targets, not shipped behavior; [Current Status](#current-status)
describes the routes available today.

| Priority | Deliverable                                                                                                                                                                                                                                                      | Release evidence                                                                                                                                                                                                                                                                                |
| -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P0       | Local-first isolated execution on Linux, macOS and Windows, driven from the desktop app: provider account selection, prerequisite onboarding, interactive pre-execution planning (#1329), streamlined local task submission, progress, questions, stop/retry, exact-candidate diff review with human-readable summaries, validation and one-confirmation guarded apply (#1331). | On each OS, complete a real issue from the desktop app: refine the draft plan, answer a question, request a revision, and apply the exact reviewed and tested candidate without manual state repair. Show that per-task isolation was torn down and that no long-lived credential entered a macOS or Windows guest. |
| P1       | Complete the daily workbench and multi-provider workflows across desktop and mobile: chat, contained interactive takeover across terminal/editor/scoped browser (#1327), commit-bound repository index and Q&A (`mars repo ask`, #1329), configurable `field_guide` curation modes and explicit-trigger playbooks preserving `AGENTS.md` precedence (#1330), per-worktree build cache sharing and optional project environment snapshots (#1328), concurrent worktrees, account usage and switching, GitHub/Linear intake, CI feedback, notifications and reusable bots. | Replay representative daily workflows on the supported clients, including interactive planning, audited mid-run takeover without bypassing independent review, returning failed CI to its worker, and reviewing the revision. |
| P2       | Future work: offload execution to a persistent remote Linux server or multiple hosts, with server-owned attempts and worktrees and reconnection across devices. Improve allocation and integration on the same work.                                             | Disconnect a client, reconnect from another device to the same run and finish it without manual SSH. Compare matched tasks from identical commits with the same eligible models and budget: human interventions per accepted change, completion rate, quality, elapsed time, cost and failures. |

**P0 isolation by platform.**

- **Linux:** native delegated systemd user manager on unified cgroup v2, the
  existing qualified baseline.
- **macOS:** Lima is a documented prerequisite installed alongside provider
  CLIs during desktop onboarding. MARS will automatically initialize an isolated
  Linux VM with `mounts: []` and `ssh.forwardAgent: false`.
- **Windows:** desktop onboarding will guide users through the WSL2 prerequisite.
  MARS will automatically import its dedicated `mars-runtime` distro with
  `wsl --import`, leaving user distros untouched. The current route uses a
  user-installed distro.

On both platforms, MARS will manage the Linux guest and give each task ephemeral
systemd/cgroup v2 isolation. A host-to-guest relay will provide credential and
proxy access while long-lived credentials stay on the host.

The default name for both the macOS Lima VM and Windows WSL2 distro is
`mars-runtime`. Existing macOS `mars-linux` VMs remain automatically detected
when `mars-runtime` is absent, and explicit selection via `--vm mars-linux` or
`MARS_LIMA_VM=mars-linux` continues to work without data loss.

**Deferred embedded VM work.** The embedded `Virtualization.framework` micro-VM
[Swift helper](packaging/darwin-vm/Helper.swift) and [host
contracts](crates/mars/src/darwin_vm/) remain in the repository for optional
future work. Embedded VM delivery, [Phase 5v-e](docs/qualification/macos.md)
signing, notarization and live signed guest qualification are outside P0 and
its release gates.

The initial workload boundary is projects that build and test on Linux.
Isolated validation of builds that need native macOS or Windows toolchains
(Xcode, or MSVC/Win32) is out of scope.

**P0 delivery order.** Start in the desktop app with provider account selection,
quota and prerequisite onboarding for provider CLIs, Lima on macOS and WSL2
on Windows. Connect local task submission and resumable run status next,
followed by questions, stop/retry and exact-candidate review.
Each platform needs one qualified runtime on its local isolation route. The
account screen is one slice of P0. The real-issue exercise above is the release
gate.

Reuse compatible upstream components where they fit, pin the source revision
and retain its notices. MARS owns run lifecycle, account authority, worktrees
and acceptance. The [account manager roadmap](apps/desktop/docs/ROADMAP.md)
tracks provider-specific work.

## Install and Development

The authoritative local environment for CI parity is the repository Nix shell (`nix develop .`), pinned by `rust-toolchain.toml` and `flake.lock`. See [docs/PACKAGING.md](docs/PACKAGING.md) for Nix and Cargo installation paths, and [docs/TESTING.md](docs/TESTING.md) for sharded test execution.

```bash
export CARGO_INCREMENTAL=0
nix develop . -c python3 -B -m unittest discover -s scripts/tests -p 'test_*.py'
nix develop . -c python3 -B scripts/ci/check_repository_portability.py
nix develop . -c cargo fmt --all -- --check
nix develop . -c cargo check --locked --all-targets
nix develop . -c cargo clippy --locked --all-targets -- -D warnings
nix develop . -c cargo test --locked --all-targets
```

Local read and planning commands run portably across Linux, macOS, and Windows. A configured macOS Lima route also handles `mars plan` so an operator can preview the same committed source used for execution. Live supervised execution (`mars run`, `mars <instruction>`) requires Linux with a delegated systemd user manager on unified cgroup v2. See [Platform boundary](docs/reference/DEVELOPMENT_AND_EVALUATION.md#platform-boundary), [macOS Lima route](docs/qualification/macos.md#scripted-lima-helpers), and [Windows + WSL2 route](docs/qualification/windows-wsl2.md).

## Documentation Index

- **Reference (split from README):**
  - [Runtime, State, and Coordination Reference](docs/reference/RUNTIME_AND_STATE.md) — full command surface, live steering, authenticated state migration, semantic coordination, machine-global claims, local artifacts, and cross-runtime consultant.
  - [Development, Benchmarks, Budgets, and Evaluation Reference](docs/reference/DEVELOPMENT_AND_EVALUATION.md) — install notes, Vibe runtime, Nix/offline builds, benchmarks, evaluation harness, objective profiles, budgets, quotas, priors, and platform boundaries.
  - [CLI Examples and Operational Contracts](docs/reference/CLI_EXAMPLES.md) — end-to-end CLI examples, reviewed merge apply workflow, gate-denial contract, primary-worktree targets, duplex review, and autopilot safety ledger.
- **Guides and Runbooks:**
  - [Operator Quickstart](docs/OPERATOR_QUICKSTART.md) · [Interactive Sessions](docs/INTERACTIVE_SESSIONS.md) · [First-Run Setup](docs/FIRST_RUN_SETUP.md) · [Packaging](docs/PACKAGING.md) · [Versioning](docs/VERSIONING.md) · [Testing](docs/TESTING.md) · [State Recovery](docs/STATE_RECOVERY.md)
  - [Qualification Plans](docs/qualification/README.md) · [Run-Scoped Orchestration](docs/RUN_SCOPED_ORCHESTRATION.md) · [Remote Executor Plan](docs/REMOTE_EXECUTOR_PLAN.md) · [Async Peer Coordination Plan](docs/ASYNC_PEER_COORDINATION_PLAN.md) · [Mutation Reversibility](docs/MUTATION_REVERSIBILITY.md)
  - [Workbench Sessions](docs/WORKBENCH_SESSIONS.md) · [Workbench Operator V1](docs/WORKBENCH_OPERATOR_V1.md) · [Mobile Scope Operator](docs/mobile-scope-operator.md)
  - [Contributing](.github/CONTRIBUTING.md) · [Release Notes](RELEASE_NOTES.md) · [Security](.github/SECURITY.md)
