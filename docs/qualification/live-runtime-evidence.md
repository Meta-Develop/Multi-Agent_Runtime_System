# Live Linux Runtime Qualification Evidence (2026-12-25 to 2026-12-26)

See the [qualification boundary summary](#qualification-boundary-summary) for
the current status. Each probe's open gates describe its tested revision.

This document records bounded live Linux qualification probes executed against a
clean `mars 0.4.0` build at commit `1ed85593` (`1ed85593500d8e1d863b2ce501b861f340e4c052`)
to evaluate live Claude Code managed writable supervision (`#693`, `#1222`,
`#1117`), multi-workstream variable-depth planning (`#829`, `#830`, `#1093`),
and Gemini CLI managed writable admission (`#693`).

No live managed writable run reached provider execution or acceptance on
`1ed85593`: Probe 1 exposed two reproducible MARS production defects in Linux
containment and Claude managed-Worker launch-proof verification, Probe 2
verified offline multi-workstream variable-depth planning (`depth_decision.mode == "applied"`),
and Probe 3 verified fail-closed refusal of an unpinned ambient Gemini CLI
installation.

## Environment and Build Identity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-25` |
| MARS version | `mars 0.4.0` (`package_version=0.4.0`) |
| Source revision | `1ed85593500d8e1d863b2ce501b861f340e4c052` (`source_state=clean`) |
| Guest OS | Ubuntu 26.04.1 LTS (Resolute Raccoon) |
| Architecture / Kernel | `aarch64`, `Linux 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC` |
| User systemd manager | `systemctl --user is-system-running` -> `running` |
| Cgroup filesystem | `cgroup2fs` |
| Runtime directory | `/run/user/<uid>` mode `0700` |
| `mars doctor` (delegated scope) | `has_failures: false` under `systemd-run --user --scope --quiet -p Delegate=yes` (`platform`, `repository`, `runtime_executable`, `containment_helpers`, `delegated_cgroup`, `runtime_directory`, `catalogs` all `PASS`; fails `delegated_cgroup` when run directly outside a delegated scope) |
| Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` |
| Gemini CLI | `0.74.1`, canonical `/usr/local/lib/node_modules/@google/gemini-cli/bundle/gemini.js` |

All probes used isolated disposable Git repositories and a dedicated `0700`
owner-private `machine-global.json` under `/run/user/<uid>/` with separate
`0700` `state/` and `runtime/` directories. All scratch repositories and runtime
directories were removed after collecting sanitized structured fields, and
post-cleanup verification confirmed zero remaining `mars-process-*` systemd user
units or residual processes.

## Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1222`, `#1117`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-fragment goal asking to add `clamp(value, low, high)`
and unit tests validated by `python3 -m unittest discover -s . -p 'test_*.py'`.

### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null` (an earlier multi-paragraph goal with an unmapped
  validation paragraph produced an unassigned `fragment-003` coverage gap,
  omitted `task_routing_assessment`, and failed closed in selector preflight
  with `task.risk must be known before candidate evaluation` per
  `src/supervise/plan_api.rs:986` and `src/selection/selector.rs:566`)
- `task_routing_assessment`: present
- `depth_decision.mode`: `"applied"`
- Assignments: single direct worker `assignment-001` (`calc.py`, `test_calc.py`)

### Live Runs (`mars run --runtime claude-code`)

| Run ID | Launch Conditions | `mars run` Exit | `mars collect` Exit | Outcome |
| --- | --- | --- | --- | --- |
| `qual-claude-single-1` | Symlink `--runtime-bin /usr/local/bin/claude` | `1` | `1` | Refused fail-closed before dispatch: `runtime executable must be an absolute canonical path without symlinks` |
| `qual-claude-single-2` | Canonical `--runtime-bin`, ambient Ubuntu `umask 0002` | `1` | `1` | Finalized (`status: "failed"`, `usage_complete: true`); hit **Defect 1** (`git-metadata-view-<rand>/git` created with mode `0775` and rejected as group/world-writable) |
| `qual-claude-single-3` | Canonical `--runtime-bin`, `umask 077` before `systemd-run --user --scope -p Delegate=yes` | `1` | `1` | Finalized (`status: "failed"`, `accepted: false`, `rejected: true`, `usage_complete: true`, `duration_ms: 5812`); hit **Defect 2** (`writable_claude_confinement_proof_stale`) before target release (`target never launched`) |

#### Structured Summary for `qual-claude-single-3`

- `run_lifecycle`: `"finalized"`, `publishable`: `false`, `accepted`: `false`, `rejected`: `true`, `usage_complete`: `true`
- Assignment counts: `assignment_count: 1`, `started_assignment_count: 1`, `completed_assignment_count: 1`
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
- Credential binding: passed `claude_session.authority.verify_binding_unchanged()` before target release (no quota or authentication error).
- Failure & gate denial:
  - `gate_denials[0]`: `reason.family = "containment_failure"`, `retryability = "not_retryable"`, `correction_correlation_id = "assignment-001-gate-1"`, `route = "child_controller"`, `next_safe_operation = "restore_containment"`
  - Exact error: `Claude managed-Worker executable/claim confinement changed before target release: writable_claude_confinement_proof_stale: writable native confinement proof does not bind the current selected launch`
  - Provider launch: `target never launched`, `files_changed: []`, `validation_results: []`, zero provider tokens consumed.

### Production Defects Identified in Probe 1

1. **Git metadata projection carrier inherits ambient `umask` (`src/process_runner/git_metadata_projection.rs:132`)**:
   - `fs::create_dir(&source)?` creates `/run/user/<uid>/git-metadata-view-<rand>/git`
     with default permissions masked by the ambient `umask`. Under Ubuntu's
     default `umask 0002`, the directory receives mode `0775`, which MARS's own
     containment validator immediately rejects with
     `managed directory is group/world-writable (observed 0775)`.
   - Creating `source` with explicit `0700` permissions (for example via
     `DirBuilder::new().mode(0o700)`) prevents ambient-umask self-rejection.
2. **Claude managed-Worker pre-release confinement proof checks staged `target_spec` against pre-staging snapshot (`src/external_agent.rs:11646-11656`, `9595-9596`, `3575`, `5235-5252`)**:
   - `with_worktree_writable_confinement` (`src/supervise/assignment_execution.rs:9085`,
     `src/external_agent.rs:4803-4810`) snapshots `command.output_last_message`
     via `WorktreeConfinementSnapshot::from_command` (`src/external_agent.rs:3575`).
   - Inside `run_external_agent_process`, `src/external_agent.rs:9595-9596`
     clones `spec` into `target_spec` and overwrites
     `target_spec.output_last_message` with `output_staging.path()`.
   - At `src/external_agent.rs:11647`, pre-release validation calls
     `target_spec.verified_writable_capabilities(RuntimeId::ClaudeCode)`, which
     compares `proof.command` against `target_spec` (`src/external_agent.rs:5235-5252`).
     Because `target_spec.output_last_message` now holds the staged path instead
     of the snapshotted unstaged path, `matches_command` unconditionally returns
     `false` and aborts every live Linux managed writable Claude Worker with
     `writable_claude_confinement_proof_stale`.

## Probe 2: Multi-Workstream Variable-Depth Planning (`#829`, `#830`, `#1093`)

Target repository: clean two-module Python repository (`math_ops.py` +
`test_math_ops.py`, `text_ops.py` + `test_text_ops.py`, `.gitignore`) with a
two-workstream goal file (`goal-multi.md`).

### Offline Plan Result (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `max_depth`: `3`
- `max_child_assignments`: `3`
- `max_gate_corrections`: `2` (confirms `GENERATED_PLAN_MAX_GATE_CORRECTIONS` on `1ed85593`)
- `coordination_topology`: `caller_selected_coordination_depth: true`, `derived_coordination_depth: 1`, `planned_max_depth: 3`
- `depth_decision`:
  - `mode`: `"applied"`
  - `input_source`: `"goal_spec_workstream_capacity_prior"`
  - `decision`: `kind: "selected"`, `depth: 2`, `coordinators: 1`, `workers: 2`, `cost_tokens: 1120000`
  - Rejected candidates:
    - `depth-1`: `QualityConfidenceBelowThreshold` (`observed_bp: 4750 < threshold_bp: 8000`, one Worker cannot own both packed workstreams)
    - `depth-3`: `ProviderResourceConstraint` (one Execution coordinator can hold all Workers)
- Top-level assignment: `coordinated-execution-ae2052f43929a320` (`role: "child_orchestrator"`, `role_category: "delegating_coordinator"`, `phase: "execution"`, owning all 4 module/test paths across 2 worker assignments)
- `task_routing_assessment.features`: `independent_groups: 2`, `scope_paths: 4`, `scope_modules: 4`, `risk: 1060`, `complexity: 5000`, `horizon: 3520`, `context_tokens: 4828`

### Live Multi-Workstream Run Status

Skipped on `1ed85593`: Probe 1 established that Defect 2 deterministically
blocks all live managed writable Claude Code Worker launches before target
release, so a live multi-workstream Claude run requires fixing Defect 2 first.

## Probe 3: Gemini CLI Managed Writable Admission (`#693`)

Target repository: clean copy of `calc.py`, `test_calc.py`, `.gitignore` with
`goal-single.md`.

- Run ID: `qual-gemini-single-1`
- Command: `mars run --runtime gemini-cli --runtime-bin /usr/local/lib/node_modules/@google/gemini-cli/bundle/gemini.js ...` under `umask 077` and `systemd-run --user --scope --quiet -p Delegate=yes`
- `mars run` exit code: `1` (`mars collect` exit code: `1`, no run finalized)
- Exact error: `Error: failed to qualify primary 'gemini-cli' executable for runtime binding`
- Root cause: `src/external_agent/part2.rs:2125-2135` calls
  `GeminiBootstrapDescriptor::select` (`src/runtime_adapter/mod.rs:39-64`),
  which intentionally requires explicit operator pin environment variables for
  the pinned Node executable, SHA-256 digest, and Gemini vendor root, refusing
  unpinned ambient npm global installs.
- Diagnostic note: `src/cli.rs:4688-4691` / `4712-4716` drops the underlying
  `RuntimeExecutableQualificationRefused` cause when surfacing the top-level
  CLI error, hiding which pin variable or check failed.

## Qualification Status Summary

### Verified on Linux (`1ed85593`)

- Delegated `systemd-run --user --scope -p Delegate=yes` cgroup v2 preflight (`mars doctor` passes all host checks).
- Fail-closed refusal of symlinked `--runtime-bin` paths and of goal specs with unassigned coverage gaps.
- Live `mars plan --from-goal` on Linux emits `depth_decision.mode == "applied"`, `max_gate_corrections == 2`, `task_routing_assessment`, and capacity-prior optimizer selection (`depth-2` with 1 coordinator and 2 workers for 2 independent workstreams; `depth-1` direct worker for 1 workstream).
- Managed Claude Code pre-launch path resolves catalog models/efforts (`claude-sonnet-5-6`/`high` control roles, `claude-haiku-5-5`/`low` worker), validates CAM managed OAuth credential binding, and fails closed with zero provider execution and `usage_complete: true` when confinement proof verification fails.
- Fail-closed refusal of unpinned ambient Gemini CLI installations.

### Still Open (Not Yet Qualified)

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — blocked on **Defect 1** (`git_metadata_projection.rs:132`) and **Defect 2** (`external_agent.rs:11646-11656`).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defect 2 for Claude Code (or requires another qualified writable runtime).
- End-to-end live managed writable Gemini CLI execution (`#693`) — requires configuring explicit pinned Node/Gemini bootstrap operator environment variables and re-probing.

## 2026-12-25 Live Qualification (`8469bae9`)

Follow-up bounded live Linux qualification executed against a clean `mars 0.4.0`
build at commit `8469bae9` (`8469bae9276ace5e5bfbdfe88e8be3c2618da1db`,
`source_state=clean`) on both the macOS host binary and the Linux guest
`/usr/local/bin/mars` binary, verifying the fixes for Defect 1
(`git_metadata_projection` `0700` permissions) and Defect 2 (Claude
staged-output confinement proof) and evaluating live managed Claude Code
execution (`#693`, `#1222`, `#1117`, `#829`, `#830`, `#1093`).

### Build and Environment Parity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-25` |
| MARS version (host & guest) | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=8469bae9276ace5e5bfbdfe88e8be3c2618da1db`, `source_state=clean`) |
| Guest Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` |
| Guest ambient `umask` | `0002` (kept unmodified during `mars run` to directly exercise the Defect 1 fix) |
| Isolation | Disposable Git repository (mode `g-w,o-w`) and dedicated `0700` runtime/state directories with `0600` `machine-global.json` under `/run/user/<uid>/`; zero pre-existing or residual `mars-process-*` systemd user units |

### Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1117`, `#1222`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-workstream goal asking to add
`clamp(value, low, high)` (raising `ValueError` if `low > high`), unit tests in
`test_calc.py`, and validation via
`python3 -m unittest discover -s . -p 'test_*.py'`.

#### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `max_gate_corrections`: `2`
- `depth_decision`: `mode: "applied"`, `input_source: "goal_spec_workstream_capacity_prior"`, `decision: { kind: "selected", depth: 1, coordinators: 0, workers: 1, cost_tokens: 460000 }`

#### Live Run (`qual-claude-8469-single`)

- Command: `systemd-run --user --scope --quiet -p Delegate=yes /usr/local/bin/mars run --runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --repo <scratch-repo> --run-id qual-claude-8469-single --from-goal <goal-single.md> --machine-global-config <machine-global.json> --machine-global-runtime-root-id runtime --json` under ambient `umask 0002`
- `mars run` exit code: `1` (`Error: supervise run failed`)
- `mars collect` exit code: `1` (`Error: supervise run failed`)
- `run_lifecycle`: `"finalized"`, `status`: `"failed"`, `success`: `false`, `accepted`: `false`, `rejected`: `true`, `publishable`: `false`, `follow_up_cascade_success`: `false`, `usage_complete`: `true`
- Assignment counts: `assignment_count: 1`, `started_assignment_count: 1`, `completed_assignment_count: 1`; command attempt duration: `10122 ms`
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
- Usage and review evidence:
  - `supervisor_own_usage`: `0` input / `0` output / `0` total tokens (`process_observed`)
  - `files_changed: []`, `validation_results: []`, no candidate patch produced, no parent auditor launched (`target never launched`, zero provider tokens consumed)
  - `machine-global status` after run: `claims: []`, `retention_operations`: 1 quarantined external output staging file (removed with scratch cleanup)
- Gate denial:
  - `gate_denials[0]`: `reason.family = "containment_failure"`, `retryability = "not_retryable"`, `correction_correlation_id = "assignment-001-gate-1"`, `route = "child_controller"`, `next_safe_operation = "restore_containment"`
  - Exact error: `ExternalClaude provider relay requires a pinned direct executable`

#### Regressions Verified Fixed on `8469bae9`

1. **Defect 1 verified fixed**: Under ambient Ubuntu `umask 0002`, `git_metadata_projection` no longer created a group-writable `0775` metadata directory and passed containment validation cleanly.
2. **Defect 2 verified fixed**: Managed writable Claude Code passed `verified_writable_capabilities(RuntimeId::ClaudeCode)` and `ClaudeManagedRelay::start(...)` without hitting `writable_claude_confinement_proof_stale`.

#### New Production Defect Identified in Probe 1

3. **Managed Claude provider relay fails closed because `ExternalAgentCommand` never attaches `pinned_direct` for Claude Code (`src/process_runner.rs:4984-4996`, `src/external_agent.rs:11328-11331`, `src/external_agent.rs:9553-9566`, `src/external_agent.rs:11523-11535`, `src/external_agent/part2.rs:2412-2428`)**:
   - When `ClaudeManagedRelay::start(...)` succeeds for a managed Linux Claude Code child, `src/external_agent.rs:11328-11331` inserts `ANTHROPIC_BASE_URL` into `external_environment`.
   - `src/process_runner.rs:4984-4996` validates `SideEffectConfinementProfile::ExternalClaude` and rejects any launch whose environment carries `ANTHROPIC_BASE_URL` when `spec.pinned_direct.is_none()`, returning `ExternalClaude provider relay requires a pinned direct executable`.
   - In `run_external_agent_process` (`src/external_agent.rs:9553-9566`, `11523-11535`), `process_spec.with_pinned_direct_executable(pin)` is only populated from `read_only_target_executable_pin`, which `validate_read_only_target_executable_pin_mode` (`src/external_agent/part2.rs:2412-2428`) restricts exclusively to Linux headless read-only Grok (`ExternalAgentInvocation::Grok` + `WorkspaceAccess::ReadOnly`).
   - Consequently, `process_spec.pinned_direct` is unconditionally `None` for every Linux managed Claude Code invocation using `ClaudeManagedRelay`, deterministically blocking target spawn before launch.

### Probe 2: Multi-Workstream Variable-Depth Execution (`#829`, `#830`, `#1093`, `#693`)

Skipped on `8469bae9`: Probe 1 established that **Defect 3** deterministically
blocks all Linux managed Claude Code launches before target spawn, so live
multi-workstream execution requires fixing Defect 3 first.

### Probe 3: macOS Host -> `mars-linux` Bridge End-to-End (`#1222`, `#1117`, `#693`)

Skipped on `8469bae9`: Host and guest binaries matched cleanly at `8469bae9`,
but Probe 1 failed before target spawn on **Defect 3** in the guest Linux
runner, so end-to-end macOS bridge Claude execution remains blocked on Defect 3.

### Updated Open Gates After `8469bae9`

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — Defects 1 and 2 are resolved; now blocked on **Defect 3** (`src/process_runner.rs:4984-4996`, `src/external_agent.rs:11523-11535`).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defect 3 for Claude Code.
- End-to-end live macOS host -> `mars-linux` bridge Claude Code qualification (`#1222`, `#1117`, `#693`) — blocked on Defect 3.
- End-to-end live managed writable Gemini CLI execution (`#693`) — still requires explicit pinned Node/Gemini bootstrap operator environment variables.

## 2026-12-25 Live Qualification (`c3741368`)

Follow-up bounded live Linux qualification executed against a clean `mars 0.4.0`
build at commit `c3741368` (`c37413685699d83be4d1b9594c133f92cc264977`,
`source_state=clean`) on both the macOS host binary and the Linux guest
`/usr/local/bin/mars` binary, verifying the Defect 3 fix (verified
`PinnedDirectExecutable` delivery for managed `ExternalClaude` relay launches)
alongside Defects 1 and 2 (`#693`, `#1222`, `#1117`, `#829`, `#830`, `#1093`).

### Build and Environment Parity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-25` |
| MARS version (host & guest) | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=c37413685699d83be4d1b9594c133f92cc264977`, `source_state=clean`) |
| Guest Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` (`343,139,912` bytes / ~327.2 MiB, mode `0755`, `0:0`) |
| Guest ambient `umask` | `0002` (kept unmodified during `mars run`) |
| Isolation | Disposable Git repository created under `umask 022` (`calc.py`, `test_calc.py`, `.gitignore`) and dedicated `0700` state/runtime directories with `0600` `machine-global.json` under `/run/user/<uid>/`; zero pre-existing or residual `mars-process-*` systemd user units |

### Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1117`, `#1222`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-workstream goal asking to add
`clamp(value, low, high)` (raising `ValueError` if `low > high`), unit tests in
`test_calc.py`, and validation via
`python3 -m unittest discover -s . -p 'test_*.py'`.

#### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `max_depth`: `2`
- `max_gate_corrections`: `2`
- `depth_decision`: `mode: "applied"`, `input_source: "goal_spec_workstream_capacity_prior"`, `decision: { kind: "selected", depth: 1, coordinators: 0, workers: 1, cost_tokens: 460000 }`

#### Live Run (`qual-claude-c374-single`)

- Command: `systemd-run --user --scope --quiet -p Delegate=yes /usr/local/bin/mars run --runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --repo <scratch-repo> --run-id qual-claude-c374-single --from-goal <goal-single.md> --machine-global-config <machine-global.json> --machine-global-runtime-root-id runtime --json` under ambient `umask 0002`
- `mars run` exit code: `1` (`Error: supervise run failed`)
- `mars collect` exit code: `1` (`Error: supervise run failed`)
- `run_lifecycle`: `"finalized"`, `status`: `"failed"`, `success`: `false`, `accepted`: `false`, `rejected`: `true`, `publishable`: `false`, `follow_up_cascade_success`: `false`, `usage_complete`: `true`
- Assignment traceability: 1 assignment (`assignment-001`, `spec_fragment_ids: ["fragment-001"]`, `assigned_paths: ["calc.py", "test_calc.py"]`, `produced_changed_paths: []`, `report_status: "failed"`); command attempt duration: `6713 ms`
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
  - `child_orchestrator`: `runtime_default_resolved` (`resolved_model: null`, `resolved_reasoning_effort: null`)
- Usage and review evidence:
  - `supervisor_own_usage`: `0` input / `0` output / `0` total tokens (`process_observed`)
  - `files_changed: []`, `validation_results: []`, no candidate patch produced, no parent auditor launched (`target never launched`, zero provider tokens consumed)
  - `machine-global status` after run: `claims: []`, `retention_operations: []`
- Gate denial:
  - `gate_denials[0]`: `reason.family = "containment_failure"`, `retryability = "not_retryable"`, `correction_correlation_id = "assignment-001-gate-1"`, `route = "child_controller"`, `next_safe_operation = "restore_containment"`
  - Exact error: `managed Claude pinned executable preparation refused: failed to capture pinned direct executable for managed Claude /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe: pinned executable source exceeded its bound`

#### Regressions Verified on `c3741368`

1. **Defect 1 & Defect 2 remain fixed**: Ambient `umask 0002` passed `git_metadata_projection` validation, and managed writable Claude Code passed staged-output confinement proof verification.
2. **Defect 3 wiring reached**: `run_external_agent_process` (`src/external_agent.rs:11223-11241`) now invokes `capture_claude_managed_executable_pin` (`src/external_agent/part2.rs:2520-2565`) before `ClaudeManagedRelay::start(...)` instead of reaching `process_runner` with `pinned_direct == None`.

#### New Production Defect Identified in Probe 1

4. **`PinnedDirectExecutable` enforces a 256 MiB `MAX_EXECUTABLE_BYTES` ceiling that rejects real Claude Code binaries (`src/pinned_exec.rs:57`, `src/pinned_exec.rs:1649`, `src/pinned_exec.rs:1945`, `src/pinned_exec.rs:2009-2013`, `src/pinned_exec.rs:2323`, `src/pinned_exec.rs:2770-2773`, `src/pinned_exec.rs:2825`, `src/external_agent/part2.rs:2551-2556`, `src/external_agent.rs:11223-11241`)**:
   - `capture_claude_managed_executable_pin` calls `PinnedDirectExecutable::capture` on `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe`.
   - `validate_executable_metadata` (`src/pinned_exec.rs:2009-2013`) and the associated hash, binding, and sealed-`memfd` copy checks (`src/pinned_exec.rs:1649`, `1945`, `2323`, `2770-2773`, `2825`) enforce `const MAX_EXECUTABLE_BYTES: u64 = 256 * 1024 * 1024` (`268,435,456` bytes, `src/pinned_exec.rs:57`).
   - The installed Claude Code `2.1.352` standalone native binary is `343,139,912` bytes (~327.2 MiB), exceeding `256 MiB`, so every live Linux managed Claude Code launch deterministically fails closed during pinned executable capture before relay startup and target spawn with `pinned executable source exceeded its bound`.

### Probe 2: Multi-Workstream Variable-Depth Execution (`#829`, `#830`, `#1093`, `#693`)

Skipped on `c3741368`: Probe 1 established that **Defect 4** deterministically
blocks all Linux managed Claude Code launches during pinned executable capture
before target spawn, so live multi-workstream execution requires fixing Defect 4
first.

### Probe 3: macOS Host -> `mars-linux` Bridge End-to-End (`#1222`, `#1117`, `#693`)

Skipped on `c3741368`: Host and guest binaries matched cleanly at `c3741368`,
but Probe 1 failed before target spawn on **Defect 4** in the guest Linux
pinned-executable loader, so end-to-end macOS bridge Claude execution remains
blocked on Defect 4.

### Updated Open Gates After `c3741368`

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — Defects 1, 2, and 3 wiring are resolved; now blocked on **Defect 4** (`MAX_EXECUTABLE_BYTES = 256 MiB` in `src/pinned_exec.rs:57` vs. `343,139,912`-byte Claude Code binary).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defect 4 for Claude Code.
- End-to-end live macOS host -> `mars-linux` bridge Claude Code qualification (`#1222`, `#1117`, `#693`) — blocked on Defect 4.
- End-to-end live managed writable Gemini CLI execution (`#693`) — still requires explicit pinned Node/Gemini bootstrap operator environment variables.

## 2026-12-25 Live Qualification (`43599a23`)

Follow-up bounded live Linux qualification executed against a clean `mars 0.4.0`
build at commit `43599a23` (`43599a23976292dc193229d31d33cc9a24779266`,
`source_state=clean`) on the Linux guest `/usr/local/bin/mars` binary,
verifying the Defect 4 fix (`MAX_EXECUTABLE_BYTES = 512 MiB` admitting Claude
Code `2.1.352`'s `343,139,912`-byte native binary) alongside Defects 1, 2, and
3 (`#693`, `#1222`, `#1117`, `#829`, `#830`, `#1093`).

### Build and Environment Parity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-25` |
| MARS version (guest) | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=43599a23976292dc193229d31d33cc9a24779266`, `source_state=clean`) |
| Guest Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` (`343,139,912` bytes / ~327.2 MiB, mode `0755`, `0:0`) |
| Guest ambient `umask` | `0002` (kept unmodified during `mars run`) |
| Isolation | Disposable Git repository created under `umask 022` (`calc.py`, `test_calc.py`, `.gitignore`) and dedicated `0700` state/runtime directories with `0600` `machine-global.json` under `/run/user/<uid>/`; zero pre-existing or residual `mars-process-*` systemd user units |

### Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1117`, `#1222`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-workstream goal asking to add
`clamp(value, low, high)` (raising `ValueError` if `low > high`), unit tests in
`test_calc.py`, and validation via
`python3 -m unittest discover -s . -p 'test_*.py'`.

#### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `coordination_topology`: `caller_selected_coordination_depth: false`, `derived_coordination_depth: 1`, `planned_max_depth: 2`
- `depth_decision`: `mode: "applied"`, `input_source: "goal_spec_workstream_capacity_prior"`, `decision: { kind: "selected", depth: 1, coordinators: 0, workers: 1, cost_tokens: 460000 }`
- `task_routing_assessment.features`: `independent_groups: 1`, `scope_paths: 2`, `scope_modules: 0`, `risk: 580`, `complexity: 2300`, `horizon: 2110`, `context_tokens: 2218`

#### Live Run (`qual-claude-4359-single`)

- Command: `systemd-run --user --scope --quiet -p Delegate=yes /usr/local/bin/mars run --runtime claude-code --only-runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --repo <scratch-repo> --run-id qual-claude-4359-single --from-goal <goal-single.md> --machine-global-config <machine-global.json> --machine-global-runtime-root-id runtime --json` under ambient `umask 0002`
- `mars run` exit code: `1` (`Error: supervise run failed`)
- `mars collect` exit code: `1` (`Error: supervise run failed`)
- `run_lifecycle`: `"finalized"`, `status`: `"failed"`, `success`: `false`, `accepted`: `false`, `rejected`: `true`, `publishable`: `false`, `follow_up_cascade_success`: `false`, `usage_complete`: `true`
- Assignment traceability: 1 assignment (`assignment-001`, `depth: 2`, `spec_fragment_ids: ["fragment-001", "fragment-002"]`, `assigned_paths: ["calc.py", "test_calc.py"]`, `produced_changed_paths: []`, `report_status: "failed"`); command attempt duration: `9657 ms`
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
  - `child_orchestrator`: `runtime_default_resolved` (`resolved_model: null`, `resolved_reasoning_effort: null`)
- Usage, review, and patch evidence:
  - `supervisor_own_usage`: `0` input / `0` output / `0` total tokens (`process_observed`)
  - `files_changed: []`, `validation_results: []`, no candidate patch produced (`patch_sha256: none`), no parent auditor launched (`target never launched`, zero provider tokens consumed)
  - `machine-global status` after run: `claims: []`, `retention_operations`: 1 quarantined external output staging file (removed with scratch cleanup)
- Gate denial:
  - `gate_denials[0]`: `reason.family = "containment_failure"`, `retryability = "not_retryable"`, `correction_correlation_id = "assignment-001-gate-1"`, `route = "child_controller"`, `next_safe_operation = "restore_containment"`
  - Exact error: `failed to spawn external agent (<pinned direct executable; 17 arguments redacted>) in <scratch-repo>/.mars/worktrees/repo-single/assignment-001: Claude parent relay directory is not private to the launch owner`

#### Regressions Verified Fixed on `43599a23`

1. **Defect 1 & Defect 2 remain fixed**: Ambient `umask 0002` passed `git_metadata_projection` validation, and managed writable Claude Code passed staged-output confinement proof verification.
2. **Defect 3 & Defect 4 verified fixed**: `PinnedDirectExecutable::capture` successfully captured the `343,139,912`-byte (`~327.2 MiB`) Claude Code `2.1.352` native binary into a pinned direct executable, `ClaudeManagedRelay::start(...)` succeeded, and `process_runner` accepted the pinned direct executable for `ExternalClaude` (`<pinned direct executable; 17 arguments redacted>`).

#### New Production Defect Identified in Probe 1

5. **Managed Claude parent relay tempdir is created without explicit `0700` permissions and fails owner-private validation under ambient `umask` (`src/external_agent.rs:10192-10214`, `src/process_runner.rs:5016-5029`)**:
   - `run_external_agent_runtime_inner` (`src/external_agent.rs:10193-10197`) creates `claude_relay_directory` via `tempfile::Builder::new().prefix("mars-claude-parent-relay-").tempdir()` without setting `.permissions(fs::Permissions::from_mode(0o700))`.
   - Unlike `tempfile`'s file helper (which defaults to `0o600`), `tempfile 3.27.0`'s Unix `dir::imp::unix::create` only sets `DirBuilder::mode(...)` when explicit permissions are provided, otherwise falling back to `0o777 & !umask` (producing `0775` under Ubuntu's default `umask 0002` and `0755` under standard `umask 0022`).
   - `validate_process_spec_bounds` (`src/process_runner.rs:5016-5029`) checks `ExternalClaudeProfile`'s `parent_relay_socket().parent()` and rejects any directory with `metadata.permissions().mode() & 0o077 != 0`, returning `PermissionDenied("Claude parent relay directory is not private to the launch owner")`.
   - Consequently, every live Linux managed Claude Code launch under any standard non-`0077` umask fails closed at `process_runner` spawn validation before target execution. (Existing unit tests manually called `fs::set_permissions(&relay_dir, fs::Permissions::from_mode(0o700))` on test fixtures, masking the production tempdir creation path.)

### Probe 2: Multi-Workstream Variable-Depth Execution (`#829`, `#830`, `#1093`, `#693`)

Skipped on `43599a23`: Probe 1 established that **Defect 5** deterministically
blocks all Linux managed Claude Code launches under standard ambient umasks
before target execution, so live multi-workstream execution requires fixing
Defect 5 first.

### Probe 3: macOS Host -> `mars-linux` Bridge End-to-End (`#1222`, `#1117`, `#693`)

Skipped on `43599a23`: Probe 1 failed before target execution on **Defect 5**
in the guest Linux runner, so end-to-end macOS bridge Claude execution remains
blocked on Defect 5.

### Updated Open Gates After `43599a23`

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — Defects 1, 2, 3, and 4 are resolved; now blocked on **Defect 5** (`tempfile::Builder::new().prefix("mars-claude-parent-relay-").tempdir()` missing explicit `0700` permissions in `src/external_agent.rs:10193-10197`, rejected by `src/process_runner.rs:5016-5029`).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defect 5 for Claude Code.
- End-to-end live macOS host -> `mars-linux` bridge Claude Code qualification (`#1222`, `#1117`, `#693`) — blocked on Defect 5.
- End-to-end live managed writable Gemini CLI execution (`#693`) — still requires explicit pinned Node/Gemini bootstrap operator environment variables.

## 2026-12-25 Live Qualification (`2f26ceba`)

Follow-up bounded live Linux qualification executed against a clean `mars 0.4.0`
build at commit `2f26ceba` (`2f26ceba7c2083f953bfcef1d199cb878432b245`,
`source_state=clean`) on the Linux guest `/usr/local/bin/mars` binary,
verifying the Defect 5 fix (`create_claude_parent_relay_directory()` owner-private
`0700` permissions on `mars-claude-parent-relay-*`) alongside Defects 1, 2, 3,
and 4 (`#693`, `#1222`, `#1117`, `#829`, `#830`, `#1093`).

### Build and Environment Parity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-25` |
| MARS version (guest) | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=2f26ceba7c2083f953bfcef1d199cb878432b245`, `source_state=clean`) |
| Host binary (`target/release/mars`) | Not built in worktree; Probe 3 skipped cleanly |
| Guest Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` (`343,139,912` bytes / ~327.2 MiB) |
| Guest ambient `umask` | `0002` (kept unmodified during `mars run`) |
| Isolation | Disposable Git repository created under `umask 022` (`calc.py`, `test_calc.py`, `.gitignore`) and dedicated `0700` state/runtime directories with `0600` `machine-global.json` under `/run/user/<uid>/`; zero pre-existing or residual `mars-process-*` systemd user units |

### Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1117`, `#1222`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-workstream goal asking to add
`clamp(value, low, high)` (raising `ValueError` if `low > high`), unit tests in
`test_calc.py`, and validation via
`python3 -m unittest discover -s . -p 'test_*.py'`.

#### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `max_gate_corrections`: `2`
- `depth_decision`: `mode: "applied"`, `input_source: "goal_spec_workstream_capacity_prior"`, `plan_coordination_depth: 1`, `decision: { kind: "selected", depth: 1, coordinators: 0, workers: 1, cost_tokens: 460000 }`

#### Live Run Pre-Check (Expired OAuth Token Fail-Closed Verification)

- An initial launch of `qual-claude-2f26-single` while the managed Claude OAuth access token was 128 seconds past expiry failed closed cleanly at `prepare_verified_claude_account_session` (`src/external_agent.rs:10165-10184`) with structured `environment_failures` (`category: "missing_credential"`, `credential: "claude_managed_o_auth"`, error `"managed Claude OAuth authority failed closed: managed Claude OAuth access token does not cover the launch deadline"`), `duration_ms: 12345`, `usage_complete: true`, and zero provider tokens consumed.
- After refreshing the managed OAuth session (~8 hours remaining), the disposable repository was recreated cleanly and `qual-claude-2f26-single` was executed once under ambient `umask 0002`.

#### Live Run (`qual-claude-2f26-single`)

- Command: `systemd-run --user --scope --quiet -p Delegate=yes /usr/local/bin/mars run --runtime claude-code --only-runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --repo <scratch-repo> --run-id qual-claude-2f26-single --from-goal <goal-single.md> --machine-global-config <machine-global.json> --machine-global-runtime-root-id runtime --json` under ambient `umask 0002`
- `mars run` exit code: `1` (`Error: supervise run failed`)
- `mars collect` exit code: `1` (`Error: supervise run failed`)
- `run_lifecycle`: `"finalized"`, `status`: `"failed"`, `success`: `false`, `accepted`: `false`, `rejected`: `true`, `publishable`: `false`, `usage_complete`: `true`
- Assignment traceability: 1 assignment (`assignment-001`, `role: "worker"`, `depth: 2`, `spec_fragment_ids: ["fragment-001"]`, `assigned_paths: ["calc.py", "test_calc.py"]`, `produced_changed_paths: []`, `report_status: "failed"`); command attempt duration: `23738 ms`
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
  - `child_orchestrator`: `runtime_default_resolved` (`resolved_model: null`, `resolved_reasoning_effort: null`)
- Usage, review, and patch evidence:
  - `supervisor_own_usage`: `0` input / `0` output / `0` total tokens (`process_observed`)
  - `role_usage` / `review_lens_usage`: all `not_process_observable` (`diff-only`, `output-only`, `parent-acceptance` all configured with `claude-sonnet-5-6`, no auditor launched)
  - `files_changed: []`, `validation_results: []`, no candidate patch produced (`patch_sha256: none`), `target never launched`, zero provider tokens consumed
  - `machine-global status` after run: `claims: []`, `retention_operations`: 1 quarantined external output staging file (removed with scratch cleanup)
- Gate denial:
  - `gate_denials[0]`: `reason.family = "containment_failure"`, `retryability = "not_retryable"`, `correction_correlation_id = "assignment-001-gate-1"`, `route = "child_controller"`, `next_safe_operation = "restore_containment"`
  - Exact error: `failed to spawn external agent (<pinned direct executable; 17 arguments redacted>) in <scratch-repo>/.mars/worktrees/repo-single/assignment-001: direct command argument is empty, malformed, or exceeds its encoded-length bound`

#### Regressions Verified Fixed on `2f26ceba`

1. **Defects 1, 2, 3, and 4 remain fixed**: Ambient `umask 0002` passed `git_metadata_projection`, managed writable Claude Code passed staged-output confinement proof verification, `PinnedDirectExecutable::capture` admitted the 327.2 MiB native Claude Code binary, and `ClaudeManagedRelay::start(...)` succeeded.
2. **Defect 5 verified fixed**: `create_claude_parent_relay_directory()` created the `mars-claude-parent-relay-*` directory with owner-private `0700` permissions under ambient `umask 0002`, passing `validate_process_spec_bounds` (`src/process_runner.rs:5016-5029`) and advancing past parent relay ownership validation to command argument validation.

#### New Production Defect Identified in Probe 1

6. **`validate_process_spec_bounds` rejects the empty-string argument in Claude Code's `--setting-sources ""` template (`src/runtime_adapter/claude.rs:521-542`, `src/runtime_adapter/claude.rs:548-569`, `src/process_runner.rs:5074-5094`, `src/process_runner.rs:5376-5387`)**:
   - Both `immutable_argument_template` (`src/runtime_adapter/claude.rs:529-530`) and `read_only_argument_template` (`src/runtime_adapter/claude.rs:556-557`) emit `["--setting-sources", ""]` (with `String::new()` as the value argument) to disable all Claude Code setting sources.
   - `validate_process_spec_bounds` (`src/process_runner.rs:5081-5086`) validates every element of `ProcessCommand::Direct { args }` via `validate_bounded_os_str(argument.as_os_str(), MAX_PROCESS_ARGUMENT_BYTES, "direct command argument")`.
   - `validate_bounded_os_str` (`src/process_runner.rs:5376-5387` on Unix; `5390-5421` on Windows) unconditionally rejects `bytes.is_empty()` (`if bytes.is_empty() || bytes.len() > max_bytes || contains_ascii_control(bytes)`), returning `InvalidInput("direct command argument is empty, malformed, or exceeds its encoded-length bound")`.
   - Consequently, every live Linux managed Claude Code launch deterministically fails closed in `validate_process_spec_bounds` before target spawn.

### Probe 2: Multi-Workstream Variable-Depth Execution (`#829`, `#830`, `#1093`, `#693`)

Skipped on `2f26ceba`: Probe 1 established that **Defect 6** deterministically
blocks all managed Claude Code launches (`immutable_argument_template` and
`read_only_argument_template`) in `validate_process_spec_bounds` before target
spawn, so live multi-workstream execution requires fixing Defect 6 first.

### Probe 3: macOS Host -> `mars-linux` Bridge End-to-End (`#1222`, `#1117`, `#693`)

Skipped on `2f26ceba`: Probe 1 failed before target spawn on **Defect 6** in
the guest Linux runner, and the worktree host binary `target/release/mars` was
not built.

### Updated Open Gates After `2f26ceba`

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — Defects 1, 2, 3, 4, and 5 are resolved; now blocked on **Defect 6** (`immutable_argument_template` / `read_only_argument_template` passing empty `""` after `--setting-sources` in `src/runtime_adapter/claude.rs:529-530`, `556-557`, rejected by `validate_bounded_os_str` in `src/process_runner.rs:5081-5086`, `5376-5387`).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defect 6 for Claude Code.
- End-to-end live macOS host -> `mars-linux` bridge Claude Code qualification (`#1222`, `#1117`, `#693`) — blocked on Defect 6.
- End-to-end live managed writable Gemini CLI execution (`#693`) — still requires explicit pinned Node/Gemini bootstrap operator environment variables.

## 2026-12-25 Live Qualification (`9a2d573f`)

Follow-up bounded live Linux qualification executed against a clean `mars 0.4.0`
build at commit `9a2d573f` (`9a2d573fe3016b72c2a5981c8dc9b64d1641cb7d`,
`source_state=clean`) on the Linux guest `/usr/local/bin/mars` binary,
verifying the Defect 6 fix (`--setting-sources=` single non-empty argument in
both `immutable_argument_template` and `read_only_argument_template`) alongside
Defects 1–5 (`#693`, `#1222`, `#1117`, `#829`, `#830`, `#1093`).

### Build and Environment Parity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-25` |
| MARS version (guest) | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=9a2d573fe3016b72c2a5981c8dc9b64d1641cb7d`, `source_state=clean`) |
| Guest Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` (`343,139,912` bytes / ~327.2 MiB, mode `0755`, `0:0`) |
| Guest ambient `umask` | `0002` (kept unmodified during `mars run`) |
| Isolation | Disposable Git repository created under `umask 022` (`calc.py`, `test_calc.py`, `.gitignore`) and dedicated `0700` state/runtime directories with `0600` `machine-global.json` under `/run/user/<uid>/`; zero pre-existing or residual `mars-process-*` systemd user units or `/tmp/mars-review-lens-*` directories |

### Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1117`, `#1222`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-workstream goal asking to add
`clamp(value, low, high)` (raising `ValueError` if `low > high`), unit tests in
`test_calc.py`, and validation via
`python3 -m unittest discover -s . -p 'test_*.py'`.

#### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `max_depth`: `2`, `max_gate_corrections`: `2`
- `coordination_topology`: `caller_selected_coordination_depth: false`, `derived_coordination_depth: 1`, `planned_max_depth: 2`
- `depth_decision`: `mode: "applied"`, `input_source: "goal_spec_workstream_capacity_prior"`, `plan_coordination_depth: 1`, `decision: { kind: "selected", depth: 1, coordinators: 0, workers: 1, cost_tokens: 460000 }`
- `task_routing_assessment.features`: `independent_groups: 1`, `scope_paths: 2`, `scope_modules: 0`, `risk: 580`, `complexity: 2300`, `horizon: 2110`, `context_tokens: 2215`

#### Live Run (`qual-claude-9a2d-single`)

- Command: `systemd-run --user --scope --quiet -p Delegate=yes /usr/local/bin/mars run --runtime claude-code --only-runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --repo <scratch-repo> --run-id qual-claude-9a2d-single --from-goal <goal-single.md> --machine-global-config <machine-global.json> --machine-global-runtime-root-id runtime --json` under ambient `umask 0002`
- `mars run` exit code: `1` (`Error: supervise run failed`)
- `mars collect` exit code: `1` (`Error: supervise run failed`)
- `run_lifecycle`: `"finalized"`, `status`: `"failed"`, `success`: `false`, `accepted`: `false`, `rejected`: `true`, `publishable`: `false`, `follow_up_cascade_success`: `false`, `usage_complete`: `false`
- Assignment traceability: 1 assignment (`assignment-001`, `role: "worker"`, `depth: 2`, `spec_fragment_ids: ["fragment-001", "fragment-002"]`, `assigned_paths: ["calc.py", "test_calc.py"]`, `produced_changed_paths: []`, `report_status: "failed"`)
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
  - `child_orchestrator`: `runtime_default_resolved` (`resolved_model: null`, `resolved_reasoning_effort: null`)
- Worker attempt (`assignment-001.attempt-1`):
  - `target_launch_attempted: true`, `target_process_tree`: `verified_empty` (`systemd_user_service`), `target_side_effects`: `verified` (`external_claude`), `quiescence_verified: true`
  - `exit_code: 1`, `duration_ms: 22176`, `stdout: ""`, `stderr: "Error: fixed helper path was not owner-controlled and immutable\n"`
  - `error`: `"external agent exited with status 1; Claude native identity and usage coverage is incomplete for this invocation"`
- Parent review auditor lenses (`parent-acceptance`, `output-only`, `diff-only`; all configured with `claude-sonnet-5-6` / `high`):
  - `review_lens_aggregate`: `decision: "procedural_failure"`, `required_accepts: 3`, `validated_accepts: 0`, `rejected_lenses: 0`, `procedural_failures: 3`
  - All 3 lenses (`2176 ms`, `2311 ms`, `2470 ms`) failed environment preflight before launch with `environment_failures`: `category: "sandbox_unavailable"`, `requirement: { kind: "sandbox", capability: "verified_external_claude" }` and exact error:
    `failed to validate protected worktree controls: managed directory is group/world-writable (observed 0775): /tmp/mars-review-lens-<rand>/.git`
- Usage, diff, and patch evidence:
  - `supervisor_own_usage`: `0` input / `0` output / `0` total tokens (`process_observed`)
  - `role_usage` / `review_lens_usage`: `not_process_observable` (worker helper exited before spawning Claude Code; zero provider tokens consumed)
  - `files_changed: []`, `validation_results: []`, `assignment-001.candidate.patch`: 0 bytes (`patch_sha256: none`, empty diff OID `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391`)
  - `machine-global status` after run: `claims: []`, `retention_operations`: 1 quarantined external output staging file (removed with scratch cleanup)

#### Regressions Verified Fixed on `9a2d573f`

1. **Defects 1–5 remain fixed**: Ambient `umask 0002` passed `git_metadata_projection`, managed writable Claude Code passed staged-output confinement proof verification, `PinnedDirectExecutable::capture` admitted the 327.2 MiB native binary, `ClaudeManagedRelay::start(...)` succeeded, and `create_claude_parent_relay_directory()` passed `0700` owner-private validation.
2. **Defect 6 verified fixed**: `--setting-sources=` passed `validate_process_spec_bounds` and `systemd_user_service` spawned the contained `external_claude` unit (`target_launch_attempted: true`, `target_process_tree.status: "observed"`, `target_side_effects.status: "observed"`), advancing past every host-side pre-launch gate for the first time.

#### New Production Defects Identified in Probe 1

7. **`validated_current_helper_path()` requires `uid == 0` on `/usr/local/bin/mars` inside `systemd-run --user` units configured with `PrivateUsers=yes`, where host root-owned paths map to overflow UID `65534` (`src/process_runner/part2.rs:4008,4039`, `src/process_runner/claude.rs:136-137`, `src/pinned_exec.rs:1180-1204,1379,1416,2140-2166,2246,2280-2300`)**:
   - `apply_systemd_sandbox_properties` (`src/process_runner/part2.rs:4008`) unconditionally passes `--property=PrivateUsers=yes` (`src/process_runner/part2.rs:4039`) to the transient `systemd-run --user` unit.
   - Inside a `PrivateUsers=yes` user namespace (verified directly on the guest via `systemd-run --user --wait --pipe --quiet --property=PrivateUsers=yes -- /usr/bin/stat`), host UID `0` is unmapped and every root-owned component (`/`, `/usr`, `/usr/local`, `/usr/local/bin`, `/usr/local/bin/mars`) reports `uid=65534` (`nobody` overflow UID) with mode `0755`.
   - When the contained Claude relay helper (`--mars-internal-claude-relay-v1`) starts inside that unit, `run_helper` (`src/process_runner/claude.rs:136-137`) calls `pinned_exec::validated_current_helper_path()` (`src/pinned_exec.rs:1192-1204`) -> `validate_helper_path` (`src/pinned_exec.rs:1180-1189`) -> `validate_helper_path_from_anchor(path, Path::new("/"), 0)` (`src/pinned_exec.rs:2140-2166`) -> `validate_helper_component_with_role` (`src/pinned_exec.rs:2280-2300`), which strictly requires `metadata.uid() == 0`.
   - Because `metadata.uid()` is `65534 != 0` inside `PrivateUsers=yes`, `validate_helper_component_with_role` immediately returns `PermissionDenied("fixed helper path was not owner-controlled and immutable")` (`src/pinned_exec.rs:2246`), terminating `run_helper` with exit code `1` before the child relay listener or pinned Claude Code binary can start. The child pinned-exec helper `maybe_run_helper_from_args` (`src/pinned_exec.rs:1379,1416`) executes inside the same `PrivateUsers=yes` unit and also calls `validated_current_helper_path()`.
8. **`create_review_lens_scope_workspace()` initializes `.git` and protected roots under ambient `umask 0002`, failing `protected_worktree_controls` for all parent review auditors (`src/supervise/assignment_execution.rs:8454-8472`, `src/safe_state.rs:4911`)**:
   - `create_review_lens_scope_workspace` (`src/supervise/assignment_execution.rs:8454-8472`) sets explicit `0o700` permissions on the outer `mars-review-lens-*` tempdir (`lines 8457-8461`), but then calls `Repository::init(workspace.path())` (`lines 8464-8465`) and `fs::create_dir(workspace.path().join(protected_root))` for `.mars`, `.mars-cache`, `.codex`, and `.agents` (`lines 8466-8470`) without enforcing `0o700` permissions.
   - Under Ubuntu's ambient `umask 0002`, `.git/` and the protected subdirectories are created with mode `0775`. When MARS validates each parent review auditor's workspace before launch, `src/safe_state.rs:4911` rejects `/tmp/mars-review-lens-<rand>/.git` with `managed directory is group/world-writable (observed 0775)`, causing all three review lenses (`parent-acceptance`, `output-only`, `diff-only`) to fail closed with `sandbox_unavailable` (`procedural_failure`).

### Probe 2: Multi-Workstream Variable-Depth Execution (`#829`, `#830`, `#1093`, `#693`)

Skipped on `9a2d573f`: Probe 1 established that **Defect 7** deterministically
aborts every Linux managed Claude Code worker inside its `PrivateUsers=yes`
systemd unit before Claude Code launches, and **Defect 8** deterministically
blocks all parent review auditors under ambient `umask 0002`. Live
multi-workstream execution requires fixing Defects 7 and 8 first.

### Updated Open Gates After `9a2d573f`

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — Defects 1–6 are resolved; now blocked on **Defect 7** (`validated_current_helper_path()` rejecting host-root `uid=65534` inside `PrivateUsers=yes` in `src/process_runner/claude.rs:137` and `src/pinned_exec.rs:1416,2140-2166,2280-2300`) and **Defect 8** (`create_review_lens_scope_workspace()` creating `.git` and protected roots under ambient `umask 0002` in `src/supervise/assignment_execution.rs:8464-8470`, rejected at `src/safe_state.rs:4911`).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defects 7 and 8 for Claude Code.
- End-to-end live macOS host -> `mars-linux` bridge Claude Code qualification (`#1222`, `#1117`, `#693`) — blocked on Defects 7 and 8.
- End-to-end live managed writable Gemini CLI execution (`#693`) — still requires explicit pinned Node/Gemini bootstrap operator environment variables.

## 2026-12-26 Live Qualification (`26573fa3`)

Follow-up bounded live Linux qualification executed against a clean `mars 0.4.0`
build at commit `26573fa3` (`26573fa30dc55ae9848b107b65b53798671240c2`,
`source_state=clean`) on the Linux guest `/usr/local/bin/mars` binary,
verifying the Defect 7a/7b fixes (single-UID `PrivateUsers=yes` `overflowuid`
helper-mode owner check and `PrivateUsers=yes`-scoped `EACCES` handling for
parent `/proc/<pid>/exe`) and the Defect 8 fix
(`create_review_lens_scope_workspace()` owner-private `0700`/`0600` tightening
under ambient `umask 0002`) alongside Defects 1–6 (`#693`, `#1222`, `#1117`,
`#829`, `#830`, `#1093`).

### Build and Environment Parity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-26` |
| MARS version (guest) | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=26573fa30dc55ae9848b107b65b53798671240c2`, `source_state=clean`) |
| Guest OS / Kernel | Ubuntu 26.04.1 LTS, `Linux 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC aarch64` |
| Guest Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` (`343,139,912` bytes / ~327.2 MiB, mode `0755`, `0:0`) |
| `mars doctor` (delegated scope) | `has_failures: false` under `systemd-run --user --scope --quiet -p Delegate=yes` |
| Managed OAuth readiness | Verified valid (>3.8 h remaining on access token, >19 days on refresh token; no secrets logged) |
| Guest ambient `umask` | `0002` (kept unmodified during `mars run`) |
| Isolation | Disposable Git repository created under `umask 022` (`calc.py`, `test_calc.py`, `.gitignore`) and dedicated `0700` state/runtime directories with `0600` `machine-global.json` under `/run/user/<uid>/`; zero pre-existing or residual `mars-process-*` systemd user units, `/tmp/mars-review-lens-*` directories, or lingering processes |

### Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1117`, `#1222`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-fragment goal asking to add
`clamp(value, low, high)` (returning `max(low, min(value, high))` and raising
`ValueError` if `low > high`), add unit tests in `test_calc.py`, and validate
via `python3 -m unittest discover -s . -p 'test_*.py'`.

#### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `max_depth`: `2`, `max_child_assignments`: `1`, `max_gate_corrections`: `2`
- `coordination_topology`: `caller_selected_coordination_depth: false`, `derived_coordination_depth: 1`, `planned_max_depth: 2`
- `depth_decision`: `mode: "applied"`, `input_source: "goal_spec_workstream_capacity_prior"`, `plan_coordination_depth: 1`, `decision: { kind: "selected", depth: 1, coordinators: 0, workers: 1, cost_tokens: 460000 }`
- `task_routing_assessment.features`: `independent_groups: 1`, `scope_paths: 2`, `scope_modules: 0`, `risk: 580`, `complexity: 1900`, `horizon: 1760`, `context_tokens: 2179`

#### Live Run (`qual-claude-2657-single`)

- Command: `systemd-run --user --scope --quiet -p Delegate=yes /usr/local/bin/mars run --runtime claude-code --only-runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --repo <scratch-repo> --run-id qual-claude-2657-single --from-goal <goal-single.md> --machine-global-config <machine-global.json> --machine-global-runtime-root-id runtime --json` under ambient `umask 0002`
- `mars run` exit code: `1` (`Error: supervise run failed`)
- `mars collect` exit code: `1` (`Error: supervise run failed`)
- `run_lifecycle`: `"finalized"`, `status`: `"failed"`, `success`: `false`, `accepted`: `false`, `rejected`: `true`, `publishable`: `false`, `usage_complete`: `false`, `run_budget.elapsed_seconds`: `808`
- Assignment traceability: 1 assignment (`assignment-001`, `role: "worker"`, `depth: 2`, `spec_fragment_ids: ["fragment-001"]`, `assigned_paths: ["calc.py", "test_calc.py"]`, `produced_changed_paths: []`, `report_status: "failed"`)
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
  - `child_orchestrator`: `runtime_default_resolved` (`resolved_model: null`, `resolved_reasoning_effort: null`)
- Contained Claude Code invocations (all 4 launched `claude.exe` `2.1.352` cleanly inside `PrivateUsers=yes` + `PrivateNetwork=yes` systemd units, registered with the parent capture relay, emitted `{"type":"system","subtype":"init","claude_code_version":"2.1.352",...}`, and received HTTP `502` on all 10 API retries):
  - `assignment-001.attempt-1` (worker, `claude-haiku-5-5` / `low`): `exit_code: 1`, `duration_ms: 189582`, `retries: 10`, all `error_status: 502`, `result`: `"API Error: 502 status code (no body). ... check your inference gateway (127.0.0.1:<port>)."`
  - `assignment-001-review-auditor-lens-0.attempt-1` (`claude-sonnet-5-6` / `high`): `exit_code: 1`, `duration_ms: 183814`, `retries: 10`, all `error_status: 502`
  - `assignment-001-review-auditor-lens-1.attempt-2` (`claude-sonnet-5-6` / `high`): `exit_code: 1`, `duration_ms: 200950`, `retries: 10`, all `error_status: 502`
  - `assignment-001-review-auditor-lens-2.attempt-3` (`claude-sonnet-5-6` / `high`): `exit_code: 1`, `duration_ms: 205526`, `retries: 10`, all `error_status: 502`
  - Every invocation reported `error`: `"external agent exited with status 1; Claude native identity and usage coverage is incomplete for this invocation"`, `environment_failures: []`, `sandbox_denials: []`.
- Gate denial:
  - `gate_denials[0]`: `reason: { family: "auditor_repair", rejection: "evidence_quality" }`, `retryability: "retry_after_correction"`, `correction_correlation_id: "assignment-001-gate-1"`, `route: "child_controller"`, `next_safe_operation: "evidence_only_reaudit"`
- Usage, diff, and patch evidence:
  - `role_usage` / `review_lens_usage`: `not_process_observable` (0 upstream tokens; `run_budget.consumed.tokens: 4096` from conservative unpriced failure accounting across 4 invocations, `usage_complete: false`, `cost_complete: false`)
  - `files_changed: []`, `validation_results: []`, `assignment-001.candidate.patch`: 0 bytes (`patch_sha256: none`, empty diff OID `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391`)

#### Regressions Verified Fixed on `26573fa3`

1. **Defects 1–6 remain fixed**: Ambient `umask 0002`, staged-output confinement proof, 327.2 MiB native binary capture, parent relay `0700` directory, and `--setting-sources=` all passed without error.
2. **Defects 7a & 7b verified fixed**: The contained Claude relay helper and pinned-exec helper both passed helper-path validation inside `PrivateUsers=yes` and registered with the parent capture relay over the Unix socket; `claude.exe` `2.1.352` booted inside the contained unit and sent live HTTP requests through the local loopback relay.
3. **Defect 8 verified fixed**: All three parent review auditor workspaces (`/tmp/mars-review-lens-*`) passed `protected_worktree_controls` under ambient `umask 0002` with `environment_failures: []` and launched contained `claude.exe` auditor sessions.

#### New Production Defect Identified in Probe 1

9. **Claude parent broker rejects Claude Code 2.1.352's synthetic `DeferredToolPlaceholder` tool entry as an unqualified tool, returning HTTP `502 Bad Gateway` (`Content-Length: 0`) for every worker and read-only auditor turn (`src/runtime_adapter/claude.rs:49-50,975-981,1142-1215,1574-1594,2554-2571,2588,2629-2639`)**:
   - Even when invoked with `--tools Read,Glob,Grep,Edit,Write --allowedTools Read,Glob,Grep,Edit,Write` (writable worker) or `--tools Read,Glob,Grep --allowedTools Read,Glob,Grep` (read-only auditor), Claude Code `2.1.352` sends `anthropic-beta: ...,mid-conversation-tool-changes-2026-07-01,...` and appends a synthetic non-callable sentinel tool to the `POST /v1/messages?beta=true` `tools` array:
     `{"name": "DeferredToolPlaceholder", "description": "Reserved placeholder that keeps deferred tool loading active; never call this tool.", "input_schema": {"type": "object", "properties": {}}, "defer_loading": true}`.
   - `parse_broker_http_request` (`src/runtime_adapter/claude.rs:2446,2554-2571`) collects every `tools[].name` into `declared_tools`, including `"DeferredToolPlaceholder"`.
   - `ClaudeParentBroker::handle_http` (`src/runtime_adapter/claude.rs:1142,1198-1215`) checks `request.declared_tools.iter().all(|tool| allowed_tools.contains(&tool.as_str()))` against `ClaudeBrokerBinding::allowed_tools()` (`src/runtime_adapter/claude.rs:975-981`), which returns only `CLAUDE_NATIVE_TOOLS` (`["Read", "Glob", "Grep", "Edit", "Write"]`, `line 49`) or `CLAUDE_READ_ONLY_TOOLS` (`["Read", "Glob", "Grep"]`, `line 50`).
   - Because `"DeferredToolPlaceholder"` is not in `allowed_tools`, `handle_http` returns `Err("Claude broker refused an unqualified model or tool set")` (`line 1214`) without forwarding upstream. The capture relay loop in `ClaudeManagedRelay::start` (`src/runtime_adapter/claude.rs:1574-1594`) converts any `Err` into `HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n` (`line 1593`), causing Claude Code to retry 10 times (~183–206 s per invocation) and fail every turn.
   - Note: `ClaudeWholeCallWitness::summarize` (`src/runtime_adapter/claude.rs:2588,2629-2639`) applies the same `declared_tools` allowlist check during witness verification, so any fix admitting the non-executable `DeferredToolPlaceholder` declaration (while keeping `parse_broker_sse_with_tools` strict so `"DeferredToolPlaceholder"` can never be invoked as a `tool_use` block) must cover both `ClaudeParentBroker::handle_http` and `ClaudeWholeCallWitness::summarize`.

### Probe 2: Multi-Workstream Variable-Depth Execution (`#829`, `#830`, `#1093`, `#693`)

Skipped on `26573fa3`: Probe 1 established that **Defect 9** deterministically
rejects every Claude Code `2.1.352` worker and read-only review auditor request
at the local parent broker with HTTP `502 Bad Gateway` before any upstream
Anthropic turn can execute. Live multi-workstream execution requires fixing
Defect 9 first.

### Updated Open Gates After `26573fa3`

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — Defects 1–8 are all resolved and verified live; now blocked on **Defect 9** (`ClaudeParentBroker::handle_http` and `ClaudeWholeCallWitness::summarize` in `src/runtime_adapter/claude.rs:1198-1215,1593,2629-2639` rejecting Claude Code `2.1.352`'s synthetic `DeferredToolPlaceholder` declaration with HTTP `502 Bad Gateway`).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defect 9 for Claude Code.
- End-to-end live macOS host -> `mars-linux` bridge Claude Code qualification (`#1222`, `#1117`, `#693`) — blocked on Defect 9.
- End-to-end live managed writable Gemini CLI execution (`#693`) — still requires explicit pinned Node/Gemini bootstrap operator environment variables.

## 2026-12-26 Live Qualification (`ab912249`)

Follow-up bounded live Linux qualification executed against a clean `mars 0.4.0`
build at commit `ab912249` (`ab91224920ab821f4c9ae4a00a4699c6c54290aa`,
`source_state=clean`) on the Linux guest `/usr/local/bin/mars` binary,
verifying the Defect 9 fix (`is_deferred_tool_placeholder_declaration` admitting
Claude Code `2.1.352`'s synthetic non-callable `DeferredToolPlaceholder`
declaration in `parse_broker_http_request` while keeping `CLAUDE_NATIVE_TOOLS`,
`CLAUDE_READ_ONLY_TOOLS`, and SSE `tool_use` strict) alongside Defects 1–8
(`#693`, `#1222`, `#1117`, `#829`, `#830`, `#1093`).

### Build and Environment Parity

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-26` |
| MARS version (guest) | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=ab91224920ab821f4c9ae4a00a4699c6c54290aa`, `source_state=clean`) |
| Guest OS / Kernel | Ubuntu 26.04.1 LTS, `Linux 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC aarch64` |
| Guest Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` |
| `mars doctor` (delegated scope) | `has_failures: false`, `storage.has_failures: false` under `systemd-run --user --scope --quiet -p Delegate=yes` |
| Managed OAuth readiness | Verified valid (~3.05 h remaining on access token, ~468.83 h on refresh token; no secrets logged) |
| Guest ambient `umask` | `0002` (kept unmodified during `mars run`) |
| Isolation | Disposable Git repository created under `umask 022` (`calc.py`, `test_calc.py`, `.gitignore`) and dedicated `0700` state/runtime directories with `0600` `machine-global.json` under `/run/user/<uid>/`; all scratch directories removed after capture with zero residual `/tmp/mars-review-lens-*` directories or `live-qual-ab91` systemd units |

### Probe 1: Single-Workstream Claude Code Managed Writable Run (`#693`, `#1117`, `#1222`)

Target repository: clean two-file Python repository (`calc.py`, `test_calc.py`,
`.gitignore`) with a single-fragment goal asking to add
`clamp(value, low, high)` (returning `max(low, min(value, high))` and raising
`ValueError` if `low > high`), add unit tests in `test_calc.py`, and validate
via `python3 -m unittest discover -s . -p 'test_*.py'`.

#### Offline Plan Check (`mars plan --from-goal`)

- Exit code: `0`
- `coverage_gaps`: `null`
- `max_depth`: `2`, `max_child_assignments`: `1`, `max_gate_corrections`: `2`
- `coordination_topology`: `caller_selected_coordination_depth: false`, `derived_coordination_depth: 1`, `planned_max_depth: 2`
- `depth_decision`: `mode: "applied"`, `input_source: "goal_spec_workstream_capacity_prior"`, `plan_coordination_depth: 1`, `decision: { kind: "selected", depth: 1, coordinators: 0, workers: 1, cost_tokens: 460000 }`
- `task_routing_assessment.features`: `independent_groups: 1`, `scope_paths: 2`, `scope_modules: 0`, `risk: 580`, `complexity: 1900`, `horizon: 1760`, `context_tokens: 2200`

#### Live Run (`qual-claude-ab91-single`)

- Command: `systemd-run --user --scope --quiet -p Delegate=yes /usr/local/bin/mars run --runtime claude-code --only-runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --repo <scratch-repo> --run-id qual-claude-ab91-single --from-goal <goal-single.md> --machine-global-config <machine-global.json> --machine-global-runtime-root-id runtime --json` under ambient `umask 0002`
- `mars run` exit code: `1` (`Error: supervise run failed`)
- `mars collect` exit code: `1` (`Error: supervise run failed`)
- `run_lifecycle`: `"finalized"`, `status`: `"failed"`, `success`: `false`, `accepted`: `false`, `rejected`: `true`, `publishable`: `false`, `follow_up_cascade_success`: `false`, `usage_complete`: `false`, `cost_complete`: `false`, `run_budget.elapsed_seconds`: `118`
- Assignment traceability: 1 assignment (`assignment-001`, `role: "worker"`, `depth: 2`, `spec_fragment_ids: ["fragment-001"]`, `assigned_paths: ["calc.py", "test_calc.py"]`, `produced_changed_paths: []`, `report_status: "failed"`)
- Resolved role models and efforts (`role_economics_profile.execution.role_bindings`):
  - `supervisor`, `gate_classifier`, `auditor`: `claude-sonnet-5-6` / `high` (`runtime_catalog_resolved`)
  - `worker`: `claude-haiku-5-5` / `low` (`assignment_specific`)
  - `child_orchestrator`: `runtime_default_resolved` (`resolved_model: null`, `resolved_reasoning_effort: null`)
- Contained Claude Code invocations (all 4 passed the local parent broker with **zero HTTP 502 responses**, executed real upstream Anthropic API turns with the exact resolved models, exited with `exit_code: 0`, and passed `target_process_tree: verified_empty`, `target_side_effects: verified`, `quiescence_verified: true`, `environment_failures: []`, `sandbox_denials: []`):
  - `assignment-001.attempt-1` (worker, `claude-haiku-5-5` / `low`): `exit_code: 0`, `duration_ms: 20199`, `num_turns: 1`, `run_budget` charge `13491` tokens (`input_tokens: 2`, `cache_creation_input_tokens: 11805`, `cache_read_input_tokens: 0`, `output_tokens: 1684`, `thinking_tokens: 1302`), `status: "failed"`, `error: "Claude native identity and usage coverage is incomplete for this invocation"`. The Worker reported blocked before any edit or validation because no shell tool was available to invoke the bound `journal-append --observe-changes -- true` baseline or `python3 -m unittest`.
  - `assignment-001-review-auditor-lens-0.attempt-1` (`parent-acceptance`, `claude-sonnet-5-6` / `high`): `exit_code: 0`, `duration_ms: 31999`, `num_turns: 3` (including native `Read` tool calls), `run_budget` charge `265073` tokens (`input_tokens: 6`, `cache_creation_input_tokens: 96702`, `cache_read_input_tokens: 164811`, `output_tokens: 3554`, `thinking_tokens: 2058`), `status: "failed"`, `error: "Claude native identity and usage coverage is incomplete for this invocation"`.
  - `assignment-001-review-auditor-lens-1.attempt-2` (`output-only`, `claude-sonnet-5-6` / `high`): `exit_code: 0`, `duration_ms: 33456`, `num_turns: 3` (including native `Read` tool calls), `run_budget` charge `152725` tokens, `status: "failed"`, `error: "Claude native identity and usage coverage is incomplete for this invocation"`.
  - `assignment-001-review-auditor-lens-2.attempt-3` (`diff-only`, `claude-sonnet-5-6` / `high`): `exit_code: 0`, `duration_ms: 15399`, `num_turns: 1`, `run_budget` charge `8907` tokens (`input_tokens: 2`, `cache_creation_input_tokens: 5121`, `cache_read_input_tokens: 2690`, `output_tokens: 1094`, `thinking_tokens: 578`), `status: "failed"`, `error: "Claude native identity and usage coverage is incomplete for this invocation"`.
  - Note: All three `claude-sonnet-5-6` auditor lenses printed a non-fatal CLI stderr warning `[claude-code:unrecognized_model] {"model":"claude-sonnet-5-6","query_source":"sdk"}` while Anthropic still served `claude-sonnet-5-6` cleanly.
- Review lens aggregate & gate denial:
  - `review_lens_aggregate`: `decision: "procedural_failure"`, `required_accepts: 3`, `validated_accepts: 0`, `rejected_lenses: 0`, `procedural_failures: 3` (`parent-acceptance`, `output-only`, and `diff-only` all `effective_verdict: "procedural_failure"`).
  - `gate_denials[0]`: `reason: { family: "auditor_repair", rejection: "evidence_quality" }`, `retryability: "retry_after_correction"`, `correction_correlation_id: "assignment-001-gate-1"`, `route: "child_controller"`, `next_safe_operation: "evidence_only_reaudit"`.
- Usage, diff, and patch evidence:
  - `run_budget.consumed.tokens`: `440196` (`worker: 13491`, `auditor: 426705`), `usage_complete: false`, `cost_complete: false`, `reasons: ["missing_pricing", "estimated_provider_usage"]`.
  - `role_usage` / `review_lens_usage`: `not_process_observable` because `ClaudeNativeEvidence::complete()` returned `false` on every invocation.
  - `files_changed: []`, `validation_results: []`, `assignment-001.candidate.patch`: `0` bytes (`sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`, empty diff OID `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391`).
  - `machine-global status` after run: `claims: []`, `retention_operations`: 4 quarantined external output staging files (removed with scratch cleanup).

#### Regressions Verified Fixed on `ab912249`

1. **Defects 1–8 remain fixed**: Ambient `umask 0002`, staged-output confinement proof, 327.2 MiB native binary capture, parent relay `0700` directory, `--setting-sources=`, `PrivateUsers=yes` helper validation, and `0700`/`0600` review-lens workspace controls all passed cleanly.
2. **Defect 9 verified fixed**: `is_deferred_tool_placeholder_declaration` admitted Claude Code `2.1.352`'s synthetic `DeferredToolPlaceholder` declaration at `ClaudeParentBroker::handle_http` with zero HTTP `502` responses across all 4 live invocations, enabling real upstream Anthropic API execution for both the writable Worker (`claude-haiku-5-5`) and all 3 read-only review auditors (`claude-sonnet-5-6`).

#### New Production Defects Identified in Probe 1

10. **`collect_native_stream_with_tools` rejects Claude Code `2.1.352`'s `system:status` and `system:thinking_tokens` stream events as `UnknownStreamEvent`, poisoning `ClaudeNativeEvidence::complete()` on every live invocation (`src/runtime_adapter/claude.rs:2926-2928,3594-3637`, `src/external_agent.rs:14996-15006`)**:
    - During every live turn, Claude Code `2.1.352` emits `{"type":"system","subtype":"status","status":"requesting",...}` and `{"type":"system","subtype":"thinking_tokens","estimated_tokens":...,...}` events on its `stream-json` stdout.
    - `collect_native_stream_with_tools` (`src/runtime_adapter/claude.rs:3594-3637`) only matches `Some("system") if subtype == Some("init")` (`line 3595`) and routes all other `system` subtypes to `_ => collector.fail(ClaudeCoverageFailure::UnknownStreamEvent)` (`line 3635`).
    - Because `failures` is non-empty, `ClaudeNativeEvidence::complete()` (`src/runtime_adapter/claude.rs:2926-2928`) unconditionally returns `false` even when `exit_code == 0` and all message/usage/witness checks succeed, causing `src/external_agent.rs:14996-15006` to record `"Claude native identity and usage coverage is incomplete for this invocation"`, mark all 4 invocations `status: "failed"`, and force `usage_complete: false`.
11. **Writable Claude Code Workers have no shell tool in `CLAUDE_NATIVE_TOOLS`, while the Worker prompt contract mandates shell invocation of `journal-append --observe-changes -- true` and validation commands (`src/runtime_adapter/claude.rs:49,521-542`, `src/supervise/prompts.rs:224,243-263`)**:
    - `CLAUDE_NATIVE_TOOLS` (`src/runtime_adapter/claude.rs:49`) and `immutable_argument_template` (`src/runtime_adapter/claude.rs:521-542`) restrict writable Claude Code Workers to `--tools Read,Glob,Grep,Edit,Write --allowedTools Read,Glob,Grep,Edit,Write` (omitting `Bash`).
    - `worker_execution_journal_prompt_contract` (`src/supervise/prompts.rs:243-263`) unconditionally instructs every writable Worker to start every attempt by executing the parent-bound `journal-append --observe-changes -- true` baseline and to run shell validation commands (`python3 -m unittest ...`) through `journal-append`.
    - Because the Worker has no shell tool to invoke `journal-append` or run tests, it immediately stops before inspecting, editing, or validating any file (`files_changed: []`, empty candidate patch).

### Probe 2: Multi-Workstream Variable-Depth Execution (`#829`, `#830`, `#1093`, `#693`)

Skipped on `ab912249`: Probe 1 established that **Defect 10** deterministically
causes `ClaudeNativeEvidence::complete()` to fail on every live Claude Code
`2.1.352` invocation (`usage_complete: false`, `procedural_failure` on all
auditor lenses) and **Defect 11** prevents writable Claude Code Workers from
executing the mandatory `journal-append` baseline or validation commands. Live
multi-workstream execution requires fixing Defects 10 and 11 first.

### Updated Open Gates After `ab912249`

- End-to-end live managed writable Claude Code single-workstream execution, diff acceptance, independent audit, and usage settlement (`#693`, `#1222`, `#1117`) — Defects 1–9 are all resolved and verified live (real upstream Anthropic API execution succeeded for both worker and auditors); now blocked on **Defect 10** (`collect_native_stream_with_tools` in `src/runtime_adapter/claude.rs:3594-3637` rejecting `system:status` and `system:thinking_tokens` as `UnknownStreamEvent`) and **Defect 11** (`CLAUDE_NATIVE_TOOLS` in `src/runtime_adapter/claude.rs:49,521-542` omitting a shell tool required by `worker_execution_journal_prompt_contract` in `src/supervise/prompts.rs:243-263`).
- End-to-end live multi-workstream variable-depth execution under `depth_decision.mode == "applied"` (`#829`, `#830`, `#1093`) — blocked on Defects 10 and 11 for Claude Code.
- End-to-end live macOS host -> `mars-linux` bridge Claude Code qualification (`#1222`, `#1117`, `#693`) — blocked on Defects 10 and 11.
- End-to-end live managed writable Gemini CLI execution (`#693`) — at `ab912249` required explicit pinned Node/Gemini bootstrap operator environment variables; subsequently discontinued and frozen in legacy maintenance in favor of Antigravity CLI (`agy`).
- Antigravity CLI (`agy`) superseded legacy Gemini CLI per `0505c683` and later
  [qualified at `5cc00010`](#antigravity-cli-managed-writable-qualification-693).

## Live End-to-End Qualification Pass (2026-12-26, commit ba441f1a)

Full end-to-end macOS host -> `mars-linux` Lima bridge + Claude Code `2.1.352`
qualification pass, executed on `2026-12-26` against a clean `mars 0.4.0` build
at commit `ba441f1a56aa022f1a34ef97f31006fa2eaa555c` (`source_state=clean`).
Both the macOS arm64 host binary and the guest `/usr/local/bin/mars` binary
reported identical clean `mars 0.4.0 (source_revision=ba441f1a56aa022f1a34ef97f31006fa2eaa555c, source_state=clean)`.

### Environment

| Field | Observed Value |
| --- | --- |
| Date | `2026-12-26` |
| MARS version | `mars 0.4.0` (`package_version=0.4.0`, `source_revision=ba441f1a56aa022f1a34ef97f31006fa2eaa555c`, `source_state=clean`) |
| Host binary | macOS arm64 `mars` (matched guest identity) |
| Guest OS | Ubuntu 26.04.1 LTS (Resolute Raccoon), `aarch64`, Lima VM `mars-linux` |
| Guest `mars` binary | `/usr/local/bin/mars` (matched host identity) |
| Claude Code CLI | `2.1.352 (Claude Code)`, canonical `/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe` |

### Production Defects Resolved Between `ab912249` and `ba441f1a` (Defects 10–13)

- **Defect 10a** (`d544c24c`): `collect_native_stream_with_tools` now admits Claude Code `2.1.352` `system:status` and `system:thinking_tokens` stream events without dropping session or compaction checks. These events previously routed to `UnknownStreamEvent`, poisoning `ClaudeNativeEvidence::complete()` on every live invocation.
- **Defect 10b** (`f59af090`): Cumulative echoed input counters corroborated and `output_tokens_details.thinking_tokens <= output_tokens` validated in `update_output_usage`.
- **Defect 11** (`f59af090`): `Bash` added to `CLAUDE_NATIVE_TOOLS` and `bind_worker_journal_append_operation` wired for writable Claude Workers inside strict `ExternalClaude` systemd confinement. `CLAUDE_READ_ONLY_TOOLS` kept strictly `["Read", "Glob", "Grep"]`. Previously, Workers had no shell tool to invoke the mandatory `journal-append --observe-changes -- true` baseline or run validation commands.
- **Defect 12** (`a123847f`): `ClaudeParentBroker` now handles authenticated, model/tool-qualified `POST /v1/messages/count_tokens` (and `?beta=true`) locally with HTTP `404` without forwarding, failing closed on unauthenticated/unqualified/forwarded captures. `compact_review_transcript` compacts Claude `stream-json` telemetry and covered `content_block_delta` frames. `AuditorReport` required keys/types clarified in `parent_review_auditor_cacheable_prefix`. Failure names appended to incomplete-coverage diagnostics.
- **Defect 13** (`42ebbede`, `ba441f1a`): Parallel `tool_use` turn accounting (`num_turns == user_events + 1` bounded by `messages.len()..=tool_use_ids.len()` plus exact `begun_message_ids == message_order` check) supported in `NativeCollector`. `WorkerReport` required top-level keys/types and `commands_run` rules clarified in `direct_terminal_worker_cacheable_prefix`.

### Run 1: Goal-Driven Depth-1 (`qual-macos-1222-r12`, `#1222`, `#1117`, `#1217`, `#829`, `#693`)

**Bridge session:** `35c72ef876844e52bca8a43235636e48` (committed source `4290f3ef76257ec5bcff955b9e75814e1c38a5af`)

**Disposable repository:** tracked Python source/tests/docs (`src/math_utils.py`, `tests/test_math_utils.py`, `docs/notes.md`, `.gitignore`) plus a host-only gitignored dangling symlink `.local-host-link -> /nonexistent-host-only-target`.

**Commands and exit codes:**

| Command | Exit |
| --- | --- |
| `mars doctor --repo <repo> --json` | `0` |
| `mars run --from-goal <goal-1222.md> --repo <repo> --run-id qual-macos-1222-r12 --runtime claude-code --only-runtime claude-code --runtime-bin /usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe --json` | `0` (`1m49s`) |
| `MARS_LIMA_SESSION=35c72ef876844e52bca8a43235636e48 mars collect qual-macos-1222-r12 --repo <repo> --json` | `0` |

**Final report:** `status: "succeeded"`, `run_lifecycle: "finalized"`, `success: true`, `accepted: true`, `rejected: false`, `publishable: true`, `usage_complete: true`, `environment_failures: []`, `files_changed: ["src/math_utils.py", "tests/test_math_utils.py"]`.

**Optimizer selection (`selection/assignment-selection-ledger.json`):** `selection_source: "automatic"`, `catalog_source: "runtime_advertised"`, `catalog_snapshot_digest: "c65ad9600b73675ee379bdd562daac1b4be6574eb5b0849ecfe04ba0bd993749"`, `normalized_input_sha256: "4c482fd0d62154baded7ddf272eed1df5eee4695ed3c79e12c4d58bb721d3db4"`, `task_class: "localized_code_change"`, `risk: "low"`, `authority_role: "terminal_leaf"`, `verified_execution: true`, `parent_result: "accepted"`, `parent_cause: "final_parent_assignment_review"`, `failure_class: null`.

**Token usage** (all 4 invocations `observation: "process_observed"`):

| Role | Model / Effort | Input | Output | Total |
| --- | --- | ---: | ---: | ---: |
| Worker (`assignment-001`) | `claude-haiku-5-5` / `low` | `151,642` | `3,701` | `155,343` |
| Auditor `diff-only` | `claude-sonnet-5-6` / `high` | `8,838` | `938` | `9,776` |
| Auditor `output-only` | `claude-sonnet-5-6` / `high` | `9,815` | `1,387` | `11,202` |
| Auditor `parent-acceptance` | `claude-sonnet-5-6` / `high` | `218,005` | `1,966` | `219,971` |
| **Total (`supervisor_aggregate`)** | | **`388,300`** | **`7,992`** | **`396,292`** |

**Review aggregate:** `decision: "accept"`, `required_accepts: 3`, `validated_accepts: 3`, `rejected_lenses: 0`, `procedural_failures: 0`.

**Candidate patch:** `1,438` bytes, `sha256: 4b2e658a046949c7dfbd5359d2206461cb3a18c68ebba766d9a9bf7a5b81da6f`, `diff_oid: 8a4d38a1d97251b13bfed1c2c240d29217f10e79`, `candidate_tree: 4233e9683297ff0f9fef26e38b6f547fe87d10ab`.

**Host integration and hygiene:**
- Host `.local-host-link` preserved untouched (`readlink -> /nonexistent-host-only-target`).
- `systemctl --user list-units 'mars-*'` showed `0 loaded units listed` after run.
- Candidate patch applied cleanly on a disposable host branch.
- `python3 -B -m unittest discover -s tests -v` passed `6/6` tests before and after `--no-ff` merge onto `main`.

### Run 2: Bare-Instruction Dispatch (`o2-1798257566649-1599005-0`, `#1222`, `#1117`, `#1217`, `#829`, `#693`)

**Command (macOS host):**

```sh
mars -- --runtime claude-code 'Update docs/notes.md: append one final line that reads exactly "Verified on macOS Lima." Do not change any other file.'
```

**Bridge session:** `96fdaa968c054e618b3a315baeef7a3e`; exit `0` (`1m52s`); `mars collect o2-1798257566649-1599005-0 --repo <repo> --json` exit `0`.

**Final report:** `status: "succeeded"`, `run_lifecycle: "finalized"`, `success: true`, `accepted: true`, `rejected: false`, `publishable: true`, `usage_complete: true`, `environment_failures: []`, `assigned_paths: ["docs/notes.md"]` (no scope widening), `files_changed: ["docs/notes.md"]`.

**Token usage** (all 4 invocations `observation: "process_observed"`):

| Role | Model / Effort | Input | Output | Total |
| --- | --- | ---: | ---: | ---: |
| Worker | `claude-haiku-5-5` / `low` | `94,358` | `3,026` | `97,384` |
| Auditor `diff-only` | `claude-sonnet-5-6` / `high` | `8,124` | `810` | `8,934` |
| Auditor `output-only` | `claude-sonnet-5-6` / `high` | `10,549` | `2,065` | `12,614` |
| Auditor `parent-acceptance` | `claude-sonnet-5-6` / `high` | `157,165` | `2,302` | `159,467` |
| **Total (`supervisor_aggregate`)** | | **`270,196`** | **`8,203`** | **`278,399`** |

**Review aggregate:** `decision: "accept"`, `required_accepts: 3`, `validated_accepts: 3`, `rejected_lenses: 0`, `procedural_failures: 0`.

**Candidate patch:** `275` bytes, `sha256: b4396e756de86844ebed494d5e01fbf3533a66a22b14382503cf4451ca20da96`, `diff_oid: 9d683ab713b0e5f79054bcad4447a663c5428b4d`, `candidate_tree: f3fce9e3792cfa43d28f2031ea982f3ca1241a37`.

**Residual units:** `0 loaded units listed`.

## 2026-12-26 Variable-Depth (#830) and Goal-Planned Gate-Correction (#1093) Live Qualification (db87ff01)

The clean `linux-aarch64` build of `mars 0.4.0` at
`db87ff0101002185877d2add1f3d0a170174145f` had SHA-256
`3f5fb8a6938786841251ddd9a83b3741853affe75bf4a0dede103a5c312c71d8`.
The environment included Codex CLI 0.179.0 and Claude Code 2.1.352.

### Variable-depth execution (#830)

The small Depth-1 task `qual-depth-830-d1` ran at `4ef90cda` in 110s
(exit 0, `accepted=true`, `publishable=true`, `usage_complete=true`).
The Worker used 86,115 tokens and auditors used 70,716, totaling 156,831.
The 1,126 B candidate patch passed 5/5 unittest cases. Zero units remained.

Revision `db87ff01` fixed scratch collisions between concurrent isolated
Workers at Depth 3 and preserved multiple fatal errors. The multi-workstream
run `qual-depth-830-r3-db87` took 723s (12m03s). Run and collect exited 0
with `status=succeeded`, `run_lifecycle=finalized`, `success=true`,
`usage_complete=true` and `environment_failures=[]`. The `depth_decision`
selected `depth=3` with three coordinators and four concurrent Workers
under `--max-concurrent-children 2 --provider-inflight-limit 4`.

All three coordinators (`coordinated-planning`, `coordinated-execution-1`
and `coordinated-execution-2`) and 9/9 independent review auditors accepted.
**Top-level `accepted=false` and `publishable=false`** resulted solely from
the coordinator continuation JSON using Python module names in place of
the plan’s verbatim `semantic_modules` strings.

| `process_observed` role | Model | Input | Output | Total tokens |
| --- | --- | ---: | ---: | ---: |
| `child_orchestrator` | `gpt-5.6-sol` | 518,294 | 22,547 | 540,841 |
| `worker` | `gpt-5.6-sol` | 591,878 | 18,647 | 610,525 |
| `auditor` | `gpt-6.3-astra` | 348,348 | 5,653 | 354,001 |
| **Total** | | | | **1,505,367** |

Both candidate patches applied cleanly together. All 10/10 unittest cases
passed and zero units remained.

| Patch size | SHA-256 |
| ---: | --- |
| 1,739 B | `faadb7d344cbb94e5b331f70182001e47479738aadfab33fa68607cf5242d41d` |
| 1,690 B | `babf71e6420f2afb4c394d76a7af735aa70dc2762c5926b07e8f7a052a3b2b09` |

### Goal-planned gate-correction recovery (#1093)

For `qual-1093-recovery-claude-db87-r2` at `db87ff01`, `mars run --from-goal`
generated `max_gate_corrections=2` with `claude-code` 2.1.352. Run and
collect exited 0 in 336s with `status=succeeded`, `run_lifecycle=finalized`,
`success=true`, `accepted=true`, `rejected=false`, `publishable=true` and
`environment_failures=[]`.

1. Attempt 1 recorded `parent_result=rejected` and
   `parent_auditor_authorized_retry`. The first denial (`gate_denials[0]`)
   recorded `family=auditor_repair`, `rejection=evidence_quality` and
   `route=child_controller`.
2. Attempt 2 recorded `terminal_class=self_corrected`, `correction_attempts=1`
   and `parent_result=accepted` in `gate_correction_outcomes[0]`.
   All 3/3 independent auditors accepted.

| Observed role | Model | Input | Output | Total tokens |
| --- | --- | ---: | ---: | ---: |
| Worker | `claude-haiku-5-5` | 188,380 | 7,153 | 195,533 |
| Auditor | `claude-sonnet-5-6` | 490,940 | 22,058 | 512,998 |
| **Total** | | | | **708,531** |

Conservative reconciliation retained **`usage_complete=false`** because
the rejected lens sample from attempt 1 was incomplete. The 10,095 B
candidate patch (SHA-256
`b0ab72b5d4065542dbb85da26b993fd3e94a9213908485dd71467efd6c7d26b0`)
applied cleanly, preserved frozen header lines 1–27 byte-for-byte and
passed 33/33 unittest cases. Zero units remained.

## Antigravity CLI Managed Writable Qualification (#693)

**QUALIFIED** on 2026-12-26 in `qual-agy-693-5cc0-r1` from macOS arm64
through Lima `mars-linux` (Ubuntu 26.04.1 LTS, `aarch64`).

- Clean `mars 0.4.0` with `source_revision=5cc000104b6c9881e5d0bd09be3c1d4110979372`,
  `source_state=clean`, and binary SHA-256
  `66df43ec64ba2f3551fd335a2b482cb741764975a82c48e9043c75d9988a84b0`.
- Guest runtime `/usr/local/bin/agy` (`1.6.0`), SHA-256
  `12ee72800aa6af34334db51f37603a50f4b04c009bb62b1933115978938695ae`.
- Selected Worker `gemini-4-carbon-medium` (`medium`) and Supervisor,
  GateClassifier, and Auditor `gemini-4-neon-high` (`xhigh`).
- Exit `0` in `4m23s` with `status: succeeded`, `accepted: true`,
  `publishable: true`, `rejected: false`, `usage_complete: true`,
  `files_changed: ["calc.py"]`, `gate_denials: []`, and
  `environment_failures: []`. All 3/3 independent read-only Antigravity auditors
  accepted (`parent-acceptance`, `output-only`, `diff-only`). The candidate diff
  was clean and limited to `calc.py`. Zero residual `mars-*` systemd units remained.
- Observed usage was 197,780 tokens (178,574 input and 19,206 output).
  The Worker used 121,466 and auditors used 76,314 (`parent-acceptance` 42,773,
  `output-only` 18,221, `diff-only` 15,320).

The implementation landed via `--no-ff` merge `5cc00010` (tip `c9931ac9`,
independent non-authoring Round 3 review `APPROVE`).
`bind_worker_journal_append_operation` binds admitted writable Antigravity
Workers to the read-only running `mars` journal helper and the exact
device/inode-bound `journal-append` prefix. The opt-in private `devpts` launcher
enables `agy`'s PTY-backed `run_command` under `PrivateDevices=yes` and
`PrivateUsers=yes` while preserving outer systemd confinement. It uses
`--user --mount --map-current-user --keep-caps`, mounts a `newinstance` `devpts`
and `/dev/ptmx`, drops all five capability sets via `setpriv` to
`0000000000000000`, and enforces a non-root UID, `NoNewPrivs=1`, and `Seccomp=2`.
At `c9931ac9`, `private_devpts` passed 3/3 and `antigravity` passed 36/36 on
`mars-linux` (Ubuntu 26.04.1 LTS, `aarch64`, `rustc 1.94.1`).

## Contained Rust Worker Toolchain Publication (#1225)

On 2026-12-26, `qual-rust-1225-e10a-r3` ran with Codex and a clean `mars 0.4.0`
at `e10a31a6`. The Worker compiled and passed `cargo test --lib` under
`ProtectHome=tmpfs`. The run exited `0` in `2m0s` with `status: succeeded`,
`accepted: true`, `publishable: true`, and `gate_denials: []`. All 3/3
independent Codex auditors accepted and zero residual `mars-*` units remained.

The implementation landed via `--no-ff` merge `77de3ec2` (tip `99296343`).
`mars-macos-setup.py` publishes the pinned Rust `1.94.1` sysroot under
`/opt/rust/toolchains/` and links `cargo`, `rustc`, `rustdoc`, `rustfmt`,
`cargo-fmt`, `clippy-driver`, and `cargo-clippy` in `/opt/rust/bin`.
`mars-macos-run.py` forwards `MARS_WORKER_PATH_APPEND=/opt/rust/bin`.
`resolve_environment_executable` searches validated appended directories after
`TRUSTED_PATH`.

## Explicit-Path Goal Intake and Dirty Primary Snapshots (#1224)

- **#1224** merged at `e10a31a6` and tightened deterministic explicit-path
  scoping for numbered lists, prohibitions, and Japanese/CJK boundaries. Live
  intake on a clean clone of this repository at `e10a31a6` produced
  `assignments=1` and `assigned_paths=["src/worktree/base_snapshot.rs"]` for
  each English single-paragraph, numbered-list, and Japanese goal.
  `planning::tests::` passed 104/104 on Linux.
- **Dirty primary snapshots** landed via `ecc2a143`, `d937703d`, and `f0d99d82`. It completed
  CLI and supervise wiring for `--snapshot-dirty-primary` and
  `--snapshot-include-untracked`, structured `primary_base_snapshot`
  final-report evidence, concurrent checkout without holding a shared ref lock,
  primary drift refusal, and OID-checked ref cleanup. Linux tests at `e10a31a6`
  passed 28/28 for `worktree::base_snapshot::`, 3/3 for
  `supervise::primary_integrity::`, and 85/85 for
  `supervise::tests::run_artifacts::`. On 2026-12-26, a live run at `5cc00010`
  ran with `--snapshot-dirty-primary --snapshot-include-untracked prefix.py`, exited `0`
  in `1m46s` (`status: succeeded`, `accepted: true`, `publishable: true`, 3/3
  Codex auditors accepted), recorded `primary_base_snapshot` (`app.py`,
  `prefix.py`), left the dirty primary untouched, removed the snapshot ref, and
  left zero residual `mars-*` units.

## Qualification Boundary Summary

**Qualified at `ba441f1a` on 2026-12-26**

- `#1222` — macOS host -> `mars-linux` Lima supervised runs (`mars run`/`mars collect` and bare-instruction dispatch) producing non-empty accepted candidates, 3/3 independent read-only auditor acceptance, Run 1 host patch/test/merge integration, and zero residual units.
- `#1117` — macOS host support via the scripted `mars-linux` Lima bridge for Claude Code (`2.1.352`) (`mars doctor` exit `0`, supervised execution under Linux systemd confinement, 3-lens review, `mars collect`, and Run 1 host patch/test/merge gate); native Darwin writable containment remains explicitly refused (`MacOsHasNoReviewedProfile`).
- `#1217` — Scripted stateless-transport Lima VM bridge with committed-source transport, host-only dangling symlink (`.local-host-link`) non-interference, verified candidate patch return, and matched host/guest `mars` revision parity.
- `#829` — Optimizer wired into live supervised execution (`selection_source: "automatic"`, `catalog_source: "runtime_advertised"`, role-differentiated Worker `claude-haiku-5-5` / `low` vs. Auditors `claude-sonnet-5-6` / `high`, verified execution outcome persistence in `selection-attempts/assignment-001.attempt-1.json`, and `usage_complete: true` `process_observed` usage).
- Claude Code lane of `#693` — Live managed Claude Code `2.1.352` writable Worker and read-only auditor execution accepted by `ClaudeParentBroker` and independently reviewed under `ExternalClaude` systemd confinement.

**Additional qualifications on 2026-12-26**

- #693 — Antigravity CLI `1.6.0` managed writable execution at `5cc00010`.
- #1225 — Contained Rust `cargo test --lib` under `ProtectHome=tmpfs` at `e10a31a6`.
- #1224 — Live explicit-path goal intake at `e10a31a6`.
- #830 — Depth-1 and Depth-3 execution, with top-level acceptance and
  publication still false for the Depth-3 candidate.
- #1093 — Finalized goal-planned correction after auditor rejection,
  with incomplete usage accounting for attempt 1.
- [Vibe](vibe-worker.md) — Live writable Worker and read-only Researcher
  (#879) and Linux loopback HTTP 429 retry and settlement (#1098).
- [Windows 11 and WSL2](windows-wsl2.md) — Live route (#1116) and
  stateless storage budget (#1144) at `2e5d926a`.
- [Shared quota](shared-peer-quota.md) — Single-host `coordinator_local`
  reservation and pre-launch exhaustion refusal (#881).

**Still open**

- #879 — Dated public benchmark priors with launch-bound effort.
- #881 — Two-host SSH authoritative observer settlement. Two-host SSH
  qualification also remains open under #717, #1107 and #1104.
- #1119 — Clean-host installer and GUI lifecycle checks on physical Windows + WSL2, Linux and macOS.
- #1218 — Host-VM CAM bridge.
- #1039 — Near-expiry Codex refresh race.
- [DeepSeek headless](deepseek-headless.md) (#840), [Grok ACP](grok47-acp.md)
  (#616), [lower-effort writable runs](grok-lower-effort.md) (#688) and
  the [production model-mix pilot](model-mix-pilot.md) (#631).
- Cursor lane of #693 — Live managed writable qualification remains pending.
  Legacy Gemini CLI remains discontinued and frozen per `0505c683`.
- Native Darwin writable containment — Refused (`MacOsHasNoReviewedProfile`); no change in this pass.
- Embedded Darwin VM Phase 5v-e — Deferred as optional future work outside P0
  delivery and release gates. The macOS P0 plan uses Lima with automated desktop
  onboarding, VM provisioning and a host credential and proxy relay. The embedded
  guest `AF_VSOCK` agent, seed-disk reader, cgroup/firewall runtime enforcement,
  host vsock bridge, production Developer ID signing/notarization and live signed
  guest VM qualification remain open.
