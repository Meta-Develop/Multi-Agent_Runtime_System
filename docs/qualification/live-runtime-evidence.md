# Live Linux Runtime Qualification Evidence (2026-12-25)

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
