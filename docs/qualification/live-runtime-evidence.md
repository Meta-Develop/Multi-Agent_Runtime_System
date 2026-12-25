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
