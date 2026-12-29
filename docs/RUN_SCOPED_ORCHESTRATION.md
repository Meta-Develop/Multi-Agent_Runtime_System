# Run-Scoped Orchestration Architecture

## 1. Overview and Core Principles

MARS targets a **local-first, Run-scoped orchestration model** where a single `mars run` invocation can carry a goal from planning through execution, dynamic restructuring, internal escalation resolution, verified integration, and temporary worktree/branch cleanup, while still preserving explicit human intervention escape hatches.

Core principles:

1. **Local Git Sufficiency**: A local Git repository with a valid `HEAD` commit is sufficient for full multi-agent isolation, path claims, diff collection, and integration. External remotes and forge integrations (such as GitHub Issues or Pull Requests) are optional adapters, never runtime prerequisites.
2. **Run-First Automation with Escape Hatches**: Routine work should complete end-to-end inside `mars run` without requiring manual `merge` or `worktree` subcommands, while keeping operator intervention paths (`mars steer`, `mars agents stop`, `AwaitingHuman` pauses, and explicit review-only stop modes) available whenever human judgment is required.
3. **Single Top Authority per Run (Single O2)**: Each Run has exactly one top-level O2 supervisor owning budget, scheduling, acceptance, and integration authority. The hierarchy depth remains fixed at three tiers (`O2 (depth 0) -> O1 (depth 1) -> Terminal Worker / Researcher / Auditor (depth 2)`). Lower roles never spawn peer O2 supervisors or sibling O1 coordinators on their own.
4. **Run-Scoped Closure Invariant**: Artifacts and temporary state created inside a Run—internal escalations, dynamically added O1 departments, and MARS-owned temporary worktrees/branches—must resolve cleanly before the Run closes, rather than leaking into untracked local branches or external issue trackers.

```mermaid
flowchart TD
    Operator["Operator / Goal (Local Git)"] --> O2["O2 Top Supervisor (Single Authority per Run)"]
    Operator -.->|"Optional intervention (steer / pause / review-only)"| O2
    O2 -->|"Initial plan & dynamic re-plan"| O1A["O1 Department A"]
    O2 -->|"Approved escalation -> new department"| O1B["O1 Department B (Dynamically Added)"]
    O1A --> WA["Terminal Worker / Researcher"]
    O1B --> WB["Terminal Worker / Researcher"]
    WA -->|"Structured EscalationProposal"| O1A
    O1A -->|"Upward escalation"| O2
    O2 -->|"Verified finalization -> RunRetirement"| Cleanup["Clean Local Git State"]
```

---

## 2. Pillar 1: Dynamic O1 Expansion (Re-Planning) Under a Single O2

### Problem
Static upfront plans break down when implementation or research uncovers a significantly harder problem or an unexpected domain that was not visible at planning time. Allowing lower-level agents to spawn peer O2 supervisors would fragment merge authority and budget control.

### Architecture
- **O2-Exclusive Expansion**: Only the Run's single O2 supervisor may dynamically add new O1 departments (`OrchestratorAssignment` with nested `worker_assignments`) as appended **Plan Revisions** during an active Run.
- **Generalized Follow-Up Graph**: Extend the authenticated, lease-fenced `follow_up_queue` / `follow_up_cascade` machinery (currently restricted to single-assignment terminal dependent updates) to admit O1-level sub-plans as graph nodes.
- **Fail-Closed Control Guards**:
  - Dynamically added O1 departments share the Run's existing `run_budget`, `max_child_assignments`, and a bounded `max_replan_rounds` ceiling.
  - Hierarchy depth stays fixed at `O2 -> O1 -> Terminal`; O1 never creates nested O1s.
  - Overlapping claim scopes between existing and newly added O1 departments are serialized or ordered by explicit dependency edges under the existing disjoint-admission rules.
  - Within configured budget and round ceilings, O2 may autonomously approve and launch new O1 departments; only actions exceeding authority, failing pre-claim viability, overlapping already-failed assignments, or requiring human policy choices pause in `AwaitingHuman`.
  - **Initial Plan Digest Boundary and Per-Revision Artifact Index**: `assignments/supervisor-plan.json` remains strictly immutable and bound to the initial digest-verified plan written at run initialization. Whenever O2 admits a dynamic O1 wave (either autonomously or upon `AwaitingHuman` resume), the supervisor writes a write-once authenticated `assignments/plan-revision-<N>.json` artifact (`PlanRevisionArtifact`, schema version 1) alongside `PlanRevision` report entries, `assignment_traceability`, and authenticated `plan_revision_admitted` checkpoint records. Post-run operations (`merge --source-run-id` decision-ref lookups and `evidence_only_reaudit`) verify contiguous `1..=K` revision artifacts against the finalized report's `plan_revisions` before indexing initial or dynamic assignment IDs, deliberately refusing the entire source run fail-closed on missing (including pre-Phase-4 runs with recorded `plan_revisions`), out-of-sequence, unindexed, colliding, out-of-shape, or tampered revision artifacts.

---

## 3. Pillar 2: Run-Scoped Structured Escalations (No External Issue Dependency)

### Problem
When a Worker, Researcher, or O1 discovers an out-of-scope architectural defect, missing prerequisite, or new domain requirement, free-form prose in `findings` or `remaining_risk` is easy to overlook, while routing internal mid-run discoveries to an external Issue tracker (e.g., GitHub Issues) couples local execution to external services.

### Architecture
- **Internal `EscalationProposal` Contract**: Report contracts carry typed, Run-scoped escalation proposals containing `proposal_id`, `origin_assignment_id`, `origin_role`, `kind` (`new_domain_needed`, `scope_expansion`, `architecture_conflict`, `human_decision_required`), `summary`, `evidence`, `suggested_paths`, and `blocking`.
- **Mandatory Terminal Disposition Within the Run**:
  - `Pending -> ApprovedReplan -> Resolved`: O2 approves the proposal, spawns a dynamic O1 or follow-up assignment, and verifies its completion.
  - `Pending -> AwaitingHuman -> (ApprovedReplan | Rejected)`: O2 pauses the Run for operator input and resolves the proposal inside the same Run after response.
  - `Pending -> Rejected`: O2 explicitly rejects the proposal with recorded rationale.
- **Completion Invariant**: Mirroring `follow_up_terminal_succeeded`, a Run fails closed and cannot finalize as `success` (or trigger post-finalization lane retirement) while any `EscalationProposal`—regardless of its `blocking` flag—remains in a non-terminal state (`Pending`, `ApprovedReplan`, or `AwaitingHuman`).

---

## 4. Pillar 3: Structural Worktree and Branch Retirement

### Problem
Relying on prompt-level rules to tidy up temporary branches leaves stale worktrees and temporary local branches behind. Conversely, naive automatic deletion risks destroying user-owned branches, unmerged commits, active claims, or crashing mid-cleanup and leaving orphaned directories.

### Safety Invariants
1. **Strict Ownership (`CreatedByMars` Only)**: Automatic branch deletion is permitted only when `ManagedBranchOwnership::CreatedByMars` (`binding.branch_created_by_mars == true`). Both `ManagedBranchOwnership::Preexisting` and `ManagedBranchOwnership::Unknown` branches are always preserved.
2. **Dedicated Retirement Transaction**: Existing `ManagedRemovalSafety::GarbageCollection` semantics remain unchanged and branch-retaining. Run retirement uses a dedicated `ManagedRemovalSafety::RunRetirement` state carrying both the target snapshot and explicit branch eligibility (`ZeroCommit { base_oid }` or `MergedInto { integration_ref }`).
3. **Full Six-Phase Crash-Safe Recovery**: Retirement executes through the existing six-phase state machine (`RemovePrepared -> WorktreeQuarantined -> MetadataQuarantined -> WorktreeDeleted -> MetadataDeleted -> BranchDeleted`) with identity-aware quarantine recovery (supporting direct moves, container-backed payloads, and prepared-but-empty containers) and idempotent post-deletion completion.
4. **Dual-Transaction Atomic Ref Protection**: For `MergedInto { integration_ref }`, deletion locks both the canonical direct `integration_ref` and the retiring branch ref using two separate `git2::Transaction` instances acquired in deterministic lexicographical order, verifies `ReferenceType::Direct` (rejecting symbolic-ref aliases even at matching OIDs), verifies expected OIDs and commit ancestry under both locks, commits only the retiring-ref transaction, and drops the integration-ref lock only afterward.
5. **Creation-Time Incarnation Binding and Post-Finalization Ordering**: The supervisor captures an authoritative creation-time incarnation binding `(name, generation, nonce, created_branch_oid, branch_created_by_mars)` when creating each lane and verifies it against the current authenticated `ManagedIncarnation` before retiring. Retirement runs strictly after both `artifact_writer.finalize(...)` and any applicable `checkpoint.finalized(...)` succeed.

---

## 5. Phased Implementation Plan

| Phase | Scope | Status / Notes |
| --- | --- | --- |
| **Phase 1** | Crash-safe `RunRetirement` transaction in `crates/mars/src/worktree` (`CreatedByMars` only, `ZeroCommit` and `MergedInto` eligibility, dual-transaction ref locking, 6-phase identity-aware recovery), creation-time incarnation binding, and post-finalization wiring in `crates/mars/src/supervise` for clean, inactive, finalized lanes with no unique unmerged commits. | Implemented and validated on macOS + Linux (`mars-linux`). Existing `mars run` `primary_worktree_untouched` invariants and default-off legacy `merge --auto-reap-merged` CLI behavior remain preserved. Unmerged discarded branch deletion is deferred until explicit owner-authorized discard exists. |
| **Phase 2** | Run-scoped `EscalationProposal` report contract (`crates/mars/src/supervise/escalation.rs`), O2 disposition state machine (`Pending / ApprovedReplan / AwaitingHuman / Rejected / Resolved`), report propagation (`WorkerReport` / `AuditorReport` / `OrchestratorReviewReport` -> `SupervisorFinalReport`), and fail-closed completion invariant in supervisor finalization and follow-up terminal gates. | Implemented and validated on macOS + Linux (`mars-linux`). |
| **Phase 3** | Single-O2 dynamic O1 expansion controller (`crates/mars/src/supervise/dynamic_replan.rs`) enforcing `AgentRole::Supervisor`-only expansion authority, fixed 3-tier hierarchy (`O2 -> O1 -> Terminal`), `max_replan_rounds`, shared `max_child_assignments` and remaining budget headroom checks, `PlanRevision` audit trail, automatic disjoint claim-scope dependency edge serialization, and opt-in live mid-run O2 wave dispatch in `crates/mars/src/supervise/scheduler.rs` with authenticated `plan_revision_admitted` checkpoint records. | Implemented and validated via unit, checkpoint, and multi-wave scheduler tests on macOS + Linux (`mars-linux`). Opt-in via plan `dynamic_o1_expansion`; plans without `autonomous_within_budget: true` (or proposals requiring human decisions, missing/protected `suggested_paths`, failing pre-claim viability, overlapping failed assignments, targeting a primary worktree, running under evidence-only re-audit, or exceeding round/capacity/budget limits) fail closed into `AwaitingHuman` or `Pending` while preserving child worktrees for inspection. |
| **Phase 3.5** | `AwaitingHuman` operator inspection, authenticated decision recording (`mars supervise resolve-escalation`), same-run continuation (`mars supervise resume --continue-approved`), and selector-linked conservative cost headroom projection for dynamic O1 waves. | Implemented and validated on Linux (delegated systemd user scope on `mars-linux`) plus cross-platform unit tests on macOS. Preserves frozen executable allowlist, archived operator prior data, cumulative run-budget ledger, and non-publishable simulation boundaries across pause/resume waves. |
| **Phase 4** | Authenticated write-once `assignments/plan-revision-<N>.json` artifacts (`PlanRevisionArtifact`) written at every live dynamic O1 admission site and verified post-run indexing of dynamic O1 assignment IDs in `merge --source-run-id` and `evidence_only_reaudit`. | Implemented and validated: pure-logic path/shape/artifact validation runs on macOS and Linux; authenticated `ArtifactRunWriter`/`ArtifactRunReader` persistence, `merge --source-run-id`, `evidence_only_reaudit`, and live multi-wave / `AwaitingHuman` resume E2E tests are verified on Linux (including delegated systemd user scope on `mars-linux`), as `safe_state` temp scavenging for authenticated artifact writes is Linux-only. Preserves initial `assignments/supervisor-plan.json` digest immutability and fails closed run-wide on missing, out-of-order, colliding, non-canonical, out-of-shape, or unindexed revision artifacts. |

## Contract-first parallel implementation

Use a contract-first plan when disjoint implementation lanes depend on a
shared interface, schema, or behavior. Independent tasks keep ordinary
single-wave scheduling. A contract-first plan uses a clean primary checkout,
one writable terminal Worker to freeze the contract, and at least two local
terminal Workers with disjoint implementation scopes. The freeze assignment
appears first and its assigned paths equal the frozen paths.

Add the following section and corresponding assignments to a supervisor
plan. For `mars supervise plan --from-goal <FILE>`, place the JSON plan object
inside a fenced `mars-contract-first` block in the goal document. Prose outside
that block remains part of the goal.

```json
{
  "max_depth": 2,
  "max_child_assignments": 4,
  "assignments": [
    {
      "id": "freeze",
      "role": "worker",
      "role_category": "non_delegating_terminal_worker",
      "phase": "execution",
      "task": "Define the wire schema and its executable contract.",
      "assigned_paths": ["schema/wire.json", "tests/check-wire.py"]
    },
    {
      "id": "producer",
      "role": "worker",
      "role_category": "non_delegating_terminal_worker",
      "phase": "execution",
      "task": "Implement the producer against the frozen wire schema.",
      "assigned_paths": ["src/producer.py"]
    },
    {
      "id": "consumer",
      "role": "worker",
      "role_category": "non_delegating_terminal_worker",
      "phase": "execution",
      "task": "Implement the consumer against the frozen wire schema.",
      "assigned_paths": ["src/consumer.py"]
    }
  ],
  "contract_first": {
    "contract_wave": "freeze",
    "frozen_contract_paths": ["schema/wire.json", "tests/check-wire.py"],
    "contract_checks": [["/usr/bin/python3", "tests/check-wire.py", "schema"]],
    "parallel_impl_wave": {
      "producer": [["/usr/bin/python3", "tests/check-wire.py", "producer"]],
      "consumer": [["/usr/bin/python3", "tests/check-wire.py", "consumer"]]
    }
  }
}
```

Checks are argv lists run by the supervisor in each lane's isolated checkout.
Use commands that can run offline, with the worktree read-only and temporary
build output directed to the supplied private scratch environment. The command
must exit successfully and the candidate must stay identical across the checks.
The executable gate requires the Linux isolated workspace profile.
An implementation check may invoke a frozen workspace executable or one of
`true`, `false`, `test`, `cmp`, `grep`, `cat`, or `wc` from the system.
When using `sh`, `bash`, or `python3`, pass the frozen script as the first
operand. The supervisor checks both the declared path and its resolved target
before running the command.

Once the freeze assignment passes its checks and independent review, the
supervisor builds an exact commit from its authenticated patch and tree receipt.
Each implementation worktree starts at that commit and runs within the
configured concurrency limit. A fresh run uses fresh assignment IDs or
retired worktree names. The scheduler rejects
overlapping claims on frozen paths, including claims on a containing directory.
Candidate verification checks the actual diff against the same base and
rejects changes to frozen paths before acceptance.

Optional `discover_semantic_contracts: true` adds `contract_semantic_hints`
to the rendered plan. Resolved Rust imports can suggest a shared file or a
direct dependency from one lane to another. Hints require review before any
change to the declared plan. Unsupported languages continue with the declared
paths and checks.

A lane may request a revision by emitting a blocking `architecture_conflict`
or `scope_expansion` escalation naming the affected frozen paths. The review
of these requests uses the existing `resolve-escalation` and `resume
--continue-approved` workflow. Leave one assignment slot for the resulting O2
revision. The approved revision runs in isolation against the original frozen
base and reruns the freeze checks. A reviewed revision writes a refreeze
receipt and supersedes the earlier implementation lanes. The resumed run
reports that implementation remains incomplete.

If there is an accepted revision, preview its worktree directly and integrate
its candidate through the ordinary reviewed merge workflow. Use
`frozen_contract_paths` as the preview scope
because the diff against the original primary includes both the initial
freeze and the revision. Start a fresh contract-first run from the updated
primary with fresh assignment IDs or retired worktree names.
Refreeze receipts record evidence and are not inputs to subsequent runs.

For a run without a revision, integrate the accepted freeze assignment first
using the ordinary reviewed merge workflow. Then preview each implementation
lane with its own claimed paths. Preview checks the integrated contract and lane scope
against the frozen tree and projects only that lane's changes onto the current
primary HEAD. If the contract or a lane's touched paths have drifted, preview
requires fresh work against the changed base.

Freeze and refreeze receipts record commit IDs without creating Git refs.
The original freeze remains reachable while worktree branches point to it.
Once it is unreachable, Git garbage collection may remove it. Resume verifies
that the original freeze is still present and fails closed if it is missing.

## Repository-wide read-only exploration

Use a typed goal file to select deterministic sharding. A supervisor plan
can declare either a shard manifest or contract-first waves.

```json
{
  "kind": "sharded_exploration",
  "task": "Inventory public interfaces and cite their defining files",
  "role": "researcher",
  "paths": ["src/**/*.rs", "docs/**"],
  "strategy": "semantic",
  "max_shards": 32,
  "max_bytes_per_shard": 65536,
  "max_lines_per_shard": 1600,
  "hard_tokens": 4000000
}
```

```sh
mars plan --repo . --from-goal ../exploration.json --shard-preview --json
mars plan --repo . --from-goal ../exploration.json --json > ../exploration-plan.json
mars run --repo . --runtime codex ../exploration-plan.json
```

Use the normal machine-global runtime options when running the plan. You can
also run the typed goal directly with `mars run --from-goal ../exploration.json`.
Set `role` to `auditor` to request typed Auditor reports. Preview and planning
read Git objects and require no provider calls. The verified Linux runtime is
required for dispatch.

The manifest defaults to repository HEAD and records its full commit OID.
Supply `snapshot_oid` to preview a particular commit and `changed_since_oid`
to select files added, modified, or mode-changed relative to another commit.
Both fields require full 40-character hexadecimal SHA-1 commit OIDs.
An omitted `paths` list selects all eligible tracked regular files. `*` and
`?` match within a path segment and a complete `**` segment can cross
directories. `contains` filters by literal blob bytes. `symbol` selects Rust
or Python files with an exact declaration name or `::`-qualified name and
records the matching symbol identities. Standard repository-map exclusions,
symlinks and submodules are excluded. Deleted paths fall outside the pinned
snapshot. A single file that exceeds a shard budget refuses planning. Narrow
the scope or explicitly raise the byte and line budgets.

Locality orders paths lexically so neighboring directory entries tend to stay
together. Semantic mode groups resolved dependency neighborhoods from bounded
Rust and Python parsing when it finds usable edges. Other files use locality.
Large neighborhoods can span shards when they exceed a shard budget. The
planner also enforces a 128-shard ceiling, a 32-file limit per shard, and enough
estimated token budget for every initial shard and its configured parent
review lenses. Enumeration visits at most 100,000 Git tree entries and scans
at most 64 MiB of candidate blobs in total. Each shard may carry at most
8 KiB of combined path and symbol text and at most 128 symbol identities.

The scheduler admits independent shards through its existing process capacity,
provider quota, budget, and circuit-breaker gates. Each runs against the pinned
commit in a managed read-only worktree. The supervisor checks the exact
snapshot read commands against the held transcript, requires a zero diff, and
applies the existing parent review gates. The finalized report records every
manifest shard, including assignments that never ran. Reduced findings are
available once every shard is accepted. Coverage measures observed reads and
accepted reports, while the quality of the analysis remains subject to review.

## Opt-In Run-Scoped Closed-Loop Coordination

Three coordination loops connect MARS's existing megafile telemetry, neutral
merge arbitration, and licensed breaking-change follow-up primitives into
automated, run-scoped closed loops inside `mars run`. Every loop is
**default-off** (opt-in via the top-level `closed_loop_coordination` plan
section), shares the run's single-O2 authority (`max_depth <= 2`), enforces
strict budget, retry, and swarm-health circuit-breaker ceilings, and
**never mutates the primary worktree** (final human review and `mars merge
apply` remain mandatory). Plans declaring `closed_loop_coordination` cannot
combine it with an explicit primary-worktree `execution_target` or
`evidence_only_reaudit`.

```json
{
  "closed_loop_coordination": {
    "megafile": {
      "mode": "auto_decompose",
      "max_decomposition_waves": 2,
      "thresholds": {
        "calibration": "configured",
        "file_bytes": 16384,
        "file_lines": 400,
        "growth_bytes": 4096,
        "growth_lines": 100,
        "claim_count": 4,
        "collision_count": 2,
        "activity_window_records": 512
      }
    },
    "merge_arbitration": {
      "enabled": true,
      "max_attempts_per_pair": 2,
      "max_pairs_per_run": 8,
      "validation_commands": ["cargo check"],
      "auto_approve_verified_candidate": false
    },
    "runtime_breaking_change": {
      "enabled": true,
      "autonomous_approval": false,
      "max_dependents": 8,
      "diagnostic_commands": [["cargo", "check", "--message-format=json"]]
    }
  }
}
```

### 1. Calibrated Megafile Blocking and Automated Decomposition Waves

- **Default-off preservation**: Without `closed_loop_coordination.megafile`
  (or with `mode: "warn_only"`), MARS retains its existing
  `bootstrap_provisional` warn-only behavior and never blocks admissions or
  dispatches decomposition waves.
- **Calibrated threshold requirement**: Enabling `mode: "calibrated_blocking"`
  or `mode: "auto_decompose"` fails closed unless
  `thresholds.calibration` is explicitly `"configured"` (provisional bootstrap
  thresholds cannot trigger blocking or automated decomposition).
- **Blocking and decomposition wave lifecycle**:
  - Under `calibrated_blocking`, pending assignments overlapping a flagged
    megafile fail closed before dispatch with typed `GateDenial` records and
    a `megafile_admission_blocked` journal event, while unrelated
    non-overlapping pending assignments remain runnable.
  - Under `auto_decompose`, MARS defers overlapping admissions on the flagged
    target, enforces `max_decomposition_waves` (ceiling `16`),
    `max_replan_rounds`, `max_child_assignments`, remaining `run_budget`, and
    the swarm-health circuit breaker, and schedules an isolated
    `kind: "megafile_decomposition"` worker wave inside the run.
  - After the decomposition wave completes, MARS verifies replacement files
    strictly inside the isolated decomposition worktree (failing closed if the
    worktree cannot be listed or resolved, or if any replacement is missing,
    symlinked, aliases the target, or exceeds thresholds), commits the
    verified decomposition strictly inside that isolated worktree as
    `decomposed_base_oid`, exports `reports/megafile-decomposition-w<N>-candidate.patch`
    and `reports/megafile-decomposition-waves.json`, and resumes deferred
    assignments directly on `decomposed_base_oid` only once all of their
    blocking megafile targets are verified (composing multiple verified
    decompositions sequentially onto primary `HEAD` via `apply_to_tree`,
    failing closed on conflict).
  - Pause/resume persists wave state in the authenticated
    `pause/closed-loop-state-r<N>.json` checkpoint artifact, fails closed if
    an opted-in closed-loop run is missing that file on resume, and enforces
    the calibrated megafile gate on resumed waves too.

### 2. In-Run Isolated Neutral Merge Arbitration Queue

- **Default-off preservation**: Disabled unless
  `closed_loop_coordination.merge_arbitration.enabled: true` is declared with
  explicit bounded `validation_commands`.
- **Isolated neutral worktree boundary**: After sibling assignments complete
  inside a multi-wave or multi-workstream run, MARS detects overlapping
  sibling pairs up to `max_pairs_per_run` (ceiling `32`) and queues each pair
  into MARS's existing neutral `arbitrate_merge` boundary (`crates/mars/src/merge.rs`)
  using run-scoped isolated neutral worktrees (`arbiter-<run-slug>-<hash>-p<N>-a<M>`)
  that are retired cleanly upon completion. Overlapping pairs within a conflict
  group fold sequentially, while disjoint conflict groups emit per-group
  candidate patches (`reports/arbitration-group-<N>-candidate.patch`) and
  combine into **one verified composite unified candidate patch** written to
  `reports/unified-arbitration-candidate.patch` (ONLY when the queue succeeds
  cleanly) alongside `reports/merge-arbitration-queue.json` and a structured
  `merge_arbitration` orchestration event.
- **Human-approval vs. fail-closed statuses**: When
  `auto_approve_verified_candidate: false` yields preserved and validated
  candidates, the queue completes cleanly with non-failing status
  `verified_awaiting_human_approval` (preserving the unified candidate patch
  for human review and `mars merge apply` without emitting a failure gate
  denial). Primary repository cleanliness and state digests are verified
  before the queue begins and after every arbitration attempt; any primary
  worktree drift, open swarm-health circuit breaker, exhausted `run_budget`,
  cap overflow (`max_pairs_per_run`, `max_attempts_per_pair` ceiling `8`),
  validation failure, or unarbitrable conflict fails closed (`status: "failed"`)
  with typed `GateDenial` records, withholds `unified-arbitration-candidate.patch`,
  and never mutates the primary checkout.

### 3. Runtime-Discovered Breaking-Change Escalation and Bounded Follow-Up Loop

- **Structured `EscalationProposal` extension**: Beyond immutable upfront
  `licensed_breakage` declarations, a worker discovering a necessary core
  interface change may emit a typed `EscalationProposal` with
  `kind: "core_breaking_change"` and an explicit structured `breaking_change`
  sub-object carrying `migration_rationale`, bounded `target_files`,
  qualified `interface_symbols`, optional `max_dependents`, and optional
  `targeted_patch` (with backward compatibility for encoded evidence strings).
  Worker prompts and the report JSON schema explicitly document this contract.
- **O2 approval and default-off controls**: When
  `closed_loop_coordination.runtime_breaking_change` is omitted or disabled,
  or when `autonomous_approval: false` (default), `core_breaking_change`
  proposals pause in `AwaitingHuman` until an authenticated
  `OperatorEscalationDecision` approves them via `mars supervise
  resolve-escalation` and `mars supervise resume --continue-approved`.
- **Isolated patch application, confined diagnostic detection, and bounded
  follow-ups**: Once approved by O2 within `max_replan_rounds`,
  `max_child_assignments`, `run_budget`, and `max_dependents` (capped by
  `MAX_LICENSED_BREAKAGE_DEPENDENTS`), MARS:
  1. Applies the targeted patch with `git apply --index` strictly inside a
     run-scoped isolated neutral integration worktree (`brk-integ-<run-slug>-<run-hash>-<prop-slug>-<prop-hash>`),
     inspects `git status --porcelain=v1 --untracked-files=all -z` and
     `git diff --cached --name-only -z` to reject any untracked/protected path
     escape (`.git/`, `.cargo/`, `.github/`, `.agents/`, `.maco/`, undeclared
     `build.rs`, etc.), creates a real isolated base commit (`isolated_base_oid`),
     and verifies the primary worktree state digest is unchanged.
  2. Executes configured offline `diagnostic_commands` strictly under verified
     Linux `StrictOfflineWorkspace` confinement with a scrubbed environment
     (preserving read-only `RUSTUP_HOME` and `CARGO_HOME` when set while
     directing `CARGO_TARGET_DIR` to a private writable scratch directory;
     failing closed on unconfined hosts, timeouts, truncated output,
     signal/execution errors, or non-zero exits lacking structured compiler
     diagnostics) and extracts affected dependent files via a structured
     compiler diagnostic parser.
  3. Cleanly retires the temporary integration worktree while keeping
     `isolated_base_oid` reachable for spawned follow-up workers.
  4. Only after O1 admission succeeds, records `reports/runtime-breaking-changes.json`,
     persists the core patch (`reports/runtime-breaking-<slug>-<hash>-core.patch`),
     passes `isolated_base_oid` as the worktree base for spawned follow-up
     assignments, validates `approved_declarations_by_origin` via
     `follow_up_queue` bounds, dispatches bounded follow-up update O1
     assignments through the single-O2 `DynamicO1ExpansionController` with
     authenticated `PlanRevisionArtifact` and checkpoint persistence, and
     emits `reports/runtime-breaking-unified-candidate.patch` only when all
     required candidates are accepted and the composite patch verifies cleanly
     against primary `HEAD` via `apply_to_tree`.

## Recursive Planner-Worker Tree Decomposition and Live Planning

When deterministic file matching cannot scope a goal—for example, greenfield
multi-stage projects or goals creating new files—MARS supports opt-in
read-only live planning via `mars plan --from-goal <FILE> --live-planner` and
`mars run --from-goal <FILE> --live-planner` while keeping default
deterministic planning fail-closed.

### Provider-Neutral Read-Only Live Planner & Bounded Refinement

- **Supported read-only runtimes**: The live planner is provider-neutral across
  MARS's read-only runtimes (`codex`, `claude-code`, `gemini-cli`, `antigravity`),
  selectable via `--live-planner-runtime` (defaulting to `--runtime` on
  `mars run` or `codex` otherwise). Every turn executes read-only under
  single-O2 authority and run-budget admission.
- **Recursive `ProviderRecursiveTaskPlan` tree**: The planner may emit either a
  flat assignment list or a nested `child_assignments` hierarchy up to the
  frozen routing policy's `max_depth` (clamped to 1..=4). Internal nodes lower
  to read-only `Planning` `ChildOrchestrator` gates; terminal leaves lower to
  `Execution` `Worker` assignments.
- **Bounded multi-step subtree refinement**: A coarse node below `max_depth`
  may set `"needs_refinement": true` to request a focused follow-up read-only
  planner turn for that subtree within the parent's exact path, `new_files`,
  fragment, depth, and assignment-budget envelope. Refinement rounds are
  strictly capped (`--live-planner-max-refinement-rounds`, default `2`, hard
  ceiling `MAX_REFINEMENT_ROUNDS = 3`), and every merged tree is re-validated
  globally under single-O2 invariants before any Worker is admitted.

### Phase-Aware Path Caps, New-File Hygiene, and Dependency-Ordered Waves

- **Phase-aware path caps**: Internal `Planning` `ChildOrchestrator` nodes that
  aggregate descendant scopes are capped at `MAX_PLANNING_NODE_PATHS = 32`
  paths, whereas terminal `Execution` leaves retain the strict `16`-path cap.
- **Strict refusal of dot-prefixed new files**: Every `new_files` entry must be
  an absent, unprotected, repository-relative path with a plain portable name
  below an existing directory. Any dot-prefixed path component (such as
  `.gitignore`, `.env`, `.github/...`, or `.agents/...`), wildcard, control
  character, symlink target, or case/Unicode collision is refused fail-closed.
- **Dependency-ordered waves (`depends_on`)**: Assignments in
  `ProviderRecursiveTaskPlan` and lowered supervisor plans may declare acyclic
  prerequisite assignment IDs via `depends_on` (for example greenfield
  `schema` -> `implementation` -> `tests`). MARS topologically orders sibling
  stages, validates global acyclicity (rejecting cycles, self-dependencies,
  ancestor/descendant edges, and unknown IDs fail-closed), signs `depends_on`
  into `post_work_verification` planner contracts, enforces prerequisite
  completion at scheduler admission (including across resume), and emits
  `dependency_waves` in the normalized plan document. Dependency waves control
  **admission order across isolated primary-HEAD worktrees** (each admitted
  assignment still executes in its own isolated worktree branched from the
  run's primary `HEAD`, not as chained unmerged worktree overlays; use
  `contract_first` when downstream implementation lanes need a frozen upstream
  tree commit as their base).
- **Depth-3 Python `semantic_modules` restoration**: Python-containing non-Rust
  scopes (`.py`/`.pyi`, including companion docs/config such as `.md`/`.toml`)
  preserve explicit `py::`/`python::` language tags and tag unprefixed Python
  modules with `py::`, while safe-side collision keys continue to detect
  cross-scope and hierarchy overlaps across Python, mixed, and Rust scopes.
  Depth-3 workers and coordinators reporting canonical Python module names
  (e.g., `math_ops`, `pkg.sub`) against declared `py::math_ops` / `py::pkg::sub`
  are normalized and accepted, while undeclared, dotted-Rust, or cross-language
  modules fail closed.

## Future Work: Run-Scoped Asynchronous Peer Coordination

Supervisor-mediated advisory peer channels over the existing authenticated
messaging broker are P2 future work. The
[Async Peer Coordination Plan](ASYNC_PEER_COORDINATION_PLAN.md) describes how
concurrent lanes could share findings while preserving Run authority, exclusive
claims and read-only audit gates.
