# Release Notes

## Unreleased

- Reorganized the repository into a standard monorepo layout: the `mars` crate
  moved to `crates/mars/`, the headless account-manager crate to
  `crates/account-manager/`, the desktop app to `apps/desktop/`, the Scope UI
  to `apps/scope-ui/`, examples to `docs/examples/`, and `CONTRIBUTING.md` and
  `SECURITY.md` to `.github/`. The root `Cargo.toml` is now a virtual
  workspace manifest; `schemas/` stays at the root so published raw schema URLs
  keep resolving. Use `cargo install --locked --path crates/mars --bin mars`
  to install from a checkout.

- Qualified managed writable Antigravity CLI (`agy` `1.6.0`) on 2026-12-26
  from macOS arm64 through Lima `mars-linux` at `5cc00010`. The writable Worker
  uses the bound `journal-append` helper and opt-in private `devpts` for
  PTY-backed commands under systemd confinement. The run produced an accepted,
  publishable candidate with complete usage and 3/3 independent read-only
  auditor accepts. Managed `agy` launches stage a private OAuth session and
  configure a headless environment. Legacy `gemini-cli` remains frozen per
  `0505c683`, and Cursor managed writable qualification remains pending
  (Refs #693).

- Published pinned Rust `1.94.1` for contained Workers in Lima. A live Codex
  Worker passed `cargo test --lib` under `ProtectHome=tmpfs` on 2026-12-26 at
  `e10a31a6`, with 3/3 independent auditor accepts and zero residual units
  (Refs #1225).

- Tightened explicit-path goal intake for numbered lists, prohibitions, and
  Japanese/CJK boundaries. Live English single-paragraph, numbered-list, and
  Japanese goals each produced the same single-path assignment at `e10a31a6`
  (Refs #1224).

- Completed opt-in dirty primary snapshots with `--snapshot-dirty-primary`,
  `--snapshot-include-untracked`, and structured `primary_base_snapshot`
  final-report evidence. Concurrent checkout avoids holding a shared ref lock,
  integration refuses primary drift, and ref cleanup checks the OID.

- Clarified parent-turn prompts to require raw JSON and added support for an
  exact single JSON fence in variable-depth supervision (Refs #830).

- Kept the Vibe OIDC token store enabled and fixed cleanup of read-only staging
  directories (Refs #879, #1098).

- Qualified macOS arm64 through the `mars-linux` Lima bridge with Claude Code
  `2.1.352` on 2026-12-26 at commit `ba441f1a`. Both goal-driven Depth-1 and
  bare-instruction runs produced accepted, publishable candidates with complete
  usage reporting, 3/3 independent read-only auditor accepts, and zero residual
  units. The goal-driven Run 1 recorded automatic role-specific selection
  (`selection_source: "automatic"`, `catalog_source: "runtime_advertised"`). Its
  candidate was applied, tested, and merged on the host. Claude Defects 10–13
  fixes cover stream events and usage accounting, writable Worker `Bash` and
  `journal-append`, local `count_tokens` handling, parallel `tool_use` turn
  accounting, and stricter `WorkerReport` and `AuditorReport` prompts
  (Refs #1222, #1117, #1217, #829, #693).

- Explicitly unlocked the `flock` lease on close and drop (Refs #183).

- Fixed macOS Lima bridge preview-session leaks on pre-launch failures
  (Refs #1217, #1117).

- Fixed private `TempDir` creations for the source-input snapshot root, SSH
  trust snapshot, Gemini isolated root, Claude child OAuth home,
  review-lens workspace, Git metadata projection carrier, live planner
  scratch, inbox repair-auditor scratch, SSH repository snapshot and
  recapture scratch, and evaluation workspace roots to pass `0o700` to
  `tempfile::Builder` at creation time, closing the `0775` group-writable
  race window on Linux with `umask 0002` (Refs #693, #1222).

- Raised the pinned-executable size bound from 256 MiB to 512 MiB so official
  native single-binary provider CLIs such as Claude Code 2.1.352 (~327 MiB) are
  admitted to pinned managed launches; 512 MiB remains a strict finite bound
  (Refs #693, #1222).

- Fixed every planner turn of `mars run --from-goal <FILE> --live-planner` being refused
  before spawn because it had no authoritative model identity.
  MARS now selects an exact Codex model from the live Codex catalog, and an
  effort with the selector and the repository routing policy, before it
  reserves budget. An effort must also be in the catalog if the catalog lists
  efforts for that model. The launch is bound to this policy and selection. If
  the selection fails, or the policy sets `execution_evidence_requirements`
  for the planner's `researcher` role, the command ends without a planner
  launch or a charge. The catalog does not prove that the account may use the
  model, so the provider can still reject a launched turn.

- Fixed direct Claude Code managed-Worker launches aborting with
  `Claude managed-Worker confinement binding is missing`. The supervisor now
  attaches the managed-worktree confinement proof before binding the live
  Claude reservation, which records that exact proof. A missing proof still
  refuses the reservation, and later changes to the launch or the proof still
  fail verification at the process boundary (Refs #693).

- Added `mars setup detect [--no-record]` for automatic, read-only first-run
  prerequisite detection (Refs #1119). Linux checks the systemd user session,
  delegated cgroup v2, trusted containment helpers, Git, provider CLIs and the
  runtime root. macOS checks trusted Git, `limactl`, the `mars-linux` Lima
  record and provider CLIs or desktop apps by stat only, without running
  `limactl`, starting the VM or invoking the VM bridge. Windows checks the OS
  system directory's `wsl.exe`, a WSL2 distribution through a hidden contained
  list probe that starts nothing, and Git for Windows. Each check carries a
  structured remedy (install, configure, OS approval or restart). Detection
  records `DetectPrerequisites` as completed, paused for an OS approval or
  restart, or blocked with numbered steps; a later detection supersedes only
  its own outcome, so interrupted setup resumes without overriding operator
  records or completed steps. `--json` prints the report and recording decision.

- Admitted guarded Windows-drive managed worktrees for the WSL2 route
  (Refs #1144). `mars wsl plan|exec` now accepts a forwarded
  `--worktree-root /mnt/<drive>/...` only with a Linux `--state-dir`, the
  machine-global config and runtime root ID for `run`, and separation from the
  repository and `--state-dir`. Before launch, a read-only guest probe requires
  a symlink-free, owner-only `0700` root on a whole-drive DrvFs mount with
  `metadata` and restrictive `umask=077` (or `fmask=077,dmask=077`). The guest
  MARS applies the same mount admission to supervisor worktree roots on DrvFs,
  with or without external state. Repository control state and the invocation
  runtime remain refused on DrvFs, and `renameat2`/`O_TMPFILE` paths still fail
  closed. Every supervised run and plan now validates its `--worktree-root`.
  The Python launcher refuses Windows-drive worktree roots and points to the
  native route. Explicit Linux ext4 worktree roots are unchanged. Live
  Windows-drive qualification remains open.

- Validate tmux socket labels before executable discovery so refusals are
  deterministic without tmux; include tmux in the default Nix dev shell (Refs #1210).

- The macOS Lima bridge now runs bounded guest session hygiene before each new
  session. It removes only abandoned preview sessions and incomplete creations
  older than 24 hours (at most 32 per invocation), never removes a retained
  candidate session, and prints a notice when 16 retained sessions or 4 GiB
  are reached. `docs/qualification/macos.md` records the measured comparison of the
  committed-source session against a full rsync mirror and a read-only VirtioFS
  lowerdir with an ext4 overlay, including filesystem semantics and the
  security trade-off (Refs #1217).

- Added `mars wsl plan|exec` so a native Windows `mars` launches Linux-only
  commands, including delegated-scope `run`, in an explicit WSL2 distribution
  without Python. It translates Windows-drive repositories with `wslpath`,
  resolves a trusted guest binary, requires matching clean build identities,
  and starts no visible console window. The Python launcher remains supported.
  The native route refuses missing, ambiguous and WSL1 distributions before
  any guest command runs. It resolves `wsl.exe` from the OS system directory.
  It runs every routed command in a named delegated systemd scope with
  environment expansion disabled, and creates every `wsl.exe` inside a
  kill-on-close Job Object, including preflight probes and native doctor
  observations. `--timeout` and cancellation cover preflight as well as the
  launch. The guest starts nothing without a positive launch authorization
  from the launcher. The route stops the owned guest workload on launcher
  exit, `--timeout`, Ctrl+C or console close, and stops descendants that
  outlive the scope leader. A stop counts only once the scope's cgroup is
  empty; otherwise the route reports a failure.
- Added `mars setup` to create, resume and record the first-run checkpoint in
  owner-private per-user state. Transitions are serialized by a lock, and stale
  writers are rejected. Ownership and access are verified on opened handles
  (Unix modes, Windows owner and DACL), and the Windows `%LOCALAPPDATA%`
  boundary is checked before creation. Each transaction stays anchored to
  the verified directory, files are created private, and new entries are
  flushed to disk. `select-repository` verifies a Git checkout top level in
  the backend, records its checkout identity and, on Windows, the verified
  WSL2 distribution and guest path; `--replace` corrects a completed
  selection. Setup runs doctor only against that same checkout, never an
  enclosing or replacement one, on Windows through the delegated WSL2 scope,
  where route failures are recorded as actionable blocks. Every write stores
  a fresh transition token, so a stale doctor result is refused even after
  the selection returns to identical content. On macOS, extended ACL grants
  are refused and never inherited at creation. It validates uninstall plans without removing anything.

- Fixed macOS Lima candidate creation from linked Git worktrees without
  `extensions.worktreeConfig`. Repository-local identity remains available,
  while enabled worktree overrides retain precedence, including explicitly
  empty values (Refs #1221).
- Generated direct and coordinated goal/spec plans now persist
  `depth_decision.mode = "applied"` and lowering evidence even with the default
  Worker bound, where earlier plans recorded `"shadow"`. Consumers should
  accept the `goal_spec_workstream_capacity_prior` input source and
  `record.fixed_workstreams = true`. Depth selection preserves packed
  workstreams through structural rules; its token and quality estimates are
  uncalibrated. The `split_budget` utility remains test-only. Depth-1 and
  Depth-3 execution ran live on Linux, with top-level acceptance and publication
  still open for Depth-3 (Refs #830).
- Standardized application display names as **MARS Desktop** (GUI) and
  **MARS CLI** (command line). The command remains `mars`; package and bundle
  identifiers, state paths, and tooling artifact names remain unchanged.
- Added the `ExecutionBackend` abstraction and a tmux-backed `mars session`
  command group for persistent interactive terminals. Sessions use private
  MARS endpoints and require explicit acknowledgement of uncontained execution.
  Managed sessions on Linux use external-agent admission, register in the agent
  registry, and can be rediscovered during supervisor recovery. Contained
  automated launches continue to use the existing subprocess runner. See
  [Interactive sessions](docs/INTERACTIVE_SESSIONS.md).

## 0.4.0

Local-first CLI and multi-runtime orchestration release line under the `mars`
CLI name.

### Implemented Scope

- Multi-Agent Runtime System (MARS) ships the `mars` CLI. Configuration,
  environment variables, runtime paths, services, and protocol identifiers use
  the MARS names. Update scripts and configuration before switching binaries.
- Rebalanced multi-runtime model selection and quota accounting:
  - Applied live quota pressure when evaluating loaded routing policies so
    depleted providers shift traffic to healthier eligible runtimes.
  - Replaced hand-coded per-task prior costs with factual API token pricing,
    public benchmark quality scores, shared-subscription opportunity cost,
    live quota reset deadlines, expiring subscription allowance discounts, and
    risk-scaled quality weighting.
- Added live model catalog scanning across active services (Codex, Claude Code,
  Vibe including Mistral-hosted `deepseek-v4-1-flash-1017`, Antigravity,
  Cursor, and Grok), plus CAM `claude_code` managed model-catalog cache
  observation. Standalone `deepseek` (`dsh`) remains strictly opt-in via
  `MARS_DSH_BIN` and `DEEPSEEK_API_KEY`.
- Excluded `gemini-cli` from automatic secondary runtime discovery, live
  catalog scanning, automatic selection, and active model priors while
  retaining the underlying adapter code.
- Reorganized repository scripts (`scripts/ci/`, `scripts/darwin-vm/`,
  `scripts/macos/`, `scripts/wsl/`, `scripts/workbench/`, `scripts/operator/`)
  and split reference documentation under `docs/reference/`.
- Documented the Semantic Versioning policy and synchronized release-file
  contract in `docs/VERSIONING.md`, enforced by
  `scripts/tests/test_version_consistency.py`.

### Verification Expectations

This document does not authorize tagging, pushing, publishing a crate, or
creating a GitHub release. Before any separate release-manager operation, run
the pinned Nix checks documented in `.github/CONTRIBUTING.md` from a clean working
tree.

## 0.3.0

Release-readiness memo for the current 0.3.0 local-first CLI release line of
the Multi-Agent Coding Orchestrator.

### Implemented Scope

- Crate packaging metadata now includes crates.io keywords and categories for
  command-line and development-tool discovery.
- Task-path proposal helpers are more precise: word-boundary symbol matching,
  no arbitrary first-file fallback, Git-ignore-aware planning repository walks,
  and degraded-scan diagnostics surfaced in autopilot and inbox reports.
- Supervisor child-report enforcement is hardened with lenient JSON report
  recovery from noisy child output, structural failure for assigned workers
  that do not report, parent audit of zero-worker children with non-empty
  diffs, primary-worktree integrity rechecks, opt-in corrective retry through
  `max_child_retries`, and claim-conflict diagnostics that name current owners.
- Supervise evidence handling now includes worker-evidence cross-checks,
  canonical child-report artifacts, per-assignment task override, and stable
  child-diff baselines for auditable child results.
- `maco supervise run` now defaults `--max-concurrent-children` to `auto`,
  deriving a resource-bounded child-execution limit from measured host
  capacity. A positive numeric value remains available as an explicit override,
  with `--max-concurrent-children 1` selecting serial execution. Disjoint path
  sets can run concurrently; overlapping assignments serialize with scan-ahead
  scheduling under the sync claim overlap rules. Retries and parent audits
  retain their assignment slot, ordinary failures remain isolated, fatal
  aborts stop new starts and join active calls, plan-indexed outcomes preserve
  deterministic report order, journal appends are synchronized, and concurrent
  invocations use unique scratch roots. Zero is rejected before artifacts are
  reserved. `max_child_assignments` remains the plan fan-out budget rather than
  the concurrency bound.
- New terminal cross-runtime CONSULTANT role with `maco consult ask` and
  `maco consult artifacts list/latest/prune`. Consultation is fake-first by
  default, supports explicit read-only Codex and Claude CLI adapters, and can
  be wired into supervise planning only by opt-in configuration.
- Focused inbox unit tests cover the reaction loop and fixed two exposed bugs:
  token-like `privacy_scan` predicate matching and `.maco` runtime-path
  filtering in lock-overlap checks.
- `maco inbox run` / `inbox watch` and `maco inbox workspace run` / `workspace
  watch` execute. `inbox run` accepts optional rolling-quota ceilings
  `--max-rolling-tokens`, `--max-rolling-cost-usd`, and
  `--rolling-window-seconds`. A quota is bound only when at least one ceiling
  is set; the window defaults to 86400 seconds. `inbox watch` and workspace
  run/watch do not expose those flags. Non-dry-run `github_git`, `github_pr`,
  and `github_full` still fail closed until an external reviewer is bound.
- `maco supervise run` and `maco autopilot run` accept optional
  `--role-category` (`delegating_coordinator`,
  `non_delegating_terminal_worker`, `read_only_researcher`,
  `read_only_review_auditor`). Resume of an existing supervise run refuses a
  new override. Later retired: `autopilot plan/run` fail closed; use
  `maco <instruction>`.
- `maco eval-harness run-v2` always parses the v2 manifest schema. `maco
  evaluation rescore` re-scores a stored results document under a named
  objective profile without overwriting the stored file. Real network
  providers remain refused.
- `maco worktree remove --force` has a hardened removal fallback and
  idempotent re-removal behavior for safer cleanup of stale or partially
  removed agent worktrees.

### Verification Expectations

This document does not authorize tagging, pushing, publishing a crate, or
creating a GitHub release. Before any separate release-manager operation, run
the project checks from a clean working tree:

```bash
cargo fmt -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```

If Rust is not available globally, run the same commands through the documented
Nix shell.

### Known Limitations And Risks

- Richer merge conflict classification remains a known limitation. Current
  apply uses Git apply safety checks and reports structured blockers, but does
  not classify conflicts by symbol or dependency impact.
- Full semantic task planning remains roadmap work. Current task-to-path
  proposals are conservative helpers for autopilot and inbox defaults; claim
  gates remain authoritative.
- Consultant results are advisory evidence only. Real Codex and Claude
  consultant adapters are explicit local-process opt-ins, remain read-only, and
  do not override assigned ownership, validation, review, or merge gates.
- Effectful `maco supervise run` executes through the live supervisor gates
  after acquiring the capability-bound repository-cleanliness input and
  creating managed child worktrees. A dirty primary fails with the required
  remedy before worktree creation. The in-process Fake runtime is always
  non-publishable. Plan, status, collect, resume, re-audit, and artifact
  inspection remain available.
- PR and issue publication remain intentionally narrow and opt-in for live
  GitHub paths. Fake forge and fake inbox data stay the no-network defaults.
- Real network LLM providers remain absent from `maco agent run` and must be
  separately approved, adapter-bound, and covered by no-network invariant
  tests before introduction.
- Automatic merge remains intentionally absent. Autopilot and inbox can record
  merge intent, but leave human review and merge as the next action.

### Release Operations

This memo does not tag a commit, push a branch, publish a crate, create a
GitHub release, or publish any release artifact. Those operations remain
separate release-manager actions.

## 0.2.0

Release-readiness memo for the current local-first CLI release line of the
Multi-Agent Coding Orchestrator.

### Implemented Scope

- Local Git repository initialization and linked worktree management.
- Durable exclusive path claims for coordinating edit ownership.
- Local JSON orchestration plan validation and command-backed execution with
  dependency ordering, timeouts, per-agent validation commands, optional patch
  output, checkpoint writes, checkpoint resume, completed-agent skipping, and
  path-boundary checks.
- Safe `reuse=reset` handling for clean, unclaimed stale worktrees, with
  refusal for dirty, untracked, or actively claimed worktrees.
- Read-only repository mapping, including parser-backed Rust semantic maps and
  symbol/path/risk queries. Risk reports include touched symbols, dependency
  impacts, and impacted files for changed paths. Repository intelligence now
  excludes local-only `.agents/temp`, `.agents/storage`, and `.agents/live`
  paths while preserving durable `.agents` documentation.
- Standalone repo-local semantic intent coordination commands:
  `maco coord preview/claim/status/release/release-agent` for path, module, and
  symbol intents.
- Worktree diff collection, orchestration result collection, merge preview, and
  guarded merge apply with dirty-primary, stale-base, unclaimed-edit,
  validation, and apply-check gates.
- Direct `merge preview/apply --validation-report <file>` support for external
  validation JSON, including machine-readable blocked apply reports with
  blocker details, related paths, and distinct missing, not-run, skipped, and
  failed validation blockers.
- `merge preview/apply --require-validation` requires at least one passed
  validation report. `merge apply --validation-command <command>` validates a
  temporary merged candidate before applying to the primary worktree; failure
  blocks and leaves the primary worktree unchanged.
- Provider-neutral LLM provider listing and prompt preview without network
  calls or provider credentials.
- Local fake-provider-backed `maco agent run` execution in isolated worktrees
  with durable claims, boundary checks, validation, merge-preview reporting, and
  no real network providers by default.
- Opt-in process-level supervisor-of-orchestrators mode with `maco supervise`
  plan/run/status/collect, serial Codex CLI child subprocess execution,
  isolated child worktrees, durable path claims, semantic coordination metadata,
  structured reports, and no-network fake subprocess tests by default.
- `maco supervise run` verifies actual child worktree Git-visible changes
  against the supervisor's starting primary HEAD, rejects unauthorized paths,
  and uses `max_child_assignments` as a child assignment fan-out budget rather
  than a parallel execution limit. `max_child_processes` remains accepted as a
  legacy JSON alias.
- `maco supervise artifacts list/latest/prune`,
  `maco autopilot artifacts list/latest/prune`, and
  `maco inbox artifacts list/latest/prune` inspect and prune durable run
  artifacts with generated run ids, explicit run-id reuse refusal, dry-run
  pruning, and keep-count retention.
- First local-first autopilot workflow with
  `maco autopilot plan/run/status/collect`. It normalizes task files or JSON
  plans, writes durable `.maco/autopilot/runs/<run-id>/` artifacts, launches
  supervised child work through a fake local subprocess by default, publishes
  through the PR safety gates, runs an independent reviewer, and records repair
  attempts for validation failures or blocking review findings.
- Autopilot and inbox use path-scoped safety refusals before launching work:
  overlapping durable sync claims, semantic coordination intents, and
  active/blocked live claim locks block only the overlapping target paths and
  return machine-readable path and lock details.
- Autopilot task-to-path proposals are now conservative helpers informed by
  repository paths, Rust semantic names, and task wording instead of defaulting
  only to `README.md`; claim gates remain authoritative.
- Standalone `maco review pr <number|url>` command with a deterministic fake
  structured review report by default. Review findings include severity, path,
  summary, suggested fix, and blocking status. CI reaction is reported as
  unsupported with `ci_reaction_supported=false`.
- Fake-first inbox reaction loop with
  `maco inbox scan/run/status/collect/watch`. It uses deterministic local fake
  issue and PR data by default, redacts public JSON, skips unsafe or duplicate
  items, converts issue intake plus PR review and failing CI context into
  autopilot plans, writes `.maco/inbox/runs/<run-id>/` artifacts, and preserves
  the no-network, no-credentials, no-automatic-merge default.
- Cross-repository inbox workspace supervision with
  `maco inbox workspace scan/run/watch --config <path>`. Workspace configs
  select enabled repositories, per-repo or default permission modes, per-repo
  item limits, issue/PR inclusion, labels, strict failure behavior, and safety
  flags. Aggregate reports use public-safe config and artifact paths, include
  repo counts and per-repo scan or run reports, continue across repository
  refusals in non-strict mode, fail the aggregate command in strict mode, and
  write workspace artifacts under `.maco/inbox-workspace/runs/<run-id>/`.
- Fake PR review and failing CI context enrich inbox-generated repair plans
  with paths, reasons, and validation expectations. Richer live GitHub review
  and CI reaction remains explicit opt-in and future hardening work.
- Opt-in PR and issue publication adapters. `maco pr preview` and
  `maco issue preview` are non-creating previews. `maco pr publish --forge
  fake|github` and `maco issue create --forge fake|github` either use the
  deterministic local-only fake forge or, with explicit `--forge github`, shell
  out to local `git` and `gh`. PR preview and publish support
  `--require-validation` and block missing validation evidence.
- Public `maco live` liveness commands for repo-local Markdown claims:
  status, validation, heartbeat refresh, and project-owner override release to
  handoff with audit logging.
- Command-backed orchestration and opt-in provider-proposed commands execute
  trusted local shell commands. Worktrees and path claims are repository change
  controls, not OS or filesystem sandboxes; path claims enforce Git-visible
  repository changes.

### Verification Expectations

This document does not authorize tagging, pushing, publishing a crate, or
creating a GitHub release. Before any separate release-manager operation, run
the project checks from a clean working tree:

```bash
cargo fmt -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```

If Rust is not available globally, run the same commands through the documented
Nix shell.

### Known Limitations And Risks

- Merge apply uses Git apply safety checks and reports blockers, but conflict
  classification is not yet semantic or symbol-aware.
- Full semantic task planning and automatic path-claim proposal are not implemented.
  Current task-to-path defaults are conservative helper proposals only; they do
  not replace human review or claim gates.
- Bounded parallel supervisor child execution is explicitly deferred. Supervisor
  child execution remains serial, and `max_child_assignments` is a fan-out
  budget, not a concurrency limit.
- PR and issue publication are intentionally minimal. The fake forge is
  local-only and covered by no-network tests. GitHub mode depends on local
  `git` and `gh` setup and is selected only with explicit `--forge github` for
  direct PR commands or `forge_mode: "github"` for autopilot plans. Issue
  triage metadata is limited to title, body, and labels. Inbox GitHub intake is
  also explicit opt-in; deterministic fake data remains the default. Richer
  live GitHub PR status, check, review import, stale metadata handling, and CI
  reaction remain future work.
- Autopilot intentionally omits automatic merge. It accepts and reports
  `auto_merge=true`, but always writes `auto_merge_performed=false` and leaves
  human review and merge as the next action. Inbox reactions keep the same
  boundary and do not apply or merge repaired work automatically.
- Workspace inbox is cross-repository supervision, not approval or merge
  automation. Safety flags do not enable automatic approval or automatic merge;
  workspace reports keep `auto_approval_performed=false` and
  `auto_merge_performed=false`. GitHub PR publication and source comments remain
  limited to explicitly configured permission modes, and Git-only publication
  does not create GitHub PRs.
- Live claim liveness uses human-readable Markdown parsing. Missing timestamps
  are reported as stale risk instead of blocking command execution, and
  malformed timestamps are reported as unknown liveness.
- Real network LLM providers are still absent. `maco agent run` currently
  supports only the deterministic local fake provider.
- Real Codex authentication and provider execution for `maco supervise` are
  opt-in operator responsibilities. Default tests use fake subprocesses and do
  not require network access, provider credentials, or a real Codex login.
- Repo-level validation commands run in the primary worktree after agent
  commands complete; use per-agent validation for checks that need to see
  unmerged agent worktree changes.
- `merge apply --validation-command` validates the candidate merged state before
  primary mutation, but `merge apply` does not automatically run post-apply
  validation after a successful primary apply. Release managers should run
  final project checks after accepted changes are applied.

### Release Operations

This memo does not tag a commit, push a branch, publish a crate, create a
GitHub release, or publish any release artifact. Those operations remain
separate release-manager actions.

## 0.1.0

Release-readiness memo for the first local-first CLI slice of the Multi-Agent
Coding Orchestrator.

### Implemented Scope

- Local Git repository initialization and linked worktree management.
- Durable exclusive path claims for coordinating edit ownership.
- Local JSON orchestration plan validation and command-backed execution with
  dependency ordering, timeouts, per-agent validation commands, optional patch
  output, checkpoint writes, checkpoint resume, completed-agent skipping, and
  path-boundary checks.
- Safe `reuse=reset` handling for clean, unclaimed stale worktrees, with
  refusal for dirty, untracked, or actively claimed worktrees.
- Read-only repository mapping, including parser-backed Rust semantic maps and
  symbol/path/risk queries. Risk reports include touched symbols, dependency
  impacts, and impacted files for changed paths.
- Worktree diff collection, orchestration result collection, merge preview, and
  guarded merge apply with dirty-primary, stale-base, unclaimed-edit,
  validation, and apply-check gates.
- Direct `merge preview/apply --validation-report <file>` support for external
  validation JSON, including machine-readable blocked apply reports with
  blocker details and related paths.
- Provider-neutral LLM provider listing and prompt preview without network
  calls or provider credentials.
- Local fake-provider-backed `maco agent run` execution in isolated worktrees
  with durable claims, boundary checks, validation, merge-preview reporting, and
  no real network providers by default.

### Verification Expectations

This document does not authorize tagging, pushing, publishing a crate, or
creating a GitHub release. Before any separate release-manager operation, run
the project checks from a clean working tree:

```bash
cargo fmt -- --check
cargo test
cargo clippy --all-targets -- -D warnings
```

If Rust is not available globally, run the same commands through the documented
Nix shell.

### Known Limitations And Risks

- Merge apply uses Git apply safety checks and reports blockers, but conflict
  classification is not yet semantic or symbol-aware.
- Semantic task planning and automatic path-claim proposal are not implemented.
- Real network LLM providers are not configured by default. `maco agent run`
  currently supports only the deterministic local fake provider.
- Repo-level validation commands run in the primary worktree after agent
  commands complete; use per-agent validation for checks that need to see
  unmerged agent worktree changes.

### Release Operations

This memo does not tag a commit, push a branch, publish a crate, create a
GitHub release, or publish any release artifact. Those operations remain
separate release-manager actions.
