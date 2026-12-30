# Development, Benchmarks, Budgets, and Evaluation Reference

Detailed development, economics, and evaluation reference split from the root [README](../../README.md).

## Install

Local read/plan commands such as `mars repo map` (including `--semantic`),
`mars llm`, and `mars plan` have portable implementations and do not
require Linux containment. Live supervised execution, including
`mars <instruction>` and `mars run`, requires Linux with a delegated
systemd user manager on unified cgroup v2. Commands using Linux-only primitives
fail explicitly on other platforms; see [Platform boundary](#platform-boundary).
Native Windows and macOS builds are compile-portability targets; full native
command runtime qualification remains unverified. On Windows, use a configured
WSL2 Linux environment for contained execution; the native `mars scope serve`
command can serve the local monitoring UI at `http://127.0.0.1:7878`.
On macOS, submit from the host using the
[scripted Lima route](../qualification/macos.md#scripted-lima-helpers).

Install `mars` once as a machine-global binary. Do not invoke it through a
per-repository `cargo run` wrapper around a pinned checkout. See
[`docs/PACKAGING.md`](../PACKAGING.md) for the install, update, and version
contract.

On Nix:

```bash
nix profile install .#mars
mars --version
```

On hosts without Nix:

```bash
cargo install --locked --path crates/mars --bin mars
mars --version
```

### Vibe runtime

Vibe is an optional, selectable runtime across managed-worktree execution-phase
non-delegating terminal Workers (`--enabled-tools bash --enabled-tools read_file`),
read-only `Researcher`, `Auditor`, and `GateClassifier` roles, `Supervisor`
selection, and read-only captured-envelope `ChildOrchestrator` delegation
(`--enabled-tools read_file` only; `GitPublication` and `UnknownJudgment` remain
fail-closed). CLI installation, runtime registration, authentication, and
per-environment live qualification are separate steps, and qualification in one
environment does not carry to another. For writable Workers, managed Vibe
journals shell execution automatically: `bash` and `read_file` are available,
edits and commands go through `bash`, and native `edit`/`write_file` are
disabled. For read-only roles and `ChildOrchestrator`, Vibe is launched with
`--enabled-tools read_file` only, project `.vibe/config.toml` and `.vibe/agents`
overrides are refused, and stream custody rejects any non-`read_file` tool.
Configured claim, evidence, confinement, and review gates still apply. See
[`crates/mars/src/runtime_adapter/vibe.rs`](../../crates/mars/src/runtime_adapter/vibe.rs) and
[`crates/mars/src/external_agent/vibe.rs`](../../crates/mars/src/external_agent/vibe.rs).

Built-in provisional Vibe prior rows (`mistral-large-4-0`) are bundled in the
selector dataset and can be extended or overridden via operator prior data
(`--prior-data`), while a bound Vibe executable
(`--additional-runtime-bin vibe=PATH`) is still required to expose the Vibe
lane. With both present, each Vibe prior row whose class fit covers the task is
an automatic candidate across admitted roles: the selector ranks it against the
other runtimes' candidates under the same quality gate, task-shape ceiling,
authority prohibitions and cost objective, with no Vibe-specific preference. An
explicit `role_models` entry still decides the role model, and a run without a
bound Vibe executable selects as before.

MARS launches every Vibe Worker turn with `--max-turns 200`, `--max-tokens 10000000`
and `--time-limit 3600`. The token limit counts Vibe's cumulative session tokens,
including the context resent on every turn, so a Worker that makes many tool
calls can reach it within minutes. When Vibe stops on one of its limits it exits
with status 3 and still writes its export: MARS charges the export's exact token
counts to the run budget, records the stop in the attempt's error (for example
`run outcome token_limit`), and treats the attempt as failed. A missing,
malformed or timed-out export is still charged conservatively.

## Development

The authoritative local environment for CI parity is the repository's Nix
development shell:

```bash
nix develop .
```

It provides the Rust toolchain selected by `rust-toolchain.toml`, including
Clippy and rustfmt, plus the Python interpreter used by the
repository-portability gate. An ambient system toolchain is not evidence of CI
parity.

Run the Linux toolchain and repository-portability checks with:

```bash
export CARGO_INCREMENTAL=0
nix develop . -c rustc --version --verbose
nix develop . -c cargo --version --verbose
nix develop . -c cargo clippy --version
nix develop . -c python3 -m unittest discover -s scripts/tests -p 'test_*.py'
nix develop . -c python3 scripts/ci/check_repository_portability.py
nix develop . -c cargo fmt --all -- --check
nix develop . -c cargo check --locked --all-targets
nix develop . -c cargo clippy --locked --all-targets -- -D warnings
```

For containment-test parity, the Linux host must already have an active,
configured systemd user manager, its user bus/runtime directory, delegated
unified cgroup v2 controllers, and the sandbox prerequisites used by the tests.
From that user's session, run the tests inside a delegated user scope with the
same Nix toolchain:

```bash
systemd-run --user --scope --quiet -p Delegate=yes --working-directory="$PWD" -- \
  nix develop . -c cargo test --locked --all-targets
```

Full verification is a one-shot sweep, so CI and this recipe disable Cargo's
incremental cache; ordinary edit/build cycles retain Cargo's default incremental
behavior. This reproduces the Linux CI toolchain and tracked-path portability
gate. It cannot compile or link target-specific code on actual macOS or Windows runners.
Validate platform-specific changes locally on native macOS, Linux, and Windows
hosts when those targets are affected; hosted GitHub Actions runs are optional
unless required by repository branch protection.

GitHub-hosted Linux CI explicitly configures the user manager and sandbox
prerequisites. The test partition runner,
`.github/scripts/run-linux-ci-cargo-test-partition.sh`, invokes
`run-linux-all-tests-in-delegated-user-scope.sh`, which enters a delegated user
scope, verifies its cgroup, and probes nested transient process startup before
executing the library shards or non-library tests. Containment coverage is a
required CI gate. This setup wrapper is restricted to ephemeral hosted runners;
do not run it or the partition runner on developer hosts because it can enable
lingering and start the user manager. The local command above assumes those
prerequisites are already configured and does not perform that setup.

On ordinary developer hosts without the verified containment backend,
containment-dependent tests can self-skip with a reason. A plain Cargo test
success with such skips does not establish containment parity. The local
recipe also does not replace CI's source-bound helper, nested sandbox, package
build, or native platform gates; compilation, package installation, and live
runtime acceptance are separate evidence.

The Nix development shell also pins the supply-chain tools through
`flake.lock`. Audit the exact Cargo lockfile and enforce the repository policy
with:

```bash
nix develop . -c cargo audit --deny warnings
nix develop . -c cargo deny --locked check -D warnings advisories bans licenses sources
```

The `.` flake reference addresses the current Git checkout or linked worktree
via `git+file://`. The Git fetcher copies only Git-tracked files and preserves
source revision metadata for clean checkouts. Avoid `path:$PWD` because Nix's
`path:` fetcher ignores `.gitignore` and copies build artifacts such as
`target/` and directories such as `.worktrees/` into `/nix/store`.

The flake exports the installable `mars` package and `apps` outputs documented in
[`docs/PACKAGING.md`](../PACKAGING.md), plus the development shell used by
these gates. Release contents of the Cargo package remain selected
independently by Cargo, whose package manifest excludes `.agents`, `.github`,
`.mars`, and `AGENTS.md`.

`cargo fetch --locked` is the explicit online boundary for Rust dependencies in
a fresh checkout. Once that checksum-verified closure is present in the Cargo
cache, the build can be repeated without dependency resolution or network
access:

```bash
cargo fetch --locked
cargo check --locked --offline --all-targets
```

The Nix shell pins the Rust/native toolchain, while `Cargo.lock` pins crates.io
versions and checksums. The Cargo configuration forces the checksum-verified
`libgit2` and zlib sources from that closure instead of ambient system copies.
Dependency unification removes `foldhash` and therefore needs no Zlib license
exception for that crate. Separately, the vendored `libz-sys@1.1.28` build
embeds stock zlib: `deny.toml` records its combined crate/native license
expression and accepts Zlib only for that exact crate version.
The project does not keep a separate crate mirror or RustSec database snapshot,
so a completely empty machine still needs the explicit fetch steps before
offline verification.

### Coordination benchmarks

Run the bounded Criterion suite with:

```bash
cargo bench --no-run
cargo bench
```

Every case in `crates/mars/benches/coordination.rs` owns an isolated, committed
`tempfile` plus `git2` repository fixture. Fixture construction and public-API
success probes run outside the timed loops. The groups measure:

- `claim_acquire_release`: persisted `SyncStore` claim plus release for one
  path by token and a four-path claim by agent.
- `claim_contention`: two disjoint successful claim/release cycles started
  together, and an overlapping ownership handoff that completes two successful
  claim/release cycles.
- `claim_concurrency_disjoint`: successful disjoint claim/release throughput at
  bounded thread counts of 1, 4, 8, 16, and 32 (1, 4, and 8 in `--test` smoke
  mode), reporting per-class `KernelStateLock` wait/hold latency telemetry.
- `repository_queries`: public small-repository inventory scan, semantic scan,
  and semantic risk query over a precomputed map.
- `worktree_lifecycle_s`: Git-native managed-worktree
  `create` → `list_managed_verified` → `remove(force=true)` on the small (S,
  four tracked files) fixture at concurrency 1, 4, 8, 16, and 32 with disjoint
  `agent_id`s (`cargo bench` measures 1/4/8/16/32; Criterion `--test` /
  `cargo test --bench` probe 1 and 4 only). Public `WorktreeManager::create`
  derives cleanliness on a clean repository and reports per-cell
  `KernelStateLock` wait/hold latency histograms plus worktree materialization
  backend counters.
- `merge_preview`: claim plus a committed single-path worktree diff, then
  `preview_merge_apply_with_evidence` with validation off, concurrency 1, on
  S and medium (M, 128 tracked ~1 KiB files) fixtures.
- `merge_review_apply_s`: preview → reviewed-watermark → apply with gates
  satisfied, concurrency 1 on S. Apply uses the production merge CLI (the
  public `apply_merge_result` entrypoint remains fail-closed and is not
  called).
- `worktree_list_quiescent_s`: `list_managed_verified` with N∈{1,4} already
  created worktrees on S (the timed path is list, not concurrent create).
- `envelope_probes` (optional, not extra factorial cells): eight threads
  overlapping the same claim path; a fifth concurrent create while four lanes
  remain.

The suite uses 10 samples, a 300 ms warm-up, and a 700 ms measurement window per
case so a complete local run stays modest. Wall time and throughput come from
that Criterion window. Per-operation p50/p95/p99 are empirical nearest-rank
latencies from `Instant`-timed production-API calls (including probe and
warmup), printed on stderr. p50 requires n≥1, p95 requires n≥20, and p99
requires n≥100; otherwise the tail is UNAVAILABLE. A Criterion bootstrap
confidence bound is not an operation-latency percentile and is not used as
p95/p99. Those host numbers document one local run; they are not universal CI
timing thresholds. Success and failure counts are printed on stderr for
envelope cells (including warmup). Optional post-hoc `.git/mars` byte totals
may be printed after lifecycle probes. Lock wait/hold latencies are collected
via lock-free 16-bucket atomic histograms in `KernelStateLock`
(`kernel_lock_telemetry_snapshot()`), classified by lock family
(`managed_worktrees`, `claims`, `snapshot_metadata`, `bounded_status`,
`worktree_lease`, `other`, and `total`) and printed on stderr per cell. Each
run prints OS, architecture, `rustc --version`, and a best-effort filesystem
identity; keep those host results distinct. Linux `ntfs3` profile sweeps, a
standalone `classify_semantic_conflicts` microbench, and Continuity-scale
commits/sec remain out of scope.

#### Managed-worktree concurrency architecture & calibrated envelope (Issue #1282)

To eliminate coarse `managed_worktrees.lock` serialization bottlenecks under
high-fanout agent workloads while preserving primary-worktree isolation,
authenticated state integrity, and crash-safe quarantine recovery:

- **Two-phase `create`, `remove`, `retire_run_lane`, and GC removal with per-incarnation leases:**
  - `create` rejects branches already checked out in the primary or any linked
    worktree as well as branches named by any in-flight `create` or `remove`
    operation in `registry.operations`, persists `CreateIntent` /
    `CreatePrepared`, and acquires the per-incarnation
    `ManagedWorktreeCreateLease` under a brief global lock; runs worktree
    materialization and cleanliness checks off-lock; and re-acquires the global
    lock only for authenticated state publication. Redundant back-to-back
    primary cleanliness scans and repeated snapshot re-opens inside Phase 1 are
    eliminated.
  - Explicit `remove(force=true)`, `retire_run_lane`, and apply-mode GC removal
    (both full worktree removal and target-only cleanup) all keep
    `managed_worktrees.lock` narrow: slow preflight scans run off-lock under
    the per-incarnation `ManagedWorktreeRemovalLease`, Phase 1 re-validates
    cleanliness/dirtiness and retirement branch invariants at the quarantine
    boundary, atomically quarantines the worktree and Git metadata directories
    (`renameat`) under a brief global lock, and persists `MetadataQuarantined`;
    recursive tree deletion and post-quarantine inspection run off-lock while
    the pending remove operation still reserves its branch name against
    concurrent creates; and Phase 2 verifies the branch is not checked out
    elsewhere and commits final branch cleanup and record/operation retirement
    under a brief global lock. Recovery skips busy off-lock removals for
    unrelated lanes while failing closed on duplicate same-lane removal; a
    crash during off-lock deletion drops the OS lease and resumes idempotently
    from `MetadataQuarantined`.
  - `list_managed_verified` snapshots candidate bindings under a brief global
    lock and runs per-worktree Git/filesystem verification off-lock, re-checking
    under a brief lock on any verification error so concurrent peer removals
    do not spuriously fail while genuine tampering or missing paths still fail
    closed.
- **Narrower authenticated-snapshot & `SyncStore` lock paths:**
  - `AuthenticatedSnapshotStore::try_open_initialized` collapses the prior
    `initialized()` + `open_instance()` double root-lock pass into one pass,
    skips redundant post-open root-inventory re-verification when no crash
    recovery write occurred, and validates historical journal envelope headers
    without cloning/deserializing full historical state snapshots while still
    fully validating the active terminal snapshot and HMAC chain.
  - `KernelStateLock` uses bounded exponential retry backoff (200 us up to
    10 ms, clipped to the remaining deadline) and lock-free atomic wait/hold
    latency histograms, classifying real `managed-worktree-*.execution.lock`
    lease files under `worktree_lease`.
- **CoW/reflink cached-base worktree materialization with portable fallback:**
  - Controlled by `MARS_WORKTREE_MATERIALIZATION_MODE` (`auto`, `reflink`, or
    `portable`; default `auto`). Before populating a base cache, MARS runs a
    1-byte reflink capability probe on the worktree root filesystem and caches
    the result per device (`st_dev`) so non-reflink filesystems (e.g.,
    ext4/tmpfs) skip base-cache construction and go directly to portable
    libgit2 checkout.
  - For plain SHA-1 regular-file trees without symlinks, submodules, CRLF
    conversion, `.gitattributes`, or case-insensitive / HFS+ / NTFS `.git*`
    path aliases, MARS populates an immutable base cache under
    `<worktree_root>/.mars-base-cache/<tree_oid>/` exclusively from Git's ODB
    (never reading or mutating the primary checkout, bounded to 4 cached trees,
    with per-file and directory `fsync` before atomic ready-marker publish and
    stale `.build-*.tmp` directory cleanup), clones files with strict no-follow
    semantics (`FICLONE` on Linux btrfs/xfs/bcachefs, `clonefile(CLONE_NOFOLLOW)`
    on macOS APFS), verifies every cloned file's Git blob SHA-1 against
    `blob_oid` before indexing (discarding the cache and falling back to
    portable checkout on any mismatch), and writes a stat-populated Git index
    so `git status`, `git diff`, and patch/commit recapture behave identically
    to `git worktree`.
- **Measured host-resource `auto` concurrency:**
  - `SupervisorConcurrencyPolicy::Auto` derives its entrypoint concurrency
    directly from measured host RAM, file-descriptor, and disk capacity
    (`HostProcessCapacity::supervisor_resources`) with no hardcoded 4/8 ceiling,
    bounded on Linux by the host's ordinary systemd containment execution slots
    (`available_parallelism`). If any of host memory, FD, or disk cannot be
    measured (and is not explicitly configured), admission fails closed to
    `host_fallback_children` (default `1`), so hosts without full probing
    require explicit host capacity inputs or `--host-fallback-children` to
    exceed `1`. Downstream admission preflight always composes the
    measured/configured host bound (including Linux containment slots when
    applicable) via `min(...)` with explicit `--max-concurrent-children`, plan
    `concurrency.*`, `--provider-inflight-limit` (unbounded by default unless
    explicitly configured), and `--quota-config` bounds. A shared run-wide
    Worker dispatch gate bounds total concurrent Workers — including direct
    top-level Workers and nested isolated Workers across concurrent
    coordinators — within the run's resolved concurrency bound / measured Linux
    containment slot bound (noting that containment slots remain shared with
    other concurrent runs by the same user). During execution, budget-pressure
    dynamic fan-out reduction narrows active concurrency (including the shared
    Worker dispatch gate limit) as remaining budget tightens, and the
    swarm-health circuit breaker halts new admissions on failure/retry spikes
    while draining active children.
- **Verification scope vs. measured Criterion baselines:**
  - Deterministic concurrency stress tests exercise 8, 16, and 32 concurrent
    disjoint managed-worktree admission/materialization/lifecycle threads
    without lock timeouts, plus fault-injection and off-lock progress tests for
    `create`, `remove`, `retire_run_lane`, and GC removal.
  - Post-#1282 host Criterion benchmark numbers must be measured and recorded
    separately per host/filesystem via `cargo bench --locked --bench coordination`
    and `cargo bench --locked --bench envelope`; the numbers below remain the
    historical pre-#1282 Linux ext4 baseline until a post-#1282 host run is
    recorded.

**Historical pre-#1282 measured host baseline (2026-09-22):** `cargo bench --locked --bench coordination`
on Linux x86_64, `rustc 1.94.1 (e408947bf 2026-03-25)`, ext4 tempfile fixtures,
inside a delegated systemd user manager (`systemd-run --user --scope -p
Delegate=yes`). Native Windows cannot open these production APIs (verified
no-follow safe-root handles are unsupported on that platform). Supported
lifecycle range on this host is concurrency 1 and 4 on S. Concurrency 8 is
outside the supported envelope: Criterion collection hit `managed_worktrees.lock`
after 60s (`create failed for life-0: timed out after 60 seconds waiting for
kernel state lock .../managed_worktrees.lock`; success=78 failure=2 on that
cell). Do not treat the 8-way Criterion times as a successful envelope. Merge
preview/review/apply and quiescent list completed with zero failures.

Observed operation latencies (nearest-rank; p95/p99 UNAVAILABLE when n is too
small):

- lifecycle S workers=1: success=12 failure=0; post-probe `.git/mars` 65432
  bytes; Criterion wall `[5.9822 s, 7.0107 s, 8.1983 s]`, throughput
  `[0.1220, 0.1426, 0.1672]` elem/s. create n=12 p50_ms=5232.062
  p95_ms=UNAVAILABLE p99_ms=UNAVAILABLE; list_managed_verified n=12
  p50_ms=18.748 p95_ms=UNAVAILABLE p99_ms=UNAVAILABLE; remove n=12
  p50_ms=652.780 p95_ms=UNAVAILABLE p99_ms=UNAVAILABLE.
- lifecycle S workers=4: success=48 failure=0; post-probe `.git/mars` 360107
  bytes; Criterion wall `[24.631 s, 27.628 s, 31.779 s]`, throughput
  `[0.1259, 0.1448, 0.1624]` elem/s. create n=48 p50_ms=16569.574
  p95_ms=24741.802 p99_ms=UNAVAILABLE; list_managed_verified n=48
  p50_ms=3410.007 p95_ms=13104.932 p99_ms=UNAVAILABLE; remove n=48
  p50_ms=1203.899 p95_ms=3378.728 p99_ms=UNAVAILABLE.
- lifecycle S workers=8: OUTSIDE_SUPPORTED_ENVELOPE (60s
  `managed_worktrees.lock` timeout). Not a supported cell.
- merge preview S: Criterion wall `[1.6473 s, 1.6675 s, 1.6903 s]`, throughput
  `[0.5916, 0.5997, 0.6071]` elem/s;
  `preview_merge_apply_with_evidence` n=12 p50_ms=1661.717 p95_ms=UNAVAILABLE
  p99_ms=UNAVAILABLE.
- merge preview M: Criterion wall `[1.6273 s, 1.6577 s, 1.6914 s]`, throughput
  `[0.5912, 0.6033, 0.6145]` elem/s;
  `preview_merge_apply_with_evidence` n=12 p50_ms=1650.938 p95_ms=UNAVAILABLE
  p99_ms=UNAVAILABLE.
- merge review+apply S: success=12 failure=0; Criterion wall
  `[18.015 s, 18.110 s, 18.204 s]`, throughput `[0.0549, 0.0552, 0.0555]`
  elem/s; cli_merge_preview n=12 p50_ms=3018.834 p95_ms=UNAVAILABLE
  p99_ms=UNAVAILABLE; cli_merge_apply n=12 p50_ms=15080.524 p95_ms=UNAVAILABLE
  p99_ms=UNAVAILABLE.
- quiescent list S n=1: Criterion wall `[3.8873 ms, 3.9278 ms, 3.9607 ms]`,
  throughput `[252.48, 254.60, 257.25]` elem/s; list_managed_verified n=348
  p50_ms=3.839 p95_ms=4.728 p99_ms=5.758.
- quiescent list S n=4: Criterion wall `[7.0835 ms, 7.2776 ms, 7.7223 ms]`,
  throughput `[129.49, 137.41, 141.17]` elem/s; list_managed_verified n=142
  p50_ms=7.303 p95_ms=12.318 p99_ms=16.823.
- optional probe same-path claim ×8: probe success=1 failure=7 (expected
  overlap refusal); Criterion round success=14 failure=98 including warmup.
- optional probe fifth create with four retained: Criterion wall
  `[5.3359 s, 6.0819 s, 6.9577 s]`, throughput `[0.1437, 0.1644, 0.1874]`
  elem/s.

**DEFERRED / UNAVAILABLE:** This envelope does not publish:

- Linux `ntfs3` filesystem-profile sweeps;
- a standalone crate-private `classify_semantic_conflicts` microbench;
- Continuity or any custom VCS;
- paid-provider benches;
- brittle universal CI timing thresholds. OS/filesystem identity stays
  attached to the local Criterion report instead.

### Provisional model-mix evaluation fixtures

**Artifact notice for this README section:** this section itself documents only
provisional deterministic fake evidence over a hand-authored plan. This section
is ineligible evidence for production use, production economics, or any
production/default model decision.

`crates/mars/tests/fixtures/model_mix_evaluation` is the phase-A contract for the Issue #26
model-mix evaluation harness. The records are deterministic fake evidence
generated by `crates/mars/src/evaluation.rs`; no provider, supervisor, held-out command, or
hand-authored plan was executed to produce them. Cost-shaped values are
synthetic fixture data rather than prices.

The version-1 experiment fixture set contains (the current results/summary wire
schema is version 4; version 3 remains the pre-objective-selection readable
legacy):

- `hand-authored-plan-v1.json` explicitly identifies itself as a provisional
  hand-authored plan used only to generate deterministic fake evidence. It is
  ineligible for production use or production/default decisions. It is inert
  input whose exact bytes are bound by the manifest's SHA-256 digest.
- `manifest-v1.json` explicitly identifies itself as a provisional manifest for
  deterministic fake evidence over that hand-authored plan. It is ineligible
  for production use or production/default decisions. The strict
  `EvaluationManifest` binds the goal, declared base commit, plan digest,
  wall-time and dispatch limits, held-out commands, three repetitions, and
  every complete role/model profile.
- `runs-v1.json` explicitly identifies itself as provisional deterministic fake
  run evidence over that hand-authored plan. It is ineligible for production
  use or production/default decisions. The strict `EvaluationResults` snapshot
  uses fake seed 26; its 12 synthetic runs cover four profiles and retain fake
  success, failure, and timeout outcomes. Every repetition records synthetic
  dispatch, error, usage, cost, wall-time, churn, conflict, diff, held-out, and
  review values. Per-role usage is explicitly serialized as `synthetic_fake`
  (`RoleUsageObservation::SyntheticFake`), never process-observed. Result
  validation rejects synthetic dispatch or wall-time values above the manifest
  limits and rejects missing, unexpected, or over-256-byte execution error
  evidence.
- `summary-v1.json` explicitly identifies itself as a provisional deterministic
  fake summary over that hand-authored plan. It is ineligible for production
  use or production/default decisions. The strict `EvaluationSummary`
  projection contains validated synthetic aggregates and a synthetic
  cost-versus-quality Pareto frontier. Its quality axis retains held-out
  validation, breadth, and anti-shortcut components, so test pass rate, LOC,
  or low cost alone cannot stand in for quality. Integral metric and quality
  means are exact machine-readable rationals with `total` and `count` fields,
  including when the total is not divisible by the number of repetitions.
- `supervisor-final-execution-v2.json` is a synthetic, shape-compatible bounded
  projection of a `supervisor-final.json` envelope carrying
  execution/economics schema v2. The
  harness consumes assignment lifecycle counts, configured and achieved
  concurrency, the explicit policy-observation marker, every role's resolved
  model and reasoning effort, and aggregate usage/cost. Its paired
  `supervisor-final-execution-v1-legacy.json` fixture proves that configured
  values from an older report are not substituted for missing observations.

Results schema v3 added a separate `execution_telemetry_comparability` value
on each same-repetition dispatch comparison. Schema v4 is the current scored
wire: it requires canonical `objective_scoring` provenance and is the family
`mars evaluation rescore --family evaluation` accepts. Resolved model/effort
differences remain dispatch-selection evidence; assignment, fan-out, and usage
differences remain execution-telemetry evidence and do not masquerade as a
model-selection difference. A report without economics schema v2, complete
resolved role bindings, achieved mean concurrency, or complete aggregate usage
is explicitly `incomparable`. Legacy results schema v2 remains readable and
maps a missing execution comparison to `incomparable`; no missing count, width,
model, effort, token, or cost is defaulted to zero or to a configured value.

Phase A does **not** establish Issue #26 requirement-4 observed
isolated-repository-state comparability. It checks consistency among declared
manifest inputs and generated fixture fields only, with status
`not_established_deferred_to_phase_b`. Its `declared_inputs_digest` is not an
observed checkout, worktree, tree, HEAD, or dirty-state fingerprint, and it
cannot detect genuine repository-state divergence. Observing and refusing
non-equivalent isolated starting states through the real goal-to-integration
path is deferred to Phase B and Issue #22.

Actual real-model executions, observed isolated-worktree identity, and any
production/Pareto conclusion remain Issue #26 Phase B. That phase is currently
blocked on Issue #77's writable end-to-end real-provider path; the Phase-A
adapter and fixtures do not claim that a provider executed the recorded model
slug.

The runner entry point itself requires the exact supplied plan bytes, binds
them to the manifest digest, and validates them before a deterministic fake run
can begin. Invalid or unlabelled input returns
`EvaluationError::InvalidHandAuthoredPlan`; a digest mismatch returns
`EvaluationError::HandAuthoredPlanBindingMismatch`. Plan validation is not an
optional caller-side preflight.

Validate the typed fixture contract and exact deterministic snapshot without
running a supervisor, provider, or held-out command:

```bash
cargo test evaluation::tests --lib
```

The ignored regeneration test is an explicit maintainer action:

```bash
cargo test evaluation::tests::regenerate_committed_evaluation_fixtures \
  -- --ignored --exact
```

The same fixture generator is also the `mars evaluation run` CLI. It still
generates deterministic fake evidence from a versioned manifest and a
digest-bound hand-authored plan; it does not inspect the repository or execute
a provider, supervisor, or held-out command. `--execution` defaults to
`deterministic-fake`. `--allow-real-provider` acknowledges a future real
provider path and is still refused by the current runner.
`mars evaluation experiment` runs the same goal/spec under multiple profiles
through isolated Fake supervise by default. Real-provider execution is a
separate opt-in tuple described below; omitting any required input still
refuses before artifact reservation or provider calls.

`mars evaluation experiment <manifest.json> --execute-held-out --repo <artifact-owner> --json`
explicitly opts into executing each declared held-out argv against a separate
contained copy of each candidate. The parent holds the existing candidate write
lease, checks the captured candidate before and after validation, and binds the
observations into the independent parent review request. Nonzero exits and
candidate mutations fail validation; unavailable containment/executables,
cancellation, deadlines and unexecuted commands are unknown. Every required
command must pass before the held-out validation can pass.

This mode emits `evaluation_experiment_observations_v3`; legacy experiment result
versions and the default command behavior are unchanged. By default its candidates
still come from Fake generation over a synthetic README containing the goal/spec,
with the same baseline commit/tree for every profile and repetition. With
`--execute-held-out`, paired `--source-repo PATH` and `--base-commit FULL_OID`
materialize each profile/repetition from that exact commit/tree in a private
temporary repository; the flags are refused without `--execute-held-out` and
never infer evaluated source from `--repo`. `--repo` owns evidence storage and
is not the evaluated source. The existing owner-private
`.mars/o2/runs/<unique-run-id>` artifact store retains the full manifest, exact
profile/repetition/run/baseline/candidate/argv bindings, dispatch admissions,
observations and authenticated review/report copies before temporary repositories
are removed. Existing artifact size/file limits apply. Finalization authenticates
the retained run; interrupted runs remain unfinalized, unknown and nonpublishable.
This mode never resumes or replays their commands.

Manifest `max_dispatches` counts admitted child/auditor invocations and held-out
commands per profile/repetition. The declared wall-time limit is checked before
each dispatch and bounds the command timeout; candidate preparation and cleanup
retain the existing bounded local-Git/guardian behavior. These observations do
not fabricate assertion counts, tokens, prices, confidence or quality scores.
Production and named-default eligibility remain false.

One opt-in command connects the existing held-out parent-validation path to a
non-Fake runtime. It does not establish measured quality, cost, or
named-default eligibility. Every flag below is required together; credentials,
retention roots, and the executable are never inferred from `--source-repo`.
`--repo` remains the artifact owner.

```bash
mars evaluation experiment <manifest.json> \
  --execute-held-out \
  --execution real-provider \
  --allow-real-provider \
  --source-repo <evaluated-git-repo> \
  --base-commit <full-40-character-oid> \
  --provider-plan <plan-outside-source-repo> \
  --runtime <grok|cursor|codex|claude-code|gemini-cli> \
  --runtime-bin <explicit-executable> \
  --machine-global-config <reviewed-config> \
  --machine-global-runtime-root-id <reviewed-root-id> \
  --repo <artifact-owner> \
  --json
```

`--provider-plan` is the operator-owned supervisor plan. It must live outside
the evaluated source repository, declare exactly one assignment, and must not
declare generated follow-ups, `execution_target`, or evidence-only re-audit
controls. The frozen original plan bytes and full parsed document (consultant,
plan metadata, assignment metadata) are retained; profile `role_models` and an
optional `worker_runtime` are overlaid per run and revalidated. `worker_runtime`
supports `codex` or `grok` for one direct execution Worker only. When used, every
arm must bind it explicitly and declare model/effort for all six roles. All other plan
inputs, review lenses, validation, limits and source snapshot share a checked
comparison hash; mismatches are refused before launch. Each manifest profile supplies those
`role_models`; observation manifests accept one profile (comparison manifests
still require two). Profile `unavailable_model_fallback` must not be
`LocalDeterministicFake`. The parent still executes held-out argv against
contained candidates and retains authenticated evidence.

`--runtime-bin` must exactly match the configured operator adapter executable
for the requested runtime (`options.codex_bin` for Codex; `MARS_GROK_BIN` for
Grok; `MARS_<RUNTIME>_BIN` for other adapter subprocess runtimes). Mismatch is
refused before artifact reservation and rechecked before every external launch
(including auditors).

Grok parent interaction protocol is selected only by the operator environment
variable `MARS_GROK_INTERACTION_PROTOCOL`. Exact values are
`headless_streaming_json` (default when unset) and `acp_stdio`. Any other value
is refused while the supervisor loads worker and auditor adapter config, before
usable launch; it is not coerced to the default. `MARS_GROK_ARGS` cannot replace
Grok's immutable safety argv. `acp_stdio` renders contained
`grok agent --no-leader … stdio`. Its model and effort acknowledgement is
client-resolved session configuration, not backend attestation. Headless writable
publication retains exact `end.modelUsage` labels and checks them using
receipt-backed 4.6/4.7 label mappings. Under owner policy dated 2026-11-02,
requested effort rendered into the exact supported launch is effort identity.
Missing served effort uses `effort_basis: requested`; a reported contradiction
refuses. Codex rollout/thread settings likewise use requested provenance, while
provider response fields use `provider_reported` when available. Cursor records
requested model and effort explicitly because its protocol reports neither.
Command reports, comparison bindings and authenticated attempt journals retain
the identity basis. Legacy Codex client acknowledgements use requested provenance;
the retained `observed_candidate` journal field is not a served-effort assertion.
These requested fields make no served-effort claim. Other runtimes still require
matching served models where their native protocols report them.

Supported advertised Grok lower efforts can pass the
[#688 identity gate](../qualification/grok-lower-effort.md) without an xhigh
upgrade; selected-account catalog support, dated priors, opaque launch proof,
containment, journal, complete usage, independent review, acceptance and
publication gates remain required. Per-effort selection priors use dated public
benchmark scores (for example SWE-bench-style leaderboards), retaining source URL
and benchmark/snapshot date. An xhigh score cannot stand in for a low score.
Grok 4.7 ACP writable admission
stays off pending Linux credential-confined, account-bound managed acceptance
in Issue #616, returning
`writable_grok_acp_qualification_required`. The sole exception is an explicit
operator `run --qualify-grok-acp` on a fresh Codex-supervised run:
one terminal Worker with an explicit model and canonical effort from the plan, at most 160,000 hard tokens, a 1,200-second child
timeout, and zero retries or gate corrections. The exception is process-local,
bound to the repository/run/assignment, and becomes usable only after writing
`qualification/grok-acp.json` into authenticated run evidence. Plans, Worker
text and environment variables cannot grant it; resumption cannot restore it.
All existing selection, account, identity, schema, confinement and publication
gates still apply. This does not change 4.6 ACP admission or qualify production
4.7 ACP. See the [exact qualification command and evidence](../qualification/grok47-acp.md). Native
Grok CLI 1.0.40's current ACP identity format can be parsed from the tagged
set-model ack and from `currentValue` on the `session/set_config_option`
response. The source wire contract is `_meta.outputSchema`. A corrected native
Windows CLI 1.0.40 check returned `structuredOutput` `{"accepted":true}`; the
earlier `_meta.jsonSchema` key was a client defect, not a provider limitation.
That receipt is not MARS Linux containment proof, and choosing `acp_stdio`
does not elevate 4.7 capabilities, with or without an output schema. Select 4.7 explicitly with a `role_models` entry whose
`model` is `grok-4.7` and whose `reasoning_effort` is `xhigh`. That selection
also requires `--prior-data` containing a dated admissible 4.7 prior and an
eligible operator capability row; see [Operator prior data for a supervised
run](#operator-prior-data-for-a-supervised-run). Without both, selection fails
closed. Runtime catalogue membership alone does not bypass dated selector
quality/cost gates. The advertised `grok-4.7-build-fast` CLI slug has no typed
writable contract, is not treated as a public-API model, and is not selected
automatically. The standard 4.7 release documents low through xhigh effort and
a 500k context window, but MARS's writable boundary remains the narrower xhigh
streaming-JSON contract. See the [Grok 4.7 announcement](https://x.ai/news/grok-4-7)
and [developer documentation](https://docs.x.ai/developers/grok-4-7).
Known native cost is a repository microunit equivalent of provider
`costUsdTicks` (100000 microunits per USD), not a billed quota. Live writable
ExternalGrok credential confinement and remaining compatibility gates stay
unproven. No live managed MARS 4.7 acceptance is claimed. No benchmark,
pricing inference, quality prior, or default-model migration is claimed; the
historical 4.6 terminal seed remains unchanged. This is not production economics and does not close issue 149.

`--additional-runtime-bin RUNTIME=ABSOLUTE_EXECUTABLE` is optional and repeatable.
It does not replace `--runtime` / `--runtime-bin`, which remain required and still
select the parent supervisor. Each additional entry is an explicit launch
allowlist binding for a distinct non-Fake runtime. The operator caller plan and
`role_models` and the direct Worker runtime change only through the declared
per-profile overlay. See the [bounded model-mix pilot](../qualification/model-mix-pilot.md)
for a three-arm fixture, offline validation, pricing inputs and live gates.
Unknown runtimes, Fake, empty or relative executables, duplicate additional
runtimes, and a duplicate of the primary runtime are refused before artifact
reservation. Declared executables are canonicalized and frozen before
reservation; later launches must match that frozen path and invocation shape.
This is not unrestricted runtime substitution and is not live acceptance of
mixed-runtime quality, cost, or named-default evidence. Actual runtime admission
(catalog, account, confinement, and the matching operator `MARS_*_BIN`
configuration) remains required.

Example: parent Codex auditor with an explicit Grok worker executable. Replace
the placeholders with reviewed local paths; do not infer them from
`--source-repo`.

```bash
mars evaluation experiment <manifest.json> \
  --execute-held-out \
  --execution real-provider \
  --allow-real-provider \
  --source-repo <evaluated-git-repo> \
  --base-commit <full-40-character-oid> \
  --provider-plan <plan-outside-source-repo> \
  --runtime codex \
  --runtime-bin <codex-executable> \
  --additional-runtime-bin grok=<grok-executable> \
  --machine-global-config <reviewed-config> \
  --machine-global-runtime-root-id <reviewed-root-id> \
  --repo <artifact-owner> \
  --json
```

`real_provider_execution` observation values: `not_requested` (legacy/default),
`requested_unknown` (opt-in without parent launch evidence),
`launch_attempted` (`target_launch_attempted` only; not success), and
`native_runtime_result_captured` (publishable parent-held `output_last_message`
from the trusted runner, not child JSON self-report). `real_provider_executed`
is true only for `native_runtime_result_captured`, not for failed
login/quota/spawn or launch-only evidence. Quality, cost, and confidence stay
unknown (`null`); production, economic, and named-default eligibility stay
false.

```bash
cargo run -- evaluation run crates/mars/tests/fixtures/model_mix_evaluation/manifest-v1.json \
  --plan-file crates/mars/tests/fixtures/model_mix_evaluation/hand-authored-plan-v1.json --json
```

### Local fake eval-harness

`mars eval-harness run <manifest.json>` completes each declared role mix
through the local fake provider and records mix plus per-role outcomes. Version
1 manifests use the v1 local-fake path. Version 2 manifests are routed to the
Issue #26 v2 operator path. `mars eval-harness run-v2 <manifest.json>` always
parses the version-2 manifest schema and refuses a v1 document. Both commands
accept `--json`. Their current version-2 run output uses result/schema v3;
result/schema v1 and v2 remain historical. Version 3 was necessary because
fully closing the permissive v2 schema would be breaking. Real network
providers are refused. A v2 `provider_request` of
`real_provider` fails closed: omitting the explicit opt-in is
`RealProviderOptInRequired`, and `allow_real_provider=true` is still
`RealProviderUnavailable`. The v2 local fake path emits current machine-readable
comparable results (`schema` `eval_harness_comparable_fake_results_v3`) with
`production_eligible=false` and does not write cwd artifacts.

```bash
cargo run -- eval-harness run crates/mars/tests/fixtures/eval_harness/manifest-v2.json --json
cargo run -- eval-harness run-v2 crates/mars/tests/fixtures/eval_harness/manifest-v2.json --json
```

Real-provider experiments are a strict future opt-in boundary. A future runner
must require an explicit operator choice of provider and models, obtain
credentials outside committed fixtures, start every repetition from a freshly
verified equivalent isolated state, retain failures rather than filtering them,
and write new evidence without replacing phase-A fixtures. The v1 phase-A
schema and fake harness exercise unsuccessful-result retention and bounded
limit/outcome observability only; they do not execute Issue #22 or a real
provider. Merely having credentials or real-looking model labels must never opt
in.

Phase B multi-module qualification scaffolding is integrated with
`mars evaluation experiment` and `mars evaluation benchmark-fixture`:

- `mars evaluation benchmark-fixture --out-dir <DIR> [--max-budget-usd <USD>] [--json]`
  generates a reproducible medium-scale, 3-wave, multi-module Git repository
  (18+ tracked files spanning Rust, TypeScript, and Go with cross-module imports
  and interfaces) together with a validated `manifest.json` that persists an
  optional `benchmark_budget` (`BenchmarkBudget`). The generator fails closed
  without overwriting if `<DIR>/repo` already exists non-empty or
  `<DIR>/manifest.json` already exists, and the untouched base commit contains
  incomplete stubs so every declared held-out check fails until the target
  benchmark edits are implemented.
- `mars evaluation experiment` loads any persisted `benchmark_budget` from
  `manifest.json` (while staying backward-compatible with manifests that omit
  it) and accepts optional explicit `--max-budget-usd <USD>`,
  `--max-wall-time-seconds <SECONDS>`, `--max-total-dispatches <COUNT>`, and
  `--estimated-cost-per-dispatch-usd <USD>` without synthesizing ceilings from
  `manifest.limits`. It refuses `--execution real-provider` unless explicit
  operator opt-in (`--allow-real-provider`), an explicit cost ceiling, a
  positive `--estimated-cost-per-dispatch-usd`, and the full
  runtime/source/plan/retention tuple are supplied, and audits actual observed
  spend against the budget post-execution.
- Executed Phase B observation reports (`ExecutedExperimentResults`) collect
  per-run governance telemetry from authenticated supervisor reports and
  compute `economics_kpis` (`EmpiricalEconomicsKpis`) with fail-closed `Option`
  semantics across profiles and overall: `cost_per_accepted_task_usd`,
  `held_out_pass_rate`, `planner_to_worker_amplification_ratio`,
  `churn_retry_rate`, `conflict_rate`,
  `human_interventions_per_accepted_change`, and `budget_compliant`
  (`Option<bool>`) plus `budget_violations`. Any KPI whose underlying cost,
  governance telemetry, or budget evidence is absent remains `None` (never
  inferring retries from `dispatches - 1` or fabricating `0.0` / `true`).
- Deterministic unit tests verify the fixture generator (including non-empty
  target refusal and base-commit held-out failures), budget persistence and
  enforcement, KPI aggregation, and deterministic-fake Phase B dry-runs; live
  paid-provider multi-hour runs remain strictly operator opt-in under an
  explicit budget and are not claimed by deterministic harness checks.
Gate-policy/classifier corpus experiments remain separate and depend on the
Issue #28 production broker path.

### Operator objective profiles

Supervisor routing accepts a named, versioned objective profile. The built-in
`mars-default-objective-v2` profile (version 2) preserves the existing quality
weighting exactly: held-out validation 50%, breadth 25%, and anti-shortcut
quality 25%. Its tradeoff weights preserve the current cost-first selector
behavior. It also sets the default same-run context-switch costs: 10,000
microunits for a model change on the same runtime and 25,000 microunits for a
runtime change, as described under Same-run context-switch cost below.

Repository-specific profiles may be declared only in the fixed repository-root
file `mars-objective-profiles.json`. MARS opens that file through its bounded,
no-follow repository-local reader and rejects symlinks, path aliases, unsupported
schema versions, unknown fields, duplicate profile IDs, invalid names, and
weights that are out of range or do not sum to 100. The CLI never accepts an
alternate profile-file path.

Selection precedence is `--objective-profile NAME` over the authored
`objective_profile` plan field over the built-in default. Both `mars plan`
and `mars run` expose the flag. The plan command records the
request in its normalized output, while the run command resolves the effective
profile once against the discovered repository before selector initialization.
Unknown profile names and invalid override files fail before child dispatch.
Retries and budget degradation reuse that frozen resolution instead of reading
mutable configuration again.

New `supervisor-final.json` reports retain the resolved profile under
`role_economics_profile.resolved_objective_profile`, including its immutable
ID, version, built-in or repository-override source, content hash, quality
weights, and every effective tradeoff weight. Older reports remain readable;
the generated schema requires this evidence for newly finalized reports.

Verified supervisor runs also write parent-owned child-attempt records under
`selection-attempts/` in the existing authenticated run artifact. Initial
selection freezes eligible finalized same-repository history and records its
source digests and exclusions in each selector decision; retries reuse that
snapshot. Only exact-bound real attempts with observed execution identity,
parent-reviewed result, and complete attributable attempt costs can affect
numeric selector outcomes. Current live invocation telemetry does not establish
provider-resolved model identity or per-attempt cost, so those fields remain
unknown and current attempt records do not change numeric scores.

Supervisor routing interprets the default 100%-monetary profile as the exact
legacy selector baseline. Nonzero retry/rework and human-review weights are
supported as explicit monetary cost-proxy adjustments, proportional to their
weights relative to the nonzero monetary baseline. They are not retry rates,
review load, or independent observations. A nonzero quota weight fails closed
because this branch has no typed, contract-backed per-runtime quota evidence;
a nonzero latency weight likewise fails closed because it has no typed
per-candidate observed or predicted latency evidence. Missing evidence is never
scored as numeric zero.

The 50/25/25 quality decomposition is frozen for evaluation-side consumers;
supervisor selector hard quality and authority gates remain unchanged and
non-weightable. Operator profile selection and immutable review evidence are
live. Historical rescoring of stored evaluation documents is available as
`mars evaluation rescore` and does not overwrite the stored results file. The
GUI tracked by #152 remains planned.

### Historical evaluation rescoring

`mars evaluation rescore` re-scores a validated stored results document under a
different named objective profile. The stored file is never overwritten. The
command requires:

- a positional manifest path matching the selected family
- `--results <file>` for the stored document
- `--family evaluation|experiment`
- `--objective-profile <name>` resolved from the repository override file or
  the built-in profiles
- optional `--repo` (default `.`) used only to resolve that named profile
- optional `--json`

`--family evaluation` expects stored `EvaluationResults` schema v4 plus an
`EvaluationManifest`. `--family experiment` expects stored `ExperimentResults`
schema v2 plus an `ExperimentManifest`. Missing `--results`, `--family`, or
`--objective-profile`, and an unknown family name, fail at argument parsing.
Unknown profile names fail before scoring. The JSON envelope records
`kind=historical_rescore`, the original and applied profile bindings, the
complete original stored document, and only the preference-bearing selection
recomputed from the stored preference-free Pareto evidence.

```bash
cargo run -- evaluation rescore crates/mars/tests/fixtures/model_mix_evaluation/manifest-v1.json \
  --results crates/mars/tests/fixtures/model_mix_evaluation/runs-v1.json \
  --family evaluation --objective-profile mars-default-objective-v2 --json
```

### Provisional named effort default

When a supervisor plan supplies no `role_models` override, MARS selects the
named `provisional-phase-a-hybrid-effort-v1` profile. Every role's ordinary
default model binding is the single standard slug `gpt-5.6-sol`; cheaper model
tiers are not availability substitutes in the default profile. The effort
fallbacks remain `xhigh` for the supervisor, child orchestrator, and auditor,
`medium` for workers, and `high` for the gate classifier. A per-role
`role_models` entry can still replace authored role data, but the acceptance
gate and review-auditor hard floors remain enforced.

Each default role selection retains the ordered-catalog data shape and typed
resolution observations. Its ordinary availability `models` list is empty, so
the default path never silently substitutes a cheaper slug. The separately
named `budget_degrade_models` list remains available only to the typed
mechanical-Worker degradation ladder. MARS consults the authenticated runtime
catalog once; when `gpt-5.6-sol` is present, every default role resolves to it.

The chain is ordinary plan/profile data and round-trips without a code-shape
change:

```json
{
  "model": "gpt-5.6-sol",
  "reasoning_effort": "xhigh",
  "unavailable_model_fallback": {
    "ordered_catalog_chain": {
      "models": [],
      "budget_degrade_models": ["gpt-5.6-terra", "gpt-5.6-luna"],
      "on_exhausted": "runtime_default"
    }
  }
}
```

The compatibility name `all-frontier-v1` remains available when a plan supplies
the public `all_frontier_role_models()` data explicitly. Historical execution
telemetry using `provisional-phase-a-hybrid-model-tier-v2` remains readable,
but newly finalized reports use the effort-only name.

An assignment may select a typed `reasoning_effort` value (`minimal`, `low`,
`medium`, `high`, `xhigh`, `max`, or `ultra`). Missing assignment values use
the role fallback. The selected task effort applies to child, nested-worker,
gate-classifier, and review-auditor duties; gate-classifier duties clamp at
`high` and review-auditor duties clamp at `xhigh`. The clamp is retained as
`resolution_observation=hard_floor_clamped` rather than silently rewriting the
authored request.

The availability fallback order and the economics downgrade order are distinct
data. `models` answers which advertised model may substitute when the primary
is absent. `budget_degrade_models` is a monotone cheaper-tier list consulted for
an explicitly mechanical Worker assignment after a run crosses a soft budget
ceiling or when the scheduler observes the low-difficulty mechanical trigger;
an arbitrary plan fallback is never assumed to be cheaper.

### Budget-pressure degradation

The scheduler consumes `BudgetAction::Degrade` before admitting new work, but
never lowers a child-orchestrator, gate, or auditor judgment binding. Worker
degradation is available only when every Worker in that assignment declares a
typed `mechanical_duty`. The scheduler first selects a distinct,
runtime-advertised, authority-eligible model from the requested plan's Worker
`budget_degrade_models`, then lowers Worker effort on the next applicable rung,
and only then halves the remaining fan-out bound (never below one). If the
Worker ladder has no eligible target, the model rung refuses explicitly and
does not advance to fan-out. A hard ceiling still halts new dispatch and drains
already-started assignments. Concurrent admission waits until each newly
spawned assignment has either committed its child budget reservation or
completed without one, so the next policy decision cannot race past an
invisible reservation.

`mechanical_duty` accepts `apply_explicit_text_replacement`,
`run_preselected_command`, `format_preselected_files`,
`enumerate_declared_artifacts`, or `validate_against_fixed_schema`. Omission is
fail-closed for Worker model and effort degradation; mixed marked/unmarked
Worker assignments retain their ordinary role bindings.

Every applied rung is retained in
`role_economics_profile.execution.budget_degradations` with the assignment ID,
typed trigger (`budget_pressure` or `low_difficulty_mechanical`), budget reasons,
the Worker binding before and after the change, and the full effective child
model, effort, and fan-out. The assignment selection ledger projects the
resulting Worker model and effort without rewriting judgment-role rows.
`observation=admission_policy_resolved` deliberately says that this is
scheduler admission evidence; `commands_run` remains the process evidence for
a dispatch that actually started. When assignments use different mechanical
Worker bindings, the aggregate Worker role binding is marked
`assignment_specific` instead of claiming one model or effort for the whole
run.

### CLI run ceilings

`mars run` accepts the same per-supervisor-run
hard ceilings:

- `--max-tokens` (`--max-total-tokens` alias)
- `--max-cost-usd` (`--max-total-cost-usd` alias)
- `--max-duration-seconds` (`--max-total-duration-seconds` alias)

Token, cost, and duration values must be finite positive values. Token and cost
flags tighten an authored or goal-derived plan's `run_budget` values by taking
the minimum. If the resulting hard ceiling is below a plan soft threshold, the
soft threshold is clamped to the hard ceiling. Duration likewise composes with
`run_budget.max_duration_seconds` by taking the minimum and stops new admission
once elapsed time reaches the bound. The effective limits, elapsed seconds, and
remaining duration are retained in `supervisor-final.json`. When any CLI ceiling
is supplied, the run budget ledger also retains the original plan and CLI
values under `run_budget.sources` so the override is visible independently of
the composed `limits`.

A per-run or rolling USD ceiling is enforceable for a real paid-provider
dispatch only when an explicit versioned operator pricing contract applies to
that runtime, model, account, and plan. The project catalog publishes
placeholder rates, including zero rates, and its notice states that those rates
are not vendor list prices. Placeholder rates, and any model without an
applicable contract, leave cost unavailable. Admission then fails closed with
`MissingCostEstimate` and leaves priced spend unavailable for that dispatch. An
explicit zero-price contract remains valid when the run records its provenance.
With no USD ceiling, token-only admission stays available: reports keep complete
token usage separate from complete priced cost (`usage_complete` and
`cost_complete`). Economic comparison stays incomparable while priced cost is
unavailable, including when token usage is already complete. See
[Operator pricing](../OPERATOR_PRICING.md).

`mars run` and `mars inbox run` also accept optional workspace rolling-quota ceilings:

- `--max-rolling-tokens`
- `--max-rolling-cost-usd`
- `--rolling-window-seconds`

A rolling quota is bound only when at least one of `--max-rolling-tokens` or
`--max-rolling-cost-usd` is set; `--rolling-window-seconds` alone does not
create a quota. Values must be finite and positive. When a ceiling is set and
the window is omitted, the window defaults to 86400 seconds (24 hours). These
ceilings apply across supervise/autopilot runs in the workspace rolling
ledger; they are distinct from the per-run `--max-tokens` / `--max-cost-usd` /
`--max-duration-seconds` flags. `mars inbox run` exposes the same three rolling
flags for inbox Autopilot dispatches and rejects the per-run supervise
ceilings.

Inbox item work that still uses the autopilot library path propagates the
per-run limits to its source and generated follow-up supervise dispatches.
Completed run-budget results also update MARS's authenticated rolling workspace
ledger; in-flight reservations remain local to the run.

### Shared-account admission and accepted-result evidence (#881)

Account-wide allowance admission is an explicit operator binding, independent of
the per-run ceilings, workspace rolling ceilings, and repository quota pools.
Use `mars run PLAN --shared-account-trust /absolute/operator/trust.json` with the
normal run options, or the same flag with explicit `--from-goal FILE`. Check the
selected binary's `mars --help` first. The owner-private trust file and the
already provisioned authority must remain outside child-writable workspaces.
The operator examples cover two runtime aliases sharing one allowance and
deployment through paired SSH. See [shared allowance configuration](../qualification/shared-peer-quota.md)
and [authority lifecycle](../peer-account-quota.md).

The authority allocates the numeric account and host references. All workspaces,
hosts, coordinators, children, review, retries and corrections drawing on that
entitlement must use the same authority and account reference. Separate
authentication or billing paths require verified entitlement mappings.
Set `dispatch_units` to a conservative operator-authorized bound in the
authority's allowance unit. Authorized observations and the authority's
allowance policy must cover external consumption and all applicable session
and weekly limits. Missing coverage stays unknown.

| Binding | When active | Evidence when absent or incomplete |
| --- | --- | --- |
| Per-run budget | Authored limits or explicit CLI ceilings | Absent ceilings stay unset in `run_budget.limits`. Usage and cost have separate completeness fields. |
| Workspace rolling quota | At least one rolling token or USD ceiling | A window alone leaves rolling quota inactive. Usage coverage is workspace-scoped. |
| Repository quota pools | `--quota-config` | Omission leaves pool admission unconfigured. |
| Shared account | `--shared-account-trust`, for each listed runtime | Omission and unlisted local runtimes use local admission. Explicitly placed model-bearing work requires its selected runtime route. |

Retain the binding's presence, mapped runtime references, observation coverage and
freshness in the acceptance evidence using non-secret references. Reapply the
trust flag when executing a continued run. A claim survives process loss.
Settlement requires a trusted authority-side allowance observation.

A fresh authorized zero-weekly observation fences every configured alias of the
same account. Prelaunch fallback requires an exact authorized pool alternative,
separate verified entitlement and ordinary admission. Mid-execution fallback also
requires the original verified checkpoint and its predetermined safe next step.
Fallback requires fresh evidence. A stale notice retains the admission fence
until a known reset and preserves the continuation checkpoint. After reset,
admission requires fresh authority evidence. A blocked final acceptance remains
pending with its original owner and review gates.

For bounded qualification, use the model-mix pilot methodology and retain a
compact package identifying the fixed task contract and revision,
selected route/effort/fan-out and checkpoint reasons, tests, independent review,
and open final-acceptance gates. Record requested and reported runtime, model,
effort, service tier and usage separately for strategist, operational Manager,
workers and reviewers, with explicit unknowns. Include failed attempts, retries,
corrections and final acceptance in the full-cycle cost. Managed role charges are
available under `run_budget.roles` and `run_budget.charges`. External interactive
strategist or Manager sessions require separate authorized usage evidence.
Preserve allowance observations alongside token totals and USD completeness.
Use deterministic collection for unchanged status and send the compact evidence
package to the coordinator on meaningful decision events. Qualification requires
a bounded substantive live run and independent acceptance. See [the model-mix pilot](../qualification/model-mix-pilot.md).

### Repository-local quota pools

`mars run` accepts an optional
`--quota-config REPO_RELATIVE_FILE`. The path is resolved inside `--repo` with
no symlink traversal, and the bounded JSON file is parsed with unknown fields
denied. When the flag is omitted, admission and selection retain their existing
behavior.

The file declares operator-known entitlements. MARS does not call provider
billing, quota, rate-limit, or pricing endpoints: availability and marginal
cost come only from this config plus completed results in the authenticated
workspace ledger. For example, this source pool may degrade only to the exact
declared alternative. Prices are operator-declared config evidence, never live
quotes:

```json
{
  "version": 1,
  "pools": [
    {
      "runtime": "codex",
      "account": "operator-primary",
      "pool_kind": "subscription_included",
      "window": "calendar_month",
      "nominal_capacity": { "units": 1000000 },
      "rate_limits": { "max_concurrent_sessions": 2 },
      "exhaustion_behavior": "degrade",
      "declared_list_price_microunits": 1000,
      "authorized_alternatives": [
        {
          "runtime": "cursor",
          "account": "operator-backup",
          "window": "calendar_month"
        }
      ]
    },
    {
      "runtime": "cursor",
      "account": "operator-backup",
      "pool_kind": "metered",
      "window": "calendar_month",
      "nominal_capacity": "unknown",
      "rate_limits": { "max_concurrent_sessions": 1 },
      "exhaustion_behavior": "fail_closed",
      "declared_list_price_microunits": 5000
    }
  ]
}
```

A bounded source at zero remaining capacity obeys its configured behavior.
`fail_closed` refuses dispatch. `degrade` considers only exact
`authorized_alternatives`, and each alternative must still pass catalog,
runtime, authority, policy, and publication gates; if none remains eligible,
selection refuses. Debug overrides cannot bypass quota exhaustion. The selected
pool state and exhaustion decision are retained as typed selection provenance
and assignment-ledger evidence. `max_concurrent_sessions` also tightens the
resolved scheduler fan-out.

### Operator prior data for a supervised run

`mars run --prior-data REPO_RELATIVE_FILE` accepts one bounded,
strict JSON snapshot owned by the operator. Its top-level fields are
`schema_version: 1`, `dataset_id`, `revision`, `published_on`, `models`, and
`capability_policy`. Each `models` entry uses the `ModelPrior` shape shown in
the test-only sample
[`crates/mars/tests/fixtures/model-data/priors-fixture.json`](../../crates/mars/tests/fixtures/model-data/priors-fixture.json);
`capability_policy` uses the existing `ModelCapabilityPolicy` shape with `id`,
`version`, `source`, and dated model evidence rows. The path must be inside
`--repo`; symlinks, traversal, hard-linked leaves, oversized files, unknown
fields, duplicate models, and malformed dates or evidence are refused.
This feature requires Unix component-wise path confinement (including WSL);
native Windows refuses `--prior-data` and continuation of a run containing
prior data. Runs without prior data use the empty production baseline described
below: no model is admitted until the operator supplies `--prior-data`.

The shipped baseline
([`priors-baseline.json`](../../crates/mars/src/selection/data/priors-baseline.json))
contains only the schema and `objective_profiles`; its `models` list,
`model-capabilities.json`, and `seed-evidence-v0.json` are intentionally empty.
No model, generation, or runtime is pinned in the product. Operators supply
`--prior-data` and capability overlays when using judgment roles or
legacy-strict authorization; unknown models fail closed until an active
operator policy, routing policy, or measured prior admits them.

The snapshot supplies the dated model priors and capability overlays; the
empty baseline contributes none. Bundled objective calibration, role and
long-context vetoes, and judgment effort floors remain binding, while model
admission and any model prohibitions come only from the operator snapshot and
capability overlays. A newly advertised model needs both a dated
prior and an eligible operator capability row before execution admission;
unknown models receive no inferred quality, cost, or authority. This source is
operator-declared prior evidence, distinct from MARS's authenticated
parent-reviewed attempt outcomes. MARS archives the exact source and effective
policy with each run, records their digests in selector provenance, and uses
that same policy in selection and dispatch. A finalized continuation reuses
its authenticated snapshot and refuses changed `--prior-data`; an unfinalized
run with prior data must first be finalized before continuation.

On the production Codex path, the no-override child-orchestrator and auditor
commands are constructed with the profile's explicit model and resolved
assignment effort. Worker selection remains declarative data in the child
orchestrator prompt because nested workers are not launched as separately
process-observable commands; it is not per-worker model or usage evidence. The
supervisor entry completes the reported role profile rather than claiming that
the running supervisor launches itself. The `gate_classifier` entry currently
has only the deterministic-fake evaluation boundary described above; Issue
#28's writable production gate remains deferred.

Before a verified Codex run schedules any assignment, MARS invokes the trusted
system Codex CLI's non-bundled `codex debug models` command exactly once. The
preflight runs in the contained parent-Codex network profile with a private
`HOME` and `CODEX_HOME`, bounds and validates the JSON catalog, and rechecks the
executable identity after the command. When CAM governs Codex credentials (a
configured CAM authority socket, or a selected Codex account in the local CAM
registry), role launches read the selected account home and never the ambient
`~/.codex` credential. The preflight then runs without any credential and
reports the catalog bundled with the trusted executable: it neither requires an
ambient `auth.json` nor refreshes a token in a discarded copy. Otherwise it
requires a validated ambient `auth.json` and also rechecks that auth source
after the command. Explicit custom executables never receive auth or provider
network access. Missing required auth, a failed/nonzero command, unsafe
containment, truncated or malformed output, an empty catalog, duplicate slugs,
or invalid slug syntax fails closed before any child or auditor dispatch.

Exact slug membership in that immutable per-run catalog determines availability
for child and auditor command construction. A present slug remains explicit in
argv. An absent slug is `unavailable`, so the configured fallback is applied
before budget reservation and spawn-event dispatch:

| Configured fallback        | Known-unavailable behavior                                                                                                   |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `runtime_default`          | Clear the explicit model while preserving the configured reasoning effort, allowing the runtime to choose its default model. |
| `fail_closed`              | Refuse the selection rather than dispatch with another model.                                                                |
| `local_deterministic_fake` | Use the deterministic local fallback only with the Fake runtime; reject it for Codex.                                        |

The Fake runtime performs no catalog command and treats configured provider
models as unavailable, so its declared local fallback remains local. The Codex
CLI can return an in-memory or cached catalog when an online refresh fails;
therefore membership is runtime-advertised availability at preflight time, not
proof of a fresh entitlement check or a guarantee that a later provider launch
will succeed. MARS does not retry by cycling model names.

The single-slug model binding follows the evidence-backed cost-per-accepted-task
decision. Assignment-level effort matching is operationally selected but has
not yet been evaluated in a bounded same-task provider comparison, so the
combined profile remains `production_eligible=false`. Launch-bound requested
effort is accepted identity, not evidence of served effort or cost/quality.
Complete usage, applicable contract cost, held-out outcomes and independent
acceptance evidence in #631 remain required before production qualification.

### Closed-loop attempt cost, planner-to-worker amplification, and transition calibration

Authenticated attempt evidence under `selection-attempts/` now closes the
empirical routing feedback loop while staying fail-closed on incomplete or
unauthenticated records:

- **Attributable per-attempt cost:** `outcome_history` binds five-bucket
  attributable cost (`execution`, `review`, `rework`, `rereview`, `environment`)
  from explicit provider native cost (e.g., Grok ACP), settled budget-ledger
  charges, dated plan `ModelPricing`, or observed token usage priced through
  frozen catalog/operator `ApiTokenPricing` microunits (`1 USD = 100,000`
  microunits). Records with missing/zero pricing, unverified execution,
  mismatched observed vs requested identity, or missing parent review outcome
  remain excluded from numeric scoring.
- **Planner-to-worker amplification telemetry:** Companion authenticated
  artifacts (`selection-attempts/<assignment>.lineage-<attempt>.json` and
  `selection-attempts/<assignment>.amplification-<attempt>.json`) link
  planner/coordinator attempts to their real descendant child worker attempts
  via `parent_assignment_id` and schedule lineage across all runtimes, summing
  only the linked children's observed tokens, attributable cost, retry/churn
  counts, and observed conflict counts into `PlannerAmplificationTelemetry`
  (with integer basis-point `amplification_ratio_bp` where `10_000 = 1.0x` and
  synced `parent_review_outcome`). Unlinked leaf workers and childless planners
  emit `None` (never self-counting a single attempt or double-counting its own
  cost as downstream amplification), and invalid ratios or mismatched review
  outcomes fail closed.
- **Closed-loop numeric scoring:** Authenticated `OutcomeRecord`s with complete
  costs, parent review outcomes, and optional linked amplification telemetry
  feed into selector `LedgerSummary` and numeric scoring (`ScoreBreakdown`):
  historical outcomes update posterior quality and expected cost per accepted
  task, and observed downstream worker cost plus retry/churn/conflict overhead
  add `downstream_amplification_cost_microunits` in both standard and
  loaded-policy scoring.

### Same-run context-switch cost and measured transition fitting

Automatic routing includes a context-switch cost when a role changes model or
runtime after an earlier assignment in the same supervisor run. The built-in
objective profile retains conservative fallback constants of 10,000 microunits
for a model change on the same runtime and 25,000 microunits for a runtime
change. Initial selection, staying on the exact runtime/model pair, and changing
only reasoning effort on that same pair configure and charge zero.

When finalized authenticated `selection-attempts/` history is loaded for a run,
MARS fits measured transition costs (`ModelChangeSameRuntime` and
`RuntimeAdapterChange`) and oscillation telemetry (transition count, switch
count, A->B->A oscillation count, per-class sample counts, and fitted class
costs) strictly from consecutive same-assignment verified attempts
(`attempt -> attempt + 1` on the same `(run_id, role, assignment_id)`) using
independent leave-one-out non-switch destination baselines (skipping any switch
whose destination lacks an independent baseline rather than synthesizing a zero
delta), and seeds `LiveSwitchCostSession`:

- Once a transition class reaches at least `MIN_MEASURED_SWITCH_CALIBRATION_SAMPLES`
  (`3`) measured authenticated samples, the selector applies the fitted
  measured transition cost directly instead of clamping to the fixed inferred
  `10,000` / `25,000` constants.
- Below the calibration threshold (`< 3` samples) or when estimates are
  inferred/cold-start, the selector falls back deterministically to the
  conservative profile constants (`max(evidence_derived, configured)`).
- Live switch-cost artifacts retain `oscillation_telemetry` alongside
  invocations, four-arm comparisons, and oscillation alarms.

The charged term is normalized inside the existing checked cost-per-accepted-task
objective as
`ceil(applied switch cost × 10,000 / candidate posterior-quality basis points)`.
Malformed values, zero-quality normalization, intermediate or result overflow,
and total-score overflow fail closed. Serialized selection evidence records the
previous choice, each candidate's typed transition, configured fallback prior,
applied switch cost, charged switch term, and checked total score.

### Platform boundary

Linux supplies the security-sensitive runtime primitives, including
`renameat2`, descriptor-confined review views, and systemd containment.
The macOS Lima bridge runs supervised commands with those Linux checks.
Portable macOS and Windows commands use their platform-specific Git, process,
and state adapters and explicitly refuse operations that require unavailable
native guarantees. The Nix flake
evaluates Linux and Darwin development shells; Windows builds require a separate
Rust target/toolchain and are not provided by this flake.
